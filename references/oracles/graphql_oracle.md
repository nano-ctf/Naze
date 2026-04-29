---
type: graphql
severity_cap: high
description: GraphQL 固有の脆弱性 (introspection 公開、batching / alias overload、authz bypass via field-level access、IDOR via global ID、deep nested DoS) の機械的判定基準。
---

# GraphQL Oracle

## 適用範囲

- introspection 公開 (本番で `__schema` クエリが通る)
- batching abuse (1 リクエスト内に N 個のクエリを束ねて rate limit / brute force)
- alias overload (同一 field に N alias で resource 消費 / amplification attack)
- field-level authorization bypass (admin field を user role で取得)
- global ID IDOR (Relay/global ID を改竄して他ユーザリソース取得)
- deep nested query DoS (再帰的 fragment / 多段 nested で計算爆発)
- mutation authorization bypass (read-only role で write mutation が通る)
- error message leak (resolver error 内部スタック / 内部 schema 暴露)

## 前提データ (test_result.json)

```json
{
  "endpoint": "/graphql",
  "introspection_probe": {
    "request": {"query": "{__schema { types { name fields { name type { name } } } }"},
    "response": {"status": 200, "body": {"data": {"__schema": {"types": [...]}}}}
  },
  "batching_probe": {
    "description": "1 リクエストで login mutation を N 回束ねる",
    "request": [
      {"query": "mutation { login(email:\"a@x\", pw:\"1\") { token } }"},
      {"query": "mutation { login(email:\"a@x\", pw:\"2\") { token } }"
    ],
    "response": {"status": 200, "body": [{"data":{"login":null}}, {"data":{"login":null}}]},
    "single_request_count": 2
  },
  "alias_overload_probe": {
    "description": "同一 field に多数 alias",
    "request": {"query": "{ a: user(id:\"1\") { email } b: user(id:\"1\") { email } c: user(id:\"1\") { email } }"},
    "alias_count": 3,
    "response": {"status": 200, "body": {"data": {"a": {...}, "b": {...}, "c": {...}}}},
    "response_time_ms": 1200,
    "baseline_single_alias_response_time_ms": 50
  },
  "field_authz_probe": {
    "description": "user role で admin-only field を要求",
    "request": {"query": "{ user(id:\"1\") { email isAdmin internalNotes salaryUSD } }", "auth": "user_token"},
    "response": {"status": 200, "body": {"data": {"user": {"email":"x", "isAdmin": true, "internalNotes": "...", "salaryUSD": 90000}}}}
  },
  "global_id_idor_probe": {
    "description": "victim の global ID で attacker session からアクセス",
    "request": {"query": "{ node(id:\"VXNlcjp2aWN0aW0xMjM=\") { ... on User { email phone } } }", "auth": "attacker_token"},
    "response": {"status": 200, "body": {"data": {"node": {"email": "victim@example.com", "phone": "..."}}}}
  },
  "deep_nested_probe": {
    "description": "再帰 fragment による計算爆発",
    "request": {"query": "{ user(id:1) { friends { friends { friends { friends { name } } } } } }", "depth": 4},
    "response": {"status": 200, "response_time_ms": 8500},
    "baseline_response_time_ms": 80
  },
  "mutation_authz_probe": {
    "description": "read-only role で write mutation",
    "request": {"query": "mutation { deleteUser(id:\"1\") { success } }", "auth": "read_only_token"},
    "response": {"status": 200, "body": {"data": {"deleteUser": {"success": true}}}}
  },
  "error_leak_probe": {
    "description": "意図的に resolver エラーを発生させる",
    "request": {"query": "{ user(id:null) { email } }"},
    "response": {"status": 200, "body": {"errors": [{"message": "Cannot read property 'email' of undefined at /app/src/resolvers/user.js:42:13", "extensions": {"stacktrace": [...]}}]}}
  }
}
```

## required_signals (カテゴリ別、いずれか 1 つで confirmed)

### Category A: Introspection Exposure

#### signal-A1: introspection_in_production
- **evaluator**: `json_path`
- **criterion**:
  - `introspection_probe.response.status == 200`
  - AND `introspection_probe.response.body.data.__schema.types` が non-empty
  - AND host が production (URL から確認、staging/dev でない)
- **false_positive_guards**:
  - 同 endpoint への通常の business query が通る (= GraphQL endpoint として live)
  - error 経由で部分的に schema 漏洩しているだけではない (full type list を取得できる)

### Category B: Batching Abuse

#### signal-B1: batching_amplification
- **evaluator**: `json_path`
- **criterion**:
  - `batching_probe.single_request_count > 5`
  - AND `batching_probe.response.body` が配列で各クエリの結果を独立に返す
  - AND login/password reset などの認証系 mutation が含まれる
- **false_positive_guards**:
  - 同 endpoint で batching off (single query) のリクエストが通常通り 200 を返す
  - rate limit が batching 内のクエリ数を数えていない (5 回 batched = 1 IP-second)

### Category C: Alias Overload

#### signal-C1: alias_resource_amplification
- **evaluator**: `timing_delta` + `json_path`
- **criterion**:
  - `alias_overload_probe.response_time_ms > baseline_single_alias_response_time_ms * alias_count * 0.7`
  - AND alias_count >= 100 で response status 200 (rate limit にひっかからない)
- **false_positive_guards**:
  - alias_count = 1 の baseline が 100ms 未満 (= server 自体は速い)
  - alias_count を 10 倍にすると response_time も概ね 10 倍 (linear scaling = 制限なし)

### Category D: Field-Level Authorization Bypass

#### signal-D1: admin_field_via_user_role
- **evaluator**: `json_path`
- **criterion**:
  - `field_authz_probe.response.body.data.user.isAdmin` が non-null
  - OR `field_authz_probe.response.body.data.user.internalNotes` / `salaryUSD` が non-null
  - AND これらの field を返すには通常 admin role が必要
- **false_positive_guards**:
  - `attacker_self` ではなく victim の record を要求している
  - 取得した値が空文字や null でない (server が field を返す = 真に許可している)
  - REST equivalent endpoint でも同 field が user role でアクセス不可であることを確認

### Category E: Global ID IDOR

#### signal-E1: cross_tenant_node_resolved
- **evaluator**: `json_path`
- **criterion**:
  - `global_id_idor_probe.response.body.data.node` が non-null
  - AND 返り値が victim 固有データ (email, phone, address) を含む
  - AND attacker session から requested
- **false_positive_guards**:
  - victim と attacker は異テナント (=`multitenant boundary`)
  - 同 global ID を unauth でアクセスすると 401 を返す

### Category F: Deep Nested DoS

#### signal-F1: nested_query_amplification
- **evaluator**: `timing_delta`
- **criterion**:
  - `deep_nested_probe.response.response_time_ms > 5000`
  - AND `deep_nested_probe.response.response_time_ms > baseline_response_time_ms * 50`
- **false_positive_guards**:
  - max-depth limit や cost analysis が実装されていない (depth N+1 でも 200)
  - timeout に達して 504 ではなく 200 を返す

### Category G: Mutation Authorization Bypass

#### signal-G1: write_mutation_via_read_role
- **evaluator**: `json_path`
- **criterion**:
  - `mutation_authz_probe.response.body.data.deleteUser.success == true`
  - AND used token が read-only role
  - AND mutation で実際に state が変化 (post-check で record が消えている)
- **false_positive_guards**:
  - server が `success: true` を返すが実際は state 変化なし (silent drop) ではない
  - read-only role のトークンが間違って admin scope を持っていないか pre-check

### Category H: Error Stack Trace Leak

#### signal-H1: stack_trace_exposed
- **evaluator**: `body_grep`
- **criterion**:
  - `error_leak_probe.response.body.errors[].message` が file path / line number / function name を含む
  - OR `extensions.stacktrace` が full stack array
- **false_positive_guards**:
  - production env のはずの target で expose されている (development env のみではない)

## refutation_signals

### signal-r1: introspection_disabled
- **criterion**: introspection_probe.response.status IN [400, 403] OR body に `Introspection is not allowed`

### signal-r2: depth_limit_enforced
- **criterion**: deep_nested_probe.response.body.errors[].message に `query depth exceeded|too complex`

### signal-r3: alias_limit_enforced
- **criterion**: alias_count >= 100 で response 4xx OR `too many aliases`

### signal-r4: field_authz_enforced
- **criterion**: field_authz_probe で admin field が `null` で返り、errors に `not authorized`

### signal-r5: global_id_authz_enforced
- **criterion**: global_id_idor_probe.response.body.data.node が `null` AND errors に access denied

### signal-r6: mutation_authz_enforced
- **criterion**: mutation_authz_probe.response.body が `errors: [{"message": "forbidden"}]` AND state 不変

### signal-r7: error_messages_sanitized
- **criterion**: error_leak_probe.response.body.errors[].message が generic ("Internal server error") AND stacktrace なし

## inconclusive_signals

### signal-i1: introspection_partial
- **criterion**: introspection_probe で一部の types のみ取得可能 (admin types は隠されている)
- **推奨 refine**: directive 経由 (`@deprecated` などで hidden field 列挙)、`__type(name:"AdminMutation")` で個別 type を試行

### signal-i2: alias_threshold_unknown
- **criterion**: alias_count = 50 で 200、500 で 429 (中間に閾値あり)
- **推奨 refine**: 段階的に増やして閾値同定 + just-below-threshold で複数並列

### signal-i3: field_null_but_no_error
- **criterion**: admin field 要求で field は null だが errors なし (= silent denial)
- **推奨 refine**: GraphQL fragments、aliased query、`@include(if:true)` directive で同 field を別経路で取得

### signal-i4: persisted_query_only
- **criterion**: ad-hoc query 拒否、persisted query のみ受理
- **推奨 refine**: persisted query ID 列挙 (sequential / hash collision)、known persisted hash の DB ダンプを試行

## PoC 生成ヒント

Category 別:

| Category | PoC コア |
|----------|---------|
| A: introspection | curl で full schema 取得 → graphql-voyager で可視化 |
| B: batching | python script で 100 batched login attempts、rate limit bypass デモ |
| C: alias_overload | 1000 alias クエリで CPU 圧迫を実測 |
| D: field_authz | curl で admin field 取得、REST endpoint との対比 |
| E: global_id_idor | base64 decode/encode して victim ID 生成 → cross-tenant query |
| F: deep_nested | depth 10 / 50 / 100 で response time 計測 + memory dump |
| G: mutation_authz | read-only token で deleteUser → 別 query で record 不在確認 |
| H: stack_trace | 故意 null parameter → full stack 取得 → ファイル path で内部構造推定 |

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "graphql": {
        "oracle_applied": 0,
        "confirmed_by_category": {"A":0,"B":0,"C":0,"D":0,"E":0,"F":0,"G":0,"H":0},
        "refuted": 0,
        "inconclusive": 0
      }
    }
  }
}
```

## tester 連携メモ

`advanced-tester` (将来的に `graphql-tester` に分離予定) は GraphQL endpoint を見つけたら最低限以下を実行:
- introspection probe (`{__schema}`) — A 判定
- field-level probe (admin field を user token で要求) — D 判定
- global ID probe (victim ID で attacker access) — E 判定 (Relay 採用時のみ)
- 残り B/C/F/G/H は relevance 高い場合のみ
