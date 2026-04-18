---
type: idor
severity_cap: critical
description: IDOR / Broken Access Control の機械的判定基準
---

# IDOR Oracle

## 前提データ

tester agent は以下を取得して `test_result.json` に格納する:

```json
{
  "victim_session": {"user_id": "V123", "auth_token": "..."},
  "attacker_session": {"user_id": "A456", "auth_token": "..."},
  "victim_baseline": {
    "request": {"method": "GET", "url": "/api/users/V123", "headers": {"Authorization": "Bearer victim_token"}},
    "response": {"status": 200, "body": "{\"id\":\"V123\",\"email\":\"victim@example.com\",\"ssn\":\"...\"}"}
  },
  "attacker_cross_access": {
    "request": {"method": "GET", "url": "/api/users/V123", "headers": {"Authorization": "Bearer attacker_token"}},
    "response": {"status": 200, "body": "{\"id\":\"V123\",\"email\":\"victim@example.com\",\"ssn\":\"...\"}"}
  },
  "attacker_own_access": {
    "request": {"method": "GET", "url": "/api/users/A456", "headers": {"Authorization": "Bearer attacker_token"}},
    "response": {"status": 200, "body": "{\"id\":\"A456\",\"email\":\"attacker@example.com\",\"ssn\":\"...\"}"}
  },
  "unauth_access": {
    "request": {"method": "GET", "url": "/api/users/V123", "headers": {}},
    "response": {"status": 401, "body": "..."}
  }
}
```

## required_signals (全て true で confirmed 候補)

### signal-a: cross_access_returns_victim_data
- **evaluator**: `response_hash_diff`
- **criterion**: `hash(attacker_cross_access.response.body) == hash(victim_baseline.response.body)` (完全一致)
- **代替 criterion (ノイズ対応)**: `victim_unique_field IN attacker_cross_access.response.body` AND `attacker_unique_field NOT IN attacker_cross_access.response.body`
  - victim_unique_field: victim のメールアドレス、SSN、内部 ID 等 (attacker のデータには決して現れない値)
- **false_positive_guards**:
  - attacker_own_access の response と cross_access の response が **異なる** こと (両方に同じデフォルトデータを返しているだけではない)
  - victim_baseline が 200 で返り、実際にアクセス可能であること

### signal-b: attacker_not_authorized
- **evaluator**: `json_path`
- **criterion**: `attacker_session.user_id != victim_session.user_id` AND victim_session にのみ所有権/membership がある
- **確認方法**: pre-conditions チェックで、attacker の owns_list/memberships を取得し victim_session.user_id が含まれないこと

### signal-c: status_code_allows_access
- **evaluator**: `http_status`
- **criterion**: `attacker_cross_access.response.status IN [200, 201, 204]`
- **false_positive_guards**: `unauth_access.response.status IN [401, 403]` (endpoint は認証自体はかかっている)

## refutation_signals (いずれか true で refuted)

### signal-r1: proper_authorization_check
- **evaluator**: `http_status`
- **criterion**: `attacker_cross_access.response.status IN [401, 403, 404]`
- **意味**: サーバが適切に認可チェックを行っている

### signal-r2: empty_or_filtered_response
- **evaluator**: `body_grep`
- **criterion**: `attacker_cross_access.response.body matches /^(\{\}|null|\[\])$/` OR body length < 10
- **意味**: 認証は通ったが victim のデータは返していない

### signal-r3: victim_fields_missing
- **evaluator**: `json_path`
- **criterion**: victim_unique_field NOT IN attacker_cross_access.response.body
- **意味**: 内部でフィルタがかかっている (部分的 IDOR かもしれないが single-request では refuted)

## inconclusive_signals (refine へ回す)

### signal-i1: status_conflict
- **criterion**: `attacker_cross_access.response.status IN [500, 502, 503]`
- **推奨 refine**: パラメータ形式変更 (id=123 → id[]=123, id= 123 等)

### signal-i2: partial_victim_data
- **criterion**: victim_unique_field の一部のみが含まれる (例: email はあるが SSN はない)
- **推奨 refine**: 他のエンドポイント (/api/users/{id}/profile, /api/users/{id}/private 等) を試行

### signal-i3: indirect_id_reference
- **criterion**: path は `/me` や `/current` だが body に victim_id を指定できる可能性
- **推奨 refine**: `{"user_id": "V123"}` を body/query に追加

## PoC 生成ヒント

confirmed の場合、以下を PoC に含める:
- victim_session と attacker_session の作成手順 (Account A, Account B を作成)
- victim_unique_field の値 (redacted 推奨)
- 3 リクエスト: victim_baseline, attacker_cross_access, attacker_own_access
- hash 比較または victim_unique_field の抽出コマンド
