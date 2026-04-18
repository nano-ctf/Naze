# Cheap Check Catalog

`pt-verify` スキルと `scripts/verify/*.sh` が参照する cheap_check の辞書。
各推論 (inference) は `claim_type` に応じてここに列挙された検証手段を必ず設定する。

## 設計ルール

| 制約 | 値 |
|------|----|
| 1 inference あたりの HTTP リクエスト数 | ≤ 1 |
| 1 仮説 (Stage 2.5) あたりの合計 HTTP リクエスト数 | ≤ 3 |
| 1 仮説 (Phase 4 preflight) あたりの合計 HTTP リクエスト数 | ≤ 3 |
| Recon/Discovery ステージの新規 HTTP リクエスト | 原則禁止 (既取得アーティファクトの grep/jq のみ) |
| 既知の軽量パス HEAD (recon only) | `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/rails/info/routes`, `/actuator`, `/.env`, `/_next/static/` |

`cheap_check` 文字列のフォーマット:
- `grep:<pattern>@<artifact_ref>` — jq/grep ベース、ファイル読み
- `jq:<query>@<artifact_ref>` — 構造化 JSON クエリ
- `head:<path>` — HEAD リクエスト 1 回 (recon のみ)
- `match:<inference_id>` — 他ステージの既存 inference と突合 (新規リクエストなし)
- `preflight:<verb>:<path>` — 仮説 preflight 専用 (Phase 4)

---

## claim_type: framework

### Rails
```yaml
cheap_check: "head:/rails/info/routes"
expected_true_signal: "status in [200, 403] OR header 'Server' matches /Passenger|Puma/"
expected_false_signal: "status == 404 AND no Rails marker in Server header"
derived_from: ["recon/tech_stack.json"]
```

### Next.js
```yaml
cheap_check: "grep:'X-Powered-By: Next.js'@recon/alive_hosts.json"
alt_cheap_check: "head:/_next/static/"
expected_true_signal: "X-Powered-By header present OR /_next/static/ returns 200/403"
expected_false_signal: "no /_next/ paths observed"
```

### Spring Boot
```yaml
cheap_check: "head:/actuator"
expected_true_signal: "status in [200, 401, 403]"
expected_false_signal: "status == 404"
```

### Django
```yaml
cheap_check: "grep:'csrftoken|django'@recon/alive_hosts.json"
alt_cheap_check: "head:/admin/"
expected_true_signal: "Set-Cookie contains csrftoken OR /admin/ returns Django login"
```

### Laravel
```yaml
cheap_check: "head:/.env"
expected_true_signal: "status == 403 (blocked, confirms .env existence test) OR leak"
expected_false_signal: "status == 404"
```

### Express / Node
```yaml
cheap_check: "grep:'X-Powered-By: Express'@recon/alive_hosts.json"
expected_true_signal: "X-Powered-By: Express header present"
```

---

## claim_type: archetype

### SaaS Multi-tenant
```yaml
cheap_check: "grep:'/(tenants|orgs|organizations|workspaces)/'@discovery/*/endpoints.json"
alt_cheap_check: "grep:'X-Tenant-ID|X-Org-ID'@recon/alive_hosts.json"
expected_true_signal: "≥1 matching endpoint path OR tenant header observed"
expected_false_signal: "no tenant/org paths AND no tenant header"
```

### Ecommerce
```yaml
cheap_check: "grep:'/(cart|checkout|orders|products|inventory)/'@discovery/*/endpoints.json"
expected_true_signal: "≥2 matching endpoint groups"
```

### Fintech
```yaml
cheap_check: "grep:'/(balance|transfer|payout|transaction|withdraw|deposit)/'@discovery/*/endpoints.json"
expected_true_signal: "≥1 matching financial endpoint"
```

### API Platform
```yaml
cheap_check: "jq:'.endpoints | length > 20'@discovery/*/endpoints.json"
alt_cheap_check: "head:/swagger.json"
expected_true_signal: "≥20 endpoints OR swagger/openapi spec found"
```

### AI Integrated
```yaml
cheap_check: "grep:'/(chat|complete|generate|assistant|llm|ai)/'@discovery/*/endpoints.json"
expected_true_signal: "≥1 AI-featured endpoint path"
```

---

## claim_type: endpoint_role

### auth
```yaml
cheap_check: "match:path_regex:(/login|/auth|/oauth|/token|/password-reset|/mfa|/2fa|/verify|/signup|/register)"
expected_true_signal: "path matches regex"
```

### crud_read
```yaml
cheap_check: "match:method=GET AND path contains /{id}|/{uuid}|/{slug}"
expected_true_signal: "method is GET AND URL contains path parameter"
```

### crud_write
```yaml
cheap_check: "match:method in [POST, PUT, PATCH, DELETE]"
expected_true_signal: "mutating method"
```

### upload
```yaml
cheap_check: "grep:'multipart/form-data|Content-Disposition: form-data'@discovery/*/endpoints.json"
expected_true_signal: "multipart parameter detected OR path matches /upload|/file"
```

### webhook
```yaml
cheap_check: "match:path_regex:(/webhook|/callback|/hook)"
alt_cheap_check: "match:body_contains:'url|callback_url|webhook_url'"
```

### ai_feature
```yaml
cheap_check: "match:path_regex:(/chat|/complete|/generate|/summarize|/translate|/assistant)"
```

### public_static
```yaml
cheap_check: "match:content_type in [image/*, text/css, application/javascript, font/*]"
expected_true_signal: "static asset content-type"
```

---

## claim_type: precondition

### reflects_input
```yaml
cheap_check: "grep:'<param_value>'@discovery/*/responses/<endpoint>.body"
expected_true_signal: "value from request echoes in response body or headers"
```

### cacheable
```yaml
cheap_check: "grep:'Cache-Control: (public|max-age=[1-9])'@discovery/*/endpoints.json"
expected_false_signal: "Cache-Control: (no-store|private|no-cache)"
```

### returns_id
```yaml
cheap_check: "jq:'.response_body | has(\"id\") or has(\"user_id\") or has(\"uuid\")'@discovery/*/endpoints.json"
expected_true_signal: "response contains id-like field"
```

### auth_required
```yaml
cheap_check: "jq:'.observations.unauth_status == 401 or .observations.unauth_status == 403'@discovery/*/endpoints.json"
```

### id_numeric_sequential
```yaml
cheap_check: "match:path_parameter matches /^[0-9]+$/"
expected_true_signal: "observed IDs are small positive integers with gaps ≤ 10"
expected_false_signal: "UUID v4 or cryptographic hash"
```

### id_uuid
```yaml
cheap_check: "match:path_parameter matches uuid-regex"
```

### no_csrf_token
```yaml
cheap_check: "grep:'csrf_token|X-CSRF|_token'@discovery/*/endpoints.json (negative match)"
expected_true_signal: "no CSRF tokens observed in forms/requests"
```

### accepts_json_body
```yaml
cheap_check: "grep:'application/json'@discovery/*/endpoints.json"
```

### error_leaks_stacktrace
```yaml
cheap_check: "preflight:GET:<endpoint>?id=INVALID"
expected_true_signal: "5xx response contains stacktrace keywords (at|Traceback|backtrace)"
```

---

## claim_type: chain_step

Chain-step inferences verify that a later step's precondition is not impossible given the earlier step's observed effects.

### info_leak_to_ato: step_2_possible
```yaml
cheap_check: "match:exists(HYP where type='password_reset' AND host matches any discovered auth host)"
expected_true_signal: "at least one password reset hypothesis exists on a known auth host"
```

### ssrf_to_rce: step_2_possible
```yaml
cheap_check: "match:exists(internal_service candidate in tech_stack.json)"
expected_true_signal: "at least one tech indicates internal services (elasticsearch, redis, actuator, metadata endpoint)"
```

### xss_to_ato: step_2_possible
```yaml
cheap_check: "jq:'.cookies[] | select(.httponly == false)'@discovery/*/cookies.json"
expected_true_signal: "at least one non-httponly session cookie observed"
expected_false_signal: "all session cookies are httponly AND SameSite=Strict"
```

### idor_to_data_breach: step_2_possible
```yaml
cheap_check: "match:id_numeric_sequential is confirmed AND no rate_limit header observed"
expected_true_signal: "enumerable IDs AND no rate limiting (X-RateLimit-* absent)"
```

### race_to_financial: step_2_possible
```yaml
cheap_check: "match:exists(endpoint with path_regex:/(transfer|purchase|redeem|claim|checkout))"
```

---

## 拡張方法

新しい `claim_type` を追加する場合:
1. 上記セクション順序を守って新節を追加
2. `cheap_check` は単一の primary を必須とし、`alt_cheap_check` は任意
3. `expected_true_signal` / `expected_false_signal` を明記 (refuted 判定に必須)
4. `derived_from` はオプション (どのアーティファクトから推論したか)
5. `scripts/verify/*_verify.sh` にパターン解釈ロジックを追加
