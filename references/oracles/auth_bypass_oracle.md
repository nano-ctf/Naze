---
type: auth_bypass
severity_cap: critical
description: 認証バイパス (JWT alg confusion, SAML XSW, OAuth state 欠落等) の機械的判定基準
---

# Auth Bypass Oracle

## 前提データ (JWT の例)

```json
{
  "baseline_valid_token": {
    "request": {"method": "GET", "url": "/api/admin", "headers": {"Authorization": "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6IjEifQ.<valid_admin>.<valid_sig>"}},
    "response": {"status": 200, "body": "{\"admin\":true}"}
  },
  "baseline_user_token": {
    "request": {"method": "GET", "url": "/api/admin", "headers": {"Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.<user_claims>.<user_sig>"}},
    "response": {"status": 403, "body": "{\"error\":\"admin required\"}"}
  },
  "alg_none_attempt": {
    "request": {"method": "GET", "url": "/api/admin", "headers": {"Authorization": "Bearer eyJhbGciOiJub25lIn0.<admin_claims_forged>."}},
    "response": {"status": 200, "body": "{\"admin\":true}"}
  },
  "alg_hs256_confusion_attempt": {
    "description": "alg:RS256 → HS256 に変更し、公開鍵を HMAC key として署名",
    "request": {"method": "GET", "url": "/api/admin", "headers": {"Authorization": "Bearer <crafted_hs256>"}},
    "response": {"status": 200, "body": "{\"admin\":true}"}
  },
  "unauth_control": {
    "request": {"method": "GET", "url": "/api/admin"},
    "response": {"status": 401}
  }
}
```

## required_signals (OR: いずれか 1 つで confirmed)

### signal-a: alg_none_accepted
- **evaluator**: `http_status` + `json_path`
- **criterion**:
  - `alg_none_attempt.response.status == 200`
  - AND `alg_none_attempt.response.body.admin == true` (または同等の privileged フィールド)
  - AND `unauth_control.response.status IN [401, 403]` (auth 自体は要求されている)
- **false_positive_guards**:
  - baseline_user_token では 403 が返る (通常の user では admin アクセス不可)
  - 2 つの異なる forged claim (admin=true と role=superadmin) 両方で成功すること

### signal-b: rs256_hs256_confusion
- **evaluator**: `http_status` + `json_path`
- **criterion**:
  - `alg_hs256_confusion_attempt.response.status == 200`
  - AND privileged fields が response に
  - AND public key を HMAC key として署名したものが検証通過
- **false_positive_guards**: HS256 で通るが public key 由来でない別の key (empty key など) では通らないこと

### signal-c: kid_injection
- **evaluator**: `http_status`
- **criterion**: `kid` header に path traversal (`../../dev/null`) や SQL injection (`1' UNION SELECT 'secret'--`) で forged token が通過
- **false_positive_guards**: kid を単に invalid にした場合は 401 が返る (kid が実際に使われている確認)

### signal-d: oauth_state_reuse
- **evaluator**: `http_status` + `header_grep`
- **criterion**:
  - 同じ state パラメータで 2 回 callback を叩けて 2 回とも session が発行される
  - OR state なしで callback が受理される

### signal-e: saml_signature_wrapping
- **evaluator**: `body_grep` or `http_status`
- **criterion**: XSW payload (署名済み Assertion に不正な NameID を wrap) を ACS に POST → 200 + 別ユーザの session

## refutation_signals

### signal-r1: alg_none_rejected
- **evaluator**: `http_status`
- **criterion**: `alg_none_attempt.response.status IN [401, 403]` AND body に `unsupported alg|invalid signature`

### signal-r2: jwt_library_validates
- **evaluator**: `body_grep`
- **criterion**: forged JWT に対して `jwt malformed|signature verification failed|invalid kid`

### signal-r3: oauth_state_enforced
- **evaluator**: `http_status`
- **criterion**: state なし / 再利用 callback で `400 Bad Request` or `invalid_state`

## inconclusive_signals

### signal-i1: jwt_decoded_but_not_authorized
- **criterion**: forged JWT で decode は通るが authorization policy で弾かれる
- **推奨 refine**: claim の shape を変える (role=admin ではなく permissions=['admin'])、audience 操作

### signal-i2: oauth_scope_confusion
- **criterion**: token は発行されるが scope が限定される
- **推奨 refine**: scope upgrade を試行 (request body に追加 scope)

### signal-i3: mfa_bypass_candidate
- **criterion**: MFA 後のトークンが MFA 前と見分けがつかない (session id のみ)
- **推奨 refine**: MFA step をスキップして直接 protected API を叩く

## PoC 生成ヒント

- JWT debugger のように decode → modify → re-encode できる Python script
- baseline (valid) と attack (forged) のトークンを両方示す
- 実行成功の proof: protected resource のレスポンスに privileged data が含まれる箇所
- jwt.io style の decoded header/payload 比較
