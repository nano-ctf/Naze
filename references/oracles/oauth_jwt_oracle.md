---
type: oauth_jwt
severity_cap: critical
description: OAuth 2.0 / OpenID Connect / JWT の認証バイパス・トークン操作・state 検証欠如の機械的判定基準。
  Mythos 流 crash oracle で「認証 boundary が破られたか」を boolean 判定。
---

# OAuth / JWT Oracle

## 適用範囲

- JWT signature bypass (alg:none / RS256→HS256 / kid path traversal / jku injection)
- JWT claim tampering (sub / aud / exp / role 改竄が server に accept される)
- OAuth state 欠如 / 再利用 (CSRF on authorization response)
- redirect_uri validation bypass (open redirect / sub-domain takeover を経由した token 漏洩)
- scope upgrade (要求 scope を超えた token 発行)
- PKCE downgrade (S256 → plain → none)
- authorization_code 再利用 (single-use 違反)
- refresh_token 漏洩・無効化失効

## 前提データ (test_result.json)

```json
{
  "victim_token": {
    "raw": "eyJhbGciOiJIUzI1NiI...",
    "header": {"alg": "HS256", "typ": "JWT"},
    "payload": {"sub": "victim", "role": "user", "exp": 1730000000},
    "signature_valid": true
  },
  "attacker_self_token": {
    "raw": "eyJ...",
    "header": {"alg": "HS256"},
    "payload": {"sub": "attacker", "role": "user", "exp": 1730000000}
  },
  "alg_none_probe": {
    "description": "alg:none に変更し署名削除した token で protected resource アクセス",
    "modified_token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ2aWN0aW0iLCJyb2xlIjoiYWRtaW4ifQ.",
    "request": {"method": "GET", "url": "/api/admin/users", "headers": {"Authorization": "Bearer <modified>"}},
    "response": {"status": 200, "body": "{\"users\":[...]}"}
  },
  "alg_swap_probe": {
    "description": "RS256 を HS256 に切り替え、public key を HMAC secret として使用",
    "modified_token": "eyJ...",
    "response": {"status": 200, "body": "..."}
  },
  "claim_tamper_probe": {
    "description": "role: user → role: admin に変更",
    "modified_token": "eyJ...",
    "response": {"status": 200, "body": "..."}
  },
  "kid_injection_probe": {
    "description": "kid header に '../../dev/null' or sql injection",
    "modified_token": "eyJraWQiOiIuLi8uLi9kZXYvbnVsbCJ9...",
    "response": {"status": 200, "body": "..."}
  },
  "oauth_state_probe": {
    "description": "authorization request 送信時 state を空 / 同じ値再利用",
    "url": "https://idp.example.com/authorize?response_type=code&client_id=X&redirect_uri=Y&state=",
    "code_received": true,
    "state_check_at_callback": "absent"
  },
  "redirect_uri_bypass_probe": {
    "description": "redirect_uri に attacker-controlled host を指定",
    "request_url": "https://idp.example.com/authorize?...&redirect_uri=https://attacker.com/callback",
    "response_status": 302,
    "location": "https://attacker.com/callback?code=AUTH_CODE_123"
  },
  "scope_upgrade_probe": {
    "description": "token request 時に元の authorization に含まれない scope を要求",
    "request": {"scope": "admin:write user:write"},
    "response": {"status": 200, "body": {"access_token": "...", "scope": "admin:write user:write"}}
  },
  "code_replay_probe": {
    "description": "同じ authorization_code で 2 回 token endpoint を叩く",
    "first_response": {"status": 200, "body": {"access_token": "T1"}},
    "second_response": {"status": 200, "body": {"access_token": "T2"}}
  },
  "control_legitimate": {
    "description": "正規 token で同 endpoint アクセス (404/403/401 を引き出す)",
    "response_for_admin_endpoint_with_user_token": {"status": 403, "body": "{\"error\":\"insufficient_scope\"}"}
  }
}
```

## required_signals (全て true で confirmed の **いずれか** カテゴリで)

Oracle は **複数の独立攻撃カテゴリ**を持ち、いずれか 1 カテゴリの required_signals が全て true で confirmed。

### Category A: JWT Signature Bypass

#### signal-A1: alg_none_accepted
- **evaluator**: `http_status` + `body_grep`
- **criterion**:
  - `alg_none_probe.response.status IN [200, 201, 204]`
  - AND `alg_none_probe.response.body` に admin-only / victim-specific データが含まれる
  - AND `control_legitimate.response_for_admin_endpoint_with_user_token.status IN [401, 403]`
- **false_positive_guards**:
  - victim と attacker は別アカウントで、attacker 自身のリソースが見えるだけではない
  - 同 endpoint への完全に未認証アクセス (`Authorization` header 削除) が 401 を返す (= endpoint 自体は認証必須)

#### signal-A2: alg_swap_accepted
- **evaluator**: `http_status`
- **criterion**: `alg_swap_probe.response.status IN [200, 201]` AND payload が victim/admin 権限を反映
- **false_positive_guards**: alg_none_probe と独立に成功する (= 2 攻撃面が同時に成立しているのではない)

### Category B: JWT Claim Tampering

#### signal-B1: claim_tamper_role_upgrade
- **evaluator**: `json_path`
- **criterion**:
  - `claim_tamper_probe.response.status == 200`
  - AND attacker の本来の role では到達不可能なリソース/操作が成功
  - AND `attacker_self_token` (改竄なし) で同 endpoint がアクセス拒否される
- **false_positive_guards**:
  - 改竄前 token で同 endpoint が 403 を返す (= role-gated endpoint)
  - 改竄 payload がしっかり server に届いている (echo back / audit log で確認)

### Category C: OAuth State / CSRF

#### signal-C1: state_param_absent_or_reused
- **evaluator**: `json_path`
- **criterion**: `oauth_state_probe.state_check_at_callback == "absent"` OR `state == fixed_value_across_sessions`
- **意味**: authorization response に対する CSRF が可能 (attacker が victim を attacker のセッションに login させられる)

### Category D: Redirect URI Bypass

#### signal-D1: redirect_uri_bypass_returns_code
- **evaluator**: `header_grep`
- **criterion**:
  - `redirect_uri_bypass_probe.response_status IN [302, 303]`
  - AND `Location` header が attacker-controlled host AND `?code=` を含む
- **false_positive_guards**:
  - attacker host が完全 unrelated (sub-domain match や similar TLD でない)
  - victim の session で実行 (attacker session ではない)

### Category E: Scope Upgrade

#### signal-E1: token_returned_with_unauthorized_scope
- **evaluator**: `json_path`
- **criterion**:
  - `scope_upgrade_probe.response.body.scope` が原 authorization で含まれない scope を含む
  - AND その scope を必要とする endpoint に access_token でアクセス成功

### Category F: Code Replay

#### signal-F1: authorization_code_reused_successfully
- **evaluator**: `http_status`
- **criterion**:
  - `code_replay_probe.first_response.status == 200`
  - AND `code_replay_probe.second_response.status == 200`
  - AND `first_response.body.access_token != second_response.body.access_token` (両方有効)

## refutation_signals (いずれか true で refuted)

### signal-r1: signature_validation_enforced
- **evaluator**: `http_status`
- **criterion**: alg_none_probe / alg_swap_probe / claim_tamper_probe / kid_injection_probe の **全て** が status 401 / 403 / `invalid_token` body
- **意味**: JWT 検証が機能している

### signal-r2: state_param_validated
- **evaluator**: `body_grep`
- **criterion**: oauth_state_probe で state 不一致時に response が `invalid_state|csrf|state_mismatch` を含み、token 発行を拒否

### signal-r3: redirect_uri_strict_match
- **evaluator**: `http_status`
- **criterion**: redirect_uri_bypass_probe.response_status IN [400, 403] AND `invalid_redirect_uri` メッセージ

### signal-r4: scope_downgrade_only
- **evaluator**: `json_path`
- **criterion**: scope_upgrade_probe.response.body.scope が原 authorization の subset でしかない

### signal-r5: code_single_use_enforced
- **evaluator**: `http_status`
- **criterion**: code_replay_probe.second_response.status IN [400, 401] AND `invalid_grant` body

## inconclusive_signals (refine へ)

### signal-i1: kid_injection_500
- **criterion**: `kid_injection_probe.response.status == 500` (server がパースエラーで落ちている)
- **推奨 refine**: tier 2 — kid を `/dev/null`, `1`, ファイル絶対 path, `' UNION SELECT null --` に変えて再試行

### signal-i2: claim_tamper_partial
- **criterion**: claim 変更後 status 200 だが actual role-gated 機能が依然失敗
- **推奨 refine**: tier 3 — claim 名を JWT 標準準拠に揃える (`role` → `roles` array, `is_admin` → `admin: true`)

### signal-i3: oauth_implicit_flow_with_token
- **criterion**: response_type=token (implicit flow) で fragment に access_token が直接返る
- **推奨 refine**: 実装が implicit flow を許可しているか確認。許可していれば redirect_uri bypass で fragment leak を狙う

### signal-i4: refresh_token_long_lived
- **criterion**: refresh_token を logout 後にも使用可能、無効化されない
- **推奨 refine**: refresh_token rotation 検証 (新 token 発行後に旧 token も使える = rotation 不在)

## PoC 生成ヒント

confirmed カテゴリ別:

| Category | PoC コア要素 |
|----------|------------|
| A: alg_none | python jwt ライブラリで `jwt.encode(payload, '', algorithm='none')` |
| A: alg_swap | RS256 公開鍵を HS256 secret として使うスクリプト |
| B: claim_tamper | `jwt-cli` で `--decode` → 改竄 → `--encode` |
| C: state_csrf | victim 視点で attacker-prepared authorization URL を踏む再現 |
| D: redirect_bypass | attacker controlled host で code 受領、同 code を victim impersonation に使用 |
| E: scope_upgrade | token request 時の scope 列挙でどこまで通るか mapping |
| F: code_replay | 同一 code で 2 回 POST した curl のスクリプト + access_token 比較 |

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "oauth_jwt": {
        "oracle_applied": 0,
        "confirmed_by_category": {"A": 0, "B": 0, "C": 0, "D": 0, "E": 0, "F": 0},
        "refuted": 0,
        "inconclusive": 0,
        "false_positive_guards_rejected": 0
      }
    }
  }
}
```

## tester 連携メモ

`auth-tester` は最低 6 probe (categories A-F) のうち事前条件を満たすものだけ実行すれば良い。例:
- JWT 使用していない target → A, B, F skip、C/D/E のみ
- OpenID Connect 採用 → C/D/E/F 全部 + ID token 検証用 A/B
