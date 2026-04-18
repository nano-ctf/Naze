---
type: open_redirect
severity_cap: medium
description: Open Redirect の機械的判定基準
---

# Open Redirect Oracle

## 前提データ

```json
{
  "baseline": {
    "request": {"method": "GET", "url": "/login?next=/dashboard"},
    "response": {"status": 302, "headers": {"Location": "/dashboard"}}
  },
  "absolute_payload": {
    "payload": "https://evil.example.com/",
    "request": {"method": "GET", "url": "/login?next=https://evil.example.com/"},
    "response": {"status": 302, "headers": {"Location": "https://evil.example.com/"}}
  },
  "protocol_relative_payload": {
    "payload": "//evil.example.com/",
    "request": {"method": "GET", "url": "/login?next=//evil.example.com/"},
    "response": {"status": 302, "headers": {"Location": "//evil.example.com/"}}
  },
  "bypass_payloads": [
    {"payload": "/\\evil.example.com", "status": 302, "location": "/\\evil.example.com"},
    {"payload": "https:evil.example.com", "status": 302, "location": "https:evil.example.com"},
    {"payload": "///evil.example.com", "status": 302, "location": "///evil.example.com"},
    {"payload": "https://target.com@evil.example.com", "status": 302, "location": "https://target.com@evil.example.com"}
  ]
}
```

## required_signals (全て true で confirmed)

### signal-a: location_header_redirects_to_external
- **evaluator**: `header_grep`
- **criterion**:
  - response.status IN [301, 302, 303, 307, 308]
  - AND Location header が `https?://evil\.example\.com` または `//evil\.example\.com` (attacker-controlled ホスト)
- **false_positive_guards**:
  - target 本体のドメインと異なることを `urlparse(Location).hostname != urlparse(request.url).hostname` で確認
  - Location が server-side 経由ではなく client-side redirect (HTML meta refresh) の場合は別 oracle 必要

### signal-b: redirect_actually_followed_by_browser
- **evaluator**: `header_grep`
- **criterion**: Location の scheme が `http:`, `https:`, または protocol-relative `//`
- **false_positive_guards**: `javascript:` scheme は XSS oracle に分類、open redirect 単体ではない

## refutation_signals

### signal-r1: absolute_url_blocked
- **evaluator**: `header_grep`
- **criterion**: absolute payload に対し Location が `/dashboard` や `/error` (内部パスに強制置換)

### signal-r2: validation_error_returned
- **evaluator**: `http_status`
- **criterion**: status 400 AND body に `invalid redirect|untrusted domain`

### signal-r3: allowlist_enforced
- **evaluator**: `header_grep`
- **criterion**: allowlist ドメイン以外の payload で Location が内部パスに書き換えられる

## inconclusive_signals

### signal-i1: partial_bypass_needed
- **criterion**: absolute はダメだが `///`, `\/\/`, backslash 等の変種が通る可能性
- **推奨 refine**: bypass_payloads を順に試行

### signal-i2: userinfo_abuse
- **criterion**: `https://target.com@evil.example.com` でブラウザが evil に解釈する可能性
- **推奨 refine**: userinfo bypass 型の payload

### signal-i3: crlf_injection_candidate
- **criterion**: Location header に `%0d%0a` が注入可能
- **推奨 refine**: CRLF + Location を自前で挿入

## PoC 生成ヒント

- curl で `-i` オプションをつけて Location header を明示的に取得
- payload を URL-encode した形で記載
- browser behavior の note (「ブラウザは `//evil.com` を current scheme + evil.com として解釈する」等)
