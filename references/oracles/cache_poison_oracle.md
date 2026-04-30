---
type: cache_poison
severity_cap: high
description: Web Cache Poisoning (unkeyed header / parameter による third-party 汚染) の機械的判定基準
---

# Cache Poisoning Oracle

## 前提データ

```json
{
  "canary": "bbcp9f1c",
  "baseline": {
    "request": {"method": "GET", "url": "/", "headers": {}},
    "response": {
      "status": 200,
      "headers": {"X-Cache": "HIT", "Cache-Control": "public,max-age=300"},
      "body": "<title>example.com</title>"
    }
  },
  "poison_probe": {
    "request": {
      "method": "GET",
      "url": "/?cb=bbcp9f1c",
      "headers": {"X-Forwarded-Host": "evil.example.com.bbcp9f1c"}
    },
    "response": {
      "status": 200,
      "headers": {"X-Cache": "MISS", "Cache-Control": "public,max-age=300"},
      "body": "<title>example.com</title>... <link href=\"https://evil.example.com.bbcp9f1c/main.css\">"
    }
  },
  "third_party_fetch": {
    "description": "別 IP / 別セッションで同じ URL を取得 (poison が cached されたか確認)",
    "request": {"method": "GET", "url": "/?cb=bbcp9f1c", "headers": {}},
    "response": {
      "status": 200,
      "headers": {"X-Cache": "HIT"},
      "body": "<title>example.com</title>... <link href=\"https://evil.example.com.bbcp9f1c/main.css\">"
    }
  },
  "third_party_root_check": {
    "description": "poison 用の cache key と同じだがクエリ無しのルート",
    "request": {"method": "GET", "url": "/"},
    "response": {"body": "<title>example.com</title>"}
  }
}
```

## required_signals (全て true で confirmed)

### signal-a: poison_payload_reflected
- **evaluator**: `body_grep`
- **criterion**: `poison_probe.response.body` に canary 文字列 (`bbcp9f1c`) または attacker host が含まれる
- **false_positive_guards**:
  - baseline.response.body には canary が含まれない
  - canary は 6 文字以上のランダム英数で偶発出現を排除

### signal-b: response_cached
- **evaluator**: `header_grep`
- **criterion**:
  - poison_probe.response.headers に `X-Cache: MISS` (汚染リクエスト自身)
  - AND third_party_fetch.response.headers に `X-Cache: HIT` (後続リクエストでキャッシュ提供)
  - OR `Age:` header が増加している
  - OR `Cache-Control: public` AND `max-age > 0`
- **false_positive_guards**:
  - 同じ URL の baseline では `X-Cache: HIT` だが clean response

### signal-c: third_party_receives_poison
- **evaluator**: `body_grep`
- **criterion**: third_party_fetch.response.body に canary が含まれる (= 別セッション/別 IP からも汚染レスポンスが返る)
- **false_positive_guards**:
  - third_party_root_check (poison 別 key) ではきれいなレスポンス → key の boundary が確認できる

## refutation_signals

### signal-r1: header_keyed_in_cache
- **evaluator**: `body_grep`
- **criterion**: third_party_fetch.response.body に canary が **含まれない** (cache key に poison header が含まれている)

### signal-r2: cache_disabled_for_path
- **evaluator**: `header_grep`
- **criterion**: `Cache-Control: no-store|private|no-cache` AND poison_probe.response でも同様

### signal-r3: cdn_strips_unkeyed_header
- **evaluator**: `body_grep`
- **criterion**: poison_probe.response.body 自体に canary が反映されない (ヘッダが origin に届かない)

## inconclusive_signals

### signal-i1: cache_window_too_short
- **criterion**: poison は反映されたが third_party_fetch までの間に cache が expire
- **推奨 refine**: max-age を超えない window でリトライ、または `Cache-Control: max-age=0` で再現

### signal-i2: cache_key_includes_query
- **criterion**: query parameter (`?cb=`) が cache key に含まれている
- **推奨 refine**: query を baseline と同じにし、unkeyed header (X-Forwarded-Host, X-Forwarded-Scheme, X-Original-URL, X-Rewrite-URL) のみで poison

### signal-i3: regional_cache_isolation
- **criterion**: 同じ URL を異なる地域 (異なる CDN PoP) から取得すると cache が独立
- **推奨 refine**: 同一 PoP で確認 (DNS で同じ edge IP に解決)

## PoC 生成ヒント

- 2 段階 curl: 1) poison request 2) clean request from different IP/session
- `X-Cache`, `Age`, `CF-Cache-Status`, `X-Served-By` 等のヘッダを必ず記録
- 影響: 任意 HTML 注入 → XSS, CSS exfil, redirect、または DoS (重い 500 を cache させる)
- 修復: unkeyed header の使用停止、または `Vary` で cache key に追加
