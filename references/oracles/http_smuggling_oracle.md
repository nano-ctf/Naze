---
type: http_smuggling
severity_cap: critical
description: HTTP Request Smuggling (CL.TE / TE.CL / TE.TE / CL.0 / H2.CL / H2.TE) の機械的判定基準
---

# HTTP Request Smuggling Oracle

## 前提データ

```json
{
  "canary_path": "/_smug_bbsm9c/probe",
  "baseline": {
    "request": {"method": "GET", "url": "/_smug_bbsm9c/probe"},
    "response": {"status": 404, "timing_ms": 120}
  },
  "cl_te_probe": {
    "description": "Content-Length を front-end が、Transfer-Encoding: chunked を back-end が見る",
    "raw_request": "POST / HTTP/1.1\r\nHost: target.com\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGSMUG /_smug_bbsm9c HTTP/1.1\r\nX: ",
    "response": {"status": 200},
    "side_channel_observation": {
      "next_request_status": 405,
      "expected_status_if_clean": 404
    }
  },
  "te_cl_probe": {
    "description": "Transfer-Encoding を front が、Content-Length を back が見る",
    "raw_request": "POST / HTTP/1.1\r\nHost: target.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n12\r\nGSMUG /_smug_bbsm9c HTTP/1.1\r\nX: x\r\n0\r\n\r\n",
    "response": {"status": 200},
    "side_channel_observation": {"next_request_status": 405}
  },
  "timing_probe": {
    "description": "未完成 chunk を含む CL.TE を送り、front-end の timeout を引き起こす",
    "raw_request": "POST / HTTP/1.1\r\nHost: target.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n5c\r\nGSMUG /large HTTP/1.1\r\nHost: target.com\r\nContent-Length: 200\r\n\r\nx=...",
    "response": {"timing_ms": 30000}
  },
  "victim_request_capture": {
    "description": "smuggled request が次の victim の response に prepend される",
    "victim_response": {"body": "Captured: User-Agent: Mozilla/5.0 (victim)..."}
  }
}
```

## required_signals (OR: いずれか 1 つで confirmed)

### signal-a: timing_smuggling_detected
- **evaluator**: `timing_delta`
- **criterion**:
  - timing_probe.response.timing_ms - baseline.timing_ms >= 25000ms (front-end の chunked timeout は通常 30s)
  - 同じ probe を非 smuggling request (Transfer-Encoding なし) で送ると timing が baseline と同等
- **false_positive_guards**:
  - 3 回試行で 3 回とも 25s 以上
  - target が単純に slow loris で重いだけではないこと (control payload で timing 確認)

### signal-b: smuggled_method_observable
- **evaluator**: `http_status` (side channel)
- **criterion**:
  - smuggling probe 直後の **別 connection** からの GET `/` が 405 Method Not Allowed
  - OR canary path (`/_smug_bbsm9c/probe`) が前回の baseline では 404 だったが smuggle 後 200 / 503 など別 status
- **false_positive_guards**:
  - 連続 5 リクエストで status が flip-flop しないこと (random 405 を排除)
  - 同じシーケンスを 3 回再現

### signal-c: victim_request_capture
- **evaluator**: `body_grep`
- **criterion**:
  - 別の信頼できる identifier (test browser の User-Agent や session token) が attacker のレスポンスに含まれる
  - identifier は attacker が自分で送っていないこと
- **false_positive_guards**:
  - 同じ identifier が baseline.response に含まれない
  - **強制条件**: テスト環境 / 自分の別ブラウザ / 自分の別アカウントを victim 役に使う (本物の他ユーザのデータを取得しないこと)

### signal-d: cache_poison_via_smuggle
- **evaluator**: `body_grep` + `header_grep`
- **criterion**: smuggle で `/static/asset.js` のレスポンスを汚染 → 別セッションからの取得で `X-Cache: HIT` の汚染レスポンス
- **false_positive_guards**: cache_poison oracle と同じ guards

## refutation_signals

### signal-r1: cl_and_te_rejected
- **evaluator**: `http_status`
- **criterion**: CL + TE 同時送信に対し `400 Bad Request` (RFC 7230 準拠)、3 種の variant 全てで同じ

### signal-r2: te_chunked_normalized
- **evaluator**: `http_status`
- **criterion**: TE.CL probe で `400 Bad Request: chunked encoding`

### signal-r3: http2_only_endpoint
- **evaluator**: `header_grep`
- **criterion**: ALPN h2 only AND HTTP/1.1 downgrade で 421 Misdirected

## inconclusive_signals

### signal-i1: timing_unstable
- **criterion**: timing が 5s〜35s で揺れて再現性低い
- **推奨 refine**: connection reuse 制御 (`Connection: close`)、retry を 5 回 → 中央値で判定

### signal-i2: cdn_normalizes
- **criterion**: 中継 CDN (Cloudflare, Fastly) が正規化していて origin に到達しない
- **推奨 refine**: origin 直 IP を bypass で叩く (Host header overwrite + Cloudflare 4xx 経由)

### signal-i3: h2_downgrade_path
- **criterion**: HTTP/2 → HTTP/1.1 downgrade pseudo-header attack の可能性 (H2.CL, H2.TE)
- **推奨 refine**: nuclei `http2-smuggling`, smuggler.py を HTTP/2 mode で

## PoC 生成ヒント

- raw socket / `python3 -c "import socket; s=socket.create_connection(...); s.sendall(b'POST...')"` を使用
- requests / curl は CL/TE を整形してしまうため raw socket 必須
- timing-based confirmation を最優先 (victim capture は責任ある開示違反のリスク)
- 攻撃影響: cache poisoning chain, request hijacking, auth bypass (next-user の Authorization 取得)
- 防御: front-end と back-end を同じ HTTP parser に統一、CL+TE は 400 で reject、TE 厳格 chunked validation
