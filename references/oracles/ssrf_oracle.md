---
type: ssrf
severity_cap: critical
description: SSRF の機械的判定基準 (OOB callback を primary oracle に使用)
---

# SSRF Oracle

## 前提データ

```json
{
  "interactsh_session": "nzssrf93x.interactsh.com",
  "canary_token": "nzssrf93x",
  "baseline": {
    "request": {"method": "POST", "url": "/webhook", "body": {"url": "https://example.com/feed"}},
    "response": {"status": 200, "timing_ms": 450}
  },
  "oob_probe": {
    "request": {"method": "POST", "url": "/webhook", "body": {"url": "https://nzssrf93x.interactsh.com/probe"}},
    "response": {"status": 200, "timing_ms": 520}
  },
  "oob_check": {
    "callbacks_received": 1,
    "callback_details": [
      {"type": "DNS", "source_ip": "<TARGET_SERVER_IP>", "timestamp_delta_s": 1.2, "raw_query": "nzssrf93x.interactsh.com"}
    ],
    "observation_window_seconds": 60
  },
  "metadata_probe": {
    "request": {"method": "POST", "url": "/webhook", "body": {"url": "http://169.254.169.254/latest/meta-data/"}},
    "response": {"status": 200, "body": "ami-id\ninstance-id\n..."}
  },
  "internal_probe": {
    "request": {"method": "POST", "url": "/webhook", "body": {"url": "http://127.0.0.1:8080/"}},
    "response": {"status": 200, "body": "<html>Internal Service</html>"}
  }
}
```

## required_signals (OR: いずれか 1 つで confirmed)

### signal-a: oob_dns_or_http_callback
- **evaluator**: `oob_callback`
- **criterion**:
  - `oob_check.callbacks_received >= 1`
  - AND `callback_details[0].timestamp_delta_s < 60` (リクエスト送信から 60 秒以内)
  - AND `callback_details[0].raw_query OR path contains canary_token`
- **false_positive_guards**:
  - callback source_ip が crawler (Googlebot, Bingbot) や CDN/WAF (Cloudflare, Akamai) の ASN に属さないこと
  - 複数回の probe (3 回) のうち 2 回以上で callback が届くこと (偶発的ネットワーク活動を排除)

### signal-b: cloud_metadata_leak
- **evaluator**: `body_grep`
- **criterion**: `metadata_probe.response.body` に以下のいずれかのシグネチャ:
  - AWS: `/^(ami-id|instance-id|iam\/|user-data)/m`
  - GCP: `/project\/project-id|instance\/service-accounts/`
  - Azure: `/Microsoft.Compute\/virtualMachines|metadata\/identity/`
- **false_positive_guards**:
  - baseline.response.body にこれらが含まれない
  - status が baseline と同等 (エラー経由で body に embed されていない)

### signal-c: internal_service_fingerprint
- **evaluator**: `body_grep`
- **criterion**: `internal_probe.response.body` に内部サービスの特徴的 body:
  - Redis: `/^\+PONG|^\$-1\r\n|redis_version/`
  - Elasticsearch: `/"cluster_name"|"version":\{"number":/`
  - Actuator: `/"_links":\{.*"health":/`
  - Jenkins: `/<title>Jenkins<\/title>/`
- **false_positive_guards**:
  - baseline ではこれらが現れない
  - 複数の internal port (8080, 9200, 6379, 8500) への probe で異なる結果が返る

## refutation_signals

### signal-r1: url_sanitization_block
- **evaluator**: `http_status`
- **criterion**:
  - `oob_probe.response.status IN [400, 403, 422]`
  - AND body に `invalid url|unauthorized domain|url not allowed`

### signal-r2: allowlist_enforcement
- **evaluator**: `body_grep`
- **criterion**: error メッセージに `/only https?:\/\/[a-z]+\.example\.com/i|allowed domains:|whitelist/` (許可リスト方式)

### signal-r3: oob_not_received_after_3_probes
- **evaluator**: `oob_callback`
- **criterion**: 3 回の probe 全てで `oob_check.callbacks_received == 0` (60 秒窓)

## inconclusive_signals

### signal-i1: blind_with_timing_hint
- **criterion**: OOB callback は届かないが `oob_probe.timing_ms - baseline.timing_ms > 2000` (内部で DNS 解決を試みている可能性)
- **推奨 refine**: IP 直接指定 (`http://1.2.3.4/`, `http://[::1]/`), URL shortener 経由

### signal-i2: redirect_based_ssrf
- **criterion**: URL が `https://example.com/redirect?to=...` のような redirect エンドポイントで応答している可能性
- **推奨 refine**: 自前サーバで Location: 内部 IP を返す redirect を立てる

### signal-i3: dns_rebinding_candidate
- **criterion**: 直接 IP は block されるが FQDN は通る
- **推奨 refine**: rebinding.network 等の dynamic DNS を使用

## PoC 生成ヒント

- Interactsh session ID (PoC 生成時に再発行して再現可能に)
- 3 リクエスト: baseline + oob_probe + 追加の cloud metadata attempt
- callback ログの抜粋 (source IP, timestamp, query)
- 「canary token を差し替えて再実行すれば新しい callback が届く」ことを README に明記
