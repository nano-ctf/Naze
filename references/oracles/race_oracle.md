---
type: race_condition
severity_cap: high
description: Race Condition の機械的判定基準
---

# Race Condition Oracle

## 前提データ

```json
{
  "baseline": {
    "request": {"method": "POST", "url": "/redeem", "body": {"coupon": "WELCOME10"}},
    "response": {"status": 200, "body": "{\"discount_applied\":true,\"credits\":10}"}
  },
  "sequential_replay": {
    "request_count": 5,
    "responses": [
      {"status": 200, "body": "{\"discount_applied\":true,\"credits\":10}"},
      {"status": 409, "body": "{\"error\":\"already_redeemed\"}"},
      {"status": 409, "body": "{\"error\":\"already_redeemed\"}"},
      {"status": 409, "body": "{\"error\":\"already_redeemed\"}"},
      {"status": 409, "body": "{\"error\":\"already_redeemed\"}"}
    ]
  },
  "parallel_attack": {
    "method": "http2_single_packet OR 20_parallel_requests",
    "request_count": 20,
    "responses_summary": {
      "status_200_count": 3,
      "status_409_count": 17,
      "final_credits_balance": 30
    }
  },
  "parallel_control": {
    "description": "Different coupon, same parallel burst",
    "request_count": 20,
    "responses_summary": {
      "status_200_count": 1,
      "status_409_count": 19
    }
  }
}
```

## required_signals (全て true で confirmed)

### signal-a: parallel_success_count_exceeds_sequential
- **evaluator**: `json_path`
- **criterion**:
  - `parallel_attack.responses_summary.status_200_count > 1`
  - AND `sequential_replay.responses[0..4]` で 200 が 1 回だけ
- **false_positive_guards**:
  - parallel_control (別 coupon) で status_200_count が 1 である (idempotency が機能している条件)
  - 3 回の parallel_attack 実行で少なくとも 2 回 success_count > 1

### signal-b: state_change_confirms_double_apply
- **evaluator**: `json_path`
- **criterion**: parallel_attack 後の state (credits, balance, coupon usage count) が `1 回の redeem の X 倍 (X > 1)` を反映
  - 例: 10 credit coupon で 3 回成功 → credits が 30 増加 (baseline が 0 なら)
- **false_positive_guards**:
  - baseline_reset (テスト前に state を明示的にリセット) 後に再実行して同じ倍率が出る

## refutation_signals

### signal-r1: idempotency_token_enforced
- **evaluator**: `body_grep`
- **criterion**: parallel_attack.responses の 2 回目以降全てが `status == 409` AND body に `idempotency|already_redeemed|duplicate request`

### signal-r2: locking_mechanism_visible
- **evaluator**: `header_grep` or `body_grep`
- **criterion**: response に `Retry-After`, `X-Transaction-Lock`, `database transaction lock` 系のヒント
- **追加**: parallel_attack の timing が sequential より長い (lock 待ち)

### signal-r3: rate_limited
- **evaluator**: `http_status`
- **criterion**: 3 回以降が全て 429 Too Many Requests

## inconclusive_signals

### signal-i1: partial_success_undermined
- **criterion**: parallel_attack で 200 が 2 個出るが state 変化が 1 倍相当
- **推奨 refine**: HTTP/2 single-packet attack で timing をより tight に (Burp Turbo Intruder)

### signal-i2: different_endpoint_chain
- **criterion**: 対象エンドポイント自体は厳格だが、途中の hand-off (例: cart → checkout) に window がある
- **推奨 refine**: multi-endpoint の race (cart update + checkout submit の並列)

### signal-i3: time_of_check_separated
- **criterion**: pre-check API と実行 API が別 → TOCTOU 可能性
- **推奨 refine**: pre-check API と実行 API を別 connection で並列

### signal-i4: idempotency_key_predictable
- **criterion**: response header / body に idempotency key が含まれるが、UUID v4 でなく時刻ベース or sequential
- **推奨 refine**: idempotency key を再使用せず先回り送信してみる (server が前段の key を rotate する前に attacker key で先取り)

### signal-i5: multi_step_window
- **criterion**: 主操作自体は idempotent だが、前段 (validate) と後段 (commit) の間に > 100ms の window
- **推奨 refine**: validate を先行送信 → commit を burst 並列で送る (HTTP/2 last-byte sync)

## PoC 生成ヒント

- HTTP/2 single-packet の生実装 (Go Turbo Intruder 相当) または aiohttp の `asyncio.gather` を推奨
- 20 並列リクエストを 1 connection で連続送信するコード
- state 変化の before/after snapshot (credits, balance 等)
- 複数回実行して再現性を確認する assertion
