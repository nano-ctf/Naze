---
type: sqli
severity_cap: critical
description: SQL Injection の機械的判定基準
---

# SQLi Oracle

## 前提データ

```json
{
  "baseline": {
    "request": {"method": "GET", "url": "/search?q=normal"},
    "response": {"status": 200, "timing_ms": 120, "body_hash": "..."}
  },
  "timing_probe": {
    "request": {"method": "GET", "url": "/search?q=normal'+AND+SLEEP(5)--+-"},
    "response": {"status": 200, "timing_ms": 5180, "body_hash": "..."}
  },
  "timing_control": {
    "request": {"method": "GET", "url": "/search?q=normal'+AND+SLEEP(0)--+-"},
    "response": {"status": 200, "timing_ms": 140, "body_hash": "..."}
  },
  "error_probe": {
    "request": {"method": "GET", "url": "/search?q=normal'"},
    "response": {"status": 500, "body": "You have an error in your SQL syntax near..."}
  },
  "boolean_true": {
    "request": {"method": "GET", "url": "/search?q=normal'+AND+1=1--+-"},
    "response": {"status": 200, "body_hash": "abc"}
  },
  "boolean_false": {
    "request": {"method": "GET", "url": "/search?q=normal'+AND+1=0--+-"},
    "response": {"status": 200, "body_hash": "xyz"}
  }
}
```

## required_signals (OR: いずれか 1 つで confirmed)

### signal-a: time_based_confirmation
- **evaluator**: `timing_delta`
- **criterion**:
  - `(timing_probe.timing_ms - baseline.timing_ms) >= 4000`
  - AND `(timing_probe.timing_ms - baseline.timing_ms) <= 7000`
  - AND `(timing_control.timing_ms - baseline.timing_ms) < 500`
- **false_positive_guards**:
  - 同一 payload を 3 回実行し、全てで delta が 4000-7000ms に入ること (network jitter 排除)
  - baseline と timing_control の差が小さいこと (= payload 自体が処理重くないことの保証)

### signal-b: error_based_confirmation
- **evaluator**: `body_grep`
- **criterion**: `error_probe.response.body` が以下のいずれかにマッチ:
  - MySQL: `/You have an error in your SQL syntax|MySQL server version|mysql_fetch|mysqli_/i`
  - PostgreSQL: `/PG::SyntaxError|PostgreSQL.*ERROR|pg_query/i`
  - MSSQL: `/Microsoft OLE DB Provider|Unclosed quotation mark|Incorrect syntax near/i`
  - Oracle: `/ORA-\d{5}|Oracle error/i`
  - SQLite: `/SQLite\.(SQLException|Error)|unrecognized token/i`
  - Generic: `/SQLSTATE\[|SQLException|syntax error.*SQL/i`
- **false_positive_guards**:
  - baseline.response.body にこのパターンが含まれないこと (通常の error message ではない)
  - HTTP status が 500 または baseline と異なること

### signal-c: boolean_based_confirmation
- **evaluator**: `response_hash_diff`
- **criterion**:
  - `boolean_true.response.body_hash == baseline.response.body_hash` (実質同一)
  - AND `boolean_false.response.body_hash != baseline.response.body_hash`
  - AND status, length の差が有意 (> 10% 差異)
- **false_positive_guards**:
  - 1=1 と 2=2 の結果が同一であることを追加で確認 (AND 1=1 vs AND 2=2 → 同じ結果)
  - AND 1=0 と AND 2=0 の結果も同一であることを確認

## refutation_signals

### signal-r1: waf_blocks_payload
- **evaluator**: `http_status`
- **criterion**: `timing_probe.response.status IN [403, 406, 418, 419, 429]` AND body に WAF marker (Cloudflare, Akamai, F5 等)
- **意味**: WAF で遮断されている

### signal-r2: no_timing_diff
- **evaluator**: `timing_delta`
- **criterion**: `abs(timing_probe.timing_ms - baseline.timing_ms) < 500`
- **意味**: SLEEP が効いていない (parameterized query など)

### signal-r3: graceful_error_handling
- **evaluator**: `body_grep`
- **criterion**: `error_probe.response.body` にカスタムエラーページのみ (`/^Error|^Bad Request|^Invalid input$/`) AND DB 固有 signature なし

## inconclusive_signals

### signal-i1: second_order_required
- **criterion**: payload 挿入 → 別エンドポイントで取得時にエラー、のような multi-step が必要
- **推奨 refine**: 挿入 → 検索 → 表示のチェーン

### signal-i2: encoding_needed
- **criterion**: status 400 で "invalid character" 等、payload がエンコーディング問題で届いていない
- **推奨 refine**: URL-encode, base64, hex 等の変種

### signal-i3: unusual_quote_char
- **criterion**: `'` が block されるが `"`, backtick 等は通る可能性
- **推奨 refine**: quote char を替えて再試行

## PoC 生成ヒント

- baseline + timing_probe + timing_control を 3 連続で curl 実行する script
- timing_probe の実行時間を `time curl ...` で出力
- 確信度: time_based が最も強い (database 固有性に依存しない)
