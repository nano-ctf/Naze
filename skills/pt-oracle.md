---
description: Mythos 流の「Crash Oracle」による仮説判定スキル。LLM の主観を排し、機械的 boolean 判定で confirmed/refuted/inconclusive を確定する。
---

# Bug Bounty Oracle Skill (pt-oracle)

## トリガー条件

以下のいずれかで起動する:

- 「oracle」「crash oracle」「verdict」「判定」という言葉
- 各 tester-agent (idor-tester, injection-tester, auth-tester, advanced-tester, llm-tester) からの明示呼び出し
- `/test` コマンドが tester 結果を受け取った直後
- `/report` コマンドで finding 生成前の最終判定

## 目的

Mythos の「Address Sanitizer を perfect crash oracle として使う」原則を Web pentest に適用する:

1. **LLM による主観判定を排除** — signal は全て boolean 評価可能な基準 (status / grep / timing / OOB callback)
2. **false positive を構造的に抑制** — `false_positive_guards` を必ず通過
3. **再現可能な verdict** — 同じ test_result に対して常に同じ verdict

## 3 値判定モデル

| verdict | 条件 | 次アクション |
|---------|------|-------------|
| `confirmed` | required_signals が全て true AND refutation_signals が全て false AND 各 false_positive_guards 通過 | `pt-poc` で PoC 自動生成 |
| `refuted` | refutation_signals のいずれかが true | 防御メカニズム記録、bypass 仮説生成へ |
| `inconclusive` | required / refutation 共に決定的でない、OR guard 通過せず | `pt-refine` で payload 進化させ再試行 |

**重要**: 曖昧な場合は必ず `inconclusive` にする (confirmed の false positive より refine 再試行のほうが安全)。

## ワークフロー

```
tester-agent が payload を実行 → test_result.json
      ↓
pt-oracle が oracle 定義 (references/oracles/<type>_oracle.md) を読み込み
      ↓
各 signal を evaluator に dispatch (http_status / body_grep / timing_delta / oob_callback / response_hash_diff / json_path / dom_sink)
      ↓
required_signals / refutation_signals / inconclusive_signals を評価
      ↓
false_positive_guards を最終チェック
      ↓
verdict + matched_signals + evidence を返す
```

## 呼び出し方

```bash
# 基本 API
bash "$PROJECT_ROOT/scripts/oracles/apply_oracle.sh" \
  --hypothesis-id HYP-001 \
  --vuln-type idor \
  --test-result /path/to/test_result.json \
  --domain example.com
```

### 入力 (test_result.json のスキーマ)

```json
{
  "hypothesis_id": "HYP-001",
  "vuln_type": "idor",
  "probes": {
    "baseline": { "request": {...}, "response": {...} },
    "<probe_name>": { "request": {...}, "response": {...} },
    ...
  },
  "oob": { "interactsh_session": "...", "callbacks": [...] }
}
```

各 oracle 定義の「前提データ」セクションに記載された `probes` 名を tester が満たすこと。

### 出力 (oracle_result.json)

```json
{
  "hypothesis_id": "HYP-001",
  "vuln_type": "idor",
  "verdict": "confirmed" | "refuted" | "inconclusive",
  "oracle_file": "references/oracles/idor_oracle.md",
  "matched_signals": [
    {"id": "signal-a", "category": "required", "value": true, "evidence": "..."},
    {"id": "signal-c", "category": "required", "value": true, "evidence": "..."}
  ],
  "false_positive_guards_passed": true,
  "severity_estimate": "high",
  "confidence_posterior": 0.95,
  "refine_hints": [],
  "evaluated_at": "2026-04-18T10:30:00Z"
}
```

## evaluator 種別 (scripts/oracles/ 配下に実装)

| evaluator | 入力 | 判定例 |
|-----------|------|-------|
| `http_status` | status code, range | `status IN [200, 201, 204]` |
| `body_grep` | 正規表現 | `/^root:x:0:0:/m` |
| `header_grep` | ヘッダー名 + 値 regex | `Access-Control-Allow-Origin == <origin>` |
| `timing_delta` | ms diff | `timing_probe - baseline >= 4500` |
| `oob_callback` | callback 配列 | `len(callbacks) >= 1 AND delta_s < 60` |
| `response_hash_diff` | SHA-256 比較 | `hash(A) == hash(B)` |
| `json_path` | jq expression | `.admin == true` |
| `dom_sink` | HTML parse + static trace | `payload in executable context` |

各 evaluator は `scripts/oracles/eval_<name>.sh` として実装され、`apply_oracle.sh` から dispatch される。

## メトリクス

`workspace/metrics/hypothesis_accuracy.json` に以下を記録:

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "idor": {
        "oracle_applied": 12,
        "confirmed": 4,
        "refuted": 7,
        "inconclusive": 1,
        "false_positive_guards_rejected": 2
      }
    },
    "guard_trigger_rate": 0.15
  }
}
```

## 参照ファイル

- `references/oracles/README.md` — スキーマと一覧
- `references/oracles/<vuln_type>_oracle.md` — 脆弱性タイプ毎の oracle 定義
- `scripts/oracles/apply_oracle.sh` — メインエントリ
- `scripts/oracles/eval_*.sh` — 各 evaluator 実装
