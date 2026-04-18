---
description: Mythos 流の「Iterative Refine Loop」。oracle が inconclusive を返したとき、payload を段階的に進化させて再試行するループ制御スキル。
---

# Bug Bounty Refine Skill (pt-refine)

## トリガー条件

- `pt-oracle` が `verdict: inconclusive` を返したとき (自動起動)
- 各 tester-agent の内部で「前回の payload が判定不能だった」ときに呼び出される
- `/test` コマンドで `--refine-iterations N` が指定されたとき

## 目的

Mythos が **first-attempt 83% PoC 成功率** を達成できたのは、1 回の試行で諦めず、結果を読んで payload を進化させて再試行するループを持っているから。
pt-refine はこのループを bb-hunter に実装する:

```
tier 1 payload → oracle → inconclusive?
  └─ tier 2 payload → oracle → inconclusive?
        └─ tier 3 payload → oracle → inconclusive?
              └─ tier 4 payload → oracle → inconclusive?
                    └─ refuted_with_all_tiers
```

**収束の保証**: `max_iterations` (通常 4) で必ず終了。無限 loop 不可。

## ワークフロー

```
[仮説 HYP-X, verdict=inconclusive, tier=1]
     ↓
次 tier を決定 (refine_hints + 前 tier の refutation signal から)
     ↓
refinement_strategies/<vuln_type>_refinement.md から次 payload を読み込み
     ↓
tester-agent を再起動 (新 payload で test_result.json を上書き)
     ↓
pt-oracle を再適用 → verdict 判定
     ↓
 confirmed → pt-poc へ
 refuted → defense analysis へ
 inconclusive かつ iteration < max → 次 tier へループ
 inconclusive かつ iteration >= max → refuted_with_all_tiers
```

## 呼び出し方

```bash
bash "$PROJECT_ROOT/scripts/refinement/refine_loop.sh" \
  --hypothesis-id HYP-001 \
  --vuln-type xss \
  --domain example.com \
  --max-iterations 4 \
  --initial-oracle-result /tmp/oracle_result.json
```

## Tier 遷移ルール

`references/refinement_strategies/<vuln_type>_refinement.md` の `Tier Priority Rules` セクションに従う。
原則:
- 前 oracle の refutation signal が「WAF block」→ Tier 3 (bypass)
- 前 oracle の refutation signal が「not vulnerable at all」→ refuted で終了 (無意味な refine を回避)
- 前 oracle の inconclusive signal に `refine hint` があればそれに従う

## 出力 (仮説 JSON に追記)

```json
{
  "id": "HYP-001",
  ...
  "refinement_history": [
    {
      "iteration": 1,
      "tier": 1,
      "payload_used": "<script>alert(bb7a)</script>",
      "oracle_verdict": "inconclusive",
      "refute_reason": "payload reflected but encoded",
      "next_tier_decision": "Tier 2 (encoding)"
    },
    {
      "iteration": 2,
      "tier": 2,
      "payload_used": "\\x3cscript\\x3ealert(bb7a)\\x3c/script\\x3e",
      "oracle_verdict": "confirmed",
      "evidence": "payload in executable context"
    }
  ],
  "final_verdict": "confirmed",
  "total_iterations": 2
}
```

## メトリクス更新

`workspace/metrics/hypothesis_accuracy.json` に:

```json
{
  "refinement_metrics": {
    "by_vuln_type": {
      "xss": {
        "total_hypotheses_refined": 8,
        "confirmed_at_iter_1": 3,
        "confirmed_at_iter_2": 2,
        "confirmed_at_iter_3": 1,
        "refuted_after_all_tiers": 2,
        "avg_iterations_to_confirm": 1.67
      }
    }
  }
}
```

これにより「どの vuln type で何 iteration で confirm しているか」が見え、`max_iterations` の調整判断ができる。

## 制限事項

- **レートリミット尊重**: 各 iteration 間に `sleep 2-5` を挿入 (scope_guard.sh のレート設定に従う)
- **予算制限**: `max_iterations` を超えたら強制終了 (default=4)
- **費用監視**: 1 仮説あたり最大 20 HTTP リクエスト (tier x sub-payload) 目安

## --no-refine オプトアウト

`--no-refine` または `VERIFY_MODE=off` 時はスキップ。tier 1 で終了。

## 参照ファイル

- `references/refinement_strategies/README.md`
- `references/refinement_strategies/<vuln_type>_refinement.md`
- `scripts/refinement/refine_loop.sh`
- `scripts/oracles/apply_oracle.sh` (loop 内で呼ぶ)
