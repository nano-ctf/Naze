---
description: 推論 (inference) レコードの生成と cheap-verify を各ステージで実行する共有スキル。Recon/Discovery/Hypothesis/Test の全段階で観察と仮説を分離し、偽陽性を早期に除外する。
---

# Bug Bounty Verify Skill (pt-verify)

## トリガー条件

以下のいずれかで起動する:

- 「仮説検証」「inference」「hypothesize-verify」「precondition」という言葉
- `/engage`, `/hypothesis`, `/test` 実行時 (`--no-verify` 指定時を除き自動起動)
- `recon-agent`, `discovery-agent`, `hypothesis-agent`, 各 tester-agent からの明示的呼び出し

## 目的

各ステージが生成する「推論 (inference)」に対して、**低コストな検証 (cheap verify)** を適用し、`verdict` を確定させる。これにより:

1. 誤推論の下流伝搬を防ぐ
2. 安価な precondition チェックで偽陽性仮説を早期除外
3. 段階別精度メトリクスを蓄積し、ボトルネックを診断可能にする

## Inference Envelope (統一スキーマ)

全ステージが以下のスキーマで推論を emit する:

```json
{
  "id": "INF-<stage>-<seq>",
  "stage": "recon" | "discovery" | "hypothesis" | "preflight",
  "claim": "自然言語での主張",
  "claim_type": "archetype" | "framework" | "endpoint_role" | "precondition" | "chain_step",
  "derived_from": ["artifact#location", ...],
  "confidence_prior": 0.0-1.0,
  "confidence_posterior": 0.0-1.0,
  "falsification": {
    "criterion": "検証基準の記述",
    "cheap_check": "検証手段の識別子",
    "expected_true_signal": "支持されるシグナル",
    "expected_false_signal": "否定するシグナル"
  },
  "evidence": [{"ref": "...", "excerpt": "...", "supports": true|false}],
  "verdict": "confirmed" | "refuted" | "unknown" | "deferred",
  "verified_at": "ISO-8601",
  "verifier": "pt-verify:<mode>"
}
```

`claim_type` 毎の cheap_check 定義は `references/verify/cheap_check_catalog.md` に集約。

## 4 つの動作モード

### Mode 1: cheap_grep (観察データに対する静的検証)

既存アーティファクト (`recon/*.json`, `discovery/*/*.json`) への grep/jq ベース検証。**新規 HTTP リクエストを発行しない**。

```bash
bash scripts/verify/recon_verify.sh "$DOMAIN"
bash scripts/verify/discovery_verify.sh "$DOMAIN"
```

使用例:
- `grep:'/(tenants|orgs)/'@discovery/*/endpoints.json` → SaaS マルチテナントの判定
- `grep:'X-Powered-By: Express'@recon/alive_hosts.json` → Express 判定

### Mode 2: cheap_http (軽量 HEAD リクエスト)

Recon 段階のみ、既知の軽量パスに 1 回の HEAD を発行する。リクエスト上限: **1 inference あたり 1 回**。

許可パス:
- `/robots.txt`, `/sitemap.xml`, `/favicon.ico`
- `/rails/info/routes`, `/actuator`, `/.env`
- `/_next/static/`, `/swagger.json`, `/graphql`

```bash
bash scripts/verify/recon_verify.sh --mode cheap_http "$DOMAIN"
```

### Mode 3: precondition_match (クロスステージ突合)

Hypothesis Stage 2.5 で、仮説の `preconditions[].inference_ref` を Discovery ステージの `inferences[]` と突合する。**新規 HTTP なし**、純粋な JSON ジョインのみ。

```bash
bash scripts/verify/precondition_resolver.sh "$DOMAIN" "$HYPOTHESIS_FILE"
```

処理:
- 全 required precondition が `confirmed` → `confidence_posterior += 0.10`, confidence_history に記録
- required が `refuted` → 仮説自体を `verdict: refuted`、下流除外
- `unknown` かつ cheap_check あり → その場で Mode 1 または Mode 2 を呼び出す

### Mode 4: preflight (Phase 4 テスト前の 1 回性検証)

`/test` 実行時、tester dispatch 前に実行。未検証 required precondition に対して **仮説 1 件あたり最大 3 HTTP リクエスト** を発行。

```bash
bash scripts/verify/preflight_request.sh "$DOMAIN" "$HYPOTHESIS_ID"
```

結果:
- 全通過 → tester を起動
- いずれか refuted → 仮説を `rejected_preflight` で記録、tester スキップ、`preflight_savings` メトリクス更新

## ワークフロー統合ポイント

| ステージ | 呼び出しタイミング | モード | 出力 |
|---------|--------------------|--------|------|
| Recon Step 10/11 | tech_detect 完了後 | cheap_grep + cheap_http | `recon/assets.json` の `inferences[]` |
| Discovery 推論ステップ | crawl/JS解析完了後 | cheap_grep | `discovery/<host>/endpoints.json` の `inferences[]` |
| Hypothesis Stage 2.5 | Stage 2 完了後、Stage 3 前 | precondition_match | 仮説 JSON の `preconditions[]`, `confidence_history[]` |
| Hypothesis Stage 4.5 | Stage 4 (chain) 完了後、Stage 5 前 | precondition_match (chain_step) | `chains.json` の `step_verdict` |
| Test Preflight | tester dispatch 前 | preflight | 仮説 JSON の `preflight_result`, `verdict` |

## エラー処理

- cheap_check に必要なアーティファクトが欠落 → `verdict: unknown`、警告ログのみ (仮説は除外しない)
- HTTP リクエスト失敗 (タイムアウト/5xx) → 1 回のみリトライ、失敗時は `verdict: unknown`
- レートリミット (429 検出) → 即座に停止、`--no-verify` 相当の fallback 経路に切り替え
- JSON パースエラー → 該当 inference を skip、他は続行

## メトリクス更新責任

各モード実行後、`scripts/verify/accuracy_tracker_granular.sh` を呼び出して以下を更新:

- `by_inference_class.<claim_type>.{total,confirmed,refuted,unknown,accuracy,calibration_gap}`
- `by_stage.<stage>.{inferences_made,confirmed,refuted,unknown}`
- Mode 4 実行時のみ: `by_stage.test_preflight.preflight_skip_rate`, `preflight_savings.*`
- Stage 4.5 実行時のみ: `by_chain_step.<chain_template_id>.*`

## --no-verify オプトアウト

呼び出し元コマンド (`/engage`, `/hypothesis`, `/test`) が `--no-verify` フラグを受理した場合、このスキルは全ステージでスキップされ、旧来の挙動を維持する。

## 参照ファイル

- `references/verify/cheap_check_catalog.md` — claim_type 毎の cheap_check 辞書
- `scripts/verify/recon_verify.sh` — Mode 1/2 実装
- `scripts/verify/discovery_verify.sh` — Mode 1 (discovery 特化)
- `scripts/verify/precondition_resolver.sh` — Mode 3
- `scripts/verify/preflight_request.sh` — Mode 4
- `scripts/verify/accuracy_tracker_granular.sh` — メトリクス更新
- `workspace/metrics/hypothesis_accuracy.json` — 段階別精度データ
