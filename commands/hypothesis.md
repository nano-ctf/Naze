---
description: ターゲットの攻撃仮説を構築
allowed-tools: Bash, Read, Write, Glob, Grep, Agent
---

# /hypothesis コマンド

$ARGUMENTS をターゲットドメインとして攻撃仮説を構築します。

## 実行手順

1. 引数からドメインを取得する
2. hypothesis-agent を起動して仮説構築フェーズを全ステージ (Stage 1-6) 実行する
3. 成果物を `workspace/programs/<domain>/hypotheses/` に保存する

## 変数定義

```bash
DOMAIN="$ARGUMENTS"
PROJECT_ROOT="${BB_HUNTER_ROOT}"
RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
DISC_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
HYPO_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/hypotheses"
METRICS="$PROJECT_ROOT/workspace/metrics/hypothesis_accuracy.json"
REFS="$PROJECT_ROOT/references"
```

引数が指定されていない場合はエラーを表示:

```
Usage: /hypothesis <domain>
Example: /hypothesis example.com
```

## 前提条件

Recon/Discovery の結果が `workspace/programs/<domain>/` に存在すること:
- `recon/alive_hosts.json` - 生存ホスト一覧
- `recon/tech_stack.json` - テクノロジースタック
- `discovery/{host}/endpoints.json` - エンドポイント一覧
- `discovery/{host}/parameters.json` - パラメータ一覧
- `discovery/{host}/js_analysis.json` - JS解析結果
- `discovery/{host}/api_spec.json` - API仕様書 (あれば)

いずれかが欠落している場合でも、存在するデータで最善の仮説を構築する。

## 実行フロー

ドメインが指定されている場合、以下を順次実行する:

```bash
# 準備
mkdir -p "$HYPO_DIR"

echo "======================================"
echo "  BB Hunter - Hypothesis Engine"
echo "  Target: $DOMAIN"
echo "  Output: $HYPO_DIR"
echo "======================================"

# 前提条件確認
echo "[Pre] Checking recon artifacts..."
ls "$RECON_DIR/alive_hosts.json" 2>/dev/null && echo "[OK] alive_hosts.json" || echo "[WARN] alive_hosts.json not found"
ls "$RECON_DIR/tech_stack.json" 2>/dev/null && echo "[OK] tech_stack.json" || echo "[WARN] tech_stack.json not found"

echo "[Pre] Checking discovery artifacts..."
ls "$DISC_DIR/" 2>/dev/null && echo "[OK] Discovery data found" || echo "[WARN] No discovery data"

echo "[Pre] Checking accuracy metrics..."
ls "$METRICS" 2>/dev/null && echo "[OK] Accuracy metrics found" || echo "[INFO] No metrics yet - using defaults"
```

### Stage 1: グローバルサマリー生成
```bash
echo "[1/6] Global Summary Generation..."
# alive_hosts.json + tech_stack.json のみを読み込む (軽量)
# アプリ種別判定、ホスト優先順位付け
# 出力: app_summary.json
```

### Stage 2: ホスト別仮説生成
```bash
echo "[2/8] Per-Host Hypothesis Generation (chunked)..."
# host_priority の上位から1ホストずつ処理
# 各ホスト: endpoints + parameters + js_analysis + api_spec
# 仮説カテゴリ a-l を適用
# 各仮説に preconditions[] を emit (inference_ref で discovery の inferences と紐付け)
# 出力: {host}/hypotheses.json
```

### Stage 2.5: Preflight Precondition Verifier [pt-verify]
```bash
# --no-verify 指定時はスキップ
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  echo "[2.5/8] Preflight Precondition Verification..."
  bash "$PROJECT_ROOT/scripts/verify/precondition_resolver.sh" "$DOMAIN"
  # required precondition refuted な仮説は preflight_verdict:refuted に
  # required precondition 全 confirmed な仮説は confidence_posterior += 0.10
else
  echo "[2.5/8] Skipped (--no-verify)"
fi
```

### Stage 3: 優先度計算
```bash
echo "[3/8] Priority Calculation..."
# priority_score = (confidence×0.15 + cvss×0.30 + business_impact×0.20 + attack_surface×0.15 + accuracy×0.20)
#                × precondition_confidence
# preflight_verdict=refuted → precondition_confidence=0 → 自動除外
# preflight_verdict=preconditions_confirmed → precondition_confidence=1
# 出力: prioritized_hypotheses.json
```

### Stage 4: 攻撃チェーン構築
```bash
echo "[4/8] Cross-Host Attack Chain Analysis..."
# chain_templates/ のパターンに照合
# 異なるホストの仮説を横断的に組み合わせ
# 各 step の hypothesis_id に対して precondition_refs[] を付与
# 出力: chains.json
```

### Stage 4.5: Chain Precondition Sanity [pt-verify]
```bash
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  echo "[4.5/8] Chain Precondition Sanity Check..."
  bash "$PROJECT_ROOT/scripts/verify/precondition_resolver.sh" "$DOMAIN" --chains
  # いずれかの step hypothesis が refuted な chain は chain_verdict:refuted で除外
  # 全 step ready な chain は all_steps_ready で優先化
else
  echo "[4.5/8] Skipped (--no-verify)"
fi
```

### Stage 5: テスト計画生成
```bash
echo "[5/8] Test Plan Generation..."
# priority_score 上位の仮説に具体的テスト計画
# 出力: test_plan.json
```

### Stage 6: フィードバックループ (継続的)
```bash
echo "[6/8] Feedback Loop Ready"
# テスト結果を受けて仮説更新
# 精度メトリクス更新
# confirmed → finding記録 + チェーン探索
# rejected → バイパス仮説生成
# partial → 条件絞り込み再テスト
# by_inference_class / by_stage / by_chain_step も合わせて更新
```

## オプション

| フラグ | 説明 |
|-------|------|
| `--no-verify` | Stage 2.5 / 4.5 をスキップし、旧来の 6-stage フローで実行 (デバッグ用・A/B 比較用) |

## 出力サマリー

全ステージ完了後、以下のサマリーを表示:

```bash
echo "======================================"
echo "  Hypothesis Engine Complete"
echo "======================================"
echo "  Total hypotheses: $(cat "$HYPO_DIR/prioritized_hypotheses.json" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["hypotheses"]))' 2>/dev/null || echo 'N/A')"
echo "  Attack chains:    $(cat "$HYPO_DIR/chains.json" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["chains"]))' 2>/dev/null || echo 'N/A')"
echo ""
echo "  Top 5 hypotheses by priority:"
# prioritized_hypotheses.json の上位5件を表示
echo ""
echo "  Output: $HYPO_DIR/"
echo "======================================"
```

## 参照ファイル

hypothesis-agent は以下のリファレンスを参照する:

- `references/attack_patterns/*.md` - 各脆弱性タイプの攻撃パターン
- `references/app_archetypes/*.md` - アプリケーション種別ごとの攻撃面マップ
- `references/chain_templates/*.md` - 攻撃チェーンテンプレート
- `workspace/metrics/hypothesis_accuracy.json` - 仮説精度メトリクス
