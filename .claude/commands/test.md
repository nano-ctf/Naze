---
description: 指定した仮説を検証
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /test コマンド

`/test $ARGUMENTS` で実行。

`$ARGUMENTS` は以下のいずれか:
- 仮説ID (例: `HYP-001`)
- `top5` (確信度上位5件を一括テスト)
- `top10` (確信度上位10件を一括テスト)
- `chain:<chain_id>` (攻撃チェーンのコンポーネントを順次テスト)

---

## 仮説の読み込み

```bash
DOMAIN=$(cat workspace/current_domain.txt 2>/dev/null)
HYPOTHESES_PATH="workspace/programs/$DOMAIN/hypotheses/hypotheses.json"

# 単一仮説
if [[ "$1" =~ ^HYP-[0-9]+$ ]]; then
  HYPOTHESIS=$(jq --arg id "$1" '.hypotheses[] | select(.id == $id)' "$HYPOTHESES_PATH")
  HYPOTHESIS_TYPE=$(echo "$HYPOTHESIS" | jq -r '.type')

# top5 / top10
elif [[ "$1" == "top5" || "$1" == "top10" ]]; then
  N=${1#top}
  HYPOTHESES=$(jq --argjson n "$N" \
    '[.hypotheses[] | select(.status == "pending")] | sort_by(-.confidence_score) | .[0:$n]' \
    "$HYPOTHESES_PATH")

# チェーン
elif [[ "$1" =~ ^chain: ]]; then
  CHAIN_ID=${1#chain:}
  CHAIN=$(jq --arg id "$CHAIN_ID" '.chains[] | select(.id == $id)' "$HYPOTHESES_PATH")
fi
```

---

## 仮説タイプ別サブエージェント起動

仮説の `type` フィールドに応じて適切なテスターを起動する。

| 仮説タイプ | 起動エージェント | 使用スクリプト・ツール |
|-----------|---------------|----------------------|
| `idor` | idor-tester | `scripts/idor_check.sh` |
| `authz` | idor-tester | `scripts/idor_check.sh` |
| `xss` | injection-tester | `scripts/xss_check.sh` |
| `sqli` | injection-tester | sqlmap, `scripts/sqli_check.sh` |
| `ssti` | injection-tester | `scripts/ssti_check.sh` |
| `orm_leak` | injection-tester | `scripts/orm_leak_check.sh` |
| `oauth` | auth-tester | `scripts/oauth_check.sh` |
| `jwt` | auth-tester | `scripts/jwt_check.sh` |
| `saml` | auth-tester | `scripts/saml_check.sh` |
| `prompt_injection` | llm-tester | `scripts/llm_injection_check.sh` |
| `llm` | llm-tester | `scripts/llm_injection_check.sh` |
| `race_condition` | advanced-tester | `scripts/race_check.sh` |
| `cache_poison` | advanced-tester | `scripts/cache_poison_check.sh` |
| `http_smuggling` | advanced-tester | `scripts/smuggling_check.sh` |
| `ssrf` | injection-tester | `scripts/ssrf_check.sh` |
| `lfi` | injection-tester | `scripts/lfi_check.sh` |
| `rce` | injection-tester | `scripts/rce_check.sh` |

---

## テスト実行フロー

### 単一仮説のテスト

```bash
# 1. 仮説情報の取得
ENDPOINT=$(echo "$HYPOTHESIS" | jq -r '.target_endpoint')
PARAMS=$(echo "$HYPOTHESIS" | jq -r '.target_params[]')
CONFIDENCE=$(echo "$HYPOTHESIS" | jq -r '.confidence_score')

echo "[TEST] $HYPOTHESIS_ID ($HYPOTHESIS_TYPE) on $ENDPOINT"
echo "[CONFIDENCE] $CONFIDENCE"

# 2. ステータスを testing に更新
jq --arg id "$HYPOTHESIS_ID" \
  '(.hypotheses[] | select(.id == $id)) |= . + {status: "testing", test_started_at: now | todate}' \
  "$HYPOTHESES_PATH" > /tmp/hyp.json && mv /tmp/hyp.json "$HYPOTHESES_PATH"

# 3. 適切なエージェント起動 (typeに応じて分岐)
case "$HYPOTHESIS_TYPE" in
  idor|authz)
    # idor-tester を起動
    ;;
  xss|sqli|ssti|orm_leak|ssrf|lfi|rce)
    # injection-tester を起動
    ;;
  oauth|jwt|saml)
    # auth-tester を起動
    ;;
  prompt_injection|llm)
    # llm-tester を起動
    ;;
  race_condition|cache_poison|http_smuggling)
    # advanced-tester を起動
    ;;
esac
```

### top5 / top10 の一括テスト

確信度の高い順に順次テストを実行する。

```bash
echo "$HYPOTHESES" | jq -c '.[]' | while IFS= read -r hyp; do
  HYP_ID=$(echo "$hyp" | jq -r '.id')
  HYP_TYPE=$(echo "$hyp" | jq -r '.type')
  echo "[BATCH TEST] 開始: $HYP_ID ($HYP_TYPE)"

  # 各仮説を個別にテスト (再帰呼び出し)
  /test "$HYP_ID"

  # レートリミット回避のウェイト
  sleep 3
done
```

### 攻撃チェーンのテスト

チェーンのコンポーネントを順序通りにテストする。

```bash
echo "$CHAIN" | jq -c '.steps[]' | while IFS= read -r step; do
  STEP_HYP_ID=$(echo "$step" | jq -r '.hypothesis_id')
  STEP_ORDER=$(echo "$step" | jq -r '.order')

  echo "[CHAIN STEP $STEP_ORDER] $STEP_HYP_ID"
  /test "$STEP_HYP_ID"

  # 前のステップが confirmed でなければチェーン中断
  STEP_STATUS=$(jq --arg id "$STEP_HYP_ID" \
    '.hypotheses[] | select(.id == $id) | .status' "$HYPOTHESES_PATH")
  if [[ "$STEP_STATUS" != '"confirmed"' && "$STEP_STATUS" != '"oob_confirmed"' ]]; then
    echo "[CHAIN ABORT] $STEP_HYP_ID が confirmed でないためチェーンを中断"
    break
  fi
done
```

---

## テスト結果のフィードバック

テスト結果を `workspace/programs/<domain>/hypotheses/` にフィードバックする。

```bash
# confirmed の場合
if [[ "$TEST_RESULT" == "confirmed" ]]; then
  FIND_ID="FIND-$(printf '%03d' $(jq '.findings | length + 1' \
    "workspace/programs/$DOMAIN/findings.json"))"

  # findings.json に追加
  jq --argjson new_finding "{
    \"id\": \"$FIND_ID\",
    \"type\": \"$HYPOTHESIS_TYPE\",
    \"severity\": \"$SEVERITY\",
    \"title\": \"$TITLE\",
    \"endpoint\": \"$ENDPOINT\",
    \"status\": \"verified\",
    \"hypothesis_id\": \"$HYPOTHESIS_ID\",
    \"created_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"
  }" '.findings += [$new_finding]' \
    "workspace/programs/$DOMAIN/findings.json" > /tmp/findings.json \
    && mv /tmp/findings.json "workspace/programs/$DOMAIN/findings.json"

  # 仮説ステータスを更新
  jq --arg id "$HYPOTHESIS_ID" --arg fid "$FIND_ID" \
    '(.hypotheses[] | select(.id == $id)) |= . + {
      status: "confirmed",
      finding_id: $fid,
      confirmed_at: (now | todate)
    }' "$HYPOTHESES_PATH" > /tmp/hyp.json && mv /tmp/hyp.json "$HYPOTHESES_PATH"

  echo "[CONFIRMED] $HYPOTHESIS_ID → Finding $FIND_ID 作成"

# rejected の場合
elif [[ "$TEST_RESULT" == "rejected" ]]; then
  jq --arg id "$HYPOTHESIS_ID" --arg defense "$DEFENSE_INFO" \
    '(.hypotheses[] | select(.id == $id)) |= . + {
      status: "rejected",
      defense_analysis: $defense,
      rejected_at: (now | todate)
    }' "$HYPOTHESES_PATH" > /tmp/hyp.json && mv /tmp/hyp.json "$HYPOTHESES_PATH"

  echo "[REJECTED] $HYPOTHESIS_ID - 防御実装: $DEFENSE_INFO"
fi
```

---

## 精度メトリクス更新

テスト結果確定後に精度メトリクスを更新する。

```bash
python3 scripts/update_metrics.py \
  --domain "$DOMAIN" \
  --hypothesis-id "$HYPOTHESIS_ID" \
  --type "$HYPOTHESIS_TYPE" \
  --predicted-confidence "$CONFIDENCE" \
  --result "$TEST_RESULT"
```

---

## 実行例

```bash
# 単一仮説のテスト
/test HYP-001

# 確信度上位5件を一括テスト
/test top5

# 確信度上位10件を一括テスト
/test top10

# 攻撃チェーンのテスト
/test chain:CHAIN-001

# SSRF 専用テスト (OOBコールバック付き)
/test HYP-007 --oob
```
