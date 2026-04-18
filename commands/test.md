---
description: 指定した仮説を検証 (Mythos 流: oracle + refine loop + auto PoC)
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /test コマンド

`/test $ARGUMENTS` で実行。

## Mythos 流テストフロー (Principle 1-3 統合)

```
preflight gate (既存 pt-verify Mode 4)
     ↓
tester-agent 起動 → test_result.json を生成
     ↓
pt-oracle 適用 (Principle 1: Crash Oracle) → verdict
     ↓
 ┌─ confirmed → pt-poc で PoC 自動生成 (Principle 3) → finding 確定
 ├─ refuted → defense_analysis 記録、終了
 └─ inconclusive → pt-refine で payload 進化 (Principle 2: Iterative Loop)
                       ↓
                  再度 tester → pt-oracle → ... (最大 4 iteration)
```

`--no-verify` で全 skip、`--no-refine` で tier 1 のみ、`--no-poc` で PoC 生成 skip。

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

## Preflight Gate (pt-verify Mode 4)

**tester dispatch 前に必ず実行**。`--no-verify` が指定された場合のみスキップ。

```bash
# --no-verify オプトアウト対応
VERIFY_MODE="${VERIFY_MODE:-on}"
if [[ "$*" == *"--no-verify"* ]]; then
  VERIFY_MODE="off"
fi

run_preflight() {
  local hyp_id="$1"
  if [[ "$VERIFY_MODE" == "off" ]]; then
    return 0  # スキップ → tester 起動を許可
  fi
  bash "$PROJECT_ROOT/scripts/verify/preflight_request.sh" "$DOMAIN" "$hyp_id"
  local rc=$?
  if [[ $rc -eq 2 ]]; then
    # rejected_preflight: tester をスキップ
    jq --arg id "$hyp_id" \
      '(.hypotheses[] | select(.id == $id)) |= . + {status: "rejected_preflight", rejected_preflight_at: (now | todate)}' \
      "$HYPOTHESES_PATH" > /tmp/hyp.json && mv /tmp/hyp.json "$HYPOTHESES_PATH"
    echo "[PREFLIGHT REJECTED] $hyp_id - skipping tester, preconditions failed"
    return 2
  fi
  return 0
}
```

**動作**:
- exit 0 → tester 起動許可
- exit 2 → 仮説を `rejected_preflight` で記録、tester はスキップ、次の仮説へ
- 1 仮説あたり最大 3 HTTP リクエスト (reachability + type-specific check)
- 精度メトリクス `preflight_savings.preflight_rejected` が自動インクリメント

---

## 仮説タイプ別サブエージェント起動

仮説の `type` フィールドに応じて適切なテスターを起動する。**ただし preflight gate 通過後のみ**。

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

# 2. Preflight gate (--no-verify でバイパス可能)
if ! run_preflight "$HYPOTHESIS_ID"; then
  continue  # preflight で除外されたら次の仮説へ
fi

# 3. ステータスを testing に更新
jq --arg id "$HYPOTHESIS_ID" \
  '(.hypotheses[] | select(.id == $id)) |= . + {status: "testing", test_started_at: now | todate}' \
  "$HYPOTHESES_PATH" > /tmp/hyp.json && mv /tmp/hyp.json "$HYPOTHESES_PATH"

# 4. 適切なエージェント起動 (typeに応じて分岐) — test_result.json を生成
TEST_RESULT_PATH="workspace/programs/$DOMAIN/test_results/$HYPOTHESIS_ID.json"
mkdir -p "$(dirname "$TEST_RESULT_PATH")"

case "$HYPOTHESIS_TYPE" in
  idor|authz)
    # idor-tester → $TEST_RESULT_PATH に probes セクションを書き出す
    ;;
  xss|sqli|ssti|orm_leak|ssrf|lfi|rce|cors|open_redirect)
    # injection-tester
    ;;
  oauth|jwt|saml|auth_bypass)
    # auth-tester
    ;;
  prompt_injection|llm)
    # llm-tester
    ;;
  race_condition|cache_poison|http_smuggling)
    # advanced-tester
    ;;
esac

# 5. Mythos 流: Oracle 適用 (Principle 1)
ORACLE_RESULT="workspace/programs/$DOMAIN/test_results/${HYPOTHESIS_ID}_oracle.json"
bash "$PROJECT_ROOT/scripts/oracles/apply_oracle.sh" \
  --hypothesis-id "$HYPOTHESIS_ID" \
  --vuln-type "$HYPOTHESIS_TYPE" \
  --test-result "$TEST_RESULT_PATH" \
  --domain "$DOMAIN" > "$ORACLE_RESULT"

VERDICT=$(jq -r '.verdict' "$ORACLE_RESULT")
echo "[ORACLE] $HYPOTHESIS_ID verdict=$VERDICT"

# 6. Oracle verdict に応じた分岐
case "$VERDICT" in
  confirmed)
    # Principle 3: PoC 自動生成
    if [[ "$*" != *"--no-poc"* ]]; then
      bash "$PROJECT_ROOT/scripts/poc/generate_poc.sh" \
        --hypothesis-id "$HYPOTHESIS_ID" \
        --vuln-type "$HYPOTHESIS_TYPE" \
        --oracle-result "$ORACLE_RESULT" \
        --domain "$DOMAIN"
    fi
    TEST_RESULT="confirmed"
    ;;
  inconclusive)
    # Principle 2: Refine loop
    if [[ "$*" != *"--no-refine"* ]]; then
      echo "[REFINE] $HYPOTHESIS_ID → entering refine loop"
      bash "$PROJECT_ROOT/scripts/refinement/refine_loop.sh" \
        --hypothesis-id "$HYPOTHESIS_ID" \
        --vuln-type "$HYPOTHESIS_TYPE" \
        --domain "$DOMAIN" \
        --max-iterations 4 \
        --initial-oracle-result "$ORACLE_RESULT"
      # Refine loop は終了後に hypothesis JSON の final_verdict を更新する
      FINAL=$(jq -r --arg id "$HYPOTHESIS_ID" \
        '(if type=="array" then . else .hypotheses end) | map(select(.id==$id))[0].final_verdict // "inconclusive"' \
        "$HYPOTHESES_PATH")
      case "$FINAL" in
        confirmed)
          # PoC 生成は refine_loop 内から再度 /test を呼ぶ形では行われないため、
          # ここで明示的に generate_poc.sh を呼ぶ
          LATEST_ORACLE=$(ls -t "workspace/programs/$DOMAIN/refinement/$HYPOTHESIS_ID/"iter_*/oracle_result.json 2>/dev/null | head -1)
          bash "$PROJECT_ROOT/scripts/poc/generate_poc.sh" \
            --hypothesis-id "$HYPOTHESIS_ID" \
            --vuln-type "$HYPOTHESIS_TYPE" \
            --oracle-result "${LATEST_ORACLE:-$ORACLE_RESULT}" \
            --domain "$DOMAIN"
          TEST_RESULT="confirmed"
          ;;
        *)
          TEST_RESULT="rejected"
          ;;
      esac
    else
      TEST_RESULT="inconclusive"
    fi
    ;;
  refuted)
    TEST_RESULT="rejected"
    ;;
esac

# メトリクス更新
bash "$PROJECT_ROOT/scripts/verify/accuracy_tracker_granular.sh" \
  oracle_update "$HYPOTHESIS_TYPE" "$VERDICT" || true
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

# Preflight 検証をスキップ (旧挙動)
/test HYP-001 --no-verify
```
