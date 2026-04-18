---
description: 全プログラムの状況を表示
allowed-tools: Bash, Read, Glob
---

# /status コマンド

`/status` で実行。引数なし。

`workspace/programs/*/program.json` と `workspace/metrics/` を読み込んで
全アクティブプログラムの状況を一覧表示する。

---

## データ収集

```bash
WORKSPACE="workspace"
PROGRAMS_DIR="$WORKSPACE/programs"
METRICS_DIR="$WORKSPACE/metrics"

# 全プログラムの一覧取得
PROGRAM_DIRS=$(ls -d "$PROGRAMS_DIR"/*/  2>/dev/null)

if [[ -z "$PROGRAM_DIRS" ]]; then
  echo "[INFO] 登録済みプログラムがありません。"
  echo "新規プログラムを追加するには pt-tracker スキルを使用してください。"
  exit 0
fi
```

---

## 表示内容

### 1. 全アクティブプログラム一覧

```bash
echo "=== Bug Bounty Hunter - Status ==="
echo "更新日時: $(date '+%Y-%m-%d %H:%M:%S')"
echo ""
echo "【アクティブプログラム】"
echo "─────────────────────────────────────────────────────"

for dir in $PROGRAM_DIRS; do
  PROGRAM_JSON="$dir/program.json"
  if [[ ! -f "$PROGRAM_JSON" ]]; then continue; fi

  DOMAIN=$(basename "$dir")
  NAME=$(jq -r '.name' "$PROGRAM_JSON")
  PLATFORM=$(jq -r '.platform' "$PROGRAM_JSON")
  STATUS=$(jq -r '.status' "$PROGRAM_JSON")

  # アクティブのみ表示 (paused/closed は別セクション)
  if [[ "$STATUS" == "active" ]]; then
    printf "  %-30s [%s] %s\n" "$DOMAIN" "$PLATFORM" "$NAME"
  fi
done
```

### 2. 各プログラムの最終 Recon 日時

```bash
echo ""
echo "【偵察状況】"
echo "─────────────────────────────────────────────────────"

for dir in $PROGRAM_DIRS; do
  DOMAIN=$(basename "$dir")
  ASSETS_JSON="$dir/assets.json"
  CHECKPOINT="$dir/checkpoint.json"

  if [[ -f "$ASSETS_JSON" ]]; then
    LAST_UPDATED=$(jq -r '.last_updated' "$ASSETS_JSON")
    SUBDOMAIN_COUNT=$(jq '.subdomains | length' "$ASSETS_JSON")
    ENDPOINT_COUNT=$(jq '.endpoints | length' "$ASSETS_JSON")

    printf "  %-25s 最終Recon: %s | サブドメイン: %d | エンドポイント: %d\n" \
      "$DOMAIN" "$LAST_UPDATED" "$SUBDOMAIN_COUNT" "$ENDPOINT_COUNT"
  else
    printf "  %-25s Recon 未実施\n" "$DOMAIN"
  fi
done
```

### 3. Finding 数 (ステータス別)

```bash
echo ""
echo "【Finding 状況】"
echo "─────────────────────────────────────────────────────"
printf "  %-25s %s\n" "ドメイン" "discovered verified reported accepted rejected duplicate"

TOTAL_ACCEPTED=0
TOTAL_BOUNTY=0

for dir in $PROGRAM_DIRS; do
  DOMAIN=$(basename "$dir")
  FINDINGS_JSON="$dir/findings.json"

  if [[ -f "$FINDINGS_JSON" ]]; then
    DISCOVERED=$(jq '[.findings[] | select(.status == "discovered")] | length' "$FINDINGS_JSON")
    VERIFIED=$(jq '[.findings[] | select(.status == "verified")] | length' "$FINDINGS_JSON")
    REPORTED=$(jq '[.findings[] | select(.status == "reported")] | length' "$FINDINGS_JSON")
    ACCEPTED=$(jq '[.findings[] | select(.status == "accepted")] | length' "$FINDINGS_JSON")
    REJECTED=$(jq '[.findings[] | select(.status == "rejected")] | length' "$FINDINGS_JSON")
    DUPLICATE=$(jq '[.findings[] | select(.status == "duplicate")] | length' "$FINDINGS_JSON")
    BOUNTY=$(jq '[.findings[] | select(.status == "accepted") | .actual_bounty // 0] | add // 0' "$FINDINGS_JSON")

    printf "  %-25s %10d %8d %8d %8d %8d %9d | $%d\n" \
      "$DOMAIN" "$DISCOVERED" "$VERIFIED" "$REPORTED" "$ACCEPTED" "$REJECTED" "$DUPLICATE" "$BOUNTY"

    TOTAL_ACCEPTED=$((TOTAL_ACCEPTED + ACCEPTED))
    TOTAL_BOUNTY=$((TOTAL_BOUNTY + BOUNTY))
  fi
done

echo ""
printf "  合計: %d 件 accepted | $%d 獲得\n" "$TOTAL_ACCEPTED" "$TOTAL_BOUNTY"
```

### 4. 仮説数 (ステータス別)

```bash
echo ""
echo "【仮説状況】"
echo "─────────────────────────────────────────────────────"
printf "  %-25s %s\n" "ドメイン" "pending  testing confirmed  rejected"

for dir in $PROGRAM_DIRS; do
  DOMAIN=$(basename "$dir")
  HYPOTHESES_JSON="$dir/hypotheses/hypotheses.json"

  if [[ -f "$HYPOTHESES_JSON" ]]; then
    PENDING=$(jq '[.hypotheses[] | select(.status == "pending")] | length' "$HYPOTHESES_JSON")
    TESTING=$(jq '[.hypotheses[] | select(.status == "testing")] | length' "$HYPOTHESES_JSON")
    CONFIRMED=$(jq '[.hypotheses[] | select(.status == "confirmed" or .status == "oob_confirmed")] | length' "$HYPOTHESES_JSON")
    REJECTED=$(jq '[.hypotheses[] | select(.status == "rejected")] | length' "$HYPOTHESES_JSON")

    printf "  %-25s %7d %8d %9d %9d\n" \
      "$DOMAIN" "$PENDING" "$TESTING" "$CONFIRMED" "$REJECTED"
  fi
done
```

### 5. 仮説精度メトリクス (全体的中率)

```bash
ACCURACY_JSON="$METRICS_DIR/hypothesis_accuracy.json"

if [[ -f "$ACCURACY_JSON" ]]; then
  echo ""
  echo "【仮説精度メトリクス】"
  echo "─────────────────────────────────────────────────────"

  OVERALL_RATE=$(jq '.overall.accuracy_rate' "$ACCURACY_JSON")
  TOTAL_HYP=$(jq '.overall.total_hypotheses' "$ACCURACY_JSON")
  CALIBRATION=$(jq '.overall.calibration_gap' "$ACCURACY_JSON")
  LAST_UPDATED=$(jq -r '.last_updated' "$ACCURACY_JSON")

  printf "  全体的中率: %.1f%% (%d件中)\n" \
    "$(echo "$OVERALL_RATE * 100" | bc -l)" "$TOTAL_HYP"
  printf "  Calibration Gap: %+.3f\n" "$CALIBRATION"
  printf "  最終更新: %s\n" "$LAST_UPDATED"

  echo ""
  echo "  タイプ別的中率:"
  jq -r '.by_type | to_entries[] | "    \(.key): \((.value.accuracy_rate * 100 | floor))% (\(.value.total)件中\(.value.confirmed)件)"' \
    "$ACCURACY_JSON"

  # 改善提案
  echo ""
  echo "  改善提案:"
  jq -r '.improvement_suggestions[] | "    - \(.)"' "$ACCURACY_JSON"
fi
```

### 6. 直近のアクティビティ

```bash
echo ""
echo "【直近のアクティビティ (過去7日)】"
echo "─────────────────────────────────────────────────────"

SEVEN_DAYS_AGO=$(date -d '7 days ago' -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -v-7d -u +%Y-%m-%dT%H:%M:%SZ)  # macOS対応

for dir in $PROGRAM_DIRS; do
  DOMAIN=$(basename "$dir")
  FINDINGS_JSON="$dir/findings.json"
  HYPOTHESES_JSON="$dir/hypotheses/hypotheses.json"

  # 直近の Finding
  if [[ -f "$FINDINGS_JSON" ]]; then
    RECENT_FINDINGS=$(jq --arg since "$SEVEN_DAYS_AGO" \
      '[.findings[] | select(.created_at >= $since)] | length' "$FINDINGS_JSON")
    if [[ "$RECENT_FINDINGS" -gt 0 ]]; then
      echo "  $DOMAIN: Finding $RECENT_FINDINGS 件 (直近7日)"
    fi
  fi
done

echo ""
echo "=========================================="
```

---

## 実行例

```bash
# 全プログラムの状況確認
/status

# 特定プログラムのみ
/status example.com

# JSON 形式で出力 (パイプ処理用)
/status --json
```
