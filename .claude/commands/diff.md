---
description: 全アクティブプログラムの差分チェック
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /diff コマンド

`/diff` で実行。引数なし (または特定ドメインを指定可能)。

**重要:** 仮説優先フロー。nuclei より先に仮説エンジンに投入する。

---

## ステップ 1: 全アクティブプログラム列挙

```bash
WORKSPACE="workspace"
PROGRAMS_DIR="$WORKSPACE/programs"

# アクティブなプログラムのみ対象
ACTIVE_PROGRAMS=()
for dir in "$PROGRAMS_DIR"/*/; do
  PROGRAM_JSON="$dir/program.json"
  if [[ -f "$PROGRAM_JSON" ]]; then
    STATUS=$(jq -r '.status' "$PROGRAM_JSON")
    if [[ "$STATUS" == "active" ]]; then
      DOMAIN=$(basename "$dir")
      ACTIVE_PROGRAMS+=("$DOMAIN")
    fi
  fi
done

if [[ ${#ACTIVE_PROGRAMS[@]} -eq 0 ]]; then
  echo "[INFO] アクティブなプログラムがありません"
  exit 0
fi

echo "[INFO] 対象プログラム: ${ACTIVE_PROGRAMS[*]}"
```

---

## ステップ 2: 各プログラムの差分 Recon (recon-agent)

各プログラムに対して recon-agent を起動する。Checkpoint から差分のみを処理する。

```bash
for DOMAIN in "${ACTIVE_PROGRAMS[@]}"; do
  echo "[DIFF RECON] $DOMAIN - 差分偵察開始..."

  CHECKPOINT="$PROGRAMS_DIR/$DOMAIN/checkpoint.json"
  PREV_ASSETS="$PROGRAMS_DIR/$DOMAIN/assets.json"

  # Checkpoint 確認
  if [[ -f "$CHECKPOINT" ]]; then
    LAST_RECON=$(jq -r '.last_recon' "$CHECKPOINT")
    echo "[INFO] 前回Recon: $LAST_RECON (差分のみ取得)"
  else
    echo "[INFO] 初回Recon として実行"
  fi

  # recon-agent を起動 (差分モード)
  # --since フラグで前回からの差分のみを取得
  # 出力: /tmp/diff_${DOMAIN}_subdomains.txt, /tmp/diff_${DOMAIN}_endpoints.txt
done
```

**差分 Recon で実行するツール:**
- subfinder (差分サブドメイン)
- httpx (新規サブドメインの alive チェック)
- naabu (新規ホストのポートスキャン)
- katana (新規エンドポイントのクロール)

---

## ステップ 3: 新規資産検出

```bash
for DOMAIN in "${ACTIVE_PROGRAMS[@]}"; do
  NEW_SUBDOMAINS_FILE="/tmp/diff_${DOMAIN}_subdomains.txt"
  NEW_ENDPOINTS_FILE="/tmp/diff_${DOMAIN}_endpoints.txt"

  NEW_SUBDOMAIN_COUNT=0
  NEW_ENDPOINT_COUNT=0

  if [[ -f "$NEW_SUBDOMAINS_FILE" ]]; then
    NEW_SUBDOMAIN_COUNT=$(wc -l < "$NEW_SUBDOMAINS_FILE")
  fi
  if [[ -f "$NEW_ENDPOINTS_FILE" ]]; then
    NEW_ENDPOINT_COUNT=$(wc -l < "$NEW_ENDPOINTS_FILE")
  fi

  if [[ $NEW_SUBDOMAIN_COUNT -eq 0 && $NEW_ENDPOINT_COUNT -eq 0 ]]; then
    echo "[DIFF] $DOMAIN: 変更なし"
    continue
  fi

  echo "[NEW] $DOMAIN: サブドメイン +$NEW_SUBDOMAIN_COUNT, エンドポイント +$NEW_ENDPOINT_COUNT"

  # assets.json を更新
  # 新規サブドメインをスナップショットとして保存
  SNAPSHOT_DIR="$PROGRAMS_DIR/$DOMAIN/snapshots"
  mkdir -p "$SNAPSHOT_DIR"
  SNAPSHOT_FILE="$SNAPSHOT_DIR/$(date -u +%Y%m%d_%H%M%S).json"
  cp "$PROGRAMS_DIR/$DOMAIN/assets.json" "$SNAPSHOT_FILE" 2>/dev/null || true
```

---

## ステップ 3a: 新規資産を hypothesis-agent に即座に投入 (nuclei より先)

```bash
  echo "[HYPOTHESIS] $DOMAIN: hypothesis-agent に新規資産を投入中..."

  # hypothesis-agent の起動 (差分資産のみを入力)
  # 入力: 新規サブドメイン + 新規エンドポイント + 既存テック情報
  NEW_ASSETS_INPUT="{
    \"new_subdomains\": $(cat "$NEW_SUBDOMAINS_FILE" 2>/dev/null | jq -R '[.]' | jq -s 'add // []'),
    \"new_endpoints\": $(cat "$NEW_ENDPOINTS_FILE" 2>/dev/null | jq -R '[.]' | jq -s 'add // []'),
    \"tech_stack\": $(jq '.subdomains[0].tech // []' "$PROGRAMS_DIR/$DOMAIN/assets.json" 2>/dev/null || echo '[]')
  }"

  # hypothesis-agent を起動して仮説を生成
  # 出力: workspace/programs/<domain>/hypotheses/ に追記

  # 生成後、高確信度の仮説から先にテスト
  echo "[TEST] 高確信度仮説 (>= 0.7) のテストを開始..."
  HIGH_CONFIDENCE_HYPS=$(jq '[.hypotheses[] | select(.status == "pending" and .confidence_score >= 0.7)] | sort_by(-.confidence_score) | .[0:5] | .[].id' \
    "$PROGRAMS_DIR/$DOMAIN/hypotheses/hypotheses.json" 2>/dev/null)

  if [[ -n "$HIGH_CONFIDENCE_HYPS" ]]; then
    while IFS= read -r HYP_ID; do
      echo "[TEST] $HYP_ID をテスト中..."
      # /test コマンドを内部的に呼び出し
    done <<< "$(echo "$HIGH_CONFIDENCE_HYPS" | tr -d '"')"
  fi
```

---

## ステップ 3b: nuclei パッシブスキャン (低優先度、並行実行)

仮説駆動テストと並行して nuclei を実行するが、優先度は低い。

```bash
  echo "[NUCLEI] $DOMAIN: パッシブスキャン開始 (低優先度、バックグラウンド)..."

  # nuclei をバックグラウンドで実行
  # -severity informational,low,medium (高優先度の仮説テストを妨げない)
  # -rate-limit 5 (レートリミットを低く設定)
  cat "$NEW_SUBDOMAINS_FILE" 2>/dev/null | \
    nuclei \
      -severity informational,low,medium \
      -rate-limit 5 \
      -silent \
      -output "$PROGRAMS_DIR/$DOMAIN/nuclei_diff_$(date +%Y%m%d).txt" \
      &

  NUCLEI_PID=$!
  echo "[NUCLEI] PID: $NUCLEI_PID (バックグラウンドで実行中)"
done
```

---

## ステップ 4: Slack 通知

```bash
for DOMAIN in "${ACTIVE_PROGRAMS[@]}"; do
  NEW_SUBDOMAIN_COUNT=$(wc -l < "/tmp/diff_${DOMAIN}_subdomains.txt" 2>/dev/null || echo 0)
  HYPOTHESIS_COUNT=$(jq '[.hypotheses[] | select(.status == "pending")] | length' \
    "$PROGRAMS_DIR/$DOMAIN/hypotheses/hypotheses.json" 2>/dev/null || echo 0)

  if [[ $NEW_SUBDOMAIN_COUNT -gt 0 ]]; then
    # Slack Webhook 通知
    SLACK_MESSAGE="$DOMAIN: 新規サブドメイン${NEW_SUBDOMAIN_COUNT}件、仮説${HYPOTHESIS_COUNT}件生成、テスト開始"

    if [[ -n "$SLACK_WEBHOOK_URL" ]]; then
      curl -s -X POST "$SLACK_WEBHOOK_URL" \
        -H 'Content-Type: application/json' \
        -d "{\"text\": \"[bb-hunter diff] $SLACK_MESSAGE\"}" > /dev/null
      echo "[SLACK] 通知送信: $SLACK_MESSAGE"
    else
      echo "[NOTIFY] $SLACK_MESSAGE"
    fi
  fi
done
```

---

## 差分結果サマリー

```bash
echo ""
echo "=== Diff 完了 ==="
echo ""

for DOMAIN in "${ACTIVE_PROGRAMS[@]}"; do
  NEW_SUBDOMAIN_COUNT=$(wc -l < "/tmp/diff_${DOMAIN}_subdomains.txt" 2>/dev/null || echo 0)
  NEW_ENDPOINT_COUNT=$(wc -l < "/tmp/diff_${DOMAIN}_endpoints.txt" 2>/dev/null || echo 0)

  if [[ $NEW_SUBDOMAIN_COUNT -gt 0 || $NEW_ENDPOINT_COUNT -gt 0 ]]; then
    HYPOTHESIS_COUNT=$(jq '[.hypotheses[] | select(.status == "pending")] | length' \
      "$PROGRAMS_DIR/$DOMAIN/hypotheses/hypotheses.json" 2>/dev/null || echo 0)

    echo "  $DOMAIN:"
    echo "    新規サブドメイン: $NEW_SUBDOMAIN_COUNT"
    echo "    新規エンドポイント: $NEW_ENDPOINT_COUNT"
    echo "    生成仮説数: $HYPOTHESIS_COUNT"
  else
    echo "  $DOMAIN: 変更なし"
  fi
done

echo ""
echo "次のステップ:"
echo "  /status    - 全体状況を確認"
echo "  /test top5 - 上位仮説をテスト"
```

---

## Checkpoint 更新

```bash
for DOMAIN in "${ACTIVE_PROGRAMS[@]}"; do
  jq --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '. + {last_recon: $ts, last_diff: $ts}' \
    "$PROGRAMS_DIR/$DOMAIN/checkpoint.json" 2>/dev/null \
    > /tmp/checkpoint.json && mv /tmp/checkpoint.json \
    "$PROGRAMS_DIR/$DOMAIN/checkpoint.json"
done
```

---

## 実行例

```bash
# 全アクティブプログラムの差分チェック
/diff

# 特定ドメインのみ
/diff example.com

# 強制的に全件 Recon (差分なし)
/diff --force-full
```
