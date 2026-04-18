---
description: 発見した脆弱性のレポートを生成
allowed-tools: Bash, Read, Write, Glob, Grep, Agent
---

# /report コマンド

`/report $ARGUMENTS` で実行。`$ARGUMENTS` は Finding ID (例: `FIND-001`)。

---

## Finding の確認

```bash
DOMAIN=$(cat workspace/current_domain.txt 2>/dev/null)
FINDING_ID="$1"
FINDINGS_PATH="workspace/programs/$DOMAIN/findings.json"

# Finding の存在確認
FINDING=$(jq --arg id "$FINDING_ID" '.findings[] | select(.id == $id)' "$FINDINGS_PATH")

if [[ -z "$FINDING" ]]; then
  echo "[ERROR] Finding '$FINDING_ID' が見つかりません"
  echo "利用可能な Finding:"
  jq -r '.findings[] | "  \(.id) [\(.status)] \(.title)"' "$FINDINGS_PATH"
  exit 1
fi

FINDING_STATUS=$(echo "$FINDING" | jq -r '.status')
echo "[INFO] Finding: $FINDING_ID (ステータス: $FINDING_STATUS)"
```

---

## reporter-agent の起動

reporter-agent を起動して以下の処理を実行させる。

```bash
# reporter-agent 起動
# 以下の情報を渡す:
# - FINDING_ID: FIND-001
# - DOMAIN: example.com
# - PLATFORM: hackerone (program.json から取得)

PLATFORM=$(jq -r '.platform' "workspace/programs/$DOMAIN/program.json")

echo "[INFO] reporter-agent 起動中..."
echo "[INFO] Finding: $FINDING_ID"
echo "[INFO] Platform: $PLATFORM"
```

---

## ステップ 1: Finding 詳細取得

reporter-agent が以下の情報を収集する。

```bash
# Finding の全フィールド
echo "$FINDING" | jq .

# 脆弱性タイプ
FINDING_TYPE=$(echo "$FINDING" | jq -r '.type')
SEVERITY=$(echo "$FINDING" | jq -r '.severity')
ENDPOINT=$(echo "$FINDING" | jq -r '.endpoint')
HYPOTHESIS_ID=$(echo "$FINDING" | jq -r '.hypothesis_id')
```

---

## ステップ 2: 関連仮説の情報取得

仮説情報からレポートに必要な追加情報を取得する。

```bash
HYPOTHESES_PATH="workspace/programs/$DOMAIN/hypotheses/hypotheses.json"

HYPOTHESIS=$(jq --arg id "$HYPOTHESIS_ID" \
  '.hypotheses[] | select(.id == $id)' "$HYPOTHESES_PATH")

# 仮説から追加情報を抽出
ATTACK_STEPS=$(echo "$HYPOTHESIS" | jq -r '.attack_steps[]?')
BYPASS_EVIDENCE=$(echo "$HYPOTHESIS" | jq -r '.bypass_evidence?')
CHAIN_INFO=$(echo "$HYPOTHESIS" | jq -r '.chain_components?')
```

---

## ステップ 3: レポート自動生成

pt-reporter スキルのテンプレートに従ってレポートを生成する。

**生成するファイル:**

```
workspace/programs/<domain>/reports/
├── FIND-001_hackerone_draft.md     # プラットフォーム向けドラフト
├── FIND-001_hackerone_draft_ja.md  # 日本語版 (必要に応じて)
└── FIND-001_poc_summary.md         # PoC サマリー
```

**レポート構成 (pt-reporter スキル参照):**
1. タイトル
2. サマリー (1〜2文)
3. 影響度 (CVSS + ビジネスインパクト)
4. 再現手順 (curl コマンド)
5. PoC (スクリーンショット + リクエスト/レスポンス)
6. 修正提案 (OWASP 参照)
7. CVSS 算出根拠

---

## ステップ 4: 重複チェック

```bash
# 同じドメイン内の既報告 Finding との重複確認
SIMILAR=$(jq --arg type "$FINDING_TYPE" --arg ep "$ENDPOINT" \
  '.findings[] | select(.type == $type and .status == "reported" and .id != "'$FINDING_ID'")' \
  "$FINDINGS_PATH")

if [[ -n "$SIMILAR" ]]; then
  echo "[WARNING] 類似 Finding が既に報告されています:"
  echo "$SIMILAR" | jq -r '"  \(.id): \(.title)"'
  echo "重複の可能性を確認してください。"
fi

# (WebSearch で公開レポートも確認 - reporter-agent が担当)
```

---

## ステップ 5: ドラフト提示 (ユーザーレビュー用)

reporter-agent が生成したドラフトのサマリーを表示する。

```
=== レポートドラフト生成完了 ===

Finding:    FIND-001
タイプ:     IDOR
重要度:     High (CVSS 7.5)
プラットフォーム: HackerOne

【タイトル】
Unauthenticated IDOR on /api/v1/invoices/{id} exposes all users' financial data

【サマリー】
/api/v1/invoices/{invoice_id} エンドポイントは認証ユーザーIDとリソースのオーナーシップを
検証しておらず、任意の請求書データへのアクセスが可能です。

【PoC ステータス】
  ✓ poc.sh (curl コマンド)
  ✓ スクリーンショット (3枚)
  ✗ Burp Suite エクスポート (未作成)

【重複チェック】
  内部: 重複なし
  公開レポート: 類似なし (HackerOne Hacktivity 確認済み)

【出力ファイル】
  workspace/programs/example.com/reports/FIND-001_hackerone_draft.md

---
レポートを確認してください。
問題なければ「提出準備OK」と伝えてください。
修正が必要な場合は指示してください。
```

---

## 実行例

```bash
# 基本的なレポート生成
/report FIND-001

# 英語のみで生成
/report FIND-001 --lang en

# 攻撃チェーンとしてレポート
/report FIND-001 --chain CHAIN-001

# Bugcrowd 向けフォーマット (program.json を上書き)
/report FIND-001 --platform bugcrowd

# PoC 動画録画付き
/report FIND-001 --record-poc
```
