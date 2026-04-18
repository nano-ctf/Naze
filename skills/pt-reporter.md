---
description: >
  脆弱性レポートを生成。HackerOne/Bugcrowd テンプレート対応。
  攻撃チェーンレポート、重複チェック、PoC録画を含む。
---

# pt-reporter スキル

v3設計書 セクション3.7 に基づく実装。

---

## レポート構成

### 1. タイトル

**良い例:**
- `Unauthenticated IDOR on /api/v1/orders/{id} allows reading any user's order details`
- `Stored XSS in profile bio field enables account takeover via CSRF chain`
- `SSRF via webhook URL parameter reaches AWS metadata endpoint`

**悪い例:**
- `SQL Injection found` (場所・影響が不明)
- `Security vulnerability on example.com` (何も伝わらない)
- `Bug in the application` (論外)

**タイトルの公式:** `[脆弱性タイプ] on [エンドポイント] [影響の動詞] [被害の内容]`

---

### 2. サマリー

1〜2文で脆弱性の本質を伝える。

**テンプレート:**
```
[エンドポイント] の [パラメータ/機能] に [脆弱性タイプ] が存在し、
認証なし/低権限で [機密データ/他ユーザーアカウント/サーバーリソース] に
[読み取り/書き込み/実行] が可能です。
```

**例:**
```
/api/v1/invoices/{invoice_id} エンドポイントはオブジェクトIDの認可チェックを
行っておらず、認証済みの任意のユーザーが他ユーザーの請求書を閲覧・ダウンロード
できます。財務データの大規模漏洩につながる可能性があります。
```

---

### 3. 影響度

ビジネスインパクトを具体的な数字で示す。

**テンプレート:**
```markdown
## Impact

**直接的影響:**
- [具体的なデータ/アクション] が侵害される
- 影響ユーザー数: 推定 X,XXX アカウント (ユーザーID連番から推定)

**ビジネスインパクト:**
- GDPR/個人情報保護法違反リスク: 最大 €XX万 の制裁金
- レピュテーションダメージ
- [業界固有の規制] への抵触

**CVSS v3.1 スコア:** X.X ([Critical/High/Medium/Low])
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
```

---

### 4. 再現手順

curl コマンドで完全再現可能な形式で記述する。

**テンプレート:**
```markdown
## Steps to Reproduce

**前提条件:**
- アカウントA (攻撃者): `attacker@example.com` / Cookie: `session=ATTACKER_TOKEN`
- アカウントB (被害者): `victim@example.com` / User ID: `12345`

**手順:**

1. アカウントAでログインし、セッショントークンを取得する
   ```bash
   curl -s -c /tmp/attacker_cookies.txt \
     -X POST https://example.com/api/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"email":"attacker@example.com","password":"attacker_pass"}' | jq .
   ```

2. アカウントBのリソースにアカウントAのセッションでアクセスする
   ```bash
   curl -s -b /tmp/attacker_cookies.txt \
     -X GET "https://example.com/api/v1/invoices/12345" \
     -H 'Accept: application/json' | jq .
   ```

3. レスポンスにアカウントBの機密データが含まれることを確認する
   ```json
   {
     "invoice_id": 12345,
     "user_id": 67890,
     "email": "victim@example.com",
     "amount": 4999,
     "card_last4": "4242"
   }
   ```

**期待される動作:** 403 Forbidden または自分のリソースのみ返却
**実際の動作:** 他ユーザーのデータが 200 OK で返却される
```

---

### 5. PoC

スクリーンショット + リクエスト/レスポンスのセット。

**PoC ディレクトリ構成:**
```
workspace/programs/<domain>/pocs/FIND-001/
├── 01_login.png           # ログイン画面
├── 02_attacker_id.png     # 攻撃者のユーザーID確認
├── 03_exploit_request.txt # 実際のHTTPリクエスト
├── 04_exploit_response.txt # レスポンス (機密データ含む)
├── 05_victim_data.png     # 被害者データが表示される画面
└── poc.sh                 # 再現スクリプト
```

**poc.sh テンプレート:**
```bash
#!/bin/bash
# PoC: FIND-001 - IDOR on /api/v1/invoices/{id}
# 実行前に ATTACKER_TOKEN と VICTIM_INVOICE_ID を設定すること

ATTACKER_TOKEN="${ATTACKER_TOKEN:-your_session_token_here}"
VICTIM_INVOICE_ID="${VICTIM_INVOICE_ID:-12345}"
TARGET="https://example.com"

echo "[*] Attempting IDOR on invoice $VICTIM_INVOICE_ID..."
curl -s \
  -H "Authorization: Bearer $ATTACKER_TOKEN" \
  "$TARGET/api/v1/invoices/$VICTIM_INVOICE_ID" | jq .

echo "[*] Expected: 403 Forbidden"
echo "[*] If you see invoice data above, the vulnerability is confirmed."
```

---

### 6. 修正提案

OWASP ベストプラクティスを参照する。

**IDOR の修正提案テンプレート:**
```markdown
## Remediation

**根本原因:** オブジェクトレベルの認可 (Object-Level Authorization) が欠如している

**推奨修正:**
1. すべてのリソースアクセスにオーナーシップチェックを追加する
   ```python
   # 修正前
   invoice = Invoice.get(invoice_id)

   # 修正後
   invoice = Invoice.get(invoice_id)
   if invoice.user_id != current_user.id:
       raise PermissionDenied(403)
   ```

2. 直接オブジェクト参照の代わりに間接参照マップを使用する
   (OWASP IDOR Prevention Cheat Sheet 参照)

3. 全APIエンドポイントに認可テストを自動化する

**参考資料:**
- OWASP IDOR Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
- CWE-639: Authorization Bypass Through User-Controlled Key
```

---

### 7. CVSS算出根拠

```markdown
## CVSS v3.1 Breakdown

| Metric | Value | Reason |
|--------|-------|--------|
| Attack Vector (AV) | Network (N) | インターネット経由で到達可能 |
| Attack Complexity (AC) | Low (L) | 特別な条件不要 |
| Privileges Required (PR) | Low (L) | 認証済みユーザーが必要 |
| User Interaction (UI) | None (N) | 被害者の操作不要 |
| Scope (S) | Unchanged (U) | 同一セキュリティスコープ内 |
| Confidentiality (C) | High (H) | 他ユーザーの完全なデータ取得可能 |
| Integrity (I) | None (N) | データ改ざんは不可 |
| Availability (A) | None (N) | サービス停止への影響なし |

**スコア:** CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N = **6.5 (Medium)**

※ 実際のスコア計算: https://www.first.org/cvss/calculator/3.1
```

---

## 攻撃チェーンレポート

### チェーンの価値説明

単体では低〜中リスクの脆弱性を組み合わせてクリティカル相当に格上げする。

**チェーン例: XSS + CSRF + IDOR → Account Takeover**

```markdown
## Attack Chain: P3+P3+P2 → P1 Account Takeover

### Chain Overview
```
Step 1: Stored XSS (P3/Medium)
  └─ 被害者ブラウザで任意のJSを実行
       │
       ▼
Step 2: CSRF Token Bypass (P3/Medium)
  └─ セッションを使って任意のAPIリクエストを発行
       │
       ▼
Step 3: Email Change IDOR (P2/High)
  └─ 被害者のメールアドレスを攻撃者のものに変更
       │
       ▼
Result: Account Takeover (P1/Critical)
  └─ パスワードリセットで被害者アカウントを完全掌握
```

### 単体評価 vs チェーン評価

| 脆弱性 | 単体CVSS | 単体評価 |
|--------|---------|---------|
| Stored XSS | 5.4 | P3/Medium |
| CSRF Token Bypass | 4.3 | P3/Medium |
| Email Change IDOR | 6.5 | P2/High |
| **組み合わせ** | **9.6** | **P1/Critical** |

### ビジネスインパクト
- 攻撃者は一度XSSを含むページを閲覧させるだけで、標的アカウントを完全掌握可能
- 追加の認証情報や特権なしに実行可能
- フィッシングメールにXSSペイロードURLを含めるだけで大規模攻撃が可能
```

---

## プラットフォーム最適化

### HackerOne (Markdown形式)

```markdown
# Report Title: [タイトル]

## Summary
[2〜3文のサマリー]

## Steps To Reproduce
1. ...
2. ...

## Supporting Material/References
- [スクリーンショット]
- [参考リンク]

## Impact
[ビジネスインパクト]
```

### Bugcrowd (フィールド分割)

```
Title: [タイトル (100文字以内)]
Target: [対象URL]
Vulnerability Category: [P1/P2/P3/P4/P5]
Description: [詳細説明]
Steps to Reproduce: [番号付き手順]
Impact: [影響範囲]
```

### 言語切り替え

```bash
# 英語レポート生成
REPORT_LANG=en reporter-agent --finding FIND-001

# 日本語レポート生成
REPORT_LANG=ja reporter-agent --finding FIND-001
```

---

## 重複チェック

### 類似脆弱性の公開レポート検索

```bash
# HackerOne Hacktivity 検索
# https://hackerone.com/hacktivity?querystring=<vuln_type>+<domain>

# 検索クエリ例
SEARCH_QUERY="IDOR order invoice example.com"
# WebSearch で検索: "site:hackerone.com $SEARCH_QUERY"
```

### 報告見送り判断の基準

| 状況 | 判断 | 理由 |
|------|------|------|
| 全く同じエンドポイント・手法の公開レポートあり | 見送り | 重複確実 |
| 類似手法だが異なるエンドポイント | 報告 | 同じ根本原因でも別の manifestation |
| 修正済みの脆弱性が再度存在 | 報告 | リグレッション |
| パッチ未確認の古いレポート | 報告 + 言及 | 修正を確認したうえで |
| 6ヶ月以上前の類似レポート | 報告 | プログラムが未対応の可能性 |

---

## PoC 録画

### 動画PoC (Terminalizer / asciinema)

```bash
# asciinema で端末セッションを録画
asciinema rec workspace/programs/<domain>/pocs/FIND-001/terminal.cast

# 録画終了後、GIFに変換 (オプション)
# agg terminal.cast terminal.gif

# アップロード (HackerOneはファイルアップロード対応)
```

### Burp Suite PoC

```
1. Burp Suite の Proxy > HTTP History から対象リクエストを選択
2. 右クリック → "Save item" で XML形式保存
3. workspace/programs/<domain>/pocs/FIND-001/burp_request.xml に保存
4. レポートに "Burp Suite のインポートで再現可能" と記載
```
