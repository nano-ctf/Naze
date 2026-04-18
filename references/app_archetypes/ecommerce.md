# ECサイト/マーケットプレイス 攻撃面マップ

## 概要

ECサイトおよびマーケットプレイスは、商品カタログ、ショッピングカート、決済処理、注文管理、レビューシステム、出品者管理など複数の複雑な機能を組み合わせたアプリケーションである。金銭的トランザクションが含まれるため、脆弱性の影響は直接的な経済的損失につながり得る。

## 主要機能コンポーネント

- 商品カタログ（検索、フィルタ、カテゴリ）
- ショッピングカート・チェックアウト
- 決済処理（クレジットカード、電子マネー、後払い）
- 注文管理・追跡
- レビュー・評価システム
- 出品者ポータル（マーケットプレイス型）
- クーポン・プロモーションエンジン
- ウィッシュリスト・お気に入り
- 在庫管理

---

## 攻撃面マップ（機能別）

### 1. カート/決済

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 価格操作 | リクエスト中の price/amount パラメータを直接改竄 | Burp Repeater でカート追加リクエストの price を 0 または負値に変更 |
| 数量改竄 | quantity に負の値を送信してクレジット獲得 | quantity=-1 でカートに追加し決済フロー確認 |
| クーポン重複適用 | 1回限りのクーポンを複数回適用 | race condition で同じクーポンを並列送信 |
| 通貨変換悪用 | 通貨パラメータを操作して安価な通貨で決済 | currency=JPY→currency=VND に変更して価格確認 |
| 決済スキップ | 決済完了エンドポイントへ直接アクセス | /checkout/confirm に未払いの order_id を POST |
| 割引スタック | 複数の割引コードの組み合わせ制限バイパス | 複数割引を連続適用してネガティブ合計を試みる |
| タックス操作 | 税率パラメータの改竄 | tax_rate=0 をリクエストに追加 |

### 2. 注文管理

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 注文 IDOR | 他ユーザーの注文詳細閲覧 | /api/orders/{order_id} の order_id をインクリメント |
| 注文状態操作 | 未発送→発送済みに状態を変更 | PATCH /orders/{id} に status=shipped を送信 |
| 返金詐欺 | 受取後に返金申請、かつ商品保持 | 返金フローを完了後、再度返金申請を試行 |
| 注文キャンセル後操作 | キャンセル済み注文の再利用 | cancelled 状態の注文に対して発送依頼を送信 |
| 他ユーザーとしての注文変更 | 別アカウントで別ユーザーの注文を操作 | 異なるセッションで same order_id を変更試行 |

### 3. 商品管理

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| XSS via 商品説明 | リッチテキストフィールドへの XSS 埋め込み | `<img src=x onerror=alert(1)>` を商品説明に入力 |
| ファイルアップロード脆弱性 | 商品画像として危険なファイルをアップロード | PHP/JS ファイルを image/jpeg として送信 |
| 在庫操作 | 在庫数を直接変更 | PATCH /products/{id} に stock=99999 を送信 |
| 他出品者商品の編集 | 自分の商品以外を編集できる IDOR | 他出品者の product_id で編集 API を呼び出し |
| メタデータインジェクション | SEO/メタタグへのインジェクション | og:title フィールドへ HTML タグ注入 |

### 4. レビューシステム

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| XSS via レビュー | レビューテキストへの XSS | レビュー本文に `<script>` タグを挿入 |
| 他人のレビュー編集/削除 | レビュー IDOR | PUT/DELETE /reviews/{review_id} を他ユーザーのレビューで試行 |
| 未購入レビュー | 購入確認なしのレビュー投稿 | purchased=false で verified_purchase レビューを投稿 |
| レビュー操作 | 自分の商品に高評価、競合に低評価を大量投稿 | 自動化スクリプトで複数アカウントからレビュー |
| 評価値改竄 | rating パラメータを範囲外の値に | rating=100 または rating=-1 を送信 |

### 5. 出品者/マーケットプレイス

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 出品者なりすまし | 他出品者として商品を出品 | seller_id を別の seller_id に置き換えて出品 API 呼び出し |
| 手数料操作 | プラットフォーム手数料の改竄 | commission_rate パラメータを 0 に変更 |
| 支払いルーティング | 決済先の銀行口座/ウォレットを変更 | payout_account を攻撃者のものに変更 |
| 出品者ダッシュボード IDOR | 他出品者の売上・顧客情報閲覧 | /seller/{seller_id}/dashboard を他の seller_id で閲覧 |
| KYC/審査バイパス | 出品者審査プロセスのスキップ | 審査状態パラメータを approved に操作 |

### 6. ユーザー管理

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| アカウント乗っ取り | パスワードリセットの欠陥悪用 | リセットトークンの予測、ホストヘッダーインジェクション |
| 住所情報 IDOR | 他ユーザーの配送先住所閲覧 | /users/{user_id}/addresses を列挙 |
| 支払い情報漏洩 | 保存カード情報の IDOR | /users/{user_id}/payment-methods を列挙 |
| プロフィール XSS | ユーザー名/自己紹介への XSS | display_name フィールドに XSS ペイロード |

---

## 優先テスト項目

| # | テスト項目 | Priority | 期待される影響度 |
|---|-----------|----------|----------------|
| 1 | カート price/amount パラメータ改竄 | Critical | 直接的金銭損失 |
| 2 | クーポンのレースコンディション重複適用 | Critical | 直接的金銭損失 |
| 3 | 注文 IDOR (他ユーザーの注文閲覧) | High | PII 漏洩 |
| 4 | 決済フロースキップ（支払いなしで注文完了） | Critical | 直接的金銭損失 |
| 5 | quantity に負の値を送信 | High | 残高/クレジット不正獲得 |
| 6 | 商品説明 XSS | High | ストアドXSS、大量ユーザー影響 |
| 7 | 商品画像アップロードの拡張子バイパス | High | RCE の可能性 |
| 8 | 他出品者の注文データ IDOR | High | 競合他社の顧客情報漏洩 |
| 9 | 返金詐欺フロー | High | 直接的金銭損失 |
| 10 | 支払いルーティング変更 | Critical | 出品者への支払い横取り |
| 11 | レビュー IDOR (編集/削除) | Medium | コンテンツ改竄 |
| 12 | 出品者ダッシュボード IDOR | High | 競合情報漏洩 |
| 13 | 在庫数操作 | Medium | ビジネスロジック破壊 |
| 14 | 通貨変換パラメータ操作 | High | 価格差悪用 |
| 15 | 住所・カード情報 IDOR | High | 決済情報漏洩 |
| 16 | 注文状態の不正変更 | High | 発送詐欺 |
| 17 | 手数料パラメータ改竄 | High | プラットフォーム収益損失 |
| 18 | 未購入 verified レビュー投稿 | Low | 評判操作 |

---

## レースコンディション特有のテスト

### 在庫1個の商品を並列購入

在庫が1個しかない商品に対して複数セッションから同時に購入リクエストを送信し、複数の注文が成立するかを確認する。

```bash
# race_condition.sh を活用したテスト
TARGET="https://example.com/api/cart/checkout"
SESSION_A="session_cookie_user_a"
SESSION_B="session_cookie_user_b"

# HTTP/2 Single-Packet Attack で同時送信
python3 - <<'EOF'
import threading
import requests

def buy(session_cookie):
    r = requests.post(
        "https://example.com/api/orders",
        json={"product_id": "LIMITED_ITEM_001", "quantity": 1},
        cookies={"session": session_cookie}
    )
    print(f"Status: {r.status_code}, Body: {r.text[:200]}")

threads = [threading.Thread(target=buy, args=(f"session_{i}",)) for i in range(10)]
for t in threads: t.start()
for t in threads: t.join()
EOF
```

期待結果: 1件のみ成功し、残り9件はエラーになること。複数件成功した場合は race condition 脆弱性。

### クーポン並列適用

```bash
# 同一クーポンコードを並列で適用
COUPON="SAVE50"
python3 - <<'EOF'
import threading
import requests

def apply_coupon(session):
    r = requests.post(
        "https://example.com/api/cart/coupon",
        json={"code": "SAVE50"},
        cookies={"session": session}
    )
    print(f"Status: {r.status_code}, Discount: {r.json().get('discount')}")

# 同一セッションで並列実行
threads = [threading.Thread(target=apply_coupon, args=("my_session",)) for _ in range(20)]
for t in threads: t.start()
for t in threads: t.join()
EOF
```

期待結果: 割引が1回分のみ適用されること。複数回適用された場合は脆弱性。

---

## ツール/スクリプト連携

```bash
# レースコンディションテスト
./scripts/scanner/race_condition.sh <target_url> <endpoint>

# IDOR プロービング
./scripts/auth/idor_prober.sh <base_url> /api/orders/{id} 1 10000

# XSS チェック
./scripts/scanner/xss_check.sh <target_url>

# ビジネスロジックチェック
# references/attack_patterns/business_logic_patterns.md を参照
```

---

## 報奨金傾向

| カテゴリ | 影響度 | 報奨金レンジ |
|---------|--------|-------------|
| 決済フロー操作（支払いスキップ等） | Critical | $10,000 - $50,000+ |
| 価格/金額パラメータ改竄 | Critical | $5,000 - $30,000 |
| レースコンディション（クーポン/在庫） | High | $3,000 - $15,000 |
| 支払いルーティング変更 | Critical | $10,000 - $50,000+ |
| 注文/ユーザー IDOR (PII漏洩) | High | $1,000 - $10,000 |
| XSS (ストアド、決済ページ) | High | $2,000 - $10,000 |
| ファイルアップロード → RCE | Critical | $10,000 - $50,000+ |
| レビュー IDOR | Low-Medium | $200 - $2,000 |

---

## 関連リファレンス

- `references/attack_patterns/business_logic_patterns.md` - ビジネスロジック攻撃
- `references/attack_patterns/idor_patterns.md` - IDOR 手法全般
- `references/chain_templates/race_to_financial.md` - レースコンディションチェーン
- `references/app_archetypes/fintech.md` - 決済特化の攻撃面
