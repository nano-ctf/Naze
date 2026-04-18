# フィンテック/決済サービス 攻撃面マップ

## 概要

フィンテックおよび決済サービスは、送金、残高管理、KYC（本人確認）、多要素認証、外部 API 統合、デジタルウォレットなど金融規制に準拠しながら高い可用性を維持する必要があるアプリケーションである。金銭的影響が直接的かつ即時であるため、バグバウンティプログラムの中でも最高額の報奨金が期待できるカテゴリである。

## 主要機能コンポーネント

- 送金・振込（国内/国際）
- ウォレット残高管理
- 入出金・引き出し
- KYC/本人確認フロー
- 2FA/MFA 認証
- ポイント・リワードプログラム
- 外部 API 統合（Stripe, PayPal, 銀行 API）
- Webhook による通知
- 管理者ダッシュボード・監査ログ

---

## 攻撃面マップ

### 1. 送金/決済

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 金額操作（負の値） | amount に負の値を送信して送金先から逆方向に資金移動 | `{"amount": -100, "to": "attacker"}` を送金 API に送信 |
| 丸め誤差悪用 | 浮動小数点の切り捨て/切り上げの差異を繰り返し悪用 | amount=0.001 を大量送信して累積差額を確認 |
| 二重送金（Race Condition） | 同一トランザクションを並列で複数回実行 | HTTP/2 single-packet attack で同一送金リクエストを同時送信 |
| 通貨変換悪用 | 低価値通貨から高価値通貨への変換レートを操作 | currency パラメータを変更して為替レート確認 |
| トランザクション ID 再利用 | 完了済みトランザクション ID を再送信 | idempotency_key や transaction_id を再利用 |
| 送金上限バイパス | 日次・月次の送金上限を複数リクエストで迂回 | 上限額を上回る送金を複数の小額送金に分割して並列実行 |
| 受取人操作 | 送金先アカウントの変更 | 送金確認フローで recipient_id を差し替え |

### 2. 残高管理

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 残高操作 | balance パラメータの直接変更 | PATCH /accounts/{id} に balance=99999 を送信 |
| 引き出しと送金の競合 | 残高0の状態でほぼ同時に引き出し+送金 | 残高ちょうどの額を引き出し/送金で同時リクエスト |
| ポイント/リワード操作 | ポイント数のパラメータ改竄 | /rewards/{id}/redeem の points パラメータを変更 |
| 残高確認 IDOR | 他ユーザーの残高閲覧 | /accounts/{account_id}/balance を列挙 |
| 残高オーバーフロー | 極端に大きな値を送信して整数オーバーフロー | amount=9999999999999999 を送信 |

### 3. KYC/本人確認

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| KYC ステータスバイパス | KYC 審査中/未完了のままで制限機能を利用 | kyc_status=verified をリクエストに付加 |
| 書類偽造検出の欠陥 | 偽造身分証明書の提出 | 別ユーザーの書類 URL を自分のアカウントに関連付け |
| なりすまし | 他ユーザーの KYC 書類を自分のアカウントに適用 | document_id IDOR でアップロード済み書類を参照変更 |
| KYC 審査 IDOR | 他ユーザーの KYC 書類閲覧 | /kyc/{submission_id}/documents を列挙 |
| 審査ステップスキップ | 多段階 KYC の途中ステップを省略 | step=3 に直接アクセスして step=1,2 をスキップ |
| バイパス via API | モバイル API と Web API の KYC 検証差異 | モバイル用エンドポイントで KYC 不要な操作を試行 |

### 4. 認証（2FA/MFA）

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 2FA バイパス | 2FA 検証エンドポイントのスキップ | 2FA 完了前のセッションで保護リソースに直接アクセス |
| OTP ブルートフォース | レート制限なしで OTP を総当たり | 6桁 OTP に対してレート制限の有無を確認 |
| セッション固定 | ログイン前後でセッション ID が変わらない | ログイン前のセッション ID をログイン後も使用 |
| OTP 再利用 | 使用済み OTP を再送信 | 一度使用した OTP を再び /verify に送信 |
| バックアップコードの IDOR | 他ユーザーのバックアップコード閲覧 | /auth/backup-codes/{user_id} を列挙 |
| SMS/Email OTP インターセプト | 別ユーザーの電話番号/メールに OTP を送信 | OTP 送信先を攻撃者の番号に変更 |

### 5. API 統合

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| OAuth スコープ超過 | 要求以上の権限スコープを要求 | scope=admin を OAuth リクエストに追加 |
| Webhook 偽装 | 偽の Webhook イベントを送信して入金偽装 | Stripe 形式の入金完了イベントを直接 POST |
| APIキー漏洩 | ログ・エラーメッセージ・JS ファイルからキー抽出 | レスポンスヘッダー・JS ファイルを調査 |
| Webhook 署名検証不備 | HMAC 署名の検証をスキップ | 署名なし/改竄した署名で Webhook を送信 |
| APIキースコープ超過 | 制限付き API キーで全権限操作 | read-only キーで write 操作を試行 |
| 外部 API リプレイ攻撃 | キャプチャした API コールバックを再送信 | Stripe/PayPal のコールバックを replay |

### 6. 管理者機能・監査ログ

| 攻撃ベクタ | 説明 | テスト手法 |
|-----------|------|----------|
| 管理者機能への不正アクセス | IDOR または権限チェック不備で管理機能利用 | /admin/users/{id}/balance-adjust を一般ユーザーで呼び出し |
| 監査ログの改竄 | 自分のアクティビティをログから削除 | DELETE /audit-logs/{id} を試行 |
| 監査ログ IDOR | 他ユーザーのアクティビティログ閲覧 | /users/{user_id}/audit-log を列挙 |
| 強制ロールエスカレーション | role パラメータを admin に変更 | PATCH /users/{id} に role=admin を送信 |

---

## 優先テスト項目

| # | テスト項目 | Priority | 期待される影響度 |
|---|-----------|----------|----------------|
| 1 | 送金 amount に負の値 | Critical | 逆方向資金移動 |
| 2 | 送金レースコンディション（二重送金） | Critical | 残高の複数回引き落とし |
| 3 | Webhook 偽装（入金イベント偽造） | Critical | 残高の不正増額 |
| 4 | 2FA バイパス（直接ステップスキップ） | Critical | アカウント乗っ取り |
| 5 | KYC ステータスバイパス | High | 制限機能への不正アクセス |
| 6 | 残高 IDOR (他ユーザー残高閲覧) | High | 金融情報漏洩 |
| 7 | OTP ブルートフォース（レート制限確認） | High | アカウント乗っ取り |
| 8 | 引き出し+送金レースコンディション | Critical | 残高以上の引き出し |
| 9 | トランザクション ID 再利用 | High | 二重決済 |
| 10 | OAuth スコープ超過 | High | 過剰権限取得 |
| 11 | 管理者機能への不正アクセス | Critical | 残高操作権限取得 |
| 12 | Webhook HMAC 署名検証不備 | High | 入金偽装 |
| 13 | 丸め誤差の累積悪用 | Medium | 少額の不正利益 |
| 14 | APIキーのログ漏洩 | High | 全権限奪取 |
| 15 | KYC 書類 IDOR | High | PII 漏洩 |
| 16 | 送金上限バイパス | High | 規制違反 |
| 17 | バックアップコード IDOR | Medium | アカウント回復手段漏洩 |
| 18 | 監査ログ改竄 | Medium | フォレンジック証跡破壊 |

---

## 規制考慮事項

### PCI DSS (Payment Card Industry Data Security Standard)

| 要件 | テスト観点 |
|------|----------|
| Req 3: カード会員データ保護 | レスポンスに PAN (カード番号) が平文で含まれていないか |
| Req 6: 安全なシステム・アプリ開発 | SQLi, XSS, CSRF のテスト |
| Req 7: アクセス制御 | 最小権限原則の確認、IDOR テスト |
| Req 8: 認証管理 | MFA の実装、セッション管理 |
| Req 10: アクセスの追跡・監視 | 監査ログの完全性確認 |

### PSD2 (Payment Services Directive 2) - EU

| 要件 | テスト観点 |
|------|----------|
| Strong Customer Authentication (SCA) | 2FA バイパスの試行 |
| Open Banking API | OAuth スコープ検証、サードパーティアクセス制限 |
| Transaction Monitoring | 異常トランザクションの検出ロジック確認 |

---

## レースコンディション テストスクリプト

```python
#!/usr/bin/env python3
"""
フィンテック向けレースコンディションテスト
HTTP/2 Single-Packet Attack を使用
"""
import httpx
import asyncio
import json

TARGET = "https://api.fintech-target.com"
AUTH_HEADER = {"Authorization": "Bearer YOUR_TOKEN"}

async def send_transfer(client, amount, to_account):
    payload = {
        "amount": amount,
        "to_account": to_account,
        "currency": "USD"
    }
    response = await client.post(
        f"{TARGET}/v1/transfers",
        json=payload,
        headers=AUTH_HEADER
    )
    return response.status_code, response.text

async def race_test():
    async with httpx.AsyncClient(http2=True) as client:
        # 同じ残高に対して同時に複数送金
        tasks = [
            send_transfer(client, 100, "victim_account")
            for _ in range(20)
        ]
        results = await asyncio.gather(*tasks)

        success_count = sum(1 for status, _ in results if status == 200)
        print(f"成功した送金数: {success_count}/20")
        print("期待値: 1 (残高が100ドルの場合)")
        if success_count > 1:
            print("[VULN] レースコンディション脆弱性の可能性")

asyncio.run(race_test())
```

---

## ツール/スクリプト連携

```bash
# レースコンディションテスト
./scripts/scanner/race_condition.sh <target_url> /v1/transfers

# OAuth テスト
./scripts/auth/oauth_tester.sh <target_url>

# JWT 解析
./scripts/auth/jwt_analyzer.sh <jwt_token>

# ビジネスロジックパターン参照
cat references/attack_patterns/business_logic_patterns.md
```

---

## 報奨金傾向

| カテゴリ | 影響度 | 報奨金レンジ |
|---------|--------|-------------|
| 残高操作（不正増額） | Critical | $20,000 - $100,000+ |
| 二重送金（Race Condition） | Critical | $10,000 - $50,000 |
| Webhook 偽装（入金偽造） | Critical | $15,000 - $75,000 |
| 2FA バイパス | Critical | $10,000 - $30,000 |
| KYC バイパス（制限機能） | High | $5,000 - $20,000 |
| 管理者機能不正アクセス | Critical | $10,000 - $50,000 |
| IDOR（金融情報漏洩） | High | $3,000 - $15,000 |
| APIキー漏洩 | High | $2,000 - $10,000 |
| OTP ブルートフォース | High | $2,000 - $10,000 |

---

## 関連リファレンス

- `references/attack_patterns/business_logic_patterns.md` - ビジネスロジック攻撃
- `references/attack_patterns/oauth_jwt_patterns.md` - OAuth/JWT 攻撃
- `references/chain_templates/race_to_financial.md` - レースコンディションチェーン
- `references/app_archetypes/ecommerce.md` - EC サイト攻撃面（決済共通）
