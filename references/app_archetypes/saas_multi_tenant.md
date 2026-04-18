# SaaS マルチテナントアプリケーション攻撃面マップ

マルチテナント SaaS アプリケーションは、バグバウンティで最も報奨金の高い
ターゲットの一つ。テナント間のデータ分離が不完全な場合、
単一の脆弱性で全顧客のデータにアクセス可能になる。

---

## 1. テナント分離の典型的弱点

### 1A. テナント ID のクライアントサイド指定

```
脆弱パターン:
- ヘッダーでテナントを指定:
  X-Tenant-Id: tenant_001
  X-Organization-Id: org_abc
  X-Workspace-Id: ws_123

- Cookie でテナントを指定:
  Set-Cookie: tenant=tenant_001

- JWT クレームでテナントを指定:
  {"sub": "user_1", "org_id": "org_001", "tenant": "tenant_001"}

- サブドメインでテナントを指定:
  https://tenant001.app.example.com

- URL パスでテナントを指定:
  /api/tenants/tenant_001/users
```

**テスト手法:**

```http
# テナントID ヘッダーの操作
GET /api/dashboard HTTP/1.1
Host: app.example.com
Authorization: Bearer eyJ...tenant001_user_token
X-Tenant-Id: tenant_002    ← 別テナントに変更

# サブドメインの操作
GET /api/dashboard HTTP/1.1
Host: tenant002.app.example.com   ← 別テナントのサブドメイン
Cookie: session=tenant001_session  ← テナント001のセッション

# JWT クレームの操作 (署名検証が弱い場合)
# {"sub": "user_1", "org_id": "org_002"}  ← org_id を変更
Authorization: Bearer eyJ...manipulated_jwt

# URL パスの操作
GET /api/tenants/tenant_002/users HTTP/1.1
Authorization: Bearer eyJ...tenant001_user_token
```

### 1B. 共有データベースでの WHERE 句漏れ

```sql
-- 安全な実装
SELECT * FROM orders
WHERE tenant_id = $current_tenant_id
AND order_id = $order_id;

-- 脆弱な実装 (WHERE tenant_id が欠落)
SELECT * FROM orders
WHERE order_id = $order_id;
-- → 別テナントの注文にアクセス可能
```

```
検出手法:
1. テナントA のリソースIDを収集
2. テナントB のアカウントでそのIDにアクセス
3. 全 CRUD 操作 (GET/POST/PUT/PATCH/DELETE) でテスト
4. 一括操作 (bulk) でもテスト
   POST /api/bulk/delete {"ids": ["tenant_a_id_1", "tenant_a_id_2"]}
```

### 1C. キャッシュキーにテナント ID が含まれない

```
脆弱パターン:
- キャッシュキー: "user_profile:{user_id}"
  → テナントAのユーザー1のプロフィールがキャッシュされた後、
    テナントBのユーザー1のリクエストで同じキャッシュが返される

- Redis キー: "session:{session_token}"
  → セッション情報にテナントIDが含まれない場合、
    セッションフィクセーションでテナント横断

- CDN キャッシュ: /api/settings がテナント共通でキャッシュ
  → テナントAの設定がテナントBに返される
```

```http
# キャッシュポイズニングによるテナント間データ漏洩
# テナントA のリクエスト
GET /api/dashboard/stats HTTP/1.1
Host: app.example.com
X-Tenant-Id: tenant_001
# → レスポンスがキャッシュされる

# テナントB のリクエスト (同一 URL)
GET /api/dashboard/stats HTTP/1.1
Host: app.example.com
X-Tenant-Id: tenant_002
# → テナントAのキャッシュが返される (テナントIDがキャッシュキーに含まれない場合)

# 検出方法:
# 1. レスポンスヘッダーのキャッシュ関連を確認
#    X-Cache: HIT, CF-Cache-Status: HIT, Age: 30
# 2. 異なるテナントIDで同じレスポンスが返るか確認
# 3. Vary ヘッダーにテナント識別子が含まれるか確認
```

### 1D. ファイルストレージの分離不備

```
脆弱パターン:
- S3 バケットがテナント間で共有:
  s3://app-uploads/tenant_001/document.pdf
  s3://app-uploads/tenant_002/document.pdf
  → パストラバーサル: s3://app-uploads/tenant_001/../tenant_002/document.pdf

- ファイル名にテナントIDが含まれない:
  /uploads/{uuid}.pdf
  → UUID を知れば任意のテナントのファイルにアクセス可能

- 署名付きURL のスコープ不備:
  S3 署名が特定ファイルではなくバケット全体に対するものの場合、
  任意のファイルにアクセス可能
```

```http
# ファイルアクセスのテナント分離テスト
# テナントAのファイルをテナントBのトークンでダウンロード
GET /api/files/download?path=tenant_001/secret_doc.pdf HTTP/1.1
Authorization: Bearer eyJ...tenant002_token

# パストラバーサル
GET /api/files/download?path=../tenant_002/secret_doc.pdf HTTP/1.1
Authorization: Bearer eyJ...tenant001_token

# 署名付きURL の再利用
# テナントAで生成された署名付きURLをテナントBが使用
GET https://bucket.s3.amazonaws.com/tenant_001/doc.pdf?X-Amz-Signature=abc...
# → テナントBからもアクセス可能か
```

### 1E. バックグラウンドジョブのテナント混在

```
脆弱パターン:
- ジョブキューがテナント間で共有:
  キューに投入されたジョブのテナントIDが検証されない
  → テナントAのジョブがテナントBのデータを処理する可能性

- ワーカーのテナントコンテキスト不備:
  ワーカーが複数テナントのジョブを処理する際、
  テナントコンテキストが正しく切り替わらない

- Webhook の宛先がテナント間で共有:
  テナントAのWebhookイベントがテナントBの宛先に送信される

テスト手法:
1. エクスポートジョブを開始し、結果にテナントIDが含まれるか確認
2. 非同期処理 (メール送信、PDF生成等) のテナント分離を確認
3. Webhook のペイロードに他テナントのデータが含まれないか確認
```

---

## 2. 攻撃面マップ (機能別)

### 2A. ユーザー管理

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
POST /api/invitations        別テナントのメールを招待可能か
                             招待時のロール指定が信頼されるか
                             招待リンクが別テナントで使用可能か

PUT /api/users/{id}/role     別テナントのユーザーのロールを変更可能か
                             自分を admin/owner に変更可能か

DELETE /api/users/{id}       別テナントのユーザーを削除可能か

GET /api/users               別テナントのユーザー一覧が含まれるか
                             ページネーションで全ユーザーが漏洩しないか

POST /api/users/search       検索クエリがテナント境界を越えないか
                             ORM Leaking でテナント間データ抽出可能か

PUT /api/users/{id}/password 別テナントのユーザーのパスワードを変更可能か

GET /api/users/{id}/sessions 別テナントのユーザーのセッション一覧を閲覧可能か
```

### 2B. 組織管理

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
GET /api/organizations/{id}  別組織の設定を閲覧可能か

PUT /api/organizations/{id}  別組織の設定を変更可能か
                             組織名、ドメイン、SSO設定を変更可能か

DELETE /api/organizations/{id} 別組織を削除可能か

POST /api/organizations/{id}/members
                             別組織にメンバーを追加可能か
                             自分を別組織に追加可能か

GET /api/organizations/{id}/audit-log
                             別組織の監査ログを閲覧可能か
```

### 2C. 課金/決済

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
PUT /api/billing/plan        プラン変更の権限チェック
                             他テナントのプランを変更可能か
                             マイナス金額の適用
                             無料プランへの不正ダウングレード

GET /api/billing/invoices    別テナントの請求書を閲覧可能か

POST /api/billing/credits    自分にクレジットを付与可能か
                             他テナントのクレジットを操作可能か

GET /api/billing/payment-methods
                             別テナントの支払い方法を閲覧可能か

POST /api/billing/apply-coupon
                             レースコンディション (二重適用)
                             他テナントのクーポンを使用可能か

GET /api/billing/usage       別テナントの利用量を閲覧可能か
```

### 2D. API キー管理

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
POST /api/api-keys           作成時のスコープ制限
                             別テナントのリソースにアクセスできるキーを作成可能か

GET /api/api-keys            別テナントのAPIキー一覧を閲覧可能か
                             キー値がレスポンスに含まれるか

DELETE /api/api-keys/{id}    別テナントのAPIキーを削除可能か

PUT /api/api-keys/{id}       別テナントのAPIキーのスコープを変更可能か

# APIキー認証のテナント分離
GET /api/data HTTP/1.1
X-API-Key: key_from_tenant_001
X-Tenant-Id: tenant_002     ← テナント不一致でもアクセス可能か
```

### 2E. インテグレーション

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
POST /api/webhooks           Webhook URL の SSRF 可能性
                             別テナントのWebhookを作成可能か
                             Webhook シークレットの強度

GET /api/webhooks/{id}       別テナントのWebhook設定を閲覧可能か
                             シークレットがレスポンスに含まれるか

POST /api/integrations/oauth OAuth callback の CSRF
                             state パラメータの検証
                             redirect_uri のバリデーション
                             OAuth トークンのテナント分離

POST /api/integrations/sso   SSO設定の変更権限
                             SAML レスポンスのテナント検証
                             IdP の切り替え攻撃

POST /api/integrations/scim  SCIM プロビジョニングのテナント分離
                             SCIM トークンの権限スコープ
```

### 2F. データエクスポート

```
エンドポイント               テスト項目
─────────────────────────────────────────────────────
POST /api/export/csv         エクスポートにテナントフィルタが適用されているか
                             エクスポートジョブIDの推測
                             別テナントのエクスポート結果をダウンロード可能か

POST /api/export/api         API経由のバルクデータ取得でテナント分離されているか

GET /api/backup/{id}         別テナントのバックアップをダウンロード可能か
                             バックアップIDの推測可能性

POST /api/reports/generate   レポート生成でテナント境界を越えないか
                             レポートIDの推測
```

---

## 3. 優先テスト項目 (25項目)

### Critical Priority (テナント間データ漏洩)

```
1.  テナントAのトークンでテナントBのリソースにGETアクセス
2.  テナントAのトークンでテナントBのリソースをPUT/PATCH更新
3.  テナントAのトークンでテナントBのリソースをDELETE削除
4.  テナントIDヘッダーの操作 (X-Tenant-Id, X-Organization-Id)
5.  JWTクレーム内のテナントID操作 (org_id, tenant)
6.  サブドメインとセッションのテナント不一致
7.  APIキーのテナント間利用
8.  エクスポート機能でのテナント境界越え
```

### High Priority (権限エスカレーション)

```
9.  一般ユーザーから管理者への昇格 (role 変更)
10. 自分を別テナントに招待/追加
11. 別テナントのSSO/SAML設定を変更
12. 別テナントのWebhookを操作 → データ傍受
13. 課金操作 (プラン変更、クレジット付与)
14. APIキーのスコープ拡張
15. 管理者機能への直接アクセス (/admin/ パス)
```

### Medium Priority (情報漏洩)

```
16. ユーザー列挙 (検索、招待、パスワードリセット)
17. 別テナントの組織設定の閲覧
18. 別テナントの監査ログの閲覧
19. 別テナントの請求情報の閲覧
20. 別テナントのAPI使用量の閲覧
21. キャッシュ経由のテナント間データ漏洩
22. エラーメッセージからのテナント情報漏洩
```

### Low Priority (可用性/その他)

```
23. 別テナントのレート制限への影響
24. 別テナントのストレージ容量への影響
25. 別テナントのバックグラウンドジョブへの影響
```

---

## 4. テナント分離の実践テスト手順

### Phase 1: テナントの設定

```
前提条件:
- テナントA: 通常アカウント (攻撃者)
- テナントB: 通常アカウント (被害者)
- テナントA 内の管理者アカウント
- テナントA 内の一般ユーザーアカウント
- テナントB 内のリソース (ドキュメント、プロジェクト等) を事前作成

合計必要アカウント:
- テナントA: admin + member の2アカウント
- テナントB: admin + member の2アカウント
- 各テナントにテストデータを作成
```

### Phase 2: テナント間 IDOR テスト

```python
import requests
from itertools import product

# テスト設定
TENANT_A_TOKEN = "eyJ...tenantA_admin"
TENANT_B_TOKEN = "eyJ...tenantB_admin"
TENANT_A_MEMBER_TOKEN = "eyJ...tenantA_member"

# テナントBで作成したリソースIDを収集
TENANT_B_RESOURCES = {
    "user_id": "user_b_001",
    "project_id": "proj_b_001",
    "document_id": "doc_b_001",
    "api_key_id": "key_b_001",
    "invoice_id": "inv_b_001",
}

# テストするエンドポイント
ENDPOINTS = [
    ("GET", "/api/users/{user_id}"),
    ("GET", "/api/projects/{project_id}"),
    ("GET", "/api/documents/{document_id}"),
    ("DELETE", "/api/users/{user_id}"),
    ("PUT", "/api/users/{user_id}", {"role": "admin"}),
    ("GET", "/api/api-keys/{api_key_id}"),
    ("GET", "/api/billing/invoices/{invoice_id}"),
]

# テスト実行
for method, endpoint_template, *body in ENDPOINTS:
    for resource_type, resource_id in TENANT_B_RESOURCES.items():
        if f"{{{resource_type}}}" in endpoint_template:
            endpoint = endpoint_template.replace(f"{{{resource_type}}}", resource_id)

            # テナントA のトークンでテナントB のリソースにアクセス
            resp = requests.request(
                method,
                f"https://app.example.com{endpoint}",
                headers={"Authorization": f"Bearer {TENANT_A_TOKEN}"},
                json=body[0] if body else None,
            )

            if resp.status_code in (200, 201, 204):
                print(f"[CRITICAL] Tenant isolation bypass: {method} {endpoint}")
                print(f"  Status: {resp.status_code}")
                print(f"  Body: {resp.text[:200]}")
            elif resp.status_code == 403:
                print(f"[OK] Properly restricted: {method} {endpoint}")
            elif resp.status_code == 404:
                print(f"[OK] Resource not found (good isolation): {method} {endpoint}")
```

### Phase 3: テナント ID ヘッダー操作テスト

```python
# テナントID を指定するヘッダーの一覧
TENANT_HEADERS = [
    "X-Tenant-Id",
    "X-Organization-Id",
    "X-Org-Id",
    "X-Workspace-Id",
    "X-Account-Id",
    "X-Team-Id",
    "X-Company-Id",
    "X-Client-Id",
    "Tenant-Id",
    "Organization-Id",
]

for header_name in TENANT_HEADERS:
    resp = requests.get(
        "https://app.example.com/api/dashboard",
        headers={
            "Authorization": f"Bearer {TENANT_A_TOKEN}",
            header_name: "tenant_b_id",
        }
    )

    if resp.status_code == 200:
        # レスポンス内容がテナントBのデータを含むか確認
        data = resp.json()
        if contains_tenant_b_data(data):
            print(f"[CRITICAL] Tenant switch via header: {header_name}")
```

### Phase 4: キャッシュ分離テスト

```python
import time

# テナントA のリクエスト → キャッシュにロード
resp_a = requests.get(
    "https://app.example.com/api/settings",
    headers={"Authorization": f"Bearer {TENANT_A_TOKEN}"}
)
print(f"Tenant A response: {resp_a.json()}")
print(f"Cache headers: {resp_a.headers.get('X-Cache', 'none')}")

# 少し待ってからテナントB でリクエスト
time.sleep(1)

resp_b = requests.get(
    "https://app.example.com/api/settings",
    headers={"Authorization": f"Bearer {TENANT_B_TOKEN}"}
)
print(f"Tenant B response: {resp_b.json()}")
print(f"Cache headers: {resp_b.headers.get('X-Cache', 'none')}")

# テナントA のデータがテナントB に返されていないか確認
if resp_a.json() == resp_b.json():
    print("[WARNING] Possible cache-based tenant data leak")
    print("  Check if responses contain tenant-specific data")
```

---

## 5. 過去の報告傾向と報奨金レンジ

### 5A. テナント間 IDOR

```
全データ漏洩 (任意テナントの全データ読み取り):  $10,000 - $50,000+
特定データ漏洩 (限定的なデータ):               $3,000 - $15,000
データ変更 (別テナントのデータを更新):           $5,000 - $25,000
データ削除 (別テナントのデータを削除):           $5,000 - $25,000
```

### 5B. 権限エスカレーション

```
テナント管理者への昇格:                        $5,000 - $20,000
スーパー管理者 (全テナント管理) への昇格:        $15,000 - $50,000+
別テナントへの自己追加:                         $3,000 - $15,000
```

### 5C. SSO / 認証

```
SAML 認証バイパス → 任意テナントログイン:        $10,000 - $30,000
OAuth テナント混同:                            $5,000 - $20,000
セッション/JWT のテナント分離不備:              $5,000 - $15,000
```

### 5D. 課金

```
他テナントのプランを無料変更:                    $5,000 - $15,000
クレジット/残高の操作:                          $3,000 - $10,000
請求情報の閲覧:                                $1,000 - $5,000
```

### 5E. レポートのコツ

```
1. 影響範囲を明確にする
   "この脆弱性により、攻撃者は全 [X] テナントの
    [データ種類] にアクセス可能です"

2. 具体的な攻撃シナリオを示す
   "競合他社がこの脆弱性を悪用して、
    他社の顧客リスト、価格設定、売上データを閲覧可能"

3. テナントの総数を示す (可能であれば)
   /api/organizations の列挙が可能な場合、テナント数を報告
   "推定 10,000+ テナントが影響を受けます"

4. データの機密性を強調
   PII (個人情報)、財務データ、企業秘密、医療情報 等

5. 規制面の影響に言及
   GDPR, HIPAA, SOC 2, ISO 27001 等のコンプライアンス違反
```

---

## 6. 検出ロジック (仮説エンジン用)

```python
def generate_multi_tenant_hypotheses(
    tech_stack: dict,
    endpoints: list,
    auth_info: dict,
) -> list:
    """マルチテナント SaaS の仮説を生成"""

    hypotheses = []

    # テナント識別方法の検出
    tenant_indicators = detect_tenant_mechanism(auth_info)

    # 全エンドポイントに対してテナント分離テストの仮説を生成
    for endpoint in endpoints:
        # リソースIDを含むエンドポイント → IDOR仮説
        if has_resource_id(endpoint):
            hypotheses.append({
                "type": "tenant_idor",
                "endpoint": endpoint,
                "confidence": 0.75,
                "test": "cross_tenant_resource_access",
                "severity": "critical",
            })

        # 管理機能 → 権限エスカレーション仮説
        if is_admin_endpoint(endpoint):
            hypotheses.append({
                "type": "tenant_privilege_escalation",
                "endpoint": endpoint,
                "confidence": 0.60,
                "test": "member_to_admin_escalation",
                "severity": "high",
            })

    # テナントID ヘッダー → テナント切り替え仮説
    if tenant_indicators.get("header_based"):
        hypotheses.append({
            "type": "tenant_header_manipulation",
            "confidence": 0.70,
            "test": "change_tenant_header",
            "severity": "critical",
        })

    # キャッシュ関連ヘッダー → キャッシュポイズニング仮説
    if has_cache_headers(endpoints):
        hypotheses.append({
            "type": "cache_tenant_leak",
            "confidence": 0.45,
            "test": "cache_isolation",
            "severity": "high",
        })

    return hypotheses
```

---

## 7. チェックリスト

```
テナント分離:
□ テナントAのトークンでテナントBの全リソースタイプにGETテスト
□ テナントAのトークンでテナントBの全リソースタイプにPUT/PATCHテスト
□ テナントAのトークンでテナントBの全リソースタイプにDELETEテスト
□ テナントIDヘッダーの操作テスト
□ JWTクレームのテナントID操作テスト
□ サブドメインとセッションのクロステストテスト
□ APIキーのテナント間利用テスト
□ キャッシュ分離テスト
□ ファイルストレージの分離テスト

権限エスカレーション:
□ 一般ユーザー → 管理者のロール変更テスト
□ 別テナントへの自己招待テスト
□ 管理者エンドポイントへの直接アクセステスト
□ SSO/SAML設定の不正変更テスト
□ APIキースコープの拡張テスト

課金:
□ プラン変更の権限テスト
□ クレジット/クーポンの操作テスト
□ 請求情報の閲覧テスト (テナント間)
□ 支払い方法の操作テスト (テナント間)

データエクスポート:
□ エクスポート機能のテナントフィルタテスト
□ バックアップのテナント分離テスト
□ レポート生成のテナント境界テスト

インテグレーション:
□ Webhook URL の SSRF テスト
□ OAuth の CSRF / state パラメータテスト
□ SCIM プロビジョニングのテナント分離テスト

検索/フィルタ:
□ 検索結果がテナント境界を越えないかテスト
□ ORM Leaking でのテナント間データ抽出テスト
□ グローバル検索でのテナント間データ漏洩テスト
```
