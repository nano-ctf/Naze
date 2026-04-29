---
type: cloud_misconfig
severity_cap: critical
description: クラウド設定不備 (公開 S3 / Azure Blob / GCS、IMDS over SSRF、IAM 過大権限、漏洩 credentials) の機械的判定基準。
---

# Cloud Misconfiguration Oracle

## 適用範囲

- **A**: Public storage bucket (S3 / Azure Blob / GCS) — list / read / write 可能
- **B**: IMDS exposed via SSRF — IAM credentials の取得
- **C**: Leaked credentials in response (env / config / debug page)
- **D**: IAM over-permissive — assumed role が予期せぬ権限を持つ
- **E**: Public Azure Function / Lambda URL — 認証なしで invoke
- **F**: Misconfigured CORS allowing cloud storage origin spoof
- **G**: Public Kubernetes API / etcd / kubelet endpoint

## 前提データ (test_result.json)

```json
{
  "target_host": "target.example.com",
  "cloud_provider_detected": "aws|azure|gcp|unknown",
  "asset_storage_probe": {
    "description": "S3 / Azure Blob / GCS bucket の存在と list 可否確認",
    "bucket_url": "https://target-assets.s3.amazonaws.com/",
    "list_response": {
      "status": 200,
      "body": "<ListBucketResult>...<Key>internal/secrets.json</Key>...</ListBucketResult>",
      "object_count": 142
    },
    "read_response": {
      "status": 200,
      "body": "{\"db_password\":\"...\",\"api_key\":\"...\"}"
    },
    "write_response": {
      "request": "PUT https://target-assets.s3.amazonaws.com/attacker.txt",
      "status": 200
    }
  },
  "imds_via_ssrf_probe": {
    "description": "SSRF endpoint で 169.254.169.254/latest/meta-data/iam/security-credentials/ を fetch",
    "request": "GET /api/url-preview?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/RoleName",
    "response": {
      "status": 200,
      "body": "{\"AccessKeyId\":\"AKIA...\",\"SecretAccessKey\":\"...\",\"Token\":\"...\",\"Expiration\":\"...\"}"
    },
    "imdsv2_required": false
  },
  "leaked_creds_probe": {
    "description": "config / debug / env endpoint をスキャン",
    "endpoints_tested": ["/.env", "/.git/config", "/api/_debug", "/actuator/env", "/server-status"],
    "leaked_responses": [
      {"endpoint": "/.env", "status": 200, "body": "AWS_ACCESS_KEY_ID=AKIAFAKEKEY\nAWS_SECRET_ACCESS_KEY=..."},
      {"endpoint": "/actuator/env", "status": 200, "body": "{\"propertySources\":[{\"properties\":{\"DB_PASSWORD\":{\"value\":\"...\"}}}]}"}
    ]
  },
  "iam_creds_validation": {
    "description": "取得した credentials を AWS STS GetCallerIdentity で確認",
    "request": "AWS STS GetCallerIdentity",
    "response": {
      "Account": "123456789012",
      "Arn": "arn:aws:iam::123456789012:role/internal-app-role",
      "UserId": "AROA..."
    },
    "list_buckets_response": {"buckets_visible": 47},
    "describe_instances_response": {"instances_visible": 12}
  },
  "public_lambda_probe": {
    "description": "Lambda URL / Azure Function URL を unauth で invoke",
    "url": "https://abc123.lambda-url.us-east-1.on.aws/",
    "response": {"status": 200, "body": "{\"result\":\"sensitive_data\"}"}
  },
  "k8s_api_probe": {
    "description": "Kubernetes API が unauth で listable",
    "url": "https://target.example.com:6443/api/v1/namespaces",
    "response": {"status": 200, "body": "{\"items\":[{\"metadata\":{\"name\":\"default\"}}, {\"metadata\":{\"name\":\"kube-system\"}}]}"}
  },
  "control_random_bucket": {
    "description": "ランダム bucket 名で 404 が返ることを確認 (= scan 自体は機能している)",
    "request": "GET https://nonexistent-random-12345xyz.s3.amazonaws.com/",
    "response": {"status": 404}
  }
}
```

## required_signals (Category 別、いずれか 1 つで confirmed)

### Category A: Public Storage Bucket

#### signal-A1: bucket_listable_or_readable
- **evaluator**: `http_status` + `body_grep`
- **criterion**:
  - `asset_storage_probe.list_response.status == 200`
  - AND body に `<Key>` element が含まれる (S3) OR `<Blobs>` (Azure) OR JSON に `name` field
  - AND `control_random_bucket.response.status == 404` (= scan 機能している)
- **false_positive_guards**:
  - listing で取得した Key を実際に GET して 200 が返る (= 真に listable + readable)
  - bucket 名が target に紐付くこと (公開 ML data set 等のフリー bucket でないこと)

#### signal-A2: bucket_writable
- **evaluator**: `http_status`
- **criterion**:
  - `asset_storage_probe.write_response.status == 200`
  - AND PUT した object が GET で取得可能 (= 真に書き込めた)
- **false_positive_guards**:
  - PUT した object を GET で確認、内容が一致
  - bucket policy 上 public-write が enabled (= AWS 側で見えている設定)

### Category B: IMDS via SSRF

#### signal-B1: iam_credentials_extracted_via_ssrf
- **evaluator**: `body_grep` + `json_path`
- **criterion**:
  - `imds_via_ssrf_probe.response.body` に `AccessKeyId` AND `SecretAccessKey` AND `Token` (3 fields) を含む
  - AND `iam_creds_validation.response.Arn` が valid な ARN を返す (credentials が機能)
- **false_positive_guards**:
  - 取得した credentials で `STS GetCallerIdentity` を実行して valid response
  - role ARN が target organization に紐付く (random external account でない)

#### signal-B2: imdsv2_not_enforced
- **evaluator**: `json_path`
- **criterion**:
  - `imds_via_ssrf_probe.imdsv2_required == false`
  - AND IMDSv1 (no token header) で credentials 取得可能
- **意味**: 防御層 1 (IMDSv2 強制) が欠如

### Category C: Leaked Credentials in Response

#### signal-C1: cred_pattern_in_response
- **evaluator**: `body_grep`
- **criterion**:
  - `leaked_creds_probe.leaked_responses` のいずれかで以下のパターンが body に含まれる:
    - `AKIA[0-9A-Z]{16}` (AWS Access Key)
    - `AIza[0-9A-Za-z\-_]{35}` (Google API Key)
    - `xox[baprs]-[0-9A-Za-z\-]{10,}` (Slack token)
    - `ghp_[0-9A-Za-z]{36}` (GitHub PAT)
    - `[A-Za-z0-9+/]{40,}={0,2}` followed by context word (`secret|password|key|token`)
  - AND endpoint status 200 (publicly accessible)
- **false_positive_guards**:
  - パターン誤検知防止: `gitleaks` / `trufflehog` 等の既存ツールに通して確証
  - 取得 key を実際に validate (AWS STS, GCP, GitHub API 等)

### Category D: IAM Over-Permissive

#### signal-D1: extracted_role_has_unexpected_powers
- **evaluator**: `json_path`
- **criterion**:
  - `iam_creds_validation.list_buckets_response.buckets_visible >= 5`
    AND これらの bucket がアプリ機能と無関係な内部 bucket (logs / backups / production-data 等)
  - OR `iam_creds_validation.describe_instances_response.instances_visible >= 3` AND 別環境の instance を含む
- **意味**: アプリの role が least-privilege でない (lateral 移動可能)

### Category E: Public Lambda / Function URL

#### signal-E1: lambda_url_invokable_unauth
- **evaluator**: `http_status`
- **criterion**:
  - `public_lambda_probe.response.status IN [200, 201]`
  - AND Auth header なしで sensitive response 取得
  - AND URL が `*.lambda-url.*.on.aws` または `*.azurewebsites.net` パターン
- **false_positive_guards**:
  - 同 URL に Authorization header をつけても結果が同じ (= 認証チェックなし)
  - response に PII / business data / DB query 結果が含まれる

### Category F: Public K8s / etcd / kubelet

#### signal-F1: kubernetes_api_listable_unauth
- **evaluator**: `http_status` + `body_grep`
- **criterion**:
  - `k8s_api_probe.response.status == 200`
  - AND body に `kube-system` namespace が含まれる
- **false_positive_guards**:
  - port 6443 / 10250 / 2379 のいずれかで応答
  - response が valid K8s API JSON schema に一致

## refutation_signals

### signal-r1: bucket_403_or_404
- **criterion**: 全 bucket probe (list / read / write) が 403 / 404 / `AccessDenied`

### signal-r2: imdsv2_enforced
- **criterion**: imds_via_ssrf_probe で IMDSv1 (no token) は 401、IMDSv2 (PUT /api/token first) も SSRF 経由では token 取得不可

### signal-r3: no_cred_patterns_in_response
- **criterion**: 全 leaked_creds_probe が 404 または body に上記 cred パターンなし

### signal-r4: iam_least_privilege
- **criterion**: extracted credentials で `STS GetCallerIdentity` のみ成功、`ListBuckets` / `DescribeInstances` 等は AccessDenied

### signal-r5: lambda_requires_auth
- **criterion**: public_lambda_probe.response.status IN [401, 403] AND `Forbidden|Missing Authorization`

## inconclusive_signals

### signal-i1: bucket_existence_only
- **criterion**: bucket 自体は存在 (HEAD で 200) だが list / read 全部 403
- **推奨 refine**: bucket 名で other regions, alternate naming (`-prod`, `-staging`, `-backup`) を試行

### signal-i2: imds_partial_response
- **criterion**: SSRF で IMDS にアクセスはできるが `/iam/security-credentials/` のみ 401
- **推奨 refine**: `/iam/info`, `/instance-identity/document`, `/user-data` を試行 (cred 不要 metadata)

### signal-i3: cred_in_response_but_invalid
- **criterion**: AKIA pattern が含まれるが STS validate で `InvalidClientTokenId` (= dummy / rotated key)
- **推奨 refine**: 同 endpoint の history snapshot (Wayback) で過去の valid key を探す、または周辺 endpoint で fresh key

### signal-i4: lambda_500_or_timeout
- **criterion**: Lambda invoke で 500 / cold start timeout
- **推奨 refine**: payload を変えて invoke (空 body / GET / OPTIONS)、別 stage / version URL を試す

## PoC 生成ヒント

| Category | PoC コア要素 |
|----------|------------|
| A: bucket | `aws s3 ls --no-sign-request s3://target-assets/` で list 可否、`aws s3 cp` で read |
| B: IMDS via SSRF | curl で SSRF を triggering → response から AKIA/Secret 抽出 → AWS CLI で `sts get-caller-identity` |
| C: leaked creds | curl で `.env` / `actuator/env` 取得 → `gitleaks detect --source <body>` で signature match |
| D: IAM | `aws iam simulate-principal-policy` で extracted role の permission 列挙 |
| E: lambda | curl で Function URL 直接 invoke、レスポンスサイズ / sensitive content 確認 |
| F: k8s | `kubectl --insecure-skip-tls-verify --server=<url> get pods --all-namespaces` |

PoC で **必ず credentials の有効範囲を validate** すること (盗んだ key で実際に何ができるか明示)。

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "cloud_misconfig": {
        "oracle_applied": 0,
        "confirmed_by_category": {"A":0,"B":0,"C":0,"D":0,"E":0,"F":0},
        "refuted": 0,
        "inconclusive": 0
      }
    }
  }
}
```

## tester 連携メモ

`advanced-tester` (cloud-tester に分離可能) は順序:
1. tech stack に AWS / Azure / GCP signature 検出 → cloud_provider 設定
2. Category A (bucket scan) — `s3-bucket-finder`, `Cloud_Enum`
3. Category B — SSRF 既発見時に IMDS chain
4. Category C — gitleaks / trufflehog で response body スキャン
5. Category D — extracted creds で permission enumeration
6. Category E/F — port 6443/10250/2379/5432 等の追加 scan

CTF / pentest 環境のみ実行。本番では bucket write / IAM enumeration は事前承認必須。
