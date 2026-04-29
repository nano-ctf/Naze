---
type: s3_public_bucket
severity_cap: high
description: S3 Public Bucket (匿名 list/read/write) の機械的判定基準
---

# S3 Public Bucket Oracle

## 前提データ

`infra-tester-agent` は `scripts/recon/cloud/aws_enum.sh` の bucket 列挙結果と、
匿名 HTTP probe (`curl -s -o /dev/null -w "%{http_code}" https://<bucket>.s3.amazonaws.com/`) を集約する:

```json
{
  "bucket": "example-prod-uploads",
  "region_inferred": "us-east-1",
  "anonymous_list": {
    "request": {"method": "GET", "url": "https://example-prod-uploads.s3.amazonaws.com/"},
    "response": {
      "status": 200,
      "headers": {"Content-Type": "application/xml"},
      "body": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult ..."
    }
  },
  "anonymous_read": {
    "object_key": "robots.txt",
    "request": {"method": "GET", "url": "https://example-prod-uploads.s3.amazonaws.com/robots.txt"},
    "response": {"status": 200, "body": "User-agent: *..."}
  },
  "anonymous_write_probe": {
    "executed": true,
    "request": {
      "method": "PUT",
      "url": "https://example-prod-uploads.s3.amazonaws.com/bb-hunter-write-canary-{token}.txt",
      "body": "bb-hunter-canary"
    },
    "response": {"status": 403}
  },
  "control": {
    "private_bucket_anon_list_status": 403
  }
}
```

匿名 PUT は **必ず canary ファイルのみ**、かつ書き込み成功時はテスト完了直後に `aws s3 rm` で削除する。書き込み許可は scope/RoE で禁止されている場合は `executed=false` にしてスキップ。

## required_signals (いずれか 1 つで confirmed)

### signal-a: anonymous_list_returns_xml
- **evaluator**: `http_status` + `body_grep`
- **criterion**:
  - `anonymous_list.response.status == 200`
  - AND `anonymous_list.response.body matches /<ListBucketResult\b/`
  - AND `<Contents>` または `<Name>` タグが存在
- **false_positive_guards**:
  - `<Error>` タグを含まないこと (一部 region は 200 で `<Error>AccessDenied` を返す)
  - response body length > 100 bytes

### signal-b: anonymous_object_read_succeeds
- **evaluator**: `http_status`
- **criterion**:
  - `anonymous_read.response.status == 200`
  - AND `anonymous_read.response.body` の先頭 256 bytes が `<Error>` で始まらない
- **false_positive_guards**:
  - `object_key` が静的アセット (`favicon.ico`, `robots.txt`) ではなく、機密性のある prefix (`backup/`, `db/`, `config/`, `*.sql`, `*.env`) を 1 つでも含む場合 severity を critical に昇格

### signal-c: anonymous_write_succeeds
- **evaluator**: `http_status`
- **criterion**:
  - `anonymous_write_probe.executed == true`
  - AND `anonymous_write_probe.response.status IN [200, 204]`
- **false_positive_guards**:
  - 書き込み後の anonymous GET で同一 canary が読み出せること (ETag または body 一致)
  - **PUT 成功時はテスト後すぐに `aws s3 rm` で除去** (RoE 違反防止)

## refutation_signals

### signal-r1: bucket_blocked_public_access
- **evaluator**: `http_status` + `body_grep`
- **criterion**:
  - `anonymous_list.response.status IN [403, 404]`
  - AND body に `AccessDenied` または `NoSuchBucket`
- **意味**: BPA (Block Public Access) で保護されている

### signal-r2: requester_pays_or_signed_required
- **evaluator**: `body_grep`
- **criterion**: body に `<Code>RequesterPays</Code>` OR `<Code>InvalidRequest</Code>` (signed URL required)
- **意味**: 認証必須、匿名アクセス不可

## inconclusive_signals

### signal-i1: 200_but_empty_xml
- **criterion**: status 200 だが `<ListBucketResult>` 内に `<Contents>` が 0 件
- **推奨 refine**: prefix 指定で再試行 (`?prefix=backup/`, `?prefix=db/`, `?prefix=20`)

### signal-i2: redirect_to_region
- **criterion**: status 301/307 + `x-amz-bucket-region` ヘッダー
- **推奨 refine**: 指定された region のエンドポイントで再試行

### signal-i3: private_acl_but_object_publicly_readable
- **criterion**: list 不可だが既知 object key で read 成功する可能性
- **推奨 refine**: HEAD で `x-amz-meta-*` を読み、よくある object key (`config.json`, `backup.zip`) を試行

## PoC 生成ヒント

confirmed の場合:
- 列挙: `aws s3 ls s3://<bucket> --no-sign-request`
- HTTP 直接: `curl -sSI https://<bucket>.s3.amazonaws.com/`
- 個別 object: `curl -sS https://<bucket>.s3.amazonaws.com/<sensitive_key> -o leak.bin`
- 影響: 機密データの匿名露出 (PII/credentials/backups)、Write 成功時はサプライチェーン汚染リスク
- 修復: BPA 全 4 設定を有効化、bucket policy で `aws:PrincipalIsAWSService` 等で絞り込み、CloudTrail data events で監視
