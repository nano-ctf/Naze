---
type: s3_public_bucket
max_iterations: 4
---

# S3 Public Bucket Refinement Strategy

## Tier 1: Canonical anonymous list + read

```
curl -sSI https://<bucket>.s3.amazonaws.com/
curl -sS  https://<bucket>.s3.amazonaws.com/
aws s3 ls s3://<bucket> --no-sign-request
```

**成功条件**: signal-a (XML list)。
**次 tier トリガー**: 200 だが Contents が 0 件、または region redirect。

## Tier 2: Region resolution + prefix probing

```
# Region redirect の追跡
curl -sI https://<bucket>.s3.amazonaws.com/   # x-amz-bucket-region から region 取得
curl -sS https://<bucket>.s3.<region>.amazonaws.com/

# prefix で絞り込み
for p in backup db config dev staging logs uploads private secret; do
  curl -sS "https://<bucket>.s3.amazonaws.com/?prefix=${p}/" | head -c 500
done
```

**成功条件**: prefix 指定で listing が空でなくなる。
**次 tier トリガー**: list 不可だが個別 object は read 可能性あり。

## Tier 3: Object key guessing + naming pattern

```
# よくある object 名を直接 GET
KEYS="config.json config.yml .env backup.zip backup.sql.gz \
      database.sql users.csv credentials.json private.key \
      .git/config .DS_Store wp-config.php"
for k in $KEYS; do
  status=$(curl -sS -o /dev/null -w '%{http_code}' "https://<bucket>.s3.amazonaws.com/${k}")
  echo "$status $k"
done

# date-based key
for d in 2024 2025 2026; do
  for m in 01 02 03 04 05 06 07 08 09 10 11 12; do
    curl -sS "https://<bucket>.s3.amazonaws.com/backup-${d}-${m}.tar.gz" -o /dev/null \
      -w '%{http_code} backup-'${d}'-'${m}'.tar.gz\n'
  done
done
```

**成功条件**: signal-b (anonymous read 200, body not error)。
**次 tier トリガー**: 全 GET が 403/404。

## Tier 4: Write/upload probe (RoE で許可されている場合のみ)

```
# canary を put し、即座に削除
TOKEN=$(openssl rand -hex 8)
curl -X PUT --data "bb-hunter-canary-${TOKEN}" \
  https://<bucket>.s3.amazonaws.com/bb-hunter-write-canary-${TOKEN}.txt

# 確認
curl -sS https://<bucket>.s3.amazonaws.com/bb-hunter-write-canary-${TOKEN}.txt

# 後始末 (必須)
aws s3 rm s3://<bucket>/bb-hunter-write-canary-${TOKEN}.txt
```

**成功条件**: signal-c (PUT 200/204 + 直後 GET で同 body)。
**尽きたら**: refuted_with_all_tiers。

**重要**: Tier 4 は engagement.json の `prohibited_actions` に `s3:PutObject` が
含まれていない場合に限り実行。書き込みは canary ファイルのみ、テスト終了後に
必ず削除する。

## Tier Priority Rules

- **signal-i1 200_but_empty** → Tier 2 (prefix)
- **signal-i2 redirect_to_region** → Tier 2 で region 解決
- **signal-i3 listing_blocked** → Tier 3 (object key guessing)
- **engagement type=external Bug Bounty** → Tier 4 はスキップ (write は禁止が標準)
