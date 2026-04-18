---
description: ターゲットの偵察を実行
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /recon コマンド

$ARGUMENTS をターゲットドメインとして偵察を実行します。

## 実行手順

1. 引数からドメインを取得する
2. recon-agent を起動して偵察フェーズを全ステップ実行する
3. 成果物を `workspace/programs/<domain>/recon/` に保存する

## 変数定義

```bash
DOMAIN="$ARGUMENTS"
PROJECT_ROOT="${BB_HUNTER_ROOT}"
OUTPUT_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
SCRIPTS_DIR="$PROJECT_ROOT/scripts/recon"
```

引数が指定されていない場合はエラーを表示:

```
Usage: /recon <domain>
Example: /recon example.com
```

## 実行フロー

ドメインが指定されている場合、以下を順次実行する:

```bash
# 準備
mkdir -p "$OUTPUT_DIR"
chmod +x "$SCRIPTS_DIR"/*.sh

echo "======================================"
echo "  BB Hunter - Recon"
echo "  Target: $DOMAIN"
echo "  Output: $OUTPUT_DIR"
echo "======================================"

# Step 1: サブドメイン列挙
echo "[1/8] Subdomain Enumeration..."
bash "$SCRIPTS_DIR/subdomain_enum.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 2: DNS解決
echo "[2/8] DNS Resolution & Host Probing..."
bash "$SCRIPTS_DIR/dns_resolve.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 3: ポートスキャン
echo "[3/8] Port Scanning..."
bash "$SCRIPTS_DIR/port_scan.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 4: テック検出
echo "[4/8] Technology Detection..."
bash "$SCRIPTS_DIR/tech_detect.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 5: クラウド列挙
echo "[5/8] Cloud Asset Enumeration..."
bash "$SCRIPTS_DIR/cloud_enum.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 6: Git情報漏洩
echo "[6/8] Git Exposure Check..."
bash "$SCRIPTS_DIR/git_dorking.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 7: Faviconハッシュ
echo "[7/8] Favicon Hash..."
bash "$SCRIPTS_DIR/favicon_hash.sh" "$DOMAIN" "$OUTPUT_DIR"

# Step 8: スクリーンショット
echo "[8/8] Screenshot Capture..."
bash "$SCRIPTS_DIR/screenshot.sh" "$DOMAIN" "$OUTPUT_DIR"

echo "======================================"
echo "  Recon Complete!"
echo "  Results saved to: $OUTPUT_DIR"
echo "======================================"
```

## 完了後のサマリー表示

```bash
python3 - "$OUTPUT_DIR" "$DOMAIN" <<'PYEOF'
import sys
import json
import os

output_dir = sys.argv[1]
domain = sys.argv[2]

def safe_load(path, *keys, default="N/A"):
    try:
        d = json.load(open(os.path.join(output_dir, path)))
        for k in keys:
            d = d[k]
        return d
    except Exception:
        return default

def count_lines(path):
    try:
        with open(os.path.join(output_dir, path)) as f:
            return sum(1 for l in f if l.strip())
    except Exception:
        return 0

print(f"\n{'='*50}")
print(f"  RECON SUMMARY: {domain}")
print(f"{'='*50}")
print(f"  Subdomains found:     {count_lines('subdomains.txt')}")
print(f"  Alive hosts:          {count_lines('alive_hosts.json')}")
print(f"  Cloud buckets found:  {safe_load('cloud_assets.json', 'summary', 'total_found')}")
print(f"  Public buckets:       {safe_load('cloud_assets.json', 'summary', 'public_buckets')}")
print(f"  Git repos exposed:    {safe_load('git_exposure.json', 'summary', 'exposed_repos')}")
print(f"  Favicon hashes:       {safe_load('favicon_assets.json', 'count')}")

# Alert for critical findings
public = safe_load('cloud_assets.json', 'summary', 'public_buckets', default=0)
git_exposed = safe_load('git_exposure.json', 'summary', 'exposed_repos', default=0)

if public and int(public) > 0:
    print(f"\n  [!] ALERT: {public} PUBLIC cloud bucket(s) found!")
if git_exposed and int(git_exposed) > 0:
    print(f"\n  [!] ALERT: {git_exposed} exposed Git repo(s) found!")

print(f"\n  Output directory: {output_dir}")
print(f"{'='*50}\n")
PYEOF
```

## 注意事項

- 対象ドメインはスコープ内であることを確認すること
- 偵察の結果は `workspace/programs/<domain>/recon/` に自動保存される
- 次のステップとして `/discovery <domain>` を実行することを推奨する
