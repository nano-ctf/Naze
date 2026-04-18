#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain to generate bucket name variants from"
    echo "  output_dir  - Directory to store output"
    echo ""
    echo "Output: <output_dir>/cloud_assets.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is required." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# Strip TLD to get base name variants
BASE="${DOMAIN%%.*}"

VARIANTS=(
    "$DOMAIN"
    "$BASE"
    "${BASE}-backup"
    "${BASE}-backups"
    "${BASE}-dev"
    "${BASE}-development"
    "${BASE}-staging"
    "${BASE}-stage"
    "${BASE}-prod"
    "${BASE}-production"
    "${BASE}-assets"
    "${BASE}-static"
    "${BASE}-media"
    "${BASE}-uploads"
    "${BASE}-files"
    "${BASE}-data"
    "${BASE}-logs"
    "${BASE}-archive"
    "${BASE}-public"
    "${BASE}-private"
    "${BASE}-internal"
    "${BASE}-test"
    "${BASE}-qa"
    "${BASE}-cdn"
    "${BASE}-images"
    "${BASE}-img"
    "${BASE}-storage"
    "${BASE}-bucket"
    "${BASE}-s3"
    "${BASE}backup"
    "${BASE}assets"
    "${BASE}static"
)

echo "[*] Starting cloud bucket enumeration for: $DOMAIN"
echo "[*] Testing ${#VARIANTS[@]} name variants across S3, Azure Blob, GCP Storage"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

RESULTS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$RESULTS_FILE"

check_url() {
    local url="$1"
    local provider="$2"
    local bucket_name="$3"

    local http_code
    http_code=$(curl -s -o /dev/null -w "%{http_code}" \
        --max-time 10 \
        --connect-timeout 5 \
        "$url" 2>/dev/null || echo "000")

    local status="not_found"
    local accessible=false

    case "$http_code" in
        200)
            status="public"
            accessible=true
            ;;
        403)
            status="exists_private"
            accessible=false
            ;;
        404)
            status="not_found"
            ;;
        301|302)
            status="redirect"
            ;;
        000)
            status="timeout"
            ;;
        *)
            status="unknown_${http_code}"
            ;;
    esac

    if [[ "$http_code" == "200" || "$http_code" == "403" ]]; then
        echo "{\"provider\":\"$provider\",\"bucket\":\"$bucket_name\",\"url\":\"$url\",\"http_code\":$http_code,\"status\":\"$status\",\"accessible\":$accessible}" >> "$RESULTS_FILE"
        echo "[FOUND] $provider: $bucket_name ($status) - $url"
    fi
}

for name in "${VARIANTS[@]}"; do
    # S3
    check_url "https://${name}.s3.amazonaws.com" "aws_s3" "$name" &
    check_url "https://s3.amazonaws.com/${name}" "aws_s3_path" "$name" &

    # Azure Blob
    check_url "https://${name}.blob.core.windows.net" "azure_blob" "$name" &

    # GCP Storage
    check_url "https://storage.googleapis.com/${name}" "gcp_storage" "$name" &
    check_url "https://${name}.storage.googleapis.com" "gcp_storage_subdomain" "$name" &
done

wait
echo "[*] All checks complete. Building output JSON..."

python3 - "$RESULTS_FILE" "$DOMAIN" "$OUTPUT_DIR/cloud_assets.json" <<'PYEOF'
import sys
import json

results_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

findings = []
try:
    with open(results_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

# Group by provider
by_provider = {}
for f in findings:
    p = f["provider"]
    if p not in by_provider:
        by_provider[p] = []
    by_provider[p].append(f)

public_count = sum(1 for f in findings if f.get("accessible"))
exists_count = len(findings)

output = {
    "domain": domain,
    "summary": {
        "total_found": exists_count,
        "public_buckets": public_count,
        "private_buckets": exists_count - public_count
    },
    "findings": findings,
    "by_provider": by_provider,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Cloud enumeration: {exists_count} bucket(s) found, {public_count} publicly accessible")
PYEOF

echo "[+] Cloud enumeration complete."
echo "    Output: $OUTPUT_DIR/cloud_assets.json"
exit 0
