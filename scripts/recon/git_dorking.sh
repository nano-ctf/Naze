#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json; output written here"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/git_exposure.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

INPUT_FILE="$OUTPUT_DIR/alive_hosts.json"

if [[ ! -f "$INPUT_FILE" ]]; then
    echo "[ERROR] Input file not found: $INPUT_FILE" >&2
    echo "        Run dns_resolve.sh first." >&2
    exit 1
fi

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is required." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

HAVE_TRUFFLEHOG=false
if command -v trufflehog &>/dev/null; then
    HAVE_TRUFFLEHOG=true
    echo "[*] trufflehog found - will scan exposed git repos"
else
    echo "[WARN] trufflehog not found - skipping deep git scanning" >&2
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

URLS_FILE="$TMPDIR_WORK/urls.txt"

python3 - "$INPUT_FILE" "$URLS_FILE" <<'PYEOF'
import sys
import json

input_file = sys.argv[1]
output_file = sys.argv[2]

urls = []
with open(input_file) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            url = obj.get("url") or obj.get("input") or obj.get("host")
            if url:
                urls.append(url.rstrip("/"))
        except json.JSONDecodeError:
            continue

with open(output_file, "w") as f:
    f.write("\n".join(urls))
PYEOF

FINDINGS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$FINDINGS_FILE"

check_git_exposure() {
    local base_url="$1"
    local git_url="${base_url}/.git/HEAD"

    local response
    local http_code

    response=$(curl -s --max-time 10 --connect-timeout 5 \
        -w "\n%{http_code}" \
        "$git_url" 2>/dev/null || echo -e "\n000")

    http_code=$(echo "$response" | tail -1)
    local body
    body=$(echo "$response" | head -n -1)

    if [[ "$http_code" == "200" ]] && echo "$body" | grep -q "^ref:"; then
        local ref
        ref=$(echo "$body" | head -1 | tr -d '\r\n')
        echo "[EXPOSED] Git repo at: $base_url ($ref)"

        echo "{\"url\":\"$base_url\",\"git_head_url\":\"$git_url\",\"exposed\":true,\"http_code\":$http_code,\"head_content\":\"$ref\",\"trufflehog_scanned\":false}" >> "$FINDINGS_FILE"

        # Attempt trufflehog if available
        if [[ "$HAVE_TRUFFLEHOG" == "true" ]]; then
            local scan_dir="$TMPDIR_WORK/git_scan_$(echo "$base_url" | md5sum | cut -c1-8)"
            mkdir -p "$scan_dir"

            echo "[*] Running trufflehog on: $base_url"
            trufflehog git "$base_url" \
                --json \
                > "$scan_dir/trufflehog.json" 2>/dev/null || true

            if [[ -s "$scan_dir/trufflehog.json" ]]; then
                echo "[!] trufflehog found secrets at: $base_url"
                local secret_count
                secret_count=$(wc -l < "$scan_dir/trufflehog.json" | tr -d ' ')
                # Update the finding with trufflehog results
                echo "{\"url\":\"$base_url\",\"git_head_url\":\"$git_url\",\"exposed\":true,\"http_code\":$http_code,\"head_content\":\"$ref\",\"trufflehog_scanned\":true,\"secrets_found\":$secret_count}" >> "$FINDINGS_FILE"
            fi
        fi
    fi
}

echo "[*] Checking for exposed .git directories..."

while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    check_git_exposure "$url" &
done < "$URLS_FILE"

wait

# Also check common paths that might expose git
echo "[*] Checking additional git exposure paths..."
while IFS= read -r url; do
    [[ -z "$url" ]] && continue

    for path in "/.git/config" "/.git/logs/HEAD" "/.gitignore" "/.github/workflows"; do
        (
            http_code=$(curl -s -o /dev/null -w "%{http_code}" \
                --max-time 8 --connect-timeout 4 \
                "${url}${path}" 2>/dev/null || echo "000")

            if [[ "$http_code" == "200" ]]; then
                echo "[INFO] Accessible git path: ${url}${path}"
                echo "{\"url\":\"${url}${path}\",\"exposed\":true,\"type\":\"git_file\",\"http_code\":$http_code}" >> "$FINDINGS_FILE"
            fi
        ) &
    done
done < "$URLS_FILE"

wait

python3 - "$FINDINGS_FILE" "$DOMAIN" "$OUTPUT_DIR/git_exposure.json" <<'PYEOF'
import sys
import json

findings_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

findings = []
try:
    with open(findings_file) as f:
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

exposed_repos = [f for f in findings if f.get("exposed") and f.get("type") != "git_file"]
git_files = [f for f in findings if f.get("type") == "git_file"]

output = {
    "domain": domain,
    "summary": {
        "exposed_repos": len(exposed_repos),
        "exposed_git_files": len(git_files),
        "total_findings": len(findings)
    },
    "exposed_repos": exposed_repos,
    "exposed_git_files": git_files,
    "all_findings": findings,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Git dorking: {len(exposed_repos)} exposed repo(s), {len(git_files)} git file(s)")
PYEOF

echo "[+] Git dorking complete."
echo "    Output: $OUTPUT_DIR/git_exposure.json"
exit 0
