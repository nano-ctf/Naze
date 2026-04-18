#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json; output written here"
    echo ""
    echo "Environment:"
    echo "  SHODAN_API_KEY - Optional. If set, Shodan favicon hash search is performed."
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/favicon_assets.json"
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

SHODAN_API_KEY="${SHODAN_API_KEY:-}"

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# Ensure mmh3 is available
python3 -c "import mmh3" 2>/dev/null || {
    echo "[*] mmh3 not found - attempting pip install..."
    pip3 install mmh3 --quiet 2>/dev/null || pip install mmh3 --quiet 2>/dev/null || {
        echo "[ERROR] Failed to install mmh3. Install manually: pip3 install mmh3" >&2
        exit 1
    }
}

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

RESULTS_FILE="$TMPDIR_WORK/results.ndjson"
touch "$RESULTS_FILE"

process_favicon() {
    local base_url="$1"
    local favicon_url="${base_url}/favicon.ico"
    local tmp_favicon
    tmp_favicon="$(mktemp /tmp/favicon_XXXXXX.ico)"

    local http_code
    http_code=$(curl -s \
        --max-time 15 \
        --connect-timeout 5 \
        -o "$tmp_favicon" \
        -w "%{http_code}" \
        "$favicon_url" 2>/dev/null || echo "000")

    if [[ "$http_code" == "200" && -s "$tmp_favicon" ]]; then
        local hash_result
        hash_result=$(python3 - "$tmp_favicon" <<'PYEOF'
import sys
import base64
import mmh3

favicon_path = sys.argv[1]
with open(favicon_path, "rb") as f:
    data = f.read()

b64 = base64.encodebytes(data).decode("utf-8")
favicon_hash = mmh3.hash(b64)
print(favicon_hash)
PYEOF
        )
        echo "{\"url\":\"$base_url\",\"favicon_url\":\"$favicon_url\",\"mmh3_hash\":$hash_result,\"http_code\":$http_code}"
    fi

    rm -f "$tmp_favicon"
}

echo "[*] Fetching and hashing favicons from alive hosts..."

while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    (
        result=$(process_favicon "$url")
        if [[ -n "$result" ]]; then
            echo "$result" >> "$RESULTS_FILE"
            hash=$(echo "$result" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d['mmh3_hash'])" 2>/dev/null || echo "N/A")
            echo "[+] $url -> mmh3: $hash"
        fi
    ) &
done < "$URLS_FILE"

wait

# Shodan enrichment
SHODAN_RESULTS_FILE="$TMPDIR_WORK/shodan.ndjson"
touch "$SHODAN_RESULTS_FILE"

if [[ -n "$SHODAN_API_KEY" ]]; then
    echo "[*] Shodan API key found - searching by favicon hashes..."
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        hash=$(echo "$line" | python3 -c "import sys,json; d=json.loads(sys.stdin.read()); print(d['mmh3_hash'])" 2>/dev/null || continue)

        shodan_response=$(curl -s \
            --max-time 15 \
            "https://api.shodan.io/shodan/host/search?key=${SHODAN_API_KEY}&query=http.favicon.hash:${hash}&facets=ip" \
            2>/dev/null || echo '{"error":"request_failed"}')

        echo "{\"hash\":$hash,\"shodan_response\":$shodan_response}" >> "$SHODAN_RESULTS_FILE"
        echo "[*] Shodan search for hash $hash complete"
    done < "$RESULTS_FILE"
else
    echo "[*] SHODAN_API_KEY not set - skipping Shodan enrichment"
fi

python3 - "$RESULTS_FILE" "$SHODAN_RESULTS_FILE" "$DOMAIN" "$OUTPUT_DIR/favicon_assets.json" <<'PYEOF'
import sys
import json

results_file = sys.argv[1]
shodan_file = sys.argv[2]
domain = sys.argv[3]
out_file = sys.argv[4]

favicons = []
try:
    with open(results_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                favicons.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

shodan_results = []
try:
    with open(shodan_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                shodan_results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

# Build hash -> shodan map
shodan_map = {}
for sr in shodan_results:
    h = str(sr.get("hash", ""))
    shodan_map[h] = sr.get("shodan_response")

# Enrich favicons with shodan
for fav in favicons:
    h = str(fav.get("mmh3_hash", ""))
    if h in shodan_map:
        fav["shodan"] = shodan_map[h]

output = {
    "domain": domain,
    "favicons": favicons,
    "count": len(favicons),
    "shodan_enriched": len(shodan_results) > 0,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Favicon hash: {len(favicons)} favicon(s) processed")
PYEOF

echo "[+] Favicon hash complete."
echo "    Output: $OUTPUT_DIR/favicon_assets.json"
exit 0
