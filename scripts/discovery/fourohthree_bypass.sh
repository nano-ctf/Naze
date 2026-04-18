#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir> [url_list_file]"
    echo ""
    echo "  domain         - Target domain (used for context)"
    echo "  output_dir     - Directory to store output"
    echo "  url_list_file  - Optional file of 403 URLs (one per line)."
    echo "                   If omitted, reads from stdin or uses fuzz_results.json"
    echo ""
    echo "Output: <output_dir>/bypass_results.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"
URL_LIST="${3:-}"

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is required." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

INPUT_URLS="$TMPDIR_WORK/input_urls.txt"
touch "$INPUT_URLS"

# Priority: explicit arg -> fuzz_results.json 403s -> dir_results.json 403s -> stdin
if [[ -n "$URL_LIST" && -f "$URL_LIST" ]]; then
    cp "$URL_LIST" "$INPUT_URLS"
    echo "[*] Using URL list: $URL_LIST"
elif [[ -f "$OUTPUT_DIR/fuzz_results.json" ]]; then
    echo "[*] Extracting 403 URLs from fuzz_results.json..."
    python3 - "$OUTPUT_DIR/fuzz_results.json" "$INPUT_URLS" <<'PYEOF'
import sys
import json

in_file = sys.argv[1]
out_file = sys.argv[2]

urls = []
try:
    with open(in_file) as f:
        data = json.load(f)
    for r in data.get("results", []):
        if r.get("status") == 403:
            urls.append(r.get("url", ""))
    for r in data.get("by_status", {}).get("403", []):
        url = r.get("url", "")
        if url and url not in urls:
            urls.append(url)
except (FileNotFoundError, json.JSONDecodeError):
    pass

with open(out_file, "w") as f:
    f.write("\n".join(u for u in urls if u))

print(f"[*] Extracted {len(urls)} 403 URLs")
PYEOF
elif [[ -f "$OUTPUT_DIR/dir_results.json" ]]; then
    echo "[*] Extracting 403 URLs from dir_results.json..."
    python3 - "$OUTPUT_DIR/dir_results.json" "$INPUT_URLS" <<'PYEOF'
import sys
import json

in_file = sys.argv[1]
out_file = sys.argv[2]

urls = []
try:
    with open(in_file) as f:
        data = json.load(f)
    for r in data.get("results", []):
        if r.get("status") == 403:
            urls.append(r.get("url", ""))
except (FileNotFoundError, json.JSONDecodeError):
    pass

with open(out_file, "w") as f:
    f.write("\n".join(u for u in urls if u))

print(f"[*] Extracted {len(urls)} 403 URLs")
PYEOF
elif [[ ! -t 0 ]]; then
    echo "[*] Reading URLs from stdin..."
    cat > "$INPUT_URLS"
fi

URL_COUNT=$(wc -l < "$INPUT_URLS" | tr -d ' ')
if [[ "$URL_COUNT" -eq 0 ]]; then
    echo "[WARN] No 403 URLs found to test. Exiting." >&2
    echo "{\"domain\":\"$DOMAIN\",\"summary\":{\"total_tested\":0,\"bypasses\":0},\"bypasses\":[],\"timestamp\":\"$(date -u +"%Y-%m-%dT%H:%M:%SZ")\"}" > "$OUTPUT_DIR/bypass_results.json"
    exit 0
fi

echo "[*] Testing $URL_COUNT URLs for 403 bypass..."

FINDINGS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$FINDINGS_FILE"

try_bypass() {
    local original_url="$1"
    local test_url="$2"
    local technique="$3"
    local extra_args="${4:-}"

    local http_code
    # shellcheck disable=SC2086
    http_code=$(curl -s \
        --max-time 10 \
        --connect-timeout 5 \
        -o /dev/null \
        -w "%{http_code}" \
        $extra_args \
        "$test_url" 2>/dev/null || echo "000")

    if [[ "$http_code" == "200" || "$http_code" == "201" || "$http_code" == "204" ]]; then
        echo "[BYPASS] $technique: $test_url (HTTP $http_code)"
        echo "{\"original_url\":\"$original_url\",\"bypass_url\":\"$test_url\",\"technique\":\"$technique\",\"http_code\":$http_code}" >> "$FINDINGS_FILE"
    fi
}

test_url_bypass() {
    local url="$1"

    # Parse URL components
    local scheme host path
    scheme=$(echo "$url" | grep -oP '^https?')
    host=$(echo "$url" | grep -oP '(?<=://)([^/]+)')
    path=$(echo "$url" | grep -oP '(?<=://[^/]{1,253})(/.*)?$' || echo "/")

    [[ -z "$path" ]] && path="/"

    # ------ Path manipulation techniques ------

    # Trailing slash
    try_bypass "$url" "${scheme}://${host}${path}/" "trailing_slash" &

    # Dot
    try_bypass "$url" "${scheme}://${host}${path}/." "trailing_dot" &

    # Semicolon
    try_bypass "$url" "${scheme}://${host}${path}..;" "semicolon" &

    # URL encoded space
    try_bypass "$url" "${scheme}://${host}${path}%20" "url_encoded_space" &

    # URL encoded tab
    try_bypass "$url" "${scheme}://${host}${path}%09" "url_encoded_tab" &

    # Hash fragment
    try_bypass "$url" "${scheme}://${host}${path}%23" "url_encoded_hash" &

    # Double slash prefix
    try_bypass "$url" "${scheme}://${host}//${path#/}" "double_slash" &

    # Lowercase/uppercase variations
    local lower_path upper_path
    lower_path=$(echo "$path" | tr '[:upper:]' '[:lower:]')
    upper_path=$(echo "$path" | tr '[:lower:]' '[:upper:]')
    [[ "$lower_path" != "$path" ]] && try_bypass "$url" "${scheme}://${host}${lower_path}" "lowercase_path" &
    [[ "$upper_path" != "$path" ]] && try_bypass "$url" "${scheme}://${host}${upper_path}" "uppercase_path" &

    # Path with query string
    try_bypass "$url" "${url}?anything=1" "query_param" &

    # ------ Header-based bypass techniques ------

    # X-Original-URL
    try_bypass "$url" "${scheme}://${host}/" "header_X-Original-URL" \
        "-H 'X-Original-URL: $path'" &

    # X-Rewrite-URL
    try_bypass "$url" "${scheme}://${host}/" "header_X-Rewrite-URL" \
        "-H 'X-Rewrite-URL: $path'" &

    # X-Forwarded-For localhost
    try_bypass "$url" "$url" "header_X-Forwarded-For_localhost" \
        "-H 'X-Forwarded-For: 127.0.0.1'" &

    # X-Custom-IP-Authorization
    try_bypass "$url" "$url" "header_X-Custom-IP-Authorization_localhost" \
        "-H 'X-Custom-IP-Authorization: 127.0.0.1'" &

    # X-Forwarded-Host
    try_bypass "$url" "$url" "header_X-Forwarded-Host_localhost" \
        "-H 'X-Forwarded-Host: 127.0.0.1'" &

    # X-Host
    try_bypass "$url" "$url" "header_X-Host_localhost" \
        "-H 'X-Host: 127.0.0.1'" &

    # X-ProxyUser-Ip
    try_bypass "$url" "$url" "header_X-ProxyUser-Ip" \
        "-H 'X-ProxyUser-Ip: 127.0.0.1'" &

    # Cluster-Client-Ip
    try_bypass "$url" "$url" "header_Cluster-Client-Ip" \
        "-H 'Cluster-Client-Ip: 127.0.0.1'" &

    # ------ HTTP method bypass ------
    for method in POST PUT PATCH DELETE OPTIONS TRACE HEAD; do
        try_bypass "$url" "$url" "method_${method}" \
            "-X $method" &
    done

    # ------ HTTP version downgrade ------
    try_bypass "$url" "$url" "http_1.0_downgrade" \
        "--http1.0" &

    # ------ Referer tricks ------
    try_bypass "$url" "$url" "referer_self" \
        "-H 'Referer: $url'" &

    try_bypass "$url" "$url" "referer_localhost" \
        "-H 'Referer: http://localhost/'" &

    wait
}

while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    test_url_bypass "$url"
done < "$INPUT_URLS"

echo "[*] Building bypass results output..."

python3 - "$FINDINGS_FILE" "$DOMAIN" "$OUTPUT_DIR/bypass_results.json" <<'PYEOF'
import sys
import json

findings_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

bypasses = []
try:
    with open(findings_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                bypasses.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

# Group by original URL
by_url = {}
for b in bypasses:
    orig = b.get("original_url", "")
    if orig not in by_url:
        by_url[orig] = []
    by_url[orig].append(b)

# Group by technique
by_technique = {}
for b in bypasses:
    tech = b.get("technique", "")
    if tech not in by_technique:
        by_technique[tech] = 0
    by_technique[tech] += 1

output = {
    "domain": domain,
    "summary": {
        "urls_tested": len(set(b.get("original_url", "") for b in bypasses)) if bypasses else 0,
        "bypasses_found": len(bypasses),
        "unique_bypassed_urls": len(by_url),
        "technique_success_rate": by_technique
    },
    "bypasses": bypasses,
    "bypasses_by_url": by_url,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] 403 bypass: {len(bypasses)} bypass(es) found across {len(by_url)} URL(s)")
PYEOF

echo "[+] 403 bypass testing complete."
echo "    Output: $OUTPUT_DIR/bypass_results.json"
exit 0
