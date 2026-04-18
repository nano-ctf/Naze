#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing crawl_results.json or alive_hosts.json"
    echo ""
    echo "Input:  <output_dir>/crawl_results.json (preferred)"
    echo "        <output_dir>/alive_hosts.json (fallback)"
    echo "Output: <output_dir>/js_endpoints.json"
    echo "        <output_dir>/js_files/ (downloaded JS files)"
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

HAVE_LINKFINDER=false
if command -v linkfinder &>/dev/null || python3 -c "import linkfinder" 2>/dev/null; then
    HAVE_LINKFINDER=true
    echo "[*] linkfinder found - will use for endpoint extraction"
else
    echo "[WARN] linkfinder not found - using regex fallback" >&2
fi

mkdir -p "$OUTPUT_DIR/js_files"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

JS_URLS_FILE="$TMPDIR_WORK/js_urls.txt"
touch "$JS_URLS_FILE"

# Extract JS URLs from crawl results
if [[ -f "$OUTPUT_DIR/crawl_results.json" ]]; then
    echo "[*] Extracting JS URLs from crawl_results.json..."
    python3 - "$OUTPUT_DIR/crawl_results.json" "$JS_URLS_FILE" <<'PYEOF'
import sys
import json

crawl_file = sys.argv[1]
out_file = sys.argv[2]

js_urls = set()
try:
    with open(crawl_file) as f:
        data = json.load(f)
    for url in data.get("js_urls", []):
        js_urls.add(url)
    # Also scan all entries
    for entry in data.get("all_entries", []):
        url = entry.get("request", {}).get("endpoint") or entry.get("endpoint") or ""
        if url.endswith(".js") or ".js?" in url:
            js_urls.add(url)
except (FileNotFoundError, json.JSONDecodeError, KeyError):
    pass

with open(out_file, "w") as f:
    f.write("\n".join(sorted(js_urls)))

print(f"[*] Found {len(js_urls)} JS URLs from crawl results")
PYEOF
fi

# Supplement from alive_hosts.json if crawl results were sparse
if [[ -f "$OUTPUT_DIR/alive_hosts.json" ]]; then
    echo "[*] Supplementing JS URL list from alive_hosts.json..."
    python3 - "$OUTPUT_DIR/alive_hosts.json" "$JS_URLS_FILE" "$DOMAIN" <<'PYEOF'
import sys
import json
import re

input_file = sys.argv[1]
js_file = sys.argv[2]
domain = sys.argv[3]

existing = set()
try:
    with open(js_file) as f:
        existing = set(line.strip() for line in f if line.strip())
except FileNotFoundError:
    pass

# Common JS paths to probe
common_js_paths = [
    "/app.js", "/main.js", "/bundle.js", "/index.js",
    "/static/js/main.js", "/assets/js/app.js",
    "/js/app.js", "/js/main.js"
]

hosts = []
try:
    with open(input_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                url = obj.get("url") or obj.get("input") or ""
                if url:
                    hosts.append(url.rstrip("/"))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

new_urls = set()
for host in hosts:
    for path in common_js_paths:
        new_urls.add(f"{host}{path}")

all_urls = existing | new_urls
with open(js_file, "w") as f:
    f.write("\n".join(sorted(all_urls)))

print(f"[*] Total JS URLs to probe: {len(all_urls)}")
PYEOF
fi

JS_COUNT=$(wc -l < "$JS_URLS_FILE" 2>/dev/null | tr -d ' ')
echo "[*] Downloading $JS_COUNT JS files..."

DOWNLOADED_MAP="$TMPDIR_WORK/downloaded.json"
echo "[]" > "$DOWNLOADED_MAP"

while IFS= read -r js_url; do
    [[ -z "$js_url" ]] && continue
    (
        safe_name=$(echo "$js_url" | tr '/:?=&' '_' | cut -c1-200)
        out_file="$OUTPUT_DIR/js_files/${safe_name}.js"

        http_code=$(curl -s \
            --max-time 20 \
            --connect-timeout 5 \
            -o "$out_file" \
            -w "%{http_code}" \
            -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/109.0" \
            "$js_url" 2>/dev/null || echo "000")

        if [[ "$http_code" == "200" && -s "$out_file" ]]; then
            echo "[+] Downloaded: $js_url"
        else
            rm -f "$out_file"
        fi
    ) &
done < "$JS_URLS_FILE"

wait

echo "[*] Extracting endpoints from JS files..."

ENDPOINTS_FILE="$TMPDIR_WORK/endpoints.ndjson"
touch "$ENDPOINTS_FILE"

find "$OUTPUT_DIR/js_files" -name "*.js" -size +0c | while read -r js_file; do
    js_basename=$(basename "$js_file")

    if [[ "$HAVE_LINKFINDER" == "true" ]]; then
        linkfinder -i "$js_file" -o cli 2>/dev/null | while read -r endpoint; do
            echo "{\"source\":\"$js_basename\",\"endpoint\":\"$endpoint\",\"tool\":\"linkfinder\"}" >> "$ENDPOINTS_FILE"
        done
    fi

    # Regex extraction - API endpoint patterns
    python3 - "$js_file" "$js_basename" "$ENDPOINTS_FILE" <<'PYEOF'
import sys
import re
import json

js_file = sys.argv[1]
js_basename = sys.argv[2]
out_file = sys.argv[3]

patterns = [
    r'/api/[a-zA-Z0-9/_\-\.]+',
    r'/v[0-9]+/[a-zA-Z0-9/_\-\.]+',
    r'["\'](/[a-zA-Z0-9/_\-\.]{3,})["\']',
    r'fetch\(["\']([^"\']+)["\']',
    r'axios\.[a-z]+\(["\']([^"\']+)["\']',
    r'XMLHttpRequest.*?open\(["\'][A-Z]+["\'],\s*["\']([^"\']+)["\']',
    r'url:\s*["\']([^"\']+)["\']',
    r'path:\s*["\']([^"\']+)["\']',
]

found = set()
try:
    with open(js_file, encoding='utf-8', errors='ignore') as f:
        content = f.read()

    for pattern in patterns:
        matches = re.findall(pattern, content)
        for match in matches:
            if isinstance(match, tuple):
                match = match[0]
            if match and len(match) > 3 and not match.startswith("//"):
                found.add(match)
except Exception:
    pass

with open(out_file, "a") as f:
    for endpoint in found:
        f.write(json.dumps({
            "source": js_basename,
            "endpoint": endpoint,
            "tool": "regex"
        }) + "\n")

if found:
    print(f"    {js_basename}: {len(found)} endpoints")
PYEOF
done

echo "[*] Building final output..."

python3 - "$ENDPOINTS_FILE" "$JS_URLS_FILE" "$DOMAIN" "$OUTPUT_DIR/js_endpoints.json" <<'PYEOF'
import sys
import json

endpoints_file = sys.argv[1]
js_urls_file = sys.argv[2]
domain = sys.argv[3]
out_file = sys.argv[4]

# Load endpoints
endpoints = []
try:
    with open(endpoints_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                endpoints.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

# Load JS URLs
js_urls = []
try:
    with open(js_urls_file) as f:
        js_urls = [l.strip() for l in f if l.strip()]
except FileNotFoundError:
    pass

# Deduplicate endpoints
unique_endpoints = {}
for ep in endpoints:
    key = ep.get("endpoint", "")
    if key not in unique_endpoints:
        unique_endpoints[key] = ep
    else:
        # Merge sources
        existing = unique_endpoints[key]
        if existing.get("source") != ep.get("source"):
            existing["source"] = f"{existing['source']}, {ep['source']}"

output = {
    "domain": domain,
    "summary": {
        "js_files_analyzed": len(js_urls),
        "total_endpoints": len(unique_endpoints),
        "api_endpoints": len([e for e in unique_endpoints if "/api/" in e]),
        "versioned_endpoints": len([e for e in unique_endpoints if "/v1/" in e or "/v2/" in e or "/v3/" in e])
    },
    "js_urls": js_urls,
    "endpoints": list(unique_endpoints.values()),
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] JS analysis: {len(js_urls)} files, {len(unique_endpoints)} unique endpoints")
PYEOF

echo "[+] JS analysis complete."
echo "    Output: $OUTPUT_DIR/js_endpoints.json"
echo "    JS files: $OUTPUT_DIR/js_files/"
exit 0
