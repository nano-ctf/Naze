#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json; output written here"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/tech_stack.json"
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

if ! command -v httpx &>/dev/null; then
    echo "[ERROR] httpx is required for tech detection. Install: go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest" >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required for JSON processing." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# Extract URLs from alive_hosts.json (one URL per line)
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
                urls.append(url)
        except json.JSONDecodeError:
            continue

with open(output_file, "w") as f:
    f.write("\n".join(urls))

print(f"[*] Extracted {len(urls)} URLs for tech detection")
PYEOF

HTTPX_RAW="$TMPDIR_WORK/httpx_tech.json"

echo "[*] Running httpx tech detection..."
httpx \
    -l "$URLS_FILE" \
    -json \
    -tech-detect \
    -status-code \
    -title \
    -content-length \
    -silent \
    -o "$HTTPX_RAW" \
    2>/dev/null || {
        echo "[WARN] httpx exited with an error. Attempting to use partial results." >&2
    }

echo "[*] Structuring tech stack output..."

python3 - "$HTTPX_RAW" "$DOMAIN" "$OUTPUT_DIR/tech_stack.json" <<'PYEOF'
import sys
import json

raw_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

hosts = []

try:
    with open(raw_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = obj.get("url") or obj.get("input", "")
            status_code = obj.get("status-code") or obj.get("status_code")
            title = obj.get("title", "")
            content_length = obj.get("content-length") or obj.get("content_length")

            # Technologies - httpx returns as list or dict
            techs_raw = obj.get("technologies") or obj.get("tech") or []
            if isinstance(techs_raw, dict):
                technologies = list(techs_raw.keys())
            elif isinstance(techs_raw, list):
                technologies = techs_raw
            else:
                technologies = []

            # Headers
            headers = obj.get("headers") or {}

            host_entry = {
                "url": url,
                "status_code": status_code,
                "title": title,
                "content_length": content_length,
                "technologies": technologies,
                "headers": headers
            }
            hosts.append(host_entry)
except FileNotFoundError:
    pass

output = {
    "domain": domain,
    "hosts": hosts,
    "count": len(hosts),
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Tech stack data for {len(hosts)} host(s) written")
PYEOF

echo "[+] Tech detection complete."
echo "    Output: $OUTPUT_DIR/tech_stack.json"
exit 0
