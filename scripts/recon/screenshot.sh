#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json; screenshots saved here"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/screenshots/ (directory with PNG files)"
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

if ! command -v gowitness &>/dev/null; then
    echo "[ERROR] gowitness is not installed." >&2
    echo "        Install: go install github.com/sensepost/gowitness@latest" >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR/screenshots"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

URLS_FILE="$OUTPUT_DIR/alive_urls.txt"

echo "[*] Extracting URLs from alive_hosts.json..."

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

print(f"[*] Extracted {len(urls)} URLs for screenshotting")
PYEOF

URL_COUNT=$(wc -l < "$URLS_FILE" | tr -d ' ')
echo "[*] Screenshotting $URL_COUNT URLs with gowitness..."

gowitness scan file \
    -f "$URLS_FILE" \
    --screenshot-path "$OUTPUT_DIR/screenshots/" \
    --timeout 15 \
    --delay 1 \
    --threads 4 \
    2>&1 | tee "$TMPDIR_WORK/gowitness.log" || {
        echo "[WARN] gowitness exited with an error. Partial screenshots may exist." >&2
    }

SCREENSHOT_COUNT=$(find "$OUTPUT_DIR/screenshots/" -name "*.png" 2>/dev/null | wc -l | tr -d ' ')

echo "[+] Screenshot capture complete."
echo "    Screenshots taken: $SCREENSHOT_COUNT"
echo "    Output directory: $OUTPUT_DIR/screenshots/"
echo "    URL list: $URLS_FILE"
exit 0
