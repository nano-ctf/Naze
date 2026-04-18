#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain to crawl"
    echo "  output_dir  - Directory to store output"
    echo ""
    echo "Output: <output_dir>/crawl_results.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if ! command -v katana &>/dev/null; then
    echo "[ERROR] katana is not installed." >&2
    echo "        Install: go install github.com/projectdiscovery/katana/cmd/katana@latest" >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

KATANA_RAW="$TMPDIR_WORK/katana_raw.json"

echo "[*] Starting katana crawl for: https://$DOMAIN"

katana \
    -u "https://$DOMAIN" \
    -jc \
    -d 5 \
    -aff \
    -fx \
    -ct 1h \
    -json \
    -o "$KATANA_RAW" \
    2>/dev/null || {
        echo "[WARN] katana exited with non-zero. Attempting http fallback..." >&2
        katana \
            -u "http://$DOMAIN" \
            -jc \
            -d 5 \
            -aff \
            -fx \
            -ct 1h \
            -json \
            -o "$KATANA_RAW" \
            2>/dev/null || true
    }

echo "[*] Processing crawl results..."

python3 - "$KATANA_RAW" "$DOMAIN" "$OUTPUT_DIR/crawl_results.json" <<'PYEOF'
import sys
import json
import re

raw_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

entries = []
param_urls = []
js_urls = []
form_actions = []

try:
    with open(raw_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                entries.append(obj)

                url = obj.get("request", {}).get("endpoint") or obj.get("endpoint") or ""
                content_type = obj.get("response", {}).get("headers", {}).get("content-type", "") or ""

                # Parameter URLs
                if "?" in url and "=" in url:
                    param_urls.append(url)

                # JS URLs
                if url.endswith(".js") or ".js?" in url or "javascript" in content_type.lower():
                    js_urls.append(url)

                # Form actions from katana response data
                if obj.get("response", {}).get("body"):
                    body = obj["response"]["body"]
                    form_matches = re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', body, re.IGNORECASE)
                    form_actions.extend(form_matches)

            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

output = {
    "domain": domain,
    "summary": {
        "total_urls": len(entries),
        "param_urls": len(param_urls),
        "js_urls": len(js_urls),
        "form_actions": len(list(set(form_actions)))
    },
    "param_urls": list(set(param_urls)),
    "js_urls": list(set(js_urls)),
    "form_actions": list(set(form_actions)),
    "all_entries": entries,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Crawl: {len(entries)} URLs, {len(param_urls)} with params, {len(js_urls)} JS files, {len(set(form_actions))} form actions")
PYEOF

echo "[+] Katana crawl complete."
echo "    Output: $OUTPUT_DIR/crawl_results.json"
exit 0
