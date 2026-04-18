#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain to fuzz"
    echo "  output_dir  - Directory to store output"
    echo ""
    echo "Output: <output_dir>/fuzz_results.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if ! command -v ffuf &>/dev/null; then
    echo "[ERROR] ffuf is not installed." >&2
    echo "        Install: go install github.com/ffuf/ffuf/v2@latest" >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# Find best available wordlist
WORDLIST=""
SECLISTS_PATHS=(
    "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt"
    "/usr/share/seclists/Discovery/Web-Content/common.txt"
    "/opt/seclists/Discovery/Web-Content/common.txt"
)

for wl in "${SECLISTS_PATHS[@]}"; do
    if [[ -f "$wl" ]]; then
        WORDLIST="$wl"
        break
    fi
done

if [[ -z "$WORDLIST" ]]; then
    FALLBACK_PATHS=(
        "/usr/share/wordlists/dirb/common.txt"
        "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"
    )
    for wl in "${FALLBACK_PATHS[@]}"; do
        if [[ -f "$wl" ]]; then
            WORDLIST="$wl"
            break
        fi
    done
fi

if [[ -z "$WORDLIST" ]]; then
    echo "[ERROR] No wordlist found. Please install SecLists or dirb wordlists." >&2
    echo "        sudo apt install seclists dirb" >&2
    exit 1
fi

echo "[*] Using wordlist: $WORDLIST"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

FFUF_RAW_HTTPS="$TMPDIR_WORK/ffuf_https.json"
FFUF_RAW_HTTP="$TMPDIR_WORK/ffuf_http.json"

TARGET_HTTPS="https://${DOMAIN}/FUZZ"
TARGET_HTTP="http://${DOMAIN}/FUZZ"

echo "[*] Starting ffuf directory fuzzing for: $DOMAIN"

# HTTPS fuzz
echo "[*] Fuzzing HTTPS..."
ffuf \
    -w "$WORDLIST" \
    -u "$TARGET_HTTPS" \
    -mc 200,201,204,301,302,307,308,401,403,405 \
    -o "$FFUF_RAW_HTTPS" \
    -of json \
    -t 50 \
    -timeout 10 \
    -silent \
    2>/dev/null || {
        echo "[WARN] ffuf HTTPS fuzz exited with error. Using partial results." >&2
    }

# HTTP fuzz
echo "[*] Fuzzing HTTP..."
ffuf \
    -w "$WORDLIST" \
    -u "$TARGET_HTTP" \
    -mc 200,201,204,301,302,307,308,401,403,405 \
    -o "$FFUF_RAW_HTTP" \
    -of json \
    -t 50 \
    -timeout 10 \
    -silent \
    2>/dev/null || {
        echo "[WARN] ffuf HTTP fuzz exited with error. Using partial results." >&2
    }

echo "[*] Merging and structuring results..."

python3 - "$FFUF_RAW_HTTPS" "$FFUF_RAW_HTTP" "$DOMAIN" "$WORDLIST" "$OUTPUT_DIR/fuzz_results.json" <<'PYEOF'
import sys
import json
import os

https_file = sys.argv[1]
http_file = sys.argv[2]
domain = sys.argv[3]
wordlist = sys.argv[4]
out_file = sys.argv[5]

def load_ffuf(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data.get("results", [])
    except (FileNotFoundError, json.JSONDecodeError):
        return []

https_results = load_ffuf(https_file)
http_results = load_ffuf(http_file)

# Merge, avoiding duplicates by URL
seen_urls = set()
all_results = []
for r in https_results + http_results:
    url = r.get("url", "")
    if url not in seen_urls:
        seen_urls.add(url)
        all_results.append({
            "url": url,
            "status": r.get("status"),
            "length": r.get("length"),
            "words": r.get("words"),
            "lines": r.get("lines"),
            "input": r.get("input", {}).get("FUZZ", ""),
            "redirect_location": r.get("redirectlocation", "")
        })

# Group by status
by_status = {}
for r in all_results:
    s = str(r.get("status", "unknown"))
    if s not in by_status:
        by_status[s] = []
    by_status[s].append(r)

output = {
    "domain": domain,
    "wordlist": wordlist,
    "summary": {
        "total_hits": len(all_results),
        "by_status": {k: len(v) for k, v in by_status.items()}
    },
    "results": all_results,
    "by_status": by_status,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] ffuf fuzz: {len(all_results)} total hits")
PYEOF

echo "[+] ffuf fuzzing complete."
echo "    Output: $OUTPUT_DIR/fuzz_results.json"
exit 0
