#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing subdomains.txt; output written here"
    echo ""
    echo "Input:  <output_dir>/subdomains.txt"
    echo "Output: <output_dir>/alive_hosts.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

INPUT_FILE="$OUTPUT_DIR/subdomains.txt"

if [[ ! -f "$INPUT_FILE" ]]; then
    echo "[ERROR] Input file not found: $INPUT_FILE" >&2
    echo "        Run subdomain_enum.sh first." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

HAVE_HTTPX=false
if command -v httpx &>/dev/null; then
    HAVE_HTTPX=true
else
    echo "[WARN] httpx not found - falling back to curl basic probe" >&2
fi

echo "[*] Probing alive hosts for domain: $DOMAIN"
echo "[*] Input: $INPUT_FILE"

if [[ "$HAVE_HTTPX" == "true" ]]; then
    echo "[*] Running httpx probe..."
    httpx \
        -l "$INPUT_FILE" \
        -probe \
        -status-code \
        -title \
        -tech-detect \
        -json \
        -o "$OUTPUT_DIR/alive_hosts.json" \
        2>/dev/null || {
            echo "[WARN] httpx exited with error. Partial results may exist." >&2
        }

    ALIVE_COUNT=$(wc -l < "$OUTPUT_DIR/alive_hosts.json" 2>/dev/null | tr -d ' ')
    echo "[+] httpx probe complete. Alive hosts: $ALIVE_COUNT"

else
    echo "[*] Running curl fallback probe..."

    TMPDIR_WORK="$(mktemp -d)"
    trap 'rm -rf "$TMPDIR_WORK"' EXIT

    RESULTS_FILE="$TMPDIR_WORK/results.ndjson"
    touch "$RESULTS_FILE"

    while IFS= read -r host; do
        [[ -z "$host" ]] && continue

        for scheme in https http; do
            URL="${scheme}://${host}"
            HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
                --max-time 10 \
                --connect-timeout 5 \
                -L \
                "$URL" 2>/dev/null || echo "000")

            if [[ "$HTTP_CODE" != "000" ]]; then
                TITLE=$(curl -s --max-time 10 --connect-timeout 5 -L "$URL" 2>/dev/null \
                    | grep -oP '(?<=<title>)[^<]+' \
                    | head -1 \
                    | tr -d '\n' \
                    || echo "")

                cat >> "$RESULTS_FILE" <<EOF
{"url":"$URL","status-code":$HTTP_CODE,"title":"$TITLE","probe":true,"source":"curl-fallback"}
EOF
                break
            fi
        done
    done < "$INPUT_FILE"

    # Copy to output
    cp "$RESULTS_FILE" "$OUTPUT_DIR/alive_hosts.json"

    ALIVE_COUNT=$(wc -l < "$OUTPUT_DIR/alive_hosts.json" | tr -d ' ')
    echo "[+] curl fallback probe complete. Alive hosts: $ALIVE_COUNT"
fi

echo "    Output: $OUTPUT_DIR/alive_hosts.json"
exit 0
