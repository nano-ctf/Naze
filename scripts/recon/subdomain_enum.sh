#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain to enumerate subdomains for"
    echo "  output_dir  - Directory to store output files"
    echo ""
    echo "Output:"
    echo "  <output_dir>/subdomains.txt  - Unique subdomains, one per line"
    echo "  <output_dir>/subdomains.json - JSON with metadata and source breakdown"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

# Tool availability check
HAVE_SUBFINDER=false
HAVE_AMASS=false
HAVE_ASSETFINDER=false

if command -v subfinder &>/dev/null; then
    HAVE_SUBFINDER=true
else
    echo "[WARN] subfinder not found - skipping" >&2
fi

if command -v amass &>/dev/null; then
    HAVE_AMASS=true
else
    echo "[WARN] amass not found - skipping" >&2
fi

if command -v assetfinder &>/dev/null; then
    HAVE_ASSETFINDER=true
else
    echo "[WARN] assetfinder not found - skipping" >&2
fi

if [[ "$HAVE_SUBFINDER" == "false" && "$HAVE_AMASS" == "false" && "$HAVE_ASSETFINDER" == "false" ]]; then
    echo "[ERROR] No subdomain enumeration tools found. Install subfinder, amass, or assetfinder." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

SUBFINDER_OUT="$TMPDIR_WORK/subfinder.txt"
AMASS_OUT="$TMPDIR_WORK/amass.txt"
ASSETFINDER_OUT="$TMPDIR_WORK/assetfinder.txt"

touch "$SUBFINDER_OUT" "$AMASS_OUT" "$ASSETFINDER_OUT"

echo "[*] Starting parallel subdomain enumeration for: $DOMAIN"

# Run tools in parallel
if [[ "$HAVE_SUBFINDER" == "true" ]]; then
    echo "[*] Running subfinder..."
    (subfinder -d "$DOMAIN" -silent -o "$SUBFINDER_OUT" 2>/dev/null || true) &
fi

if [[ "$HAVE_AMASS" == "true" ]]; then
    echo "[*] Running amass..."
    (amass enum -passive -d "$DOMAIN" -o "$AMASS_OUT" 2>/dev/null || true) &
fi

if [[ "$HAVE_ASSETFINDER" == "true" ]]; then
    echo "[*] Running assetfinder..."
    (assetfinder --subs-only "$DOMAIN" > "$ASSETFINDER_OUT" 2>/dev/null || true) &
fi

wait
echo "[*] All tools finished. Merging results..."

# Merge and deduplicate
cat "$SUBFINDER_OUT" "$AMASS_OUT" "$ASSETFINDER_OUT" \
    | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
    | sort -u \
    > "$OUTPUT_DIR/subdomains.txt"

TOTAL=$(wc -l < "$OUTPUT_DIR/subdomains.txt" | tr -d ' ')
SUBFINDER_COUNT=$(wc -l < "$SUBFINDER_OUT" | tr -d ' ')
AMASS_COUNT=$(wc -l < "$AMASS_OUT" | tr -d ' ')
ASSETFINDER_COUNT=$(wc -l < "$ASSETFINDER_OUT" | tr -d ' ')

# Build JSON array of subdomains
SUBDOMAINS_JSON=$(awk '{printf "%s\"%s\"", (NR>1?",":""), $0}' "$OUTPUT_DIR/subdomains.txt")

cat > "$OUTPUT_DIR/subdomains.json" <<EOF
{
  "domain": "$DOMAIN",
  "subdomains": [$SUBDOMAINS_JSON],
  "count": $TOTAL,
  "sources": {
    "subfinder": {
      "available": $HAVE_SUBFINDER,
      "count": $SUBFINDER_COUNT
    },
    "amass": {
      "available": $HAVE_AMASS,
      "count": $AMASS_COUNT
    },
    "assetfinder": {
      "available": $HAVE_ASSETFINDER,
      "count": $ASSETFINDER_COUNT
    }
  },
  "timestamp": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF

echo "[+] Subdomain enumeration complete."
echo "    Total unique subdomains: $TOTAL"
echo "    Output: $OUTPUT_DIR/subdomains.txt"
echo "    Output: $OUTPUT_DIR/subdomains.json"

exit 0
