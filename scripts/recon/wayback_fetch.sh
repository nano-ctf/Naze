#!/usr/bin/env bash
set -euo pipefail

# wayback_fetch.sh - Fetch historical URLs from Wayback Machine / GAU
# Usage: wayback_fetch.sh <domain> <output_dir>
# Exit codes:
#   0 - success
#   1 - general error
#   3 - invalid arguments
#   4 - network/API error
#   5 - output directory error

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <output_dir>

Fetch historical URLs for a domain from Wayback Machine and/or GAU.

Arguments:
  domain      Target domain (e.g., example.com)
  output_dir  Directory to write results

Output files:
  <output_dir>/wayback_urls.txt    All unique URLs (sorted)
  <output_dir>/wayback_params.json URLs grouped by parameter names

Exit codes:
  0  Success
  1  General error
  3  Invalid arguments
  4  Network/API error
  5  Output directory error
EOF
}

# --- Argument validation ---
if [[ $# -lt 2 ]]; then
  echo "[ERROR] Missing required arguments." >&2
  usage >&2
  exit 3
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if [[ -z "$DOMAIN" ]]; then
  echo "[ERROR] Domain cannot be empty." >&2
  exit 3
fi

if [[ -z "$OUTPUT_DIR" ]]; then
  echo "[ERROR] Output directory cannot be empty." >&2
  exit 3
fi

# --- Prepare output directory ---
if ! mkdir -p "$OUTPUT_DIR" 2>/dev/null; then
  echo "[ERROR] Cannot create output directory: $OUTPUT_DIR" >&2
  exit 5
fi

if [[ ! -w "$OUTPUT_DIR" ]]; then
  echo "[ERROR] Output directory is not writable: $OUTPUT_DIR" >&2
  exit 5
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

echo "[*] Starting Wayback/GAU fetch for domain: $DOMAIN"
echo "[*] Output directory: $OUTPUT_DIR"

COLLECTED_URLS=()
HAS_RESULTS=false

# --- Tool: waybackurls ---
if command -v waybackurls &>/dev/null; then
  echo "[*] Using waybackurls..."
  WAYBACK_OUT="${TMPDIR_WORK}/waybackurls.txt"
  if echo "$DOMAIN" | waybackurls > "$WAYBACK_OUT" 2>/dev/null; then
    COUNT="$(wc -l < "$WAYBACK_OUT" | tr -d ' ')"
    echo "[+] waybackurls: $COUNT URLs collected"
    COLLECTED_URLS+=("$WAYBACK_OUT")
    HAS_RESULTS=true
  else
    echo "[WARN] waybackurls returned non-zero exit (partial results may still exist)" >&2
    [[ -s "$WAYBACK_OUT" ]] && COLLECTED_URLS+=("$WAYBACK_OUT") && HAS_RESULTS=true
  fi
else
  echo "[*] waybackurls not found, skipping"
fi

# --- Tool: gau ---
if command -v gau &>/dev/null; then
  echo "[*] Using gau..."
  GAU_OUT="${TMPDIR_WORK}/gau.txt"
  if echo "$DOMAIN" | gau --threads 5 > "$GAU_OUT" 2>/dev/null; then
    COUNT="$(wc -l < "$GAU_OUT" | tr -d ' ')"
    echo "[+] gau: $COUNT URLs collected"
    COLLECTED_URLS+=("$GAU_OUT")
    HAS_RESULTS=true
  else
    echo "[WARN] gau returned non-zero exit (partial results may still exist)" >&2
    [[ -s "$GAU_OUT" ]] && COLLECTED_URLS+=("$GAU_OUT") && HAS_RESULTS=true
  fi
else
  echo "[*] gau not found, skipping"
fi

# --- Fallback: Wayback Machine CDX API ---
if [[ "$HAS_RESULTS" == "false" ]]; then
  echo "[*] No external tools found. Using Wayback CDX API directly..."
  CDX_OUT="${TMPDIR_WORK}/cdx.txt"
  CDX_URL="https://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey"

  HTTP_STATUS="$(curl -sS -o "$CDX_OUT" -w "%{http_code}" \
    --connect-timeout 15 --max-time 120 \
    "$CDX_URL" 2>/dev/null || echo "000")"

  if [[ "$HTTP_STATUS" == "200" ]]; then
    COUNT="$(wc -l < "$CDX_OUT" | tr -d ' ')"
    echo "[+] Wayback CDX API: $COUNT URLs collected (HTTP $HTTP_STATUS)"
    COLLECTED_URLS+=("$CDX_OUT")
    HAS_RESULTS=true
  else
    echo "[ERROR] Wayback CDX API failed (HTTP $HTTP_STATUS)" >&2
    exit 4
  fi
fi

# --- Merge and deduplicate ---
MERGED_FILE="${TMPDIR_WORK}/merged.txt"
if [[ ${#COLLECTED_URLS[@]} -gt 0 ]]; then
  cat "${COLLECTED_URLS[@]}" | sort -u | grep -v '^$' > "$MERGED_FILE" || true
else
  touch "$MERGED_FILE"
fi

TOTAL="$(wc -l < "$MERGED_FILE" | tr -d ' ')"
echo "[*] Total unique URLs after deduplication: $TOTAL"

# Copy merged URLs to output
cp "$MERGED_FILE" "${OUTPUT_DIR}/wayback_urls.txt"
echo "[+] Saved: ${OUTPUT_DIR}/wayback_urls.txt"

# --- Extract URLs with parameters ---
echo "[*] Extracting parameterized URLs..."
python3 - <<PYEOF
import json
from urllib.parse import urlparse, parse_qs

params_index = {}  # param_name -> list of urls

with open("${MERGED_FILE}", "r", errors="replace") as f:
    for line in f:
        url = line.strip()
        if not url:
            continue
        try:
            parsed = urlparse(url)
            if parsed.query:
                qs = parse_qs(parsed.query, keep_blank_values=True)
                for param in qs.keys():
                    if param not in params_index:
                        params_index[param] = []
                    if url not in params_index[param]:
                        params_index[param].append(url)
        except Exception:
            continue

# Sort for determinism
result = {k: sorted(v) for k, v in sorted(params_index.items())}

summary = {
    "domain": "${DOMAIN}",
    "total_urls": ${TOTAL},
    "unique_params": len(result),
    "params": result
}

with open("${OUTPUT_DIR}/wayback_params.json", "w") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(f"[+] Found {len(result)} unique parameter names across parameterized URLs")
PYEOF

echo "[+] Saved: ${OUTPUT_DIR}/wayback_params.json"
echo "[*] Wayback fetch complete."
exit 0
