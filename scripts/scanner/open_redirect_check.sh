#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <url_list_file> <output_dir>"
  echo "  url_list_file - File with one URL per line"
  echo "  output_dir    - Directory for output files"
  echo ""
  echo "Exit codes:"
  echo "  0 - Success"
  echo "  1 - General error"
  echo "  5 - Fatal error"
  exit 1
}

[ $# -lt 2 ] && usage

URL_LIST="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl python3; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [ ! -f "$URL_LIST" ]; then
  echo "[ERROR] URL list file not found: $URL_LIST" >&2
  exit 1
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
RESULTS_FILE=$(mktemp)
echo "[]" > "$RESULTS_FILE"

REDIRECT_PARAMS=("redirect" "url" "next" "return" "returnUrl" "goto" "dest" "destination" "redir" "redirect_uri" "continue" "return_to" "target" "out" "view" "rurl" "forward")
EVIL_URL="https://evil.com"
EVIL_PAYLOADS=("https://evil.com" "//evil.com" "https:evil.com" "/\\evil.com" "////evil.com" "https://evil.com%00.example.com" "https://example.com@evil.com")

echo "[*] Starting open redirect check" >&2

test_redirect() {
  local base_url="$1" param="$2" payload="$3" test_name="$4"

  local sep="?"
  [[ "$base_url" == *"?"* ]] && sep="&"
  local test_url="${base_url}${sep}${param}=$(python3 -c "import urllib.parse;print(urllib.parse.quote('$payload',safe=''))")"

  local http_code location
  local header_file
  header_file=$(mktemp)

  http_code=$(curl -sk -m 15 -o /dev/null -D "$header_file" -w "%{http_code}" \
    --max-redirs 0 "$test_url" 2>/dev/null) || http_code="000"

  location=$(grep -i "^location:" "$header_file" 2>/dev/null | tr -d '\r' | head -1 | sed 's/^[Ll]ocation: *//' ) || true
  rm -f "$header_file"

  local vulnerable=false severity="info"
  if [[ "$http_code" =~ ^3 ]] && [ -n "$location" ]; then
    if echo "$location" | grep -qi "evil\.com"; then
      vulnerable=true
      severity="medium"
    fi
  fi

  python3 -c "
import json
r={'test':'$test_name','base_url':$(python3 -c "import json;print(json.dumps('$base_url'))"),
   'param':'$param','payload':$(python3 -c "import json;print(json.dumps('$payload'))"),
   'http_code':'$http_code','location':$(python3 -c "import json;print(json.dumps('''$location'''))"),
   'vulnerable':$( [ "$vulnerable" = "true" ] && echo "True" || echo "False"),
   'severity':'$severity'}
existing=json.load(open('$RESULTS_FILE'))
existing.append(r)
json.dump(existing,open('$RESULTS_FILE','w'))
"
}

URL_COUNT=0
while IFS= read -r url || [ -n "$url" ]; do
  [ -z "$url" ] && continue
  [[ "$url" == \#* ]] && continue
  [[ "$url" != http* ]] && url="https://$url"
  URL_COUNT=$((URL_COUNT + 1))

  echo "[*] Testing: $url" >&2

  for param in "${REDIRECT_PARAMS[@]}"; do
    for payload in "${EVIL_PAYLOADS[@]}"; do
      test_redirect "$url" "$param" "$payload" "${param}_redirect"
    done
  done
done < "$URL_LIST"

# Build final output
python3 - "$RESULTS_FILE" "$OUTPUT_DIR/open_redirect_results.json" "$TIMESTAMP" "$URL_COUNT" <<'PYEOF'
import json, sys
results_file, output_file, ts = sys.argv[1], sys.argv[2], sys.argv[3]
url_count = int(sys.argv[4])
with open(results_file) as f:
    results = json.load(f)
vuln = [r for r in results if r.get("vulnerable")]
vuln_urls = list(set(r["base_url"] for r in vuln))
output = {"scan_type": "open_redirect_check", "timestamp": ts,
          "summary": {"urls_tested": url_count, "total_tests": len(results),
                       "vulnerable_count": len(vuln), "vulnerable_urls": vuln_urls},
          "findings": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] Open redirect check complete: {output_file}", file=sys.stderr)
print(f"[*] Vulnerable endpoints: {len(vuln)}", file=sys.stderr)
PYEOF

rm -f "$RESULTS_FILE"
exit 0
