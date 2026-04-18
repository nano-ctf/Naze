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
  echo "  3 - Rate limited"
  echo "  4 - Tool crash"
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

test_cors() {
  local url="$1" origin="$2" test_name="$3"

  local response
  response=$(curl -sk -m 15 -D - \
    -H "Origin: $origin" \
    -o /dev/null \
    "$url" 2>&1) || true

  local acao acac http_code
  acao=$(echo "$response" | grep -i "access-control-allow-origin:" | tr -d '\r' | awk '{print $2}' | head -1) || true
  acac=$(echo "$response" | grep -i "access-control-allow-credentials:" | tr -d '\r' | awk '{print $2}' | head -1) || true
  http_code=$(echo "$response" | head -1 | awk '{print $2}') || true

  local vulnerable=false severity="info" detail=""

  if [ "$acao" = "*" ]; then
    if [ "$(echo "$acac" | tr '[:upper:]' '[:lower:]')" = "true" ]; then
      vulnerable=true; severity="high"
      detail="Wildcard ACAO with ACAC: true"
    else
      vulnerable=true; severity="medium"
      detail="Wildcard ACAO header returned"
    fi
  elif [ -n "$acao" ] && [ "$acao" = "$origin" ]; then
    if [ "$(echo "$acac" | tr '[:upper:]' '[:lower:]')" = "true" ]; then
      vulnerable=true; severity="high"
      detail="ACAO reflects origin with ACAC: true - full CORS bypass possible"
    else
      vulnerable=true; severity="medium"
      detail="ACAO reflects request origin (credentials=false)"
    fi
  elif [ "$origin" = "null" ] && [ "$acao" = "null" ]; then
    vulnerable=true; severity="medium"
    detail="Null origin accepted - sandbox iframe bypass possible"
  fi

  python3 -c "
import json
r={'test':'$test_name','url':$(python3 -c "import json;print(json.dumps('$url'))"),
   'origin_sent':'$origin','acao':'$acao','acac':'$acac','http_code':'$http_code',
   'vulnerable':$( [ "$vulnerable" = "true" ] && echo "True" || echo "False"),
   'severity':'$severity','detail':$(python3 -c "import json;print(json.dumps('$detail'))")}
existing=json.load(open('$RESULTS_FILE'))
existing.append(r)
json.dump(existing,open('$RESULTS_FILE','w'))
"
}

echo "[*] Starting CORS check" >&2

ORIGINS=("https://evil.com" "null")
URL_COUNT=0

while IFS= read -r target || [ -n "$target" ]; do
  [ -z "$target" ] && continue
  [[ "$target" == \#* ]] && continue
  [[ "$target" != http* ]] && target="https://$target"
  URL_COUNT=$((URL_COUNT + 1))

  DOMAIN=$(echo "$target" | sed -E 's~https?://~~' | cut -d'/' -f1)

  echo "[*] Testing: $target" >&2

  # Core origin tests
  test_cors "$target" "https://evil.com" "reflected_origin"
  test_cors "$target" "null" "null_origin"
  test_cors "$target" "https://evil.${DOMAIN}" "subdomain_variation"
  test_cors "$target" "https://${DOMAIN}.evil.com" "prefix_bypass"
  test_cors "$target" "https://not${DOMAIN}" "suffix_bypass"
  test_cors "$target" "http://${DOMAIN}" "protocol_confusion"
done < "$URL_LIST"

# Build final output
python3 - "$RESULTS_FILE" "$OUTPUT_DIR/cors_results.json" "$TIMESTAMP" "$URL_COUNT" <<'PYEOF'
import json, sys
results_file, output_file, ts = sys.argv[1], sys.argv[2], sys.argv[3]
url_count = int(sys.argv[4])
with open(results_file) as f:
    results = json.load(f)
vuln = [r for r in results if r.get("vulnerable")]
high = [r for r in vuln if r.get("severity") == "high"]
misconfigured = list(set(r["url"] for r in vuln))
output = {"scan_type": "cors_check", "timestamp": ts,
          "summary": {"urls_tested": url_count, "total_tests": len(results),
                       "vulnerable_count": len(vuln), "high_severity_count": len(high),
                       "misconfigured_endpoints": misconfigured},
          "findings": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] CORS check complete: {output_file}", file=sys.stderr)
print(f"[*] Misconfigured endpoints: {len(misconfigured)}", file=sys.stderr)
PYEOF

rm -f "$RESULTS_FILE"
exit 0
