#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/api_spec.json"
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

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is required." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

HAVE_KITERUNNER=false
if command -v kr &>/dev/null; then
    HAVE_KITERUNNER=true
    echo "[*] kiterunner (kr) found"
else
    echo "[WARN] kiterunner not found - skipping API route brute-force" >&2
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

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
                urls.append(url.rstrip("/"))
        except json.JSONDecodeError:
            continue

with open(output_file, "w") as f:
    f.write("\n".join(urls))

print(f"[*] Probing {len(urls)} hosts for API specifications")
PYEOF

# API spec paths to probe
API_PATHS=(
    "/swagger.json"
    "/swagger/v1/swagger.json"
    "/swagger/v2/swagger.json"
    "/swagger/index.html"
    "/swagger-ui.html"
    "/swagger-ui/"
    "/openapi.yaml"
    "/openapi.json"
    "/openapi/v3/api-docs"
    "/api-docs"
    "/api-docs.json"
    "/v1/api-docs"
    "/v2/api-docs"
    "/v3/api-docs"
    "/api/swagger"
    "/api/swagger.json"
    "/api/openapi.json"
    "/api/swagger-ui"
    "/.well-known/openapi"
    "/.well-known/swagger"
    "/redoc"
    "/docs"
    "/api/docs"
    "/api/v1/docs"
    "/graphql"
    "/api/graphql"
    "/api/schema"
    "/api/v1/schema"
    "/api/rest"
)

FINDINGS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$FINDINGS_FILE"

probe_api_path() {
    local base_url="$1"
    local path="$2"
    local full_url="${base_url}${path}"

    local response_file
    response_file="$(mktemp)"

    local http_code
    http_code=$(curl -s \
        --max-time 15 \
        --connect-timeout 5 \
        -o "$response_file" \
        -w "%{http_code}" \
        -H "Accept: application/json,text/yaml,text/html" \
        -H "User-Agent: Mozilla/5.0 (compatible; APIScanner/1.0)" \
        "$full_url" 2>/dev/null || echo "000")

    local content_type
    content_type=$(curl -s -o /dev/null -w "%{content_type}" \
        --max-time 5 --connect-timeout 3 \
        "$full_url" 2>/dev/null || echo "")

    local is_spec=false
    local spec_type="unknown"

    if [[ "$http_code" == "200" && -s "$response_file" ]]; then
        local content
        content=$(head -c 200 "$response_file" 2>/dev/null || echo "")

        if echo "$content" | grep -qE '"swagger"\s*:|"openapi"\s*:'; then
            is_spec=true
            spec_type="openapi_json"
        elif echo "$content" | grep -qE '^swagger:|^openapi:'; then
            is_spec=true
            spec_type="openapi_yaml"
        elif echo "$content" | grep -qE '"paths"\s*:|"info"\s*:|"definitions"\s*:'; then
            is_spec=true
            spec_type="swagger_json"
        elif echo "$content" | grep -qi "swagger\|openapi\|api.doc\|redoc"; then
            is_spec=true
            spec_type="api_ui"
        fi

        echo "[FOUND] $full_url (HTTP $http_code) - $spec_type"
        echo "{\"url\":\"$full_url\",\"path\":\"$path\",\"http_code\":$http_code,\"is_spec\":$is_spec,\"spec_type\":\"$spec_type\",\"content_type\":\"$content_type\"}" >> "$FINDINGS_FILE"
    fi

    rm -f "$response_file"
}

echo "[*] Probing ${#API_PATHS[@]} API spec paths across all hosts..."

while IFS= read -r base_url; do
    [[ -z "$base_url" ]] && continue
    for path in "${API_PATHS[@]}"; do
        probe_api_path "$base_url" "$path" &
    done
done < "$URLS_FILE"

wait

# kiterunner scan
if [[ "$HAVE_KITERUNNER" == "true" ]]; then
    echo "[*] Running kiterunner API route discovery..."
    KR_OUT="$TMPDIR_WORK/kiterunner.txt"

    kr scan \
        -A apiroutes-210328.kite \
        --input-list "$URLS_FILE" \
        --output "$KR_OUT" \
        --output-format text \
        2>/dev/null || {
            echo "[WARN] kiterunner scan failed" >&2
        }

    if [[ -f "$KR_OUT" && -s "$KR_OUT" ]]; then
        while IFS= read -r kr_line; do
            [[ -z "$kr_line" ]] && continue
            echo "{\"source\":\"kiterunner\",\"finding\":\"$kr_line\"}" >> "$FINDINGS_FILE"
        done < "$KR_OUT"
    fi
fi

echo "[*] Building output JSON..."

python3 - "$FINDINGS_FILE" "$DOMAIN" "$OUTPUT_DIR/api_spec.json" <<'PYEOF'
import sys
import json

findings_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

findings = []
kiterunner_findings = []

try:
    with open(findings_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if obj.get("source") == "kiterunner":
                    kiterunner_findings.append(obj)
                else:
                    findings.append(obj)
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

spec_findings = [f for f in findings if f.get("is_spec")]
other_findings = [f for f in findings if not f.get("is_spec")]

output = {
    "domain": domain,
    "summary": {
        "total_endpoints_found": len(findings),
        "api_specs_found": len(spec_findings),
        "kiterunner_routes": len(kiterunner_findings)
    },
    "api_specs": spec_findings,
    "other_findings": other_findings,
    "kiterunner_routes": kiterunner_findings,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] API discovery: {len(spec_findings)} spec(s), {len(other_findings)} endpoints, {len(kiterunner_findings)} kr routes")
PYEOF

echo "[+] API discovery complete."
echo "    Output: $OUTPUT_DIR/api_spec.json"
exit 0
