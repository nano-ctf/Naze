#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/graphql_schema.json"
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
PYEOF

GRAPHQL_PATHS=(
    "/graphql"
    "/api/graphql"
    "/graphql/v1"
    "/v1/graphql"
    "/v2/graphql"
    "/query"
    "/api/query"
    "/graphiql"
    "/api"
    "/gql"
)

# GraphQL introspection query
INTROSPECTION_QUERY='{"query":"{ __schema { types { name fields { name type { name kind ofType { name kind } } } } } }"}'

# Simple query to detect GraphQL
SIMPLE_QUERY='{"query":"{ __typename }"}'

FINDINGS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$FINDINGS_FILE"

probe_graphql() {
    local base_url="$1"
    local path="$2"
    local full_url="${base_url}${path}"

    local response_file
    response_file="$(mktemp)"

    # First, try simple query to detect GraphQL endpoint
    local http_code
    http_code=$(curl -s \
        --max-time 15 \
        --connect-timeout 5 \
        -X POST \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        -d "$SIMPLE_QUERY" \
        -o "$response_file" \
        -w "%{http_code}" \
        "$full_url" 2>/dev/null || echo "000")

    local is_graphql=false
    local introspection_result=""
    local schema_types=0

    if [[ "$http_code" == "200" && -s "$response_file" ]]; then
        local content
        content=$(cat "$response_file" 2>/dev/null || echo "")

        if echo "$content" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    if 'data' in d or 'errors' in d:
        sys.exit(0)
    sys.exit(1)
except:
    sys.exit(1)
" 2>/dev/null; then
            is_graphql=true
            echo "[FOUND] GraphQL endpoint: $full_url"

            # Now run introspection
            local introspect_file
            introspect_file="$(mktemp)"

            local introspect_code
            introspect_code=$(curl -s \
                --max-time 30 \
                --connect-timeout 5 \
                -X POST \
                -H "Content-Type: application/json" \
                -H "Accept: application/json" \
                -d "$INTROSPECTION_QUERY" \
                -o "$introspect_file" \
                -w "%{http_code}" \
                "$full_url" 2>/dev/null || echo "000")

            if [[ "$introspect_code" == "200" && -s "$introspect_file" ]]; then
                schema_types=$(python3 -c "
import sys, json
try:
    d = json.load(open('$introspect_file'))
    types = d.get('data', {}).get('__schema', {}).get('types', [])
    print(len(types))
except:
    print(0)
" 2>/dev/null || echo 0)
                introspection_result="$(cat "$introspect_file" 2>/dev/null | head -c 50000)"
            fi

            rm -f "$introspect_file"
        fi
    fi

    # Also try GET request (some GraphQL endpoints support it)
    if [[ "$is_graphql" == "false" ]]; then
        local get_code
        get_code=$(curl -s -o /dev/null -w "%{http_code}" \
            --max-time 10 --connect-timeout 5 \
            "${full_url}?query=%7B__typename%7D" 2>/dev/null || echo "000")

        if [[ "$get_code" == "200" ]]; then
            # Probe further
            local get_body
            get_body=$(curl -s --max-time 10 --connect-timeout 5 \
                "${full_url}?query=%7B__typename%7D" 2>/dev/null || echo "")
            if echo "$get_body" | grep -q '"__typename"'; then
                is_graphql=true
                echo "[FOUND] GraphQL endpoint (GET): $full_url"
            fi
        fi
    fi

    if [[ "$is_graphql" == "true" ]]; then
        # Write finding (escape JSON properly via python)
        python3 - "$full_url" "$path" "$http_code" "$schema_types" "$introspection_result" "$FINDINGS_FILE" <<'INNEREOF'
import sys, json

url = sys.argv[1]
path = sys.argv[2]
http_code = sys.argv[3]
schema_types = int(sys.argv[4])
introspection_raw = sys.argv[5]
out_file = sys.argv[6]

introspection_data = None
if introspection_raw:
    try:
        introspection_data = json.loads(introspection_raw)
    except json.JSONDecodeError:
        introspection_data = {"raw": introspection_raw[:1000]}

finding = {
    "url": url,
    "path": path,
    "http_code": int(http_code),
    "graphql_detected": True,
    "introspection_enabled": introspection_data is not None,
    "schema_types_count": schema_types,
    "schema": introspection_data
}

with open(out_file, "a") as f:
    f.write(json.dumps(finding) + "\n")
INNEREOF
    fi

    rm -f "$response_file"
}

echo "[*] Probing GraphQL endpoints across all hosts..."

while IFS= read -r base_url; do
    [[ -z "$base_url" ]] && continue
    for path in "${GRAPHQL_PATHS[@]}"; do
        probe_graphql "$base_url" "$path" &
    done
done < "$URLS_FILE"

wait

python3 - "$FINDINGS_FILE" "$DOMAIN" "$OUTPUT_DIR/graphql_schema.json" <<'PYEOF'
import sys
import json

findings_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

findings = []
try:
    with open(findings_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

introspection_enabled = [f for f in findings if f.get("introspection_enabled")]

output = {
    "domain": domain,
    "summary": {
        "graphql_endpoints": len(findings),
        "introspection_enabled": len(introspection_enabled)
    },
    "endpoints": findings,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] GraphQL: {len(findings)} endpoint(s), {len(introspection_enabled)} with introspection enabled")
PYEOF

echo "[+] GraphQL introspection complete."
echo "    Output: $OUTPUT_DIR/graphql_schema.json"
exit 0
