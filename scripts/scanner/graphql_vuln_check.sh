#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for GraphQL vulnerabilities"
  echo "  output_dir - Directory for output files"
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

TARGET="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl jq; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [[ "$TARGET" != http* ]]; then
  TARGET="https://$TARGET"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FINDINGS=()

# Common GraphQL endpoint paths
GQL_PATHS=(
  "/graphql"
  "/api/graphql"
  "/api/v1/graphql"
  "/api/v2/graphql"
  "/graphiql"
  "/v1/graphql"
  "/v2/graphql"
  "/query"
  "/api/query"
  "/gql"
)

send_graphql() {
  local url="$1"
  local payload="$2"
  local timeout="${3:-15}"
  local start_time end_time elapsed

  start_time=$(date +%s%N)
  local response
  response=$(curl -sk -m "$timeout" \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$url" 2>/dev/null) || true
  end_time=$(date +%s%N)
  elapsed=$(( (end_time - start_time) / 1000000 ))

  echo "__ELAPSED__${elapsed}__${response}"
}

test_introspection() {
  local url="$1"
  local introspection_query='{"query":"{ __schema { queryType { name } } }"}'
  local result
  result=$(send_graphql "$url" "$introspection_query")
  local response
  response="${result#*__${result%%__*}__}"
  response="${result#__ELAPSED__*__}"

  local vulnerable=false
  local detail=""

  if echo "$response" | jq -e '.data.__schema' &>/dev/null 2>&1; then
    vulnerable=true
    detail="Introspection enabled - full schema disclosure possible"
  elif echo "$response" | grep -qi '"__schema"'; then
    vulnerable=true
    detail="Introspection response detected"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"introspection\",\"vulnerable\":$vulnerable,\"severity\":\"medium\",\"detail\":\"$(echo "$detail" | sed 's/"/\\"/g')\"}"
}

test_batch_query() {
  local url="$1"
  local batch_payload='[{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"}]'
  local response
  response=$(curl -sk -m 15 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$batch_payload" \
    "$url" 2>/dev/null) || true

  local vulnerable=false
  local detail=""

  if echo "$response" | jq -e '. | arrays | length > 1' &>/dev/null 2>&1; then
    vulnerable=true
    detail="Batch queries enabled - can be used for query amplification attacks"
  elif echo "$response" | grep -qi '"__typename"'; then
    vulnerable=true
    detail="Batch query response detected"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"batch_query\",\"vulnerable\":$vulnerable,\"severity\":\"medium\",\"detail\":\"$(echo "$detail" | sed 's/"/\\"/g')\"}"
}

test_deep_nesting() {
  local url="$1"
  # Build deeply nested query
  local nested_query="{a{b{c{d{e{f{g{h{i{j{__typename}}}}}}}}}}}"
  local payload="{\"query\":\"$nested_query\"}"

  local result
  result=$(send_graphql "$url" "$payload" 30)
  local elapsed="${result#__ELAPSED__}"
  elapsed="${elapsed%%__*}"
  local response="${result#__ELAPSED__*__}"

  local vulnerable=false
  local detail=""

  if [ "${elapsed:-0}" -gt 5000 ]; then
    vulnerable=true
    detail="Deep nesting query caused ${elapsed}ms response time - potential DoS vector"
  fi

  if echo "$response" | jq -e '.errors' &>/dev/null 2>&1; then
    local error_msg
    error_msg=$(echo "$response" | jq -r '.errors[0].message // ""' 2>/dev/null || true)
    if echo "$error_msg" | grep -qi "depth\|nesting\|complexity"; then
      detail="Deep nesting protection in place: $error_msg"
    fi
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"deep_nesting\",\"response_time_ms\":$elapsed,\"vulnerable\":$vulnerable,\"severity\":\"medium\",\"detail\":\"$detail_safe\"}"
}

test_alias_bruteforce() {
  local url="$1"
  # Build alias-based query for potential user enumeration
  local query_parts=""
  for i in $(seq 1 10); do
    query_parts+="u${i}: __typename "
  done
  local payload="{\"query\":\"{ $query_parts }\"}"

  local response
  response=$(curl -sk -m 15 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$url" 2>/dev/null) || true

  local vulnerable=false
  local detail=""

  if echo "$response" | jq -e '.data' &>/dev/null 2>&1; then
    local alias_count
    alias_count=$(echo "$response" | jq '.data | keys | length' 2>/dev/null || echo "0")
    if [ "${alias_count:-0}" -gt 5 ]; then
      vulnerable=true
      detail="Alias-based query amplification confirmed - $alias_count aliases resolved"
    fi
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"alias_bruteforce\",\"vulnerable\":$vulnerable,\"severity\":\"medium\",\"detail\":\"$detail_safe\"}"
}

test_field_suggestion() {
  local url="$1"
  # Intentionally wrong field to trigger suggestion
  local payload='{"query":"{ nonexistentfield123 }"}'
  local response
  response=$(curl -sk -m 15 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$url" 2>/dev/null) || true

  local vulnerable=false
  local detail=""

  if echo "$response" | grep -qi "Did you mean\|suggestion"; then
    vulnerable=true
    local suggestion
    suggestion=$(echo "$response" | grep -oiE '"message":"[^"]*Did you mean[^"]*"' | head -1 || true)
    detail="Field suggestions exposed: $suggestion"
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"field_suggestion\",\"vulnerable\":$vulnerable,\"severity\":\"low\",\"detail\":\"$detail_safe\"}"
}

test_type_query() {
  local url="$1"
  local payload='{"query":"{ __type(name: \"User\") { name fields { name type { name } } } }"}'
  local response
  response=$(curl -sk -m 15 \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "$url" 2>/dev/null) || true

  local vulnerable=false
  local detail=""

  if echo "$response" | jq -e '.data.__type' &>/dev/null 2>&1; then
    local type_name
    type_name=$(echo "$response" | jq -r '.data.__type.name // "unknown"' 2>/dev/null || true)
    if [ -n "$type_name" ] && [ "$type_name" != "null" ]; then
      vulnerable=true
      detail="Type introspection via __type enabled - type '$type_name' disclosed"
    fi
  fi

  local url_safe
  url_safe=$(echo "$url" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  echo "{\"url\":\"$url_safe\",\"test\":\"type_query\",\"vulnerable\":$vulnerable,\"severity\":\"low\",\"detail\":\"$detail_safe\"}"
}

echo "[*] Starting GraphQL vulnerability check on $TARGET" >&2

# Find active GraphQL endpoints
ACTIVE_ENDPOINTS=()
for path in "${GQL_PATHS[@]}"; do
  url="${TARGET%/}${path}"
  echo "[*] Probing: $url" >&2

  # Simple probe
  probe_response=$(curl -sk -m 10 \
    -X POST \
    -H "Content-Type: application/json" \
    -d '{"query":"{ __typename }"}' \
    "$url" 2>/dev/null) || true

  if echo "$probe_response" | grep -qi '"__typename"\|"data"\|"errors"'; then
    echo "[+] GraphQL endpoint found: $url" >&2
    ACTIVE_ENDPOINTS+=("$url")
  else
    http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 "$url" 2>/dev/null) || true
    if [ "$http_code" = "200" ] || [ "$http_code" = "400" ]; then
      ACTIVE_ENDPOINTS+=("$url")
    fi
  fi
done

if [ ${#ACTIVE_ENDPOINTS[@]} -eq 0 ]; then
  echo "[*] No GraphQL endpoints found. Checking main target..." >&2
  ACTIVE_ENDPOINTS+=("$TARGET")
fi

for endpoint in "${ACTIVE_ENDPOINTS[@]}"; do
  echo "[*] Testing endpoint: $endpoint" >&2

  RESULT=$(test_introspection "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_batch_query "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_deep_nesting "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_alias_bruteforce "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_field_suggestion "$endpoint")
  FINDINGS+=("$RESULT")

  RESULT=$(test_type_query "$endpoint")
  FINDINGS+=("$RESULT")
done

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
ENDPOINTS_FOUND=$(printf '%s\n' "${ACTIVE_ENDPOINTS[@]}" | jq -R . | jq -s .)

cat > "$OUTPUT_DIR/graphql_vuln_results.json" <<EOF
{
  "scan_type": "graphql_vuln_check",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "summary": {
    "endpoints_found": ${#ACTIVE_ENDPOINTS[@]},
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT
  },
  "endpoints": $ENDPOINTS_FOUND,
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] GraphQL vulnerability check complete. Results: $OUTPUT_DIR/graphql_vuln_results.json" >&2
echo "[*] Vulnerable findings: $VULNERABLE_COUNT" >&2

exit 0
