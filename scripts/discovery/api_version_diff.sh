#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Detect API version differences: missing authorization checks, extra fields, legacy endpoints.

Arguments:
  target      Base URL of the target (e.g., https://api.example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER       Bearer token for authenticated requests
  BB_API_VERSIONS     Colon-separated versions to test (default: v1:v2:v3:v4)
  BB_API_BASE_PATHS   Colon-separated base path prefixes to try (default: /api:/api/rest:/rest)
  BB_TEST_ENDPOINTS   Colon-separated additional endpoint paths to compare across versions

Exit codes:
  0  Success
  1  General error
  3  Rate limited
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

[[ $# -lt 2 ]] && usage

TARGET="${1%/}"
OUTPUT_DIR="$2"

for tool in curl jq python3; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

TOKEN_USER="${BB_TOKEN_USER:-}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

IFS=':' read -ra VERSIONS <<< "${BB_API_VERSIONS:-v1:v2:v3:v4}"
IFS=':' read -ra BASE_PATHS <<< "${BB_API_BASE_PATHS:-/api:/api/rest:/rest:}"

# Common endpoint paths to probe across versions
COMMON_ENDPOINTS=(
    "/users"
    "/user"
    "/profile"
    "/me"
    "/account"
    "/admin"
    "/admin/users"
    "/settings"
    "/config"
    "/health"
    "/status"
    "/info"
    "/version"
    "/docs"
    "/swagger"
    "/openapi.json"
    "/reports"
    "/logs"
    "/analytics"
)

if [[ -n "${BB_TEST_ENDPOINTS:-}" ]]; then
    IFS=':' read -ra EXTRA_EPS <<< "$BB_TEST_ENDPOINTS"
    COMMON_ENDPOINTS+=("${EXTRA_EPS[@]}")
fi

AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

# ── helper: probe a URL and return code + body size + field count ──────────────
probe_url() {
    local url="$1"
    local tmpbody
    tmpbody=$(mktemp)
    local http_code
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 \
        "${AUTH_ARGS[@]}" "$url" 2>/dev/null || echo "0")
    local body_len
    body_len=$(wc -c < "$tmpbody" || echo "0")
    local body
    body=$(cat "$tmpbody")
    rm -f "$tmpbody"

    # Attempt JSON field count
    local field_count=0
    if echo "$body" | jq empty 2>/dev/null; then
        field_count=$(echo "$body" | jq 'if type == "array" then (.[0] | keys | length) elif type == "object" then (keys | length) else 0 end' 2>/dev/null || echo "0")
    fi

    echo "$http_code $body_len $field_count"
}

# ── Step 1: Discover which version+base combinations exist ────────────────────
echo "[*] Step 1: Discovering active API versions..."

declare -A ACTIVE_VERSIONS=()
VERSION_DISCOVERY=()

for base in "${BASE_PATHS[@]}"; do
    for ver in "${VERSIONS[@]}"; do
        version_root="${TARGET}${base}/${ver}"
        # Also try without trailing version segment (base only)
        code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
            "${AUTH_ARGS[@]}" "${version_root}/" 2>/dev/null || echo "0")

        exists="false"
        [[ "$code" =~ ^(2|3|4[^0][0-9]|401|403) ]] && exists="true"

        # 404 on /vN/ is not conclusive — probe a known sub-path
        if [[ "$exists" == "false" || "$code" == "404" ]]; then
            code2=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
                "${AUTH_ARGS[@]}" "${version_root}/users" 2>/dev/null || echo "0")
            [[ "$code2" =~ ^(2|401|403) ]] && exists="true" && code="$code2"
        fi

        if [[ "$exists" == "true" ]]; then
            key="${base}/${ver}"
            ACTIVE_VERSIONS["$key"]="$version_root"
            VERSION_DISCOVERY+=("$(jq -n \
                --arg base "$base" \
                --arg ver "$ver" \
                --arg root "$version_root" \
                --arg status "$code" \
                '{base_path: $base, version: $ver, root_url: $root, probe_status: $status}')")
            echo "[+] Found: $version_root (HTTP $code)"
        fi
    done
done

DISC_JSON=$(printf '%s\n' "${VERSION_DISCOVERY[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')

# ── Step 2: Compare endpoints across versions ─────────────────────────────────
echo "[*] Step 2: Comparing endpoints across versions..."

ENDPOINT_COMPARISONS=()
declare -A VER_KEYS=()
mapfile -t ACTIVE_KEYS < <(printf '%s\n' "${!ACTIVE_VERSIONS[@]}" | sort)

for ep in "${COMMON_ENDPOINTS[@]}"; do
    EP_VERSION_DATA=()
    STATUSES=()
    SIZES=()
    FIELD_COUNTS=()

    for key in "${ACTIVE_KEYS[@]:-}"; do
        [[ -z "$key" ]] && continue
        root="${ACTIVE_VERSIONS[$key]}"
        full_url="${root}${ep}"
        result=$(probe_url "$full_url")
        http_code="${result%% *}"
        rest="${result#* }"
        body_len="${rest%% *}"
        field_count="${rest#* }"

        STATUSES+=("$http_code")
        SIZES+=("$body_len")
        FIELD_COUNTS+=("$field_count")

        EP_VERSION_DATA+=("$(jq -n \
            --arg version_key "$key" \
            --arg url "$full_url" \
            --arg status "$http_code" \
            --arg size "$body_len" \
            --arg fields "$field_count" \
            '{version: $version_key, url: $url, status: $status, body_size: ($size | tonumber), field_count: ($fields | tonumber)}')")
        sleep 0.2
    done

    [[ ${#EP_VERSION_DATA[@]} -lt 2 ]] && continue

    # Analyze differences
    EP_JSON=$(printf '%s\n' "${EP_VERSION_DATA[@]}" | jq -s '.')

    # Interesting if:
    # - different status codes across versions (esp. newer=403/old=200 → auth bypass)
    # - different field counts (information leakage in older version)
    status_unique=$(printf '%s\n' "${STATUSES[@]}" | sort -u | wc -l)
    field_unique=$(printf '%s\n' "${FIELD_COUNTS[@]}" | sort -u | wc -l)

    interesting="false"
    finding=""

    if [[ "$status_unique" -gt 1 ]]; then
        interesting="true"
        finding="Status codes differ across versions — possible missing auth check in older version"
    fi
    if [[ "$field_unique" -gt 1 ]]; then
        interesting="true"
        finding="${finding:+$finding; }Field counts differ across versions — possible information leakage in older version"
    fi

    # Check for 200 in old + 403 in new (classic auth bypass in old API)
    has_200=false
    has_403_or_401=false
    for s in "${STATUSES[@]}"; do
        [[ "$s" =~ ^2 ]] && has_200=true
        [[ "$s" == "401" || "$s" == "403" ]] && has_403_or_401=true
    done
    if $has_200 && $has_403_or_401; then
        interesting="true"
        finding="${finding:+$finding; }CRITICAL: Some versions return 200 while others return 401/403 — auth bypass candidate"
    fi

    ENDPOINT_COMPARISONS+=("$(jq -n \
        --arg ep "$ep" \
        --argjson versions "$EP_JSON" \
        --argjson interesting "$interesting" \
        --arg finding "$finding" \
        '{endpoint: $ep, versions: $versions, interesting: $interesting, finding: $finding}')")
done

COMP_JSON=$(printf '%s\n' "${ENDPOINT_COMPARISONS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
INTERESTING_COUNT=$(echo "$COMP_JSON" | jq '[.[] | select(.interesting == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/api_version_diff_results.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson versions_tested "$(printf '%s\n' "${VERSIONS[@]}" | jq -R . | jq -s .)" \
    --argjson discovered "$DISC_JSON" \
    --argjson comparisons "$COMP_JSON" \
    --argjson interesting_count "$INTERESTING_COUNT" \
    '{
        target: $target,
        timestamp: $timestamp,
        versions_tested: $versions_tested,
        discovered_versions: $discovered,
        summary: {
            active_version_paths: ($discovered | length),
            endpoints_compared: ($comparisons | length),
            interesting_findings: $interesting_count
        },
        interesting_findings: ($comparisons | map(select(.interesting == true))),
        all_comparisons: $comparisons
    }' > "$OUTPUT_FILE"

echo "[+] API version diff results saved to $OUTPUT_FILE"
echo "[+] Interesting findings: $INTERESTING_COUNT"
exit 0
