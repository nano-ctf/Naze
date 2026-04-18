#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir> [endpoints_file]

Test state-changing endpoints for CSRF vulnerabilities.

Arguments:
  target          Base URL of the target (e.g., https://example.com)
  output_dir      Directory for output files
  endpoints_file  File with state-changing endpoints (one per line, format: METHOD /path);
                  if omitted uses BB_CSRF_ENDPOINTS_FILE env var

Environment variables:
  BB_TOKEN_USER        Bearer token for authenticated user session
  BB_CSRF_TOKEN        A valid CSRF token (for cross-session substitution test)
  BB_CSRF_TOKEN_ALT    A CSRF token from a different session
  BB_CSRF_ENDPOINTS_FILE  Path to endpoints file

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
ENDPOINTS_FILE="${3:-${BB_CSRF_ENDPOINTS_FILE:-}}"

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

TOKEN_USER="${BB_TOKEN_USER:-}"
CSRF_TOKEN="${BB_CSRF_TOKEN:-}"
CSRF_TOKEN_ALT="${BB_CSRF_TOKEN_ALT:-}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# ── build endpoint list ───────────────────────────────────────────────────────
declare -a ENDPOINTS=()
if [[ -n "$ENDPOINTS_FILE" && -f "$ENDPOINTS_FILE" ]]; then
    while IFS= read -r line; do
        [[ -z "$line" || "$line" =~ ^# ]] && continue
        ENDPOINTS+=("$line")
    done < "$ENDPOINTS_FILE"
fi

if [[ ${#ENDPOINTS[@]} -eq 0 ]]; then
    echo "[WARN] No endpoints file; using default state-changing paths." >&2
    ENDPOINTS=(
        "POST /api/user/update"
        "POST /api/user/password"
        "POST /api/user/email"
        "POST /api/account/delete"
        "POST /api/transfer"
        "POST /api/settings"
        "PUT /api/profile"
        "DELETE /api/account"
    )
fi

# ── helper: make a state-change request ──────────────────────────────────────
# Returns HTTP status code
do_csrf_request() {
    local method="$1"
    local url="$2"
    local content_type="$3"
    local body="$4"
    shift 4
    local extra_headers=("$@")

    local args=(-sk -o /dev/null -w "%{http_code}"
        --max-time 15
        -X "$method"
        -H "Content-Type: $content_type"
        -d "$body")

    if [[ -n "$TOKEN_USER" ]]; then
        args+=(-H "Authorization: Bearer $TOKEN_USER")
    fi

    for h in "${extra_headers[@]}"; do
        args+=(-H "$h")
    done

    curl "${args[@]}" "$url" 2>/dev/null || echo "0"
}

# ── determine if a status indicates success (CSRF exploit worked) ─────────────
is_success() {
    local code="$1"
    [[ "$code" =~ ^(2[0-9][0-9]|302|301) ]]
}

# ── main test loop ────────────────────────────────────────────────────────────
ENDPOINT_RESULTS=()

for ep_line in "${ENDPOINTS[@]}"; do
    METHOD=$(echo "$ep_line" | awk '{print $1}')
    EP_PATH=$(echo "$ep_line" | awk '{print $2}')

    if [[ "$EP_PATH" =~ ^https?:// ]]; then
        full_url="$EP_PATH"
    else
        full_url="${TARGET}${EP_PATH}"
    fi

    echo "[*] Testing CSRF on: $METHOD $full_url"

    CSRF_TESTS=()

    # Baseline: valid CSRF token (control)
    BASELINE_BODY="{\"data\":\"test\",\"_csrf\":\"${CSRF_TOKEN}\"}"
    baseline_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" "$BASELINE_BODY")

    # ── Sub-test A: No CSRF token ─────────────────────────────────────────────
    no_token_body='{"data":"test"}'
    no_token_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" "$no_token_body")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "no_csrf_token" \
        --arg status "$no_token_code" \
        --argjson vulnerable "$(is_success "$no_token_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test B: Empty CSRF token ──────────────────────────────────────────
    empty_token_body='{"data":"test","_csrf":""}'
    empty_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" "$empty_token_body")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "empty_csrf_token" \
        --arg status "$empty_code" \
        --argjson vulnerable "$(is_success "$empty_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test C: Cross-session CSRF token ─────────────────────────────────
    cross_session_code="N/A"
    cross_session_vulnerable="false"
    if [[ -n "$CSRF_TOKEN_ALT" ]]; then
        cross_body="{\"data\":\"test\",\"_csrf\":\"${CSRF_TOKEN_ALT}\"}"
        cross_session_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" "$cross_body")
        is_success "$cross_session_code" && cross_session_vulnerable="true" || true
    fi
    CSRF_TESTS+=("$(jq -n \
        --arg variant "cross_session_csrf_token" \
        --arg status "$cross_session_code" \
        --argjson vulnerable "$cross_session_vulnerable" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test D: No Referer header ─────────────────────────────────────────
    no_referer_body="{\"data\":\"test\",\"_csrf\":\"${CSRF_TOKEN}\"}"
    no_referer_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" \
        "$no_referer_body" "Referer:" "Origin:")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "no_referer_no_origin" \
        --arg status "$no_referer_code" \
        --argjson vulnerable "$(is_success "$no_referer_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test E: Wrong Origin ──────────────────────────────────────────────
    wrong_origin_code=$(do_csrf_request "$METHOD" "$full_url" "application/json" \
        "$no_referer_body" "Origin: https://evil.attacker.com" "Referer: https://evil.attacker.com/csrf.html")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "wrong_origin" \
        --arg status "$wrong_origin_code" \
        --argjson vulnerable "$(is_success "$wrong_origin_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test F: Content-Type downgrade ────────────────────────────────────
    form_body="data=test&_csrf=${CSRF_TOKEN}"
    ct_downgrade_code=$(do_csrf_request "$METHOD" "$full_url" \
        "application/x-www-form-urlencoded" "$form_body")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "content_type_downgrade_to_form" \
        --arg status "$ct_downgrade_code" \
        --argjson vulnerable "$(is_success "$ct_downgrade_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    # ── Sub-test G: Multipart without token ──────────────────────────────────
    mp_code=$(curl -sk -o /dev/null -w "%{http_code}" \
        --max-time 15 -X "$METHOD" \
        ${TOKEN_USER:+-H "Authorization: Bearer $TOKEN_USER"} \
        -F "data=test" \
        "$full_url" 2>/dev/null || echo "0")
    CSRF_TESTS+=("$(jq -n \
        --arg variant "multipart_no_csrf" \
        --arg status "$mp_code" \
        --argjson vulnerable "$(is_success "$mp_code" && echo true || echo false)" \
        '{variant: $variant, status: $status, vulnerable: $vulnerable}')")

    TESTS_JSON=$(printf '%s\n' "${CSRF_TESTS[@]}" | jq -s '.')
    ANY_VULN=$(echo "$TESTS_JSON" | jq 'any(.[]; .vulnerable == true)')

    ENDPOINT_RESULTS+=("$(jq -n \
        --arg ep "$EP_PATH" \
        --arg method "$METHOD" \
        --arg url "$full_url" \
        --arg baseline "$baseline_code" \
        --argjson vulnerable "$ANY_VULN" \
        --argjson tests "$TESTS_JSON" \
        '{
            endpoint: $ep,
            method: $method,
            url: $url,
            baseline_status: $baseline,
            csrf_vulnerable: $vulnerable,
            tests: $tests
        }')")

    sleep 0.5
done

ENDPOINTS_JSON=$(printf '%s\n' "${ENDPOINT_RESULTS[@]}" | jq -s '.')
VULN_COUNT=$(echo "$ENDPOINTS_JSON" | jq '[.[] | select(.csrf_vulnerable == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/csrf_results.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson vuln_count "$VULN_COUNT" \
    --argjson results "$ENDPOINTS_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        summary: {
            total_endpoints: ($results | length),
            vulnerable_endpoints: $vuln_count
        },
        results: $results
    }' > "$OUTPUT_FILE"

echo "[+] CSRF test results saved to $OUTPUT_FILE"
echo "[+] Vulnerable endpoints: $VULN_COUNT"
exit 0
