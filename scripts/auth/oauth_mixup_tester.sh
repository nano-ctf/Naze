#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Test for OAuth Mix-Up attacks and JWT Audience Confusion vulnerabilities.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_IDP_A      JWT/access token issued by IdP-A
  BB_TOKEN_IDP_B      JWT/access token issued by IdP-B
  BB_IDP_A_URL        IdP-A base URL
  BB_IDP_B_URL        IdP-B base URL
  BB_API_RESOURCE     API resource endpoint to test (default: /api/me or /api/profile)
  BB_TOKEN_USER       A generic user token for audience confusion tests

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

TOKEN_A="${BB_TOKEN_IDP_A:-}"
TOKEN_B="${BB_TOKEN_IDP_B:-}"
IDP_A_URL="${BB_IDP_A_URL:-}"
IDP_B_URL="${BB_IDP_B_URL:-}"
API_RESOURCE="${BB_API_RESOURCE:-/api/me}"
TOKEN_USER="${BB_TOKEN_USER:-}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

RESULTS=()

# ── helper: decode JWT payload (no signature validation) ─────────────────────
decode_jwt_payload() {
    local jwt="$1"
    python3 -c "
import base64, json, sys
parts = '$jwt'.split('.')
if len(parts) < 2:
    print('{}')
    sys.exit(0)
payload = parts[1]
payload += '=' * (4 - len(payload) % 4)
try:
    decoded = base64.urlsafe_b64decode(payload)
    print(decoded.decode('utf-8'))
except Exception as e:
    print('{}')
" 2>/dev/null || echo "{}"
}

# ── helper: make authenticated request ───────────────────────────────────────
do_authed_request() {
    local url="$1"
    local token="$2"
    local tmpbody
    tmpbody=$(mktemp)
    local http_code
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 \
        -H "Authorization: Bearer $token" \
        "$url") || { rm -f "$tmpbody"; echo "0 "; return; }
    local body
    body=$(cat "$tmpbody")
    rm -f "$tmpbody"
    echo "$http_code $body"
}

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 1: IdP Detection (Multiple IdP Discovery)
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 1: Multiple IdP Detection"

IDP_ENDPOINTS=()
IDP_CONFIGS=()
for path in \
    "/.well-known/openid-configuration" \
    "/auth/.well-known/openid-configuration" \
    "/oauth2/.well-known/openid-configuration" \
    "/.well-known/oauth-authorization-server" \
    "/sso/.well-known/openid-configuration"; do
    code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 "${TARGET}${path}" 2>/dev/null || echo "0")
    if [[ "$code" =~ ^2 ]]; then
        IDP_ENDPOINTS+=("${TARGET}${path}")
    fi
done

# Parse token issuers to identify IdPs
IDP_ISSUERS=()
for token in "$TOKEN_A" "$TOKEN_B" "$TOKEN_USER"; do
    [[ -z "$token" ]] && continue
    payload=$(decode_jwt_payload "$token")
    iss=$(echo "$payload" | jq -r '.iss // empty' 2>/dev/null || true)
    [[ -n "$iss" ]] && IDP_ISSUERS+=("$iss")
done

# Deduplicate issuers
UNIQUE_ISSUERS=()
declare -A seen_issuers=()
for iss in "${IDP_ISSUERS[@]:-}"; do
    [[ -z "${seen_issuers[$iss]:-}" ]] && UNIQUE_ISSUERS+=("$iss") && seen_issuers[$iss]=1
done

IDP_ENDPOINTS_JSON=$(printf '%s\n' "${IDP_ENDPOINTS[@]:-none}" | jq -R . | jq -s .)
IDP_ISSUERS_JSON=$(printf '%s\n' "${UNIQUE_ISSUERS[@]:-none}" | jq -R . | jq -s .)
multi_idp=$(( ${#UNIQUE_ISSUERS[@]} > 1 ))
[[ "$multi_idp" -eq 1 ]] && multi_idp_bool="true" || multi_idp_bool="false"

RESULTS+=("$(jq -n \
    --arg test "idp_detection" \
    --argjson discovery_endpoints "$IDP_ENDPOINTS_JSON" \
    --argjson token_issuers "$IDP_ISSUERS_JSON" \
    --argjson multiple_idps "$multi_idp_bool" \
    '{
        test: $test,
        oidc_discovery_endpoints_found: $discovery_endpoints,
        token_issuers_detected: $token_issuers,
        multiple_idps_configured: $multiple_idps
    }')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 2: Cross-IdP Token Submission (Mix-Up)
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 2: Cross-IdP Token Submission"

MIXUP_RESULTS=()
FULL_API_URL="${TARGET}${API_RESOURCE}"

if [[ -n "$TOKEN_A" && -n "$TOKEN_B" ]]; then
    # Send IdP-A token to target (which expects IdP-B tokens, or vice versa)
    result_a_on_b=$(do_authed_request "$FULL_API_URL" "$TOKEN_A")
    code_a_on_b="${result_a_on_b%% *}"
    body_a_on_b="${result_a_on_b#* }"

    result_b_on_a=$(do_authed_request "$FULL_API_URL" "$TOKEN_B")
    code_b_on_a="${result_b_on_a%% *}"

    mixup_vuln="false"
    mixup_note=""
    if [[ "$code_a_on_b" =~ ^2 ]]; then
        mixup_vuln="true"
        mixup_note="IdP-A token accepted at target — cross-IdP token confusion (Mix-Up)"
    fi

    payload_a=$(decode_jwt_payload "$TOKEN_A")
    payload_b=$(decode_jwt_payload "$TOKEN_B")
    iss_a=$(echo "$payload_a" | jq -r '.iss // "unknown"' 2>/dev/null || echo "unknown")
    iss_b=$(echo "$payload_b" | jq -r '.iss // "unknown"' 2>/dev/null || echo "unknown")

    MIXUP_RESULTS+=("$(jq -n \
        --arg endpoint "$FULL_API_URL" \
        --arg iss_a "$iss_a" \
        --arg iss_b "$iss_b" \
        --arg code_a_on_b "$code_a_on_b" \
        --arg code_b_on_a "$code_b_on_a" \
        --argjson vulnerable "$mixup_vuln" \
        --arg note "$mixup_note" \
        '{
            endpoint: $endpoint,
            idp_a_issuer: $iss_a,
            idp_b_issuer: $iss_b,
            idp_a_token_at_target_status: $code_a_on_b,
            idp_b_token_at_target_status: $code_b_on_a,
            mixup_vulnerable: $vulnerable,
            note: $note
        }')")
else
    MIXUP_RESULTS+=('{"note":"Set BB_TOKEN_IDP_A and BB_TOKEN_IDP_B to test cross-IdP token submission"}')
fi

MIXUP_JSON=$(printf '%s\n' "${MIXUP_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "cross_idp_token_submission" \
    --argjson results "$MIXUP_JSON" \
    '{test: $test, results: $results}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 3: JWT Audience (aud) Confusion
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 3: JWT Audience Confusion"

AUD_RESULTS=()

for token in "$TOKEN_A" "$TOKEN_B" "$TOKEN_USER"; do
    [[ -z "$token" ]] && continue
    payload=$(decode_jwt_payload "$token")
    aud=$(echo "$payload" | jq -r '.aud // empty' 2>/dev/null || true)
    iss=$(echo "$payload" | jq -r '.iss // "unknown"' 2>/dev/null || echo "unknown")

    aud_is_array="false"
    aud_count=0
    aud_values=""
    if [[ -n "$aud" ]]; then
        aud_type=$(echo "$payload" | jq -r '.aud | type' 2>/dev/null || echo "string")
        if [[ "$aud_type" == "array" ]]; then
            aud_is_array="true"
            aud_count=$(echo "$payload" | jq '.aud | length' 2>/dev/null || echo "0")
            aud_values=$(echo "$payload" | jq -r '.aud[]' 2>/dev/null | tr '\n' ',' | sed 's/,$//' || echo "")
        else
            aud_count=1
            aud_values="$aud"
        fi
    fi

    risk="low"
    aud_note=""
    if [[ "$aud_is_array" == "true" && "$aud_count" -gt 1 ]]; then
        risk="medium"
        aud_note="JWT aud is an array with $aud_count values — recipient must validate it accepts only intended audiences"
    fi
    if [[ -z "$aud" ]]; then
        risk="high"
        aud_note="JWT has no aud claim — any service accepting JWTs from this issuer may accept it"
    fi

    token_preview="${token:0:20}..."
    AUD_RESULTS+=("$(jq -n \
        --arg token_preview "$token_preview" \
        --arg issuer "$iss" \
        --arg aud_value "$aud_values" \
        --argjson aud_is_array "$aud_is_array" \
        --arg aud_count "$aud_count" \
        --arg risk "$risk" \
        --arg note "$aud_note" \
        '{
            token_preview: $token_preview,
            issuer: $issuer,
            aud: $aud_value,
            aud_is_array: $aud_is_array,
            aud_count: ($aud_count | tonumber),
            audience_confusion_risk: $risk,
            note: $note
        }')")
done

if [[ ${#AUD_RESULTS[@]} -eq 0 ]]; then
    AUD_RESULTS+=('{"note":"No tokens provided for audience analysis. Set BB_TOKEN_IDP_A/B or BB_TOKEN_USER."}')
fi

AUD_JSON=$(printf '%s\n' "${AUD_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "jwt_audience_confusion" \
    --argjson results "$AUD_JSON" \
    '{test: $test, results: $results}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 4: Authorization/Token Endpoint Mismatch
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 4: Authorization/Token Endpoint Mismatch"

MISMATCH_RESULTS=()

for disc_path in "/.well-known/openid-configuration" "/.well-known/oauth-authorization-server"; do
    tmpbody=$(mktemp)
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 "${TARGET}${disc_path}" 2>/dev/null || echo "0")
    body=$(cat "$tmpbody")
    rm -f "$tmpbody"

    [[ "$http_code" =~ ^2 ]] || continue

    auth_ep=$(echo "$body" | jq -r '.authorization_endpoint // empty' 2>/dev/null || true)
    token_ep=$(echo "$body" | jq -r '.token_endpoint // empty' 2>/dev/null || true)
    issuer=$(echo "$body" | jq -r '.issuer // empty' 2>/dev/null || true)

    mismatch="false"
    mismatch_note=""

    if [[ -n "$auth_ep" && -n "$token_ep" ]]; then
        auth_host=$(echo "$auth_ep" | python3 -c "import sys,urllib.parse; u=urllib.parse.urlparse(sys.stdin.read().strip()); print(u.netloc)" 2>/dev/null || echo "")
        token_host=$(echo "$token_ep" | python3 -c "import sys,urllib.parse; u=urllib.parse.urlparse(sys.stdin.read().strip()); print(u.netloc)" 2>/dev/null || echo "")
        issuer_host=$(echo "$issuer" | python3 -c "import sys,urllib.parse; u=urllib.parse.urlparse(sys.stdin.read().strip()); print(u.netloc)" 2>/dev/null || echo "")

        if [[ -n "$auth_host" && -n "$token_host" && "$auth_host" != "$token_host" ]]; then
            mismatch="true"
            mismatch_note="authorization_endpoint ($auth_host) and token_endpoint ($token_host) are on different hosts — Mix-Up risk"
        fi
        if [[ -n "$issuer_host" && -n "$token_host" && "$issuer_host" != "$token_host" ]]; then
            mismatch="true"
            mismatch_note="${mismatch_note:+$mismatch_note; }token_endpoint host ($token_host) differs from issuer host ($issuer_host)"
        fi
    fi

    MISMATCH_RESULTS+=("$(jq -n \
        --arg discovery_path "$disc_path" \
        --arg issuer "$issuer" \
        --arg auth_endpoint "$auth_ep" \
        --arg token_endpoint "$token_ep" \
        --argjson mismatch "$mismatch" \
        --arg note "$mismatch_note" \
        '{
            discovery_path: $discovery_path,
            issuer: $issuer,
            authorization_endpoint: $auth_endpoint,
            token_endpoint: $token_endpoint,
            endpoint_mismatch: $mismatch,
            note: $note
        }')")
done

if [[ ${#MISMATCH_RESULTS[@]} -eq 0 ]]; then
    MISMATCH_RESULTS+=('{"note":"No OIDC/OAuth discovery documents found for endpoint mismatch analysis"}')
fi

MISMATCH_JSON=$(printf '%s\n' "${MISMATCH_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "endpoint_mismatch" \
    --argjson results "$MISMATCH_JSON" \
    '{test: $test, results: $results}')")

# ── final output ──────────────────────────────────────────────────────────────
RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
OUTPUT_FILE="$OUTPUT_DIR/oauth_mixup_results.json"

jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson results "$RESULTS_JSON" \
    '{target: $target, timestamp: $timestamp, tests: $results}' > "$OUTPUT_FILE"

echo "[+] OAuth Mix-Up test results saved to $OUTPUT_FILE"
exit 0
