#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Test password reset flow for token strength, expiry, rate limiting, Host injection, and user enumeration.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_RESET_URL         Password reset request endpoint path (default: /api/auth/forgot-password)
  BB_RESET_EMAIL       Known valid email address for testing
  BB_RESET_EMAIL_BAD   Non-existent email address for enumeration test
  BB_RESET_TOKEN_URL   Reset token consumption endpoint path (default: /api/auth/reset-password)
  BB_ATTACKER_HOST     Attacker-controlled hostname for Host-injection test (default: evil.attacker.com)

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

RESET_PATH="${BB_RESET_URL:-/api/auth/forgot-password}"
RESET_URL="${TARGET}${RESET_PATH}"
RESET_TOKEN_PATH="${BB_RESET_TOKEN_URL:-/api/auth/reset-password}"
RESET_TOKEN_URL="${TARGET}${RESET_TOKEN_PATH}"
VALID_EMAIL="${BB_RESET_EMAIL:-test@example.com}"
BAD_EMAIL="${BB_RESET_EMAIL_BAD:-nonexistent_$(date +%s)@notreal-domain.xyz}"
ATTACKER_HOST="${BB_ATTACKER_HOST:-evil.attacker.com}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

RESULTS=()

# ── helper: do a reset request, return status + body ─────────────────────────
do_reset_request() {
    local email="$1"
    shift
    local extra_args=("$@")
    local tmpbody
    tmpbody=$(mktemp)
    local http_code
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 \
        -X POST \
        -H "Content-Type: application/json" \
        -d "{\"email\":\"${email}\"}" \
        "${extra_args[@]}" \
        "$RESET_URL") || { rm -f "$tmpbody"; echo "0 "; return; }
    local body
    body=$(cat "$tmpbody")
    rm -f "$tmpbody"
    echo "$http_code $body"
}

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 1: User Enumeration via Response Differences
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 1: User Enumeration"

read -r valid_code valid_body <<< "$(do_reset_request "$VALID_EMAIL")"
sleep 1
read -r invalid_code invalid_body <<< "$(do_reset_request "$BAD_EMAIL")"

enum_vulnerable="unknown"
enum_note=""

if [[ "$valid_code" != "$invalid_code" ]]; then
    enum_vulnerable="true"
    enum_note="Different HTTP status codes: valid=$valid_code vs invalid=$invalid_code"
elif [[ ${#valid_body} -ne ${#invalid_body} ]]; then
    diff_bytes=$(( ${#valid_body} - ${#invalid_body} ))
    diff_bytes=${diff_bytes#-}
    if [[ "$diff_bytes" -gt 5 ]]; then
        enum_vulnerable="true"
        enum_note="Response body size differs by ${diff_bytes} bytes — user enumerable"
    else
        enum_vulnerable="false"
        enum_note="Response size difference negligible ($diff_bytes bytes)"
    fi
else
    enum_vulnerable="false"
    enum_note="Status codes and body sizes identical — no obvious enumeration"
fi

RESULTS+=("$(jq -n \
    --arg test "user_enumeration" \
    --arg vulnerable "$enum_vulnerable" \
    --arg valid_code "$valid_code" \
    --arg invalid_code "$invalid_code" \
    --arg valid_body_len "${#valid_body}" \
    --arg invalid_body_len "${#invalid_body}" \
    --arg note "$enum_note" \
    '{
        test: $test,
        vulnerable: ($vulnerable == "true"),
        valid_email_status: $valid_code,
        invalid_email_status: $invalid_code,
        valid_body_length: ($valid_body_len | tonumber),
        invalid_body_length: ($invalid_body_len | tonumber),
        note: $note
    }')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 2: Host Header Injection
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 2: Host Header Injection"

HOST_DUMP=$(mktemp)
trap 'rm -f "$HOST_DUMP"' EXIT

host_code=$(curl -sk -o "$HOST_DUMP" -w "%{http_code}" \
    --max-time 15 \
    -X POST \
    -H "Content-Type: application/json" \
    -H "Host: $ATTACKER_HOST" \
    -H "X-Forwarded-Host: $ATTACKER_HOST" \
    -H "X-Host: $ATTACKER_HOST" \
    -d "{\"email\":\"${VALID_EMAIL}\"}" \
    "$RESET_URL") || host_code="0"

host_body=$(cat "$HOST_DUMP")
host_vuln="manual_verification_required"
host_note="Send a real reset request; check if the link in the email contains $ATTACKER_HOST"

# Check response for attacker domain reflection
if echo "$host_body" | grep -qi "$ATTACKER_HOST" 2>/dev/null; then
    host_vuln="true"
    host_note="Attacker host ($ATTACKER_HOST) reflected in API response — likely in reset link"
fi

RESULTS+=("$(jq -n \
    --arg test "host_header_injection" \
    --arg vulnerable "$host_vuln" \
    --arg attacker_host "$ATTACKER_HOST" \
    --arg status "$host_code" \
    --arg note "$host_note" \
    '{
        test: $test,
        vulnerable: $vulnerable,
        attacker_host_used: $attacker_host,
        response_status: $status,
        note: $note
    }')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 3: Rate Limiting on Reset Requests
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 3: Rate Limiting"

RATE_RESPONSES=()
RATE_LIMITED=false
RATE_LIMIT_AT=0

for i in $(seq 1 10); do
    r=$(do_reset_request "$VALID_EMAIL")
    code="${r%% *}"
    if [[ "$code" == "429" || "$code" == "429" ]]; then
        RATE_LIMITED=true
        RATE_LIMIT_AT=$i
        break
    fi
    RATE_RESPONSES+=("$code")
    sleep 0.3
done

rate_note=""
if $RATE_LIMITED; then
    rate_note="Rate limit triggered after ${RATE_LIMIT_AT} requests"
else
    rate_note="No rate limit detected after ${#RATE_RESPONSES[@]} rapid requests"
fi

RESULTS+=("$(jq -n \
    --arg test "rate_limiting" \
    --argjson rate_limited "$RATE_LIMITED" \
    --arg rate_limit_at "$RATE_LIMIT_AT" \
    --arg requests_sent "${#RATE_RESPONSES[@]}" \
    --arg note "$rate_note" \
    '{
        test: $test,
        rate_limited: $rate_limited,
        limit_triggered_at_request: ($rate_limit_at | tonumber),
        requests_sent: ($requests_sent | tonumber),
        note: $note
    }')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 4: Reset Token Strength Analysis
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 4: Reset Token Strength"

# Try to extract token from reset URL patterns in responses
token_strength_note="Token extraction from email link is not automated. Provide token via BB_RESET_TOKEN env var for strength analysis."
token_len=0
token_entropy=0.0
token_charset="unknown"
token_weak="unknown"

if [[ -n "${BB_RESET_TOKEN:-}" ]]; then
    tok="$BB_RESET_TOKEN"
    token_len=${#tok}
    token_entropy=$(python3 -c "
import math, collections
s = '$tok'
freq = collections.Counter(s)
total = len(s)
entropy = -sum((c/total)*math.log2(c/total) for c in freq.values())
print(f'{entropy * total:.2f}')
" 2>/dev/null || echo "0.0")

    if [[ "$tok" =~ ^[0-9a-f]+$ ]]; then token_charset="hex_lower";
    elif [[ "$tok" =~ ^[A-Za-z0-9+/=]+$ ]]; then token_charset="base64";
    elif [[ "$tok" =~ ^[0-9]+$ ]]; then token_charset="numeric_only"; fi

    token_weak="false"
    token_strength_note=""
    if [[ "$token_len" -lt 20 ]]; then
        token_weak="true"; token_strength_note="Token too short (< 20 chars); "
    fi
    if python3 -c "exit(0 if float('${token_entropy}') < 64 else 1)" 2>/dev/null; then
        token_weak="true"; token_strength_note="${token_strength_note}Low entropy (< 64 bits)"
    fi
    if [[ "$token_charset" == "numeric_only" ]]; then
        token_weak="true"; token_strength_note="${token_strength_note}; Numeric-only token is predictable"
    fi
fi

RESULTS+=("$(jq -n \
    --arg test "token_strength" \
    --arg token_weak "$token_weak" \
    --arg token_len "$token_len" \
    --arg token_entropy "$token_entropy" \
    --arg token_charset "$token_charset" \
    --arg note "$token_strength_note" \
    '{
        test: $test,
        token_weak: $token_weak,
        token_length: ($token_len | tonumber),
        estimated_entropy_bits: ($token_entropy | tonumber),
        charset: $token_charset,
        note: $note
    }')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 5: Token Expiry / Reuse
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 5: Token Expiry / Reuse"

reuse_note="Cannot test token reuse without a captured reset token. Set BB_RESET_TOKEN to enable."
reuse_code1="N/A"
reuse_code2="N/A"
reuse_vulnerable="unknown"

if [[ -n "${BB_RESET_TOKEN:-}" ]]; then
    tok="$BB_RESET_TOKEN"
    NEW_PASS="NewP@ssw0rd_$(date +%s)"
    RESET_BODY="{\"token\":\"${tok}\",\"password\":\"${NEW_PASS}\"}"

    reuse_code1=$(curl -sk -o /dev/null -w "%{http_code}" \
        --max-time 15 -X POST \
        -H "Content-Type: application/json" \
        -d "$RESET_BODY" "$RESET_TOKEN_URL") || reuse_code1="0"

    sleep 1

    # Attempt second use of same token
    reuse_code2=$(curl -sk -o /dev/null -w "%{http_code}" \
        --max-time 15 -X POST \
        -H "Content-Type: application/json" \
        -d "$RESET_BODY" "$RESET_TOKEN_URL") || reuse_code2="0"

    if [[ "$reuse_code2" =~ ^2 ]]; then
        reuse_vulnerable="true"
        reuse_note="Token accepted on second use — no single-use enforcement"
    elif [[ "$reuse_code2" == "400" || "$reuse_code2" == "410" || "$reuse_code2" == "404" ]]; then
        reuse_vulnerable="false"
        reuse_note="Token correctly rejected on second use (HTTP $reuse_code2)"
    else
        reuse_note="Ambiguous reuse response: HTTP $reuse_code2"
    fi
fi

RESULTS+=("$(jq -n \
    --arg test "token_expiry_reuse" \
    --arg vulnerable "$reuse_vulnerable" \
    --arg first_use_code "$reuse_code1" \
    --arg second_use_code "$reuse_code2" \
    --arg note "$reuse_note" \
    '{
        test: $test,
        reuse_vulnerable: $vulnerable,
        first_use_status: $first_use_code,
        second_use_status: $second_use_code,
        note: $note
    }')")

# ── final output ──────────────────────────────────────────────────────────────
RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
OUTPUT_FILE="$OUTPUT_DIR/password_reset_results.json"

jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson results "$RESULTS_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        tests: $results
    }' > "$OUTPUT_FILE"

echo "[+] Password reset test results saved to $OUTPUT_FILE"
exit 0
