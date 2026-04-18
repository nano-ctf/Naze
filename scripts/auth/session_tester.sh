#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Test session management security (fixation, invalidation, concurrency, cookie attributes, entropy).

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_LOGIN_URL      Login endpoint path (default: /api/auth/login)
  BB_LOGOUT_URL     Logout endpoint path (default: /api/auth/logout)
  BB_LOGIN_BODY     JSON body for login (default: {"username":"testuser","password":"testpass"})
  BB_SESSION_COOKIE Cookie name holding the session (default: auto-detected)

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

LOGIN_PATH="${BB_LOGIN_URL:-/api/auth/login}"
LOGOUT_PATH="${BB_LOGOUT_URL:-/api/auth/logout}"
LOGIN_BODY="${BB_LOGIN_BODY:-{\"username\":\"testuser\",\"password\":\"testpass\"}}"
LOGIN_URL="${TARGET}${LOGIN_PATH}"
LOGOUT_URL="${TARGET}${LOGOUT_PATH}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
COOKIE_JAR_PRE=$(mktemp)
COOKIE_JAR_POST=$(mktemp)
COOKIE_JAR_SECOND=$(mktemp)
HEADER_DUMP=$(mktemp)

trap 'rm -f "$COOKIE_JAR_PRE" "$COOKIE_JAR_POST" "$COOKIE_JAR_SECOND" "$HEADER_DUMP"' EXIT

# ── helper: extract Set-Cookie lines ─────────────────────────────────────────
extract_set_cookie() {
    grep -i "^set-cookie:" "$1" || true
}

# ── helper: extract session token value from cookie jar ──────────────────────
get_session_from_jar() {
    local jar="$1"
    # Netscape cookie format: domain flag path secure expiry name value
    grep -v "^#\|^$" "$jar" 2>/dev/null | awk '{print $6, $7}' | head -1 || true
}

# ── helper: compute entropy approximation ────────────────────────────────────
compute_entropy() {
    local token="$1"
    python3 -c "
import math, collections
s = '$token'
if not s:
    print('0.0')
else:
    freq = collections.Counter(s)
    total = len(s)
    entropy = -sum((c/total)*math.log2(c/total) for c in freq.values())
    print(f'{entropy * total:.2f}')
" 2>/dev/null || echo "0.0"
}

RESULTS=()

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 1: Session Fixation
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 1: Session Fixation"

# Get pre-login session (visit homepage to receive a session)
pre_response=$(curl -sk -c "$COOKIE_JAR_PRE" -D "$HEADER_DUMP" \
    --max-time 15 "$TARGET/" -o /dev/null -w "%{http_code}" 2>/dev/null || echo "0")

pre_set_cookie=$(extract_set_cookie "$HEADER_DUMP" | head -5 || true)
pre_session_name=$(grep -v "^#\|^$" "$COOKIE_JAR_PRE" 2>/dev/null | awk '{print $6}' | head -1 || true)
pre_session_value=$(grep -v "^#\|^$" "$COOKIE_JAR_PRE" 2>/dev/null | awk '{print $7}' | head -1 || true)

# Login with the pre-session cookie
post_response=$(curl -sk -b "$COOKIE_JAR_PRE" -c "$COOKIE_JAR_POST" \
    -X POST -H "Content-Type: application/json" \
    -d "$LOGIN_BODY" \
    --max-time 15 "$LOGIN_URL" -o /dev/null -w "%{http_code}" 2>/dev/null || echo "0")

post_session_value=$(grep -v "^#\|^$" "$COOKIE_JAR_POST" 2>/dev/null | awk '{print $7}' | head -1 || true)

fixation_vulnerable="unknown"
fixation_note=""
if [[ -n "$pre_session_value" && -n "$post_session_value" ]]; then
    if [[ "$pre_session_value" == "$post_session_value" ]]; then
        fixation_vulnerable="true"
        fixation_note="Session ID unchanged after login — session fixation vulnerability"
    else
        fixation_vulnerable="false"
        fixation_note="Session ID rotated after login — protected"
    fi
elif [[ -z "$pre_session_value" ]]; then
    fixation_note="No pre-login session cookie found; test inconclusive"
else
    fixation_note="No post-login session cookie found; test inconclusive"
fi

RESULTS+=("$(jq -n \
    --arg test "session_fixation" \
    --arg vulnerable "$fixation_vulnerable" \
    --arg pre_session "$pre_session_value" \
    --arg post_session "$post_session_value" \
    --arg note "$fixation_note" \
    '{test: $test, vulnerable: $vulnerable, pre_login_session: $pre_session, post_login_session: $post_session, note: $note}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 2: Session Invalidation After Logout
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 2: Session Invalidation After Logout"

post_session_cookie_name=$(grep -v "^#\|^$" "$COOKIE_JAR_POST" 2>/dev/null | awk '{print $6}' | head -1 || true)
post_session_cookie_val=$(grep -v "^#\|^$" "$COOKIE_JAR_POST" 2>/dev/null | awk '{print $7}' | head -1 || true)

logout_code="N/A"
if [[ -n "$post_session_cookie_val" ]]; then
    logout_code=$(curl -sk -b "$COOKIE_JAR_POST" \
        -X POST --max-time 15 "$LOGOUT_URL" \
        -o /dev/null -w "%{http_code}" 2>/dev/null || echo "0")

    # Try using the old session after logout
    reuse_code=$(curl -sk \
        -H "Cookie: ${post_session_cookie_name}=${post_session_cookie_val}" \
        --max-time 15 "${TARGET}/api/profile" \
        -o /dev/null -w "%{http_code}" 2>/dev/null || echo "0")

    invalidation_vulnerable="unknown"
    invalidation_note=""
    if [[ "$reuse_code" =~ ^2 ]]; then
        invalidation_vulnerable="true"
        invalidation_note="Old session token accepted after logout (HTTP $reuse_code)"
    elif [[ "$reuse_code" == "401" || "$reuse_code" == "403" ]]; then
        invalidation_vulnerable="false"
        invalidation_note="Old session properly invalidated (HTTP $reuse_code)"
    else
        invalidation_note="Ambiguous response after logout reuse: HTTP $reuse_code"
    fi
else
    invalidation_vulnerable="unknown"
    invalidation_note="No session token captured; skipping invalidation test"
    reuse_code="N/A"
fi

RESULTS+=("$(jq -n \
    --arg test "session_invalidation" \
    --arg vulnerable "$invalidation_vulnerable" \
    --arg logout_code "$logout_code" \
    --arg reuse_code "$reuse_code" \
    --arg note "$invalidation_note" \
    '{test: $test, vulnerable: $vulnerable, logout_status: $logout_code, reuse_status: $reuse_code, note: $note}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 3: Concurrent Sessions
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 3: Concurrent Sessions"

# Login a second time to get a second session
second_response=$(curl -sk -c "$COOKIE_JAR_SECOND" \
    -X POST -H "Content-Type: application/json" \
    -d "$LOGIN_BODY" \
    --max-time 15 "$LOGIN_URL" -o /dev/null -w "%{http_code}" 2>/dev/null || echo "0")

second_session=$(grep -v "^#\|^$" "$COOKIE_JAR_SECOND" 2>/dev/null | awk '{print $7}' | head -1 || true)

concurrent_note=""
concurrent_allowed="unknown"
if [[ -n "$post_session_cookie_val" && -n "$second_session" ]]; then
    if [[ "$post_session_cookie_val" != "$second_session" ]]; then
        concurrent_allowed="true"
        concurrent_note="Two distinct sessions active simultaneously — concurrent sessions allowed"
    else
        concurrent_allowed="unknown"
        concurrent_note="Sessions appear identical — may be same user or test inconclusive"
    fi
else
    concurrent_note="Could not capture two separate sessions"
fi

RESULTS+=("$(jq -n \
    --arg test "concurrent_sessions" \
    --arg allowed "$concurrent_allowed" \
    --arg session1 "$post_session_cookie_val" \
    --arg session2 "$second_session" \
    --arg note "$concurrent_note" \
    '{test: $test, concurrent_sessions_allowed: $allowed, session1: $session1, session2: $session2, note: $note}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 4: Cookie Attribute Analysis
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 4: Cookie Attribute Check"

HEADER_DUMP2=$(mktemp)
trap 'rm -f "$COOKIE_JAR_PRE" "$COOKIE_JAR_POST" "$COOKIE_JAR_SECOND" "$HEADER_DUMP" "$HEADER_DUMP2"' EXIT

curl -sk -D "$HEADER_DUMP2" --max-time 15 "$LOGIN_URL" \
    -X POST -H "Content-Type: application/json" \
    -d "$LOGIN_BODY" -o /dev/null 2>/dev/null || true

cookie_headers=$(grep -i "^set-cookie:" "$HEADER_DUMP2" || true)

COOKIE_CHECKS=()
while IFS= read -r cookie_line; do
    [[ -z "$cookie_line" ]] && continue
    cookie_val="${cookie_line#*: }"

    has_secure="false"
    has_httponly="false"
    samesite_val="missing"
    has_path="false"
    has_domain="false"

    [[ "$cookie_val" =~ [Ss]ecure ]] && has_secure="true"
    [[ "$cookie_val" =~ [Hh]ttp[Oo]nly ]] && has_httponly="true"
    [[ "$cookie_val" =~ [Ss]ame[Ss]ite=([A-Za-z]+) ]] && samesite_val="${BASH_REMATCH[1]}"
    [[ "$cookie_val" =~ [Pp]ath= ]] && has_path="true"
    [[ "$cookie_val" =~ [Dd]omain= ]] && has_domain="true"

    cookie_name=$(echo "$cookie_val" | cut -d= -f1 | xargs)

    COOKIE_CHECKS+=("$(jq -n \
        --arg name "$cookie_name" \
        --arg raw "$cookie_val" \
        --arg secure "$has_secure" \
        --arg httponly "$has_httponly" \
        --arg samesite "$samesite_val" \
        --arg path "$has_path" \
        --arg domain "$has_domain" \
        '{
            cookie_name: $name,
            attributes: {
                Secure: ($secure == "true"),
                HttpOnly: ($httponly == "true"),
                SameSite: $samesite,
                Path: ($path == "true"),
                Domain: ($domain == "true")
            },
            issues: (
                (if $secure != "true" then ["Missing Secure flag"] else [] end) +
                (if $httponly != "true" then ["Missing HttpOnly flag"] else [] end) +
                (if $samesite == "missing" then ["Missing SameSite attribute"] else [] end)
            ),
            raw: $raw
        }')")
done <<< "$cookie_headers"

if [[ ${#COOKIE_CHECKS[@]} -eq 0 ]]; then
    COOKIE_CHECKS+=('{"cookie_name":"none","note":"No Set-Cookie headers found"}')
fi

COOKIE_JSON=$(printf '%s\n' "${COOKIE_CHECKS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "cookie_attributes" \
    --argjson cookies "$COOKIE_JSON" \
    '{test: $test, cookies: $cookies}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 5: Session Token Entropy Analysis
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 5: Session Token Entropy Analysis"

entropy_results=()
for token in "$post_session_cookie_val" "$second_session"; do
    [[ -z "$token" ]] && continue
    token_len=${#token}
    entropy=$(compute_entropy "$token")

    charset="unknown"
    if [[ "$token" =~ ^[0-9a-f]+$ ]]; then charset="hex_lower";
    elif [[ "$token" =~ ^[0-9A-F]+$ ]]; then charset="hex_upper";
    elif [[ "$token" =~ ^[A-Za-z0-9+/=]+$ ]]; then charset="base64";
    elif [[ "$token" =~ ^[A-Za-z0-9_-]+$ ]]; then charset="base64url";
    elif [[ "$token" =~ ^[A-Za-z0-9]+$ ]]; then charset="alphanumeric"; fi

    weak="false"
    entropy_note=""
    if [[ "$token_len" -lt 16 ]]; then
        weak="true"; entropy_note="Token too short (< 16 chars)"
    fi
    if python3 -c "exit(0 if float('${entropy}') < 64 else 1)" 2>/dev/null; then
        weak="true"; entropy_note="${entropy_note:+$entropy_note; }Low entropy (< 64 bits)"
    fi

    entropy_results+=("$(jq -n \
        --arg token "$token" \
        --arg len "$token_len" \
        --arg entropy "$entropy" \
        --arg charset "$charset" \
        --arg weak "$weak" \
        --arg note "$entropy_note" \
        '{
            token_preview: ($token | .[0:8] + "..."),
            length: ($len | tonumber),
            estimated_entropy_bits: ($entropy | tonumber),
            charset: $charset,
            weak: ($weak == "true"),
            note: $note
        }')")
done

if [[ ${#entropy_results[@]} -eq 0 ]]; then
    entropy_results+=('{"note":"No session tokens captured for entropy analysis"}')
fi

ENTROPY_JSON=$(printf '%s\n' "${entropy_results[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "session_entropy" \
    --argjson analysis "$ENTROPY_JSON" \
    '{test: $test, entropy_analysis: $analysis}')")

# ── assemble final output ─────────────────────────────────────────────────────
RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')

OUTPUT_FILE="$OUTPUT_DIR/session_test_results.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson results "$RESULTS_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        tests: $results
    }' > "$OUTPUT_FILE"

echo "[+] Session test results saved to $OUTPUT_FILE"
exit 0
