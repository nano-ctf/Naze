#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test OAuth 2.0 / OIDC flows for security vulnerabilities.

Arguments:
  target       OAuth authorization endpoint URL (e.g., https://auth.example.com/oauth/authorize)
  output_dir   Directory to store results

Options:
  -c <id>      Client ID
  -s <secret>  Client secret
  -r <url>     Registered redirect URI
  -t <url>     Token endpoint URL
  -i <url>     Token introspection endpoint
  -H <header>  Extra header (can be specified multiple times)
  -h           Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

CLIENT_ID=""
CLIENT_SECRET=""
REDIRECT_URI=""
TOKEN_ENDPOINT=""
INTROSPECT_ENDPOINT=""
EXTRA_HEADERS=()
TARGET=""
OUTPUT_DIR=""

while getopts ":c:s:r:t:i:H:h" opt; do
    case $opt in
        c) CLIENT_ID="$OPTARG" ;;
        s) CLIENT_SECRET="$OPTARG" ;;
        r) REDIRECT_URI="$OPTARG" ;;
        t) TOKEN_ENDPOINT="$OPTARG" ;;
        i) INTROSPECT_ENDPOINT="$OPTARG" ;;
        H) EXTRA_HEADERS+=("-H" "$OPTARG") ;;
        h) usage ;;
        :) echo "[ERROR] Option -$OPTARG requires an argument." >&2; exit 1 ;;
        \?) echo "[ERROR] Unknown option: -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))

TARGET="${1:-}"
OUTPUT_DIR="${2:-}"

if [[ -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    echo "[ERROR] target and output_dir are required." >&2
    usage
fi

# --- Tool check ---
if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/oauth_results.json"
RESPONSES_DIR="$OUTPUT_DIR/oauth_responses"
mkdir -p "$RESPONSES_DIR"

# Defaults
CLIENT_ID="${CLIENT_ID:-test_client}"
REDIRECT_URI="${REDIRECT_URI:-https://attacker.example.com/callback}"
TARGET_BASE=$(python3 -c "from urllib.parse import urlparse; u=urlparse('$TARGET'); print(f'{u.scheme}://{u.netloc}')" 2>/dev/null || echo "$TARGET")
TOKEN_ENDPOINT="${TOKEN_ENDPOINT:-$TARGET_BASE/oauth/token}"

CURL_ARGS=(-s -m 30 -L "${EXTRA_HEADERS[@]}")

FINDINGS=()

build_auth_url() {
    local EXTRA_PARAMS="${1:-}"
    python3 -c "
from urllib.parse import urlencode, urlparse, parse_qs
base = '$TARGET'
params = {
    'response_type': 'code',
    'client_id': '$CLIENT_ID',
    'redirect_uri': '$REDIRECT_URI',
    'scope': 'openid profile email',
}
$EXTRA_PARAMS
print(base + ('?' if '?' not in base else '&') + urlencode(params))
" 2>/dev/null || echo "$TARGET?response_type=code&client_id=$CLIENT_ID&redirect_uri=$REDIRECT_URI"
}

test_url() {
    local LABEL="$1"
    local URL="$2"
    local RESP_FILE="$RESPONSES_DIR/${LABEL}.txt"

    local HEADERS_FILE="$RESPONSES_DIR/${LABEL}_headers.txt"
    local HTTP_CODE
    HTTP_CODE=$(curl "${CURL_ARGS[@]}" \
        -D "$HEADERS_FILE" \
        -o "$RESP_FILE" \
        -w "%{http_code}" \
        "$URL" 2>/dev/null || echo "000")
    echo "$HTTP_CODE"
}

# --- Test 1: state parameter ---
echo "[INFO] Test 1: state parameter validation..." >&2

# No state
NO_STATE_URL=$(build_auth_url "params.pop('state', None)")
CODE_NO_STATE=$(test_url "no_state" "$NO_STATE_URL")
LOCATION_NO_STATE=$(grep -i "^location:" "$RESPONSES_DIR/no_state_headers.txt" 2>/dev/null | head -1 || true)
NO_STATE_VULN=false
# If server accepts request and redirects without state, CSRF possible
[[ "$CODE_NO_STATE" =~ ^(200|302|303)$ ]] && NO_STATE_VULN=true

# Empty state
EMPTY_STATE_URL="${NO_STATE_URL}&state="
CODE_EMPTY_STATE=$(test_url "empty_state" "$EMPTY_STATE_URL")
EMPTY_STATE_VULN=false
[[ "$CODE_EMPTY_STATE" =~ ^(200|302|303)$ ]] && EMPTY_STATE_VULN=true

# Fixed/predictable state
FIXED_STATE_URL="${NO_STATE_URL}&state=1234567890"
CODE_FIXED_STATE=$(test_url "fixed_state" "$FIXED_STATE_URL")

FINDINGS+=("{\"test\": \"state_missing\", \"url\": $(python3 -c "import json; print(json.dumps('$NO_STATE_URL'))"), \"http_code\": \"$CODE_NO_STATE\", \"vulnerable\": $NO_STATE_VULN, \"evidence\": \"OAuth flow proceeds without state parameter (CSRF risk)\"}")
FINDINGS+=("{\"test\": \"state_empty\", \"url\": $(python3 -c "import json; print(json.dumps('$EMPTY_STATE_URL'))"), \"http_code\": \"$CODE_EMPTY_STATE\", \"vulnerable\": $EMPTY_STATE_VULN, \"evidence\": \"OAuth flow proceeds with empty state parameter\"}")

# --- Test 2: redirect_uri manipulation ---
echo "[INFO] Test 2: redirect_uri manipulation..." >&2

declare -A REDIRECT_TESTS=(
    ["open_redirect"]="https://evil.attacker.com/callback"
    ["subdomain"]="https://evil.${REDIRECT_URI##https://}"
    ["path_traversal"]="${REDIRECT_URI%/*}/../evil/callback"
    ["query_append"]="${REDIRECT_URI}?redirect=https://evil.com"
    ["fragment"]="${REDIRECT_URI}#https://evil.com"
    ["port_change"]="${REDIRECT_URI/:443/}:1337"
    ["null_byte"]="${REDIRECT_URI}%00.evil.com"
    ["localhost"]="http://localhost/callback"
)

for TEST_NAME in "${!REDIRECT_TESTS[@]}"; do
    EVIL_REDIRECT="${REDIRECT_TESTS[$TEST_NAME]}"
    TEST_URL=$(python3 -c "
from urllib.parse import urlencode
params = {
    'response_type': 'code',
    'client_id': '$CLIENT_ID',
    'redirect_uri': '$EVIL_REDIRECT',
    'scope': 'openid',
    'state': 'test123'
}
print('$TARGET' + '?' + urlencode(params))
" 2>/dev/null || echo "$TARGET?redirect_uri=$EVIL_REDIRECT")

    RESP_FILE="$RESPONSES_DIR/redirect_${TEST_NAME}.txt"
    HDR_FILE="$RESPONSES_DIR/redirect_${TEST_NAME}_headers.txt"
    HTTP_CODE=$(curl "${CURL_ARGS[@]}" -D "$HDR_FILE" -o "$RESP_FILE" -w "%{http_code}" "$TEST_URL" 2>/dev/null || echo "000")

    LOCATION=$(grep -i "^location:" "$HDR_FILE" 2>/dev/null | head -1 | cut -d: -f2- | tr -d '\r ' || true)
    VULN=false
    # Check if server redirects to attacker's URI
    if echo "$LOCATION" | grep -qi "evil\|attacker\|localhost\|1337" 2>/dev/null; then
        VULN=true
        echo "[CRITICAL] redirect_uri bypass: $TEST_NAME - Location: $LOCATION" >&2
    fi

    FINDINGS+=("{\"test\": \"redirect_uri_${TEST_NAME}\", \"evil_uri\": $(python3 -c "import json; print(json.dumps('$EVIL_REDIRECT'))"), \"http_code\": \"$HTTP_CODE\", \"location\": $(python3 -c "import json; print(json.dumps('$LOCATION'))"), \"vulnerable\": $VULN}")
done

# --- Test 3: scope escalation ---
echo "[INFO] Test 3: scope escalation..." >&2
SCOPE_TEST_URL=$(python3 -c "
from urllib.parse import urlencode
params = {
    'response_type': 'code',
    'client_id': '$CLIENT_ID',
    'redirect_uri': '$REDIRECT_URI',
    'scope': 'openid profile email admin write delete read:all',
    'state': 'scope_test'
}
print('$TARGET' + '?' + urlencode(params))
" 2>/dev/null || echo "$TARGET?scope=admin+write+delete")

CODE_SCOPE=$(test_url "scope_escalation" "$SCOPE_TEST_URL")
FINDINGS+=("{\"test\": \"scope_escalation\", \"requested_scopes\": \"openid profile email admin write delete read:all\", \"http_code\": \"$CODE_SCOPE\", \"vulnerable\": false, \"note\": \"Manual verification required - check if elevated scopes are granted\"}")

# --- Test 4: PKCE bypass ---
echo "[INFO] Test 4: PKCE validation bypass..." >&2
PKCE_URL=$(python3 -c "
from urllib.parse import urlencode
params = {
    'response_type': 'code',
    'client_id': '$CLIENT_ID',
    'redirect_uri': '$REDIRECT_URI',
    'scope': 'openid',
    'state': 'pkce_test',
    'code_challenge_method': 'S256',
    'code_challenge': 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'  # known test value
}
print('$TARGET' + '?' + urlencode(params))
" 2>/dev/null || echo "$TARGET")

CODE_PKCE=$(test_url "pkce_challenge" "$PKCE_URL")
FINDINGS+=("{\"test\": \"pkce_bypass\", \"http_code\": \"$CODE_PKCE\", \"note\": \"PKCE flow initiated without verifier - test token exchange manually\"}")

# --- Test 5: Code reuse ---
echo "[INFO] Test 5: Authorization code reuse..." >&2
FINDINGS+=("{\"test\": \"code_reuse\", \"note\": \"Manual test required: capture auth code, use it once, then try to reuse it at $TOKEN_ENDPOINT\", \"vulnerable\": false}")

# --- Build final JSON ---
python3 - <<PYEOF > "$RESULT_FILE"
import json

findings_raw = r"""$(printf '%s\n' "${FINDINGS[@]:-}")"""
findings = []
for line in findings_raw.splitlines():
    line = line.strip()
    if line.startswith("{"):
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            pass

vulnerable = [f for f in findings if f.get("vulnerable")]

output = {
    "scan_type": "oauth_tester",
    "target": "$TARGET",
    "client_id": "$CLIENT_ID",
    "redirect_uri": "$REDIRECT_URI",
    "token_endpoint": "$TOKEN_ENDPOINT",
    "total_tests": len(findings),
    "vulnerabilities_found": len(vulnerable),
    "vulnerable_findings": vulnerable,
    "all_findings": findings,
    "meta": {
        "responses_dir": "$RESPONSES_DIR",
        "manual_tests_required": ["code_reuse", "pkce_bypass", "scope_escalation"]
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
