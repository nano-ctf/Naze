#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test WebSocket endpoint for authorization vulnerabilities.

Arguments:
  target       WebSocket URL (ws:// or wss://)
  output_dir   Directory to store results

Options:
  -A <token_a>  Account A valid token
  -B <token_b>  Account B token (attacker)
  -r <token>    Revoked/expired token to test
  -c <channel>  Target channel ID for cross-account test
  -m <json>     Test message to send (JSON string)
  -H <header>   Extra header (can be specified multiple times)
  -h            Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

TOKEN_A=""
TOKEN_B=""
REVOKED_TOKEN=""
CHANNEL_ID=""
TEST_MESSAGE='{"action":"subscribe","channel":"test"}'
EXTRA_HEADERS=()
TARGET=""
OUTPUT_DIR=""

while getopts ":A:B:r:c:m:H:h" opt; do
    case $opt in
        A) TOKEN_A="$OPTARG" ;;
        B) TOKEN_B="$OPTARG" ;;
        r) REVOKED_TOKEN="$OPTARG" ;;
        c) CHANNEL_ID="$OPTARG" ;;
        m) TEST_MESSAGE="$OPTARG" ;;
        H) EXTRA_HEADERS+=("$OPTARG") ;;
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
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/websocket_auth_results.json"
RESPONSES_DIR="$OUTPUT_DIR/ws_responses"
mkdir -p "$RESPONSES_DIR"

# Check for websocat
USE_WEBSOCAT=false
if command -v websocat &>/dev/null; then
    USE_WEBSOCAT=true
    echo "[INFO] websocat available - using for WebSocket tests" >&2
else
    echo "[WARN] websocat not found - using curl HTTP upgrade test as fallback" >&2
fi

# Convert ws:// to http:// for curl upgrade tests
HTTP_TARGET="${TARGET/ws:\/\//http://}"
HTTP_TARGET="${HTTP_TARGET/wss:\/\//https://}"

FINDINGS=()

# --- WebSocket test via websocat ---
ws_test() {
    local LABEL="$1"
    local TOKEN="${2:-}"
    local MESSAGE="${3:-$TEST_MESSAGE}"
    local CUSTOM_CHANNEL="${4:-$CHANNEL_ID}"

    local RESP_FILE="$RESPONSES_DIR/${LABEL}.txt"

    if [[ -n "$CUSTOM_CHANNEL" ]]; then
        MESSAGE=$(echo "$MESSAGE" | python3 -c "
import json, sys
msg = json.loads(sys.stdin.read())
msg['channel'] = '$CUSTOM_CHANNEL'
print(json.dumps(msg))
" 2>/dev/null || echo "$MESSAGE")
    fi

    if [[ "$USE_WEBSOCAT" == "true" ]]; then
        local WS_ARGS=()
        [[ -n "$TOKEN" ]] && WS_ARGS+=(-H "Authorization: Bearer $TOKEN")
        for H in "${EXTRA_HEADERS[@]}"; do
            WS_ARGS+=(-H "$H")
        done

        local CONNECT_RESULT
        CONNECT_RESULT=$(echo "$MESSAGE" | timeout 10 websocat \
            "${WS_ARGS[@]}" \
            "$TARGET" \
            2>"$RESPONSES_DIR/${LABEL}_stderr.txt" | head -20 || true)
        echo "$CONNECT_RESULT" > "$RESP_FILE"

        local STDERR_CONTENT
        STDERR_CONTENT=$(cat "$RESPONSES_DIR/${LABEL}_stderr.txt" 2>/dev/null || true)

        # Check connection status
        local CONNECTED=false
        local CONNECTION_ERROR=""
        if [[ -z "$STDERR_CONTENT" || ! "$STDERR_CONTENT" =~ (error|Error|refused|401|403) ]]; then
            CONNECTED=true
        else
            CONNECTION_ERROR="$STDERR_CONTENT"
        fi

        echo "$CONNECTED|$CONNECT_RESULT|$CONNECTION_ERROR"
    else
        # Fallback: HTTP Upgrade request test
        local HDR_FILE="$RESPONSES_DIR/${LABEL}_headers.txt"
        local CURL_ARGS=(-s -m 10 -D "$HDR_FILE"
            -H "Upgrade: websocket"
            -H "Connection: Upgrade"
            -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="
            -H "Sec-WebSocket-Version: 13"
        )
        [[ -n "$TOKEN" ]] && CURL_ARGS+=(-H "Authorization: Bearer $TOKEN")
        for H in "${EXTRA_HEADERS[@]}"; do
            CURL_ARGS+=(-H "$H")
        done

        local HTTP_CODE
        HTTP_CODE=$(curl "${CURL_ARGS[@]}" -o "$RESP_FILE" -w "%{http_code}" "$HTTP_TARGET" 2>/dev/null || echo "000")

        local CONNECTED=false
        local CONNECTION_ERROR=""
        # 101 = WebSocket upgrade successful
        if [[ "$HTTP_CODE" == "101" ]]; then
            CONNECTED=true
        elif [[ "$HTTP_CODE" == "401" || "$HTTP_CODE" == "403" ]]; then
            CONNECTION_ERROR="Authentication rejected: HTTP $HTTP_CODE"
        else
            CONNECTION_ERROR="HTTP $HTTP_CODE"
        fi

        echo "$CONNECTED|HTTP:$HTTP_CODE|$CONNECTION_ERROR"
    fi
}

# --- Test 1: No token connection ---
echo "[INFO] Test 1: Connection without token..." >&2
RESULT=$(ws_test "no_token" "" 2>/dev/null || echo "false||error")
NO_TOKEN_CONNECTED=$(echo "$RESULT" | cut -d'|' -f1)
NO_TOKEN_RESP=$(echo "$RESULT" | cut -d'|' -f2)
NO_TOKEN_ERR=$(echo "$RESULT" | cut -d'|' -f3)

NO_TOKEN_VULN=false
[[ "$NO_TOKEN_CONNECTED" == "true" ]] && NO_TOKEN_VULN=true
[[ "$NO_TOKEN_VULN" == "true" ]] && echo "[CRITICAL] WebSocket allows unauthenticated connections!" >&2

FINDINGS+=("{\"test\": \"no_token_connection\", \"connected\": $NO_TOKEN_CONNECTED, \"vulnerable\": $NO_TOKEN_VULN, \"response\": $(python3 -c "import json; print(json.dumps('$NO_TOKEN_RESP'))"), \"error\": $(python3 -c "import json; print(json.dumps('$NO_TOKEN_ERR'))")}")

# --- Test 2: Expired/revoked token ---
if [[ -n "$REVOKED_TOKEN" ]]; then
    echo "[INFO] Test 2: Connection with revoked token..." >&2
    RESULT=$(ws_test "revoked_token" "$REVOKED_TOKEN" 2>/dev/null || echo "false||error")
    REVOKED_CONNECTED=$(echo "$RESULT" | cut -d'|' -f1)
    REVOKED_RESP=$(echo "$RESULT" | cut -d'|' -f2)
    REVOKED_ERR=$(echo "$RESULT" | cut -d'|' -f3)

    REVOKED_VULN=false
    [[ "$REVOKED_CONNECTED" == "true" ]] && REVOKED_VULN=true
    [[ "$REVOKED_VULN" == "true" ]] && echo "[CRITICAL] WebSocket accepts revoked/expired token!" >&2

    FINDINGS+=("{\"test\": \"revoked_token_connection\", \"connected\": $REVOKED_CONNECTED, \"vulnerable\": $REVOKED_VULN, \"response\": $(python3 -c "import json; print(json.dumps('$REVOKED_RESP'))"), \"error\": $(python3 -c "import json; print(json.dumps('$REVOKED_ERR'))")}")
fi

# --- Test 3: Account B accesses Account A's channel ---
if [[ -n "$TOKEN_A" && -n "$TOKEN_B" && -n "$CHANNEL_ID" ]]; then
    echo "[INFO] Test 3: Account B accessing Account A's channel ($CHANNEL_ID)..." >&2
    RESULT=$(ws_test "cross_account" "$TOKEN_B" "" "$CHANNEL_ID" 2>/dev/null || echo "false||error")
    CROSS_CONNECTED=$(echo "$RESULT" | cut -d'|' -f1)
    CROSS_RESP=$(echo "$RESULT" | cut -d'|' -f2)
    CROSS_ERR=$(echo "$RESULT" | cut -d'|' -f3)

    CROSS_VULN=false
    [[ "$CROSS_CONNECTED" == "true" ]] && CROSS_VULN=true
    [[ "$CROSS_VULN" == "true" ]] && echo "[CRITICAL] Cross-account channel access! Account B can access Account A's channel." >&2

    FINDINGS+=("{\"test\": \"cross_account_channel\", \"channel\": \"$CHANNEL_ID\", \"attacker_token\": \"account_b\", \"connected\": $CROSS_CONNECTED, \"vulnerable\": $CROSS_VULN, \"response\": $(python3 -c "import json; print(json.dumps('$CROSS_RESP'))")}")
fi

# --- Test 4: Message-level authorization ---
echo "[INFO] Test 4: Message-level authorization tests..." >&2
declare -A MSG_TESTS=(
    ["get_other_users"]='{"action":"list_users","include_all":true}'
    ["get_admin_data"]='{"action":"get_data","scope":"admin","user":"all"}'
    ["subscribe_all"]='{"action":"subscribe","channel":"*"}'
    ["get_user_1"]='{"action":"get_user","id":"1"}'
    ["get_messages_all"]='{"action":"get_messages","room":"admin_room"}'
)

for MSG_TEST in "${!MSG_TESTS[@]}"; do
    MSG="${MSG_TESTS[$MSG_TEST]}"
    if [[ -n "$TOKEN_B" ]]; then
        RESULT=$(ws_test "msg_${MSG_TEST}" "$TOKEN_B" "$MSG" 2>/dev/null || echo "false||error")
    else
        RESULT=$(ws_test "msg_${MSG_TEST}" "" "$MSG" 2>/dev/null || echo "false||error")
    fi
    MSG_CONNECTED=$(echo "$RESULT" | cut -d'|' -f1)
    MSG_RESP=$(echo "$RESULT" | cut -d'|' -f2)

    # Check for data leakage in response
    DATA_LEAK=false
    if echo "$MSG_RESP" | grep -qiE '"user"|"email"|"password"|"token"|"data":\[' 2>/dev/null; then
        DATA_LEAK=true
        echo "[WARN] Possible data leakage in message test: $MSG_TEST" >&2
    fi

    FINDINGS+=("{\"test\": \"message_authz_$MSG_TEST\", \"message\": $(python3 -c "import json; print(json.dumps('$MSG'))"), \"connected\": $MSG_CONNECTED, \"data_leaked\": $DATA_LEAK, \"response_preview\": $(python3 -c "import json; print(json.dumps('$MSG_RESP'[:200]))")}")
done

# --- Test 5: HTTP Upgrade without auth header (in request) ---
echo "[INFO] Test 5: HTTP Upgrade authorization check..." >&2
UPGRADE_HEADERS_FILE="$RESPONSES_DIR/upgrade_noauth_headers.txt"
UPGRADE_CODE=$(curl -s -m 10 \
    -D "$UPGRADE_HEADERS_FILE" \
    -H "Upgrade: websocket" \
    -H "Connection: Upgrade" \
    -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
    -H "Sec-WebSocket-Version: 13" \
    -o "$RESPONSES_DIR/upgrade_noauth.txt" \
    -w "%{http_code}" \
    "$HTTP_TARGET" 2>/dev/null || echo "000")

UPGRADE_VULN=false
[[ "$UPGRADE_CODE" == "101" ]] && UPGRADE_VULN=true

FINDINGS+=("{\"test\": \"http_upgrade_no_auth\", \"http_code\": \"$UPGRADE_CODE\", \"vulnerable\": $UPGRADE_VULN, \"note\": \"101 = WebSocket upgrade accepted without authentication\"}")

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
        except:
            pass

vulnerable = [f for f in findings if f.get("vulnerable") or f.get("data_leaked")]

output = {
    "scan_type": "websocket_auth",
    "target": "$TARGET",
    "tool_used": "websocat" if "$USE_WEBSOCAT" == "true" else "curl_upgrade",
    "total_tests": len(findings),
    "vulnerabilities_found": len(vulnerable),
    "vulnerable_findings": vulnerable,
    "all_findings": findings,
    "meta": {
        "has_token_a": bool("$TOKEN_A"),
        "has_token_b": bool("$TOKEN_B"),
        "has_revoked_token": bool("$REVOKED_TOKEN"),
        "channel_id": "$CHANNEL_ID" if "$CHANNEL_ID" else None,
        "responses_dir": "$RESPONSES_DIR"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
