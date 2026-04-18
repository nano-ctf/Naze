#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <subcommand> <target> <output_dir> [OPTIONS]

Manage authenticated sessions for bug bounty testing.

Arguments:
  subcommand   One of: login|refresh|check|list
  target       Target URL or domain
  output_dir   Directory to store results

Options:
  -u <user>    Username / email
  -p <pass>    Password
  -l <url>     Login endpoint URL [default: target + /api/login]
  -r <url>     Refresh token endpoint URL
  -a <type>    Auth type: cookie|bearer|apikey [default: auto-detect]
  -k <key>     API key (for apikey auth type)
  -H <header>  Extra header (can be specified multiple times)
  -s <name>    Session name [default: default]
  -h           Show this help message

Session storage: workspace/sessions/<domain>/sessions.json

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

SUBCMD="${1:-}"
TARGET="${2:-}"
OUTPUT_DIR="${3:-}"
shift 3 2>/dev/null || true

if [[ -z "$SUBCMD" || -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    usage
fi

if [[ ! "$SUBCMD" =~ ^(login|refresh|check|list)$ ]]; then
    echo "[ERROR] Invalid subcommand: $SUBCMD" >&2
    exit 1
fi

USERNAME=""
PASSWORD=""
LOGIN_URL=""
REFRESH_URL=""
AUTH_TYPE="auto"
API_KEY=""
EXTRA_HEADERS=()
SESSION_NAME="default"

while getopts ":u:p:l:r:a:k:H:s:h" opt; do
    case $opt in
        u) USERNAME="$OPTARG" ;;
        p) PASSWORD="$OPTARG" ;;
        l) LOGIN_URL="$OPTARG" ;;
        r) REFRESH_URL="$OPTARG" ;;
        a) AUTH_TYPE="$OPTARG" ;;
        k) API_KEY="$OPTARG" ;;
        H) EXTRA_HEADERS+=("-H" "$OPTARG") ;;
        s) SESSION_NAME="$OPTARG" ;;
        h) usage ;;
        :) echo "[ERROR] Option -$OPTARG requires an argument." >&2; exit 1 ;;
        \?) echo "[ERROR] Unknown option: -$OPTARG" >&2; exit 1 ;;
    esac
done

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

# Extract domain from target for session storage
DOMAIN=$(python3 -c "
from urllib.parse import urlparse
import sys
url = '$TARGET'
if not url.startswith('http'):
    url = 'https://' + url
parsed = urlparse(url)
print(parsed.netloc.replace(':', '_'))
" 2>/dev/null || echo "$(echo "$TARGET" | tr -dc 'a-zA-Z0-9._-' | head -c 50)")

# Session storage location
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SESSION_DIR="${BB_SESSION_DIR:-$PROJECT_ROOT/workspace/sessions/$DOMAIN}"
mkdir -p "$SESSION_DIR"
SESSION_FILE="$SESSION_DIR/sessions.json"
RESULT_FILE="$OUTPUT_DIR/session_result.json"

# Initialize sessions.json if not present
if [[ ! -f "$SESSION_FILE" ]]; then
    echo '{}' > "$SESSION_FILE"
fi

# Default login URL
if [[ -z "$LOGIN_URL" ]]; then
    BASE="${TARGET%/}"
    LOGIN_URL="$BASE/api/login"
fi

# --- Helper: save session ---
save_session() {
    local NAME="$1"
    local DATA="$2"
    python3 - <<PYEOF
import json
import os
sess_file = "$SESSION_FILE"
try:
    with open(sess_file) as f:
        sessions = json.load(f)
except:
    sessions = {}
new_data = $DATA
new_data['updated_at'] = __import__('time').time()
sessions['$NAME'] = new_data
with open(sess_file, 'w') as f:
    json.dump(sessions, f, indent=2)
print(f"[INFO] Session '$NAME' saved to {sess_file}")
PYEOF
}

# --- Helper: load session ---
load_session() {
    local NAME="$1"
    python3 -c "
import json
try:
    with open('$SESSION_FILE') as f:
        s = json.load(f)
    sess = s.get('$NAME', {})
    if sess:
        print(json.dumps(sess))
    else:
        print('null')
except:
    print('null')
" 2>/dev/null || echo "null"
}

# --- Helper: detect auth type from response ---
detect_auth_type() {
    local HEADERS_FILE="$1"
    local BODY_FILE="$2"
    local DETECTED="cookie"

    # Check for Set-Cookie header
    if grep -qi "^set-cookie:" "$HEADERS_FILE" 2>/dev/null; then
        DETECTED="cookie"
    fi

    # Check for Bearer token in body
    if python3 -c "
import json, sys
try:
    d = json.load(open('$BODY_FILE'))
    if any(k in d for k in ['access_token', 'token', 'jwt', 'bearer']):
        sys.exit(0)
    sys.exit(1)
except:
    sys.exit(1)
" 2>/dev/null; then
        DETECTED="bearer"
    fi

    echo "$DETECTED"
}

# --- Subcommand: login ---
cmd_login() {
    echo "[INFO] Logging in to $LOGIN_URL as ${USERNAME:-anonymous}" >&2

    local HEADERS_FILE="$OUTPUT_DIR/login_headers.txt"
    local BODY_FILE="$OUTPUT_DIR/login_body.json"

    # Build login body
    local LOGIN_BODY
    if [[ -n "$API_KEY" ]]; then
        LOGIN_BODY="{\"api_key\": \"$API_KEY\"}"
    else
        LOGIN_BODY=$(python3 -c "import json; print(json.dumps({'username': '$USERNAME', 'password': '$PASSWORD', 'email': '$USERNAME'}))" 2>/dev/null || echo "{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}")
    fi

    local HTTP_CODE
    HTTP_CODE=$(curl -s -m 30 \
        -X POST \
        -H "Content-Type: application/json" \
        -d "$LOGIN_BODY" \
        -c "$SESSION_DIR/cookies_${SESSION_NAME}.txt" \
        -D "$HEADERS_FILE" \
        -o "$BODY_FILE" \
        -w "%{http_code}" \
        "${EXTRA_HEADERS[@]}" \
        "$LOGIN_URL" 2>/dev/null || echo "000")

    echo "[INFO] Login response: HTTP $HTTP_CODE" >&2

    if [[ "$HTTP_CODE" == "429" ]]; then
        echo "[WARN] Rate limit on login" >&2
        exit 3
    fi

    if [[ "$HTTP_CODE" != "200" && "$HTTP_CODE" != "201" ]]; then
        echo "[ERROR] Login failed with HTTP $HTTP_CODE" >&2
    fi

    # Detect auth type
    local DETECTED_TYPE="$AUTH_TYPE"
    if [[ "$AUTH_TYPE" == "auto" ]]; then
        DETECTED_TYPE=$(detect_auth_type "$HEADERS_FILE" "$BODY_FILE")
        echo "[INFO] Detected auth type: $DETECTED_TYPE" >&2
    fi

    # Extract tokens
    local TOKEN="" REFRESH_TOKEN="" COOKIE_HEADER=""
    if [[ "$DETECTED_TYPE" == "bearer" || "$DETECTED_TYPE" == "auto" ]]; then
        TOKEN=$(python3 -c "
import json
try:
    d = json.load(open('$BODY_FILE'))
    for k in ['access_token', 'token', 'jwt', 'id_token', 'accessToken']:
        if k in d:
            print(d[k])
            break
    else:
        if 'data' in d and isinstance(d['data'], dict):
            for k in ['access_token', 'token']:
                if k in d['data']:
                    print(d['data'][k])
                    break
except:
    pass
" 2>/dev/null || true)

        REFRESH_TOKEN=$(python3 -c "
import json
try:
    d = json.load(open('$BODY_FILE'))
    for k in ['refresh_token', 'refreshToken']:
        if k in d:
            print(d[k])
            break
except:
    pass
" 2>/dev/null || true)
    fi

    if [[ "$DETECTED_TYPE" == "cookie" ]]; then
        COOKIE_HEADER=$(grep -i "^set-cookie:" "$HEADERS_FILE" 2>/dev/null | head -5 || true)
    fi

    # Build session data
    local SESSION_DATA
    SESSION_DATA=$(python3 - <<PYEOF
import json, time, os

session = {
    "name": "$SESSION_NAME",
    "auth_type": "$DETECTED_TYPE",
    "target": "$TARGET",
    "login_url": "$LOGIN_URL",
    "username": "$USERNAME",
    "http_code": "$HTTP_CODE",
    "created_at": time.time()
}

if "$TOKEN":
    session["access_token"] = "$TOKEN"
    session["bearer_header"] = f"Authorization: Bearer $TOKEN"

if "$REFRESH_TOKEN":
    session["refresh_token"] = "$REFRESH_TOKEN"

if "$DETECTED_TYPE" == "cookie":
    session["cookie_file"] = "$SESSION_DIR/cookies_${SESSION_NAME}.txt"
    try:
        with open(session["cookie_file"]) as f:
            session["cookie_raw"] = f.read()
    except:
        pass

# Try to decode JWT claims
if "$TOKEN":
    try:
        import base64
        parts = "$TOKEN".split(".")
        if len(parts) >= 2:
            payload = parts[1]
            payload += "=" * (4 - len(payload) % 4)
            claims = json.loads(base64.b64decode(payload))
            session["jwt_claims"] = claims
            if "exp" in claims:
                session["expires_at"] = claims["exp"]
    except:
        pass

print(json.dumps(session))
PYEOF
)

    save_session "$SESSION_NAME" "$SESSION_DATA"

    python3 - <<PYEOF > "$RESULT_FILE"
import json
data = $SESSION_DATA
output = {
    "action": "login",
    "status": "success" if "$HTTP_CODE" in ["200", "201"] else "failed",
    "session_name": "$SESSION_NAME",
    "auth_type": "$DETECTED_TYPE",
    "session_file": "$SESSION_FILE",
    "session": data
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

    cat "$RESULT_FILE"
}

# --- Subcommand: refresh ---
cmd_refresh() {
    echo "[INFO] Refreshing session: $SESSION_NAME" >&2

    local SESSION_DATA
    SESSION_DATA=$(load_session "$SESSION_NAME")

    if [[ "$SESSION_DATA" == "null" ]]; then
        echo "[ERROR] Session '$SESSION_NAME' not found. Run login first." >&2
        exit 1
    fi

    local REFRESH_TOKEN AUTH_TYPE_STORED
    REFRESH_TOKEN=$(python3 -c "import json; d=json.loads('$SESSION_DATA'); print(d.get('refresh_token',''))" 2>/dev/null || true)
    AUTH_TYPE_STORED=$(python3 -c "import json; d=json.loads('$SESSION_DATA'); print(d.get('auth_type','bearer'))" 2>/dev/null || echo "bearer")

    if [[ -z "$REFRESH_TOKEN" ]]; then
        echo "[WARN] No refresh_token found. Performing full re-login." >&2
        cmd_login
        return
    fi

    local REFRESH_ENDPOINT="${REFRESH_URL:-${TARGET%/}/api/refresh}"
    local REFRESH_BODY="{\"refresh_token\": \"$REFRESH_TOKEN\"}"

    local HEADERS_FILE="$OUTPUT_DIR/refresh_headers.txt"
    local BODY_FILE="$OUTPUT_DIR/refresh_body.json"

    local HTTP_CODE
    HTTP_CODE=$(curl -s -m 30 \
        -X POST \
        -H "Content-Type: application/json" \
        -d "$REFRESH_BODY" \
        -D "$HEADERS_FILE" \
        -o "$BODY_FILE" \
        -w "%{http_code}" \
        "${EXTRA_HEADERS[@]}" \
        "$REFRESH_ENDPOINT" 2>/dev/null || echo "000")

    echo "[INFO] Refresh response: HTTP $HTTP_CODE" >&2

    local NEW_TOKEN
    NEW_TOKEN=$(python3 -c "
import json
try:
    d = json.load(open('$BODY_FILE'))
    for k in ['access_token', 'token', 'jwt']:
        if k in d:
            print(d[k])
            break
except:
    pass
" 2>/dev/null || true)

    if [[ -n "$NEW_TOKEN" ]]; then
        echo "[INFO] Token refreshed successfully" >&2
        # Update session with new token
        python3 - <<PYEOF
import json, time
with open("$SESSION_FILE") as f:
    sessions = json.load(f)
if "$SESSION_NAME" in sessions:
    sessions["$SESSION_NAME"]["access_token"] = "$NEW_TOKEN"
    sessions["$SESSION_NAME"]["bearer_header"] = f"Authorization: Bearer $NEW_TOKEN"
    sessions["$SESSION_NAME"]["updated_at"] = time.time()
    # Update JWT claims
    try:
        import base64
        parts = "$NEW_TOKEN".split(".")
        if len(parts) >= 2:
            payload = parts[1]
            payload += "=" * (4 - len(payload) % 4)
            claims = json.loads(base64.b64decode(payload))
            sessions["$SESSION_NAME"]["jwt_claims"] = claims
            if "exp" in claims:
                sessions["$SESSION_NAME"]["expires_at"] = claims["exp"]
    except:
        pass
with open("$SESSION_FILE", "w") as f:
    json.dump(sessions, f, indent=2)
print("Session updated")
PYEOF
    else
        echo "[WARN] Could not extract new token from refresh response" >&2
    fi

    python3 - <<PYEOF > "$RESULT_FILE"
import json
output = {
    "action": "refresh",
    "session_name": "$SESSION_NAME",
    "status": "success" if "$HTTP_CODE" in ["200", "201"] else "failed",
    "new_token": "$NEW_TOKEN" if "$NEW_TOKEN" else None,
    "http_code": "$HTTP_CODE"
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
    cat "$RESULT_FILE"
}

# --- Subcommand: check ---
cmd_check() {
    echo "[INFO] Checking session validity: $SESSION_NAME" >&2

    local SESSION_DATA
    SESSION_DATA=$(load_session "$SESSION_NAME")

    if [[ "$SESSION_DATA" == "null" ]]; then
        echo "[WARN] Session '$SESSION_NAME' not found" >&2
        python3 -c "import json; print(json.dumps({'action':'check','status':'not_found','session_name':'$SESSION_NAME'}))" > "$RESULT_FILE"
        cat "$RESULT_FILE"
        return
    fi

    local TOKEN EXPIRES_AT NOW IS_VALID
    TOKEN=$(python3 -c "import json; d=json.loads('$SESSION_DATA'); print(d.get('access_token',''))" 2>/dev/null || true)
    EXPIRES_AT=$(python3 -c "import json; d=json.loads('$SESSION_DATA'); print(d.get('expires_at', 0))" 2>/dev/null || echo "0")
    NOW=$(date +%s)
    IS_VALID="true"

    if [[ "$EXPIRES_AT" != "0" && "$NOW" -ge "$EXPIRES_AT" ]]; then
        IS_VALID="false"
        echo "[WARN] Token expired at $(date -d "@$EXPIRES_AT" 2>/dev/null || date -r "$EXPIRES_AT" 2>/dev/null || echo $EXPIRES_AT)" >&2
    fi

    # Try a test request to verify
    local CHECK_URL="${TARGET%/}/api/me"
    local CHECK_CODE="000"
    if [[ -n "$TOKEN" ]]; then
        CHECK_CODE=$(curl -s -m 15 \
            -H "Authorization: Bearer $TOKEN" \
            -o /dev/null \
            -w "%{http_code}" \
            "${EXTRA_HEADERS[@]}" \
            "$CHECK_URL" 2>/dev/null || echo "000")
        echo "[INFO] Token validation request to $CHECK_URL: HTTP $CHECK_CODE" >&2
        [[ "$CHECK_CODE" == "401" || "$CHECK_CODE" == "403" ]] && IS_VALID="false"
    fi

    python3 - <<PYEOF > "$RESULT_FILE"
import json, time
session = $SESSION_DATA
output = {
    "action": "check",
    "session_name": "$SESSION_NAME",
    "is_valid": $IS_VALID,
    "auth_type": session.get("auth_type"),
    "expires_at": session.get("expires_at"),
    "expires_in_seconds": int(session.get("expires_at", 0)) - int(time.time()) if session.get("expires_at") else None,
    "check_url": "$CHECK_URL",
    "check_http_code": "$CHECK_CODE",
    "session_file": "$SESSION_FILE"
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
    cat "$RESULT_FILE"
}

# --- Subcommand: list ---
cmd_list() {
    echo "[INFO] Listing sessions for: $DOMAIN" >&2

    python3 - <<PYEOF > "$RESULT_FILE"
import json, time, os

sess_file = "$SESSION_FILE"
try:
    with open(sess_file) as f:
        sessions = json.load(f)
except:
    sessions = {}

now = time.time()
summary = []
for name, sess in sessions.items():
    exp = sess.get("expires_at", 0)
    is_expired = exp > 0 and now >= exp
    summary.append({
        "name": name,
        "auth_type": sess.get("auth_type"),
        "username": sess.get("username"),
        "created_at": sess.get("created_at"),
        "updated_at": sess.get("updated_at"),
        "expires_at": exp if exp else None,
        "is_expired": is_expired,
        "has_refresh_token": bool(sess.get("refresh_token"))
    })

output = {
    "action": "list",
    "domain": "$DOMAIN",
    "session_file": sess_file,
    "total_sessions": len(summary),
    "sessions": summary
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF
    cat "$RESULT_FILE"
}

# --- Dispatch ---
case "$SUBCMD" in
    login)   cmd_login ;;
    refresh) cmd_refresh ;;
    check)   cmd_check ;;
    list)    cmd_list ;;
esac

exit 0
