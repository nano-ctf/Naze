#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test for authorization bypass (horizontal and vertical privilege escalation).

Arguments:
  target       Base URL of the target
  output_dir   Directory to store results

Options:
  -e <file>    Endpoint list file (one URL path per line)
  -A <token>   User A (regular user) bearer token
  -B <token>   User B (different regular user) bearer token
  -D <token>   Admin user bearer token
  -a <cookie>  User A cookie string
  -b <cookie>  User B cookie string
  -d <cookie>  Admin user cookie string
  -m <method>  HTTP method for all endpoints [default: GET]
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

ENDPOINT_FILE=""
TOKEN_USER_A=""
TOKEN_USER_B=""
TOKEN_ADMIN=""
COOKIE_USER_A=""
COOKIE_USER_B=""
COOKIE_ADMIN=""
METHOD="GET"
EXTRA_HEADERS=()
TARGET=""
OUTPUT_DIR=""

while getopts ":e:A:B:D:a:b:d:m:H:h" opt; do
    case $opt in
        e) ENDPOINT_FILE="$OPTARG" ;;
        A) TOKEN_USER_A="$OPTARG" ;;
        B) TOKEN_USER_B="$OPTARG" ;;
        D) TOKEN_ADMIN="$OPTARG" ;;
        a) COOKIE_USER_A="$OPTARG" ;;
        b) COOKIE_USER_B="$OPTARG" ;;
        d) COOKIE_ADMIN="$OPTARG" ;;
        m) METHOD="${OPTARG^^}" ;;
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
RESULT_FILE="$OUTPUT_DIR/authz_results.json"
RESPONSES_DIR="$OUTPUT_DIR/authz_responses"
mkdir -p "$RESPONSES_DIR"

TARGET_BASE="${TARGET%/}"

# Default endpoints if no file provided
if [[ -z "$ENDPOINT_FILE" ]]; then
    ENDPOINT_FILE="$OUTPUT_DIR/default_endpoints.txt"
    cat > "$ENDPOINT_FILE" <<'EOF'
/api/users
/api/admin
/api/admin/users
/api/admin/settings
/api/admin/logs
/api/settings
/api/profile
/api/dashboard
/api/reports
/api/billing
/api/keys
/api/tokens
/admin
/admin/users
/admin/dashboard
/admin/settings
/management
/internal
/api/v1/admin
/api/v2/admin
EOF
    echo "[INFO] Using default endpoint list" >&2
fi

if [[ ! -f "$ENDPOINT_FILE" ]]; then
    echo "[ERROR] Endpoint file not found: $ENDPOINT_FILE" >&2
    exit 1
fi

ENDPOINTS=()
while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    ENDPOINTS+=("$line")
done < "$ENDPOINT_FILE"

echo "[INFO] Testing ${#ENDPOINTS[@]} endpoints across 4 contexts" >&2

# Contexts: user_a, user_b, admin, unauthenticated
declare -A CONTEXT_TOKENS=(
    ["user_a"]="$TOKEN_USER_A"
    ["user_b"]="$TOKEN_USER_B"
    ["admin"]="$TOKEN_ADMIN"
    ["unauthenticated"]=""
)
declare -A CONTEXT_COOKIES=(
    ["user_a"]="$COOKIE_USER_A"
    ["user_b"]="$COOKIE_USER_B"
    ["admin"]="$COOKIE_ADMIN"
    ["unauthenticated"]=""
)

do_request() {
    local CONTEXT="$1"
    local ENDPOINT="$2"
    local TOKEN="${CONTEXT_TOKENS[$CONTEXT]:-}"
    local COOKIE="${CONTEXT_COOKIES[$CONTEXT]:-}"
    local LABEL=$(echo "${CONTEXT}_${ENDPOINT}" | tr '/' '_' | tr -dc 'a-zA-Z0-9_-' | head -c 60)
    local RESP_FILE="$RESPONSES_DIR/${LABEL}.txt"

    local CURL_ARGS=(-s -m 15 "${EXTRA_HEADERS[@]}")
    [[ -n "$TOKEN" ]] && CURL_ARGS+=(-H "Authorization: Bearer $TOKEN")
    [[ -n "$COOKIE" ]] && CURL_ARGS+=(-b "$COOKIE")
    [[ "$METHOD" != "GET" ]] && CURL_ARGS+=(-X "$METHOD")

    local HTTP_CODE
    HTTP_CODE=$(curl "${CURL_ARGS[@]}" \
        -o "$RESP_FILE" \
        -w "%{http_code}" \
        "${TARGET_BASE}${ENDPOINT}" 2>/dev/null || echo "000")

    echo "$HTTP_CODE"
}

# --- Build response matrix ---
declare -A MATRIX
CONTEXTS=("user_a" "user_b" "admin" "unauthenticated")

for ENDPOINT in "${ENDPOINTS[@]}"; do
    for CONTEXT in "${CONTEXTS[@]}"; do
        CODE=$(do_request "$CONTEXT" "$ENDPOINT" 2>/dev/null || echo "000")
        MATRIX["${ENDPOINT}:${CONTEXT}"]="$CODE"
        echo "[INFO] $ENDPOINT [$CONTEXT]: HTTP $CODE" >&2
    done
done

# --- Anomaly detection ---
VERTICAL_ESCALATIONS=()
HORIZONTAL_ESCALATIONS=()
UNAUTH_ACCESS=()

for ENDPOINT in "${ENDPOINTS[@]}"; do
    ADMIN_CODE="${MATRIX["${ENDPOINT}:admin"]:-000}"
    USER_A_CODE="${MATRIX["${ENDPOINT}:user_a"]:-000}"
    USER_B_CODE="${MATRIX["${ENDPOINT}:user_b"]:-000}"
    UNAUTH_CODE="${MATRIX["${ENDPOINT}:unauthenticated"]:-000}"

    # Vertical escalation: admin 200 but user_a also 200 (should be forbidden)
    if [[ "$ADMIN_CODE" == "200" && "$USER_A_CODE" == "200" ]]; then
        # This is only an issue if endpoint is admin-only by name
        if echo "$ENDPOINT" | grep -qiE "admin|management|internal|root"; then
            VERTICAL_ESCALATIONS+=("{\"endpoint\": \"$ENDPOINT\", \"type\": \"vertical\", \"evidence\": \"Admin-only endpoint accessible by regular user\", \"admin_code\": \"$ADMIN_CODE\", \"user_a_code\": \"$USER_A_CODE\"}")
            echo "[CRITICAL] Vertical privilege escalation: $ENDPOINT (user_a: $USER_A_CODE)" >&2
        fi
    fi

    # Horizontal escalation: user_a 200, user_b also 200 on same resource
    if [[ "$USER_A_CODE" == "200" && "$USER_B_CODE" == "200" ]]; then
        if echo "$ENDPOINT" | grep -qiE "profile|account|me|self|personal"; then
            HORIZONTAL_ESCALATIONS+=("{\"endpoint\": \"$ENDPOINT\", \"type\": \"horizontal\", \"evidence\": \"User-specific resource accessible by other user\", \"user_a_code\": \"$USER_A_CODE\", \"user_b_code\": \"$USER_B_CODE\"}")
            echo "[WARN] Horizontal escalation candidate: $ENDPOINT" >&2
        fi
    fi

    # Unauthenticated access to protected endpoints
    if [[ "$UNAUTH_CODE" == "200" && ("$ADMIN_CODE" == "200" || "$USER_A_CODE" == "200") ]]; then
        UNAUTH_ACCESS+=("{\"endpoint\": \"$ENDPOINT\", \"type\": \"unauthenticated\", \"evidence\": \"Protected endpoint accessible without authentication\", \"unauth_code\": \"$UNAUTH_CODE\"}")
        echo "[CRITICAL] Unauthenticated access: $ENDPOINT" >&2
    fi
done

# --- Build JSON matrix ---
python3 - <<PYEOF > "$RESULT_FILE"
import json

endpoints = $(python3 -c "import json; print(json.dumps(${ENDPOINTS[@]@Q}.split() if '${ENDPOINTS[@]:-}' else []))" 2>/dev/null || echo "[]")
contexts = ["user_a", "user_b", "admin", "unauthenticated"]

matrix_raw = {
$(for ENDPOINT in "${ENDPOINTS[@]}"; do
    for CONTEXT in "${CONTEXTS[@]}"; do
        CODE="${MATRIX["${ENDPOINT}:${CONTEXT}"]:-000}"
        echo "    $(python3 -c "import json; print(json.dumps('${ENDPOINT}:${CONTEXT}'))"): \"$CODE\","
    done
done)
}

# Build matrix structure
matrix = {}
for key, code in matrix_raw.items():
    endpoint, context = key.rsplit(":", 1)
    if endpoint not in matrix:
        matrix[endpoint] = {}
    matrix[endpoint][context] = code

# Parse anomalies
vertical_raw = r"""$(printf '%s\n' "${VERTICAL_ESCALATIONS[@]:-}")"""
horizontal_raw = r"""$(printf '%s\n' "${HORIZONTAL_ESCALATIONS[@]:-}")"""
unauth_raw = r"""$(printf '%s\n' "${UNAUTH_ACCESS[@]:-}")"""

def parse_findings(raw):
    findings = []
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                findings.append(json.loads(line))
            except:
                pass
    return findings

vertical = parse_findings(vertical_raw)
horizontal = parse_findings(horizontal_raw)
unauth = parse_findings(unauth_raw)

output = {
    "scan_type": "authz_checker",
    "target": "$TARGET",
    "method": "$METHOD",
    "endpoints_tested": len(matrix),
    "contexts": contexts,
    "response_matrix": matrix,
    "anomalies": {
        "vertical_escalation": vertical,
        "horizontal_escalation": horizontal,
        "unauthenticated_access": unauth
    },
    "total_anomalies": len(vertical) + len(horizontal) + len(unauth),
    "meta": {
        "endpoint_file": "$ENDPOINT_FILE",
        "responses_dir": "$RESPONSES_DIR",
        "has_admin_token": bool("$TOKEN_ADMIN" or "$COOKIE_ADMIN"),
        "has_user_a": bool("$TOKEN_USER_A" or "$COOKIE_USER_A"),
        "has_user_b": bool("$TOKEN_USER_B" or "$COOKIE_USER_B")
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
