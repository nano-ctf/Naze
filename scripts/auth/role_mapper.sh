#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir> [endpoints_file]

Generate role-based endpoint access matrix.

Arguments:
  target          Base URL of the target (e.g., https://example.com)
  output_dir      Directory for output files
  endpoints_file  File containing endpoints (one per line); if omitted, uses BB_ENDPOINTS_FILE env var

Environment variables:
  BB_TOKEN_USER   Bearer token for regular user role
  BB_TOKEN_ADMIN  Bearer token for admin role

Exit codes:
  0  Success
  1  General error
  3  Rate limited
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

# ── argument validation ────────────────────────────────────────────────────────
[[ $# -lt 2 ]] && usage

TARGET="${1%/}"
OUTPUT_DIR="$2"
ENDPOINTS_FILE="${3:-${BB_ENDPOINTS_FILE:-}}"

# ── tool checks ───────────────────────────────────────────────────────────────
for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

# ── token setup ───────────────────────────────────────────────────────────────
TOKEN_USER="${BB_TOKEN_USER:-}"
TOKEN_ADMIN="${BB_TOKEN_ADMIN:-}"

if [[ -z "$TOKEN_USER" && -z "$TOKEN_ADMIN" ]]; then
    echo "[WARN] Neither BB_TOKEN_USER nor BB_TOKEN_ADMIN is set; only unauthenticated requests will be made." >&2
fi

# ── endpoint list ─────────────────────────────────────────────────────────────
ENDPOINTS=()
if [[ -n "$ENDPOINTS_FILE" && -f "$ENDPOINTS_FILE" ]]; then
    while IFS= read -r line; do
        [[ -z "$line" || "$line" =~ ^# ]] && continue
        ENDPOINTS+=("$line")
    done < "$ENDPOINTS_FILE"
else
    echo "[WARN] No endpoints file provided; using default probe paths." >&2
    ENDPOINTS=(
        "/api/users"
        "/api/admin"
        "/api/admin/users"
        "/api/profile"
        "/api/settings"
        "/api/dashboard"
        "/admin"
        "/admin/users"
        "/api/reports"
        "/api/logs"
    )
fi

if [[ ${#ENDPOINTS[@]} -eq 0 ]]; then
    echo "[ERROR] Endpoint list is empty." >&2
    exit 1
fi

# ── helper: make a request and return HTTP status ─────────────────────────────
probe_endpoint() {
    local url="$1"
    local token="$2"
    local extra_args=()

    if [[ -n "$token" ]]; then
        extra_args+=(-H "Authorization: Bearer $token")
    fi

    local http_code
    http_code=$(curl -sk -o /dev/null -w "%{http_code}" \
        --max-time 15 \
        --retry 2 \
        --retry-delay 2 \
        "${extra_args[@]}" \
        "$url") || {
        echo "ERR"
        return
    }
    echo "$http_code"
}

# ── main matrix generation ────────────────────────────────────────────────────
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
MATRIX_ENTRIES=()

echo "[*] Starting role mapping for $TARGET (${#ENDPOINTS[@]} endpoints)..."

for ep in "${ENDPOINTS[@]}"; do
    # Normalise: if endpoint starts with http, use as-is; else prepend TARGET
    if [[ "$ep" =~ ^https?:// ]]; then
        full_url="$ep"
    else
        full_url="${TARGET}${ep}"
    fi

    echo "[*] Probing: $full_url"

    code_unauth=$(probe_endpoint "$full_url" "")
    code_user=$(probe_endpoint "$full_url" "$TOKEN_USER")
    code_admin=$(probe_endpoint "$full_url" "$TOKEN_ADMIN")

    # Rate-limit detection
    if [[ "$code_unauth" == "429" || "$code_user" == "429" || "$code_admin" == "429" ]]; then
        echo "[WARN] Rate limit detected on $full_url — sleeping 5s..." >&2
        sleep 5
    fi

    # Interesting finding flag
    interesting="false"
    notes=""

    # Accessible without auth?
    if [[ "$code_unauth" =~ ^2 ]]; then
        interesting="true"
        notes="${notes}unauthenticated_access;"
    fi

    # User can reach admin-like path?
    if [[ "$ep" =~ admin ]] && [[ "$code_user" =~ ^2 ]]; then
        interesting="true"
        notes="${notes}user_reaches_admin_path;"
    fi

    # Privilege escalation: user gets same access as admin?
    if [[ "$code_user" == "$code_admin" ]] && [[ "$code_user" =~ ^2 ]]; then
        interesting="true"
        notes="${notes}user_equals_admin_access;"
    fi

    entry=$(jq -n \
        --arg ep "$ep" \
        --arg url "$full_url" \
        --arg unauth "$code_unauth" \
        --arg user "$code_user" \
        --arg admin "$code_admin" \
        --arg interesting "$interesting" \
        --arg notes "${notes%;}" \
        '{
            endpoint: $ep,
            url: $url,
            status: {
                unauthenticated: $unauth,
                user: $user,
                admin: $admin
            },
            interesting: ($interesting == "true"),
            notes: $notes
        }')
    MATRIX_ENTRIES+=("$entry")

    sleep 0.5
done

# ── assemble output JSON ──────────────────────────────────────────────────────
MATRIX_JSON=$(printf '%s\n' "${MATRIX_ENTRIES[@]}" | jq -s '.')
INTERESTING_COUNT=$(echo "$MATRIX_JSON" | jq '[.[] | select(.interesting == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/role_map.json"

jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson matrix "$MATRIX_JSON" \
    --argjson interesting_count "$INTERESTING_COUNT" \
    '{
        target: $target,
        timestamp: $timestamp,
        summary: {
            total_endpoints: ($matrix | length),
            interesting_findings: $interesting_count,
            roles_tested: ["unauthenticated","user","admin"]
        },
        matrix: $matrix
    }' > "$OUTPUT_FILE"

echo "[+] Role map saved to $OUTPUT_FILE"
echo "[+] Interesting findings: $INTERESTING_COUNT"
exit 0
