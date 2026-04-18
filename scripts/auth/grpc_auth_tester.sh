#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Test gRPC authorization (reflection enumeration, unauthenticated calls, privilege escalation, IDOR).

Arguments:
  target      gRPC or HTTP/2 target (e.g., grpc://api.example.com:443 or https://api.example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER        User-level bearer/metadata token
  BB_TOKEN_ADMIN       Admin-level bearer/metadata token
  BB_GRPC_PLAINTEXT    Set to "true" to disable TLS (default: TLS enabled)
  BB_GRPC_PORT         gRPC port (default: 443)
  BB_TENANT_ID_OWN     Your tenant/resource ID
  BB_TENANT_ID_OTHER   Another tenant's resource ID for IDOR test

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

TARGET_RAW="${1%/}"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HAS_GRPCURL=false
if command -v grpcurl &>/dev/null; then
    HAS_GRPCURL=true
fi

TOKEN_USER="${BB_TOKEN_USER:-}"
TOKEN_ADMIN="${BB_TOKEN_ADMIN:-}"
PLAINTEXT="${BB_GRPC_PLAINTEXT:-false}"
GRPC_PORT="${BB_GRPC_PORT:-443}"
OWN_TENANT="${BB_TENANT_ID_OWN:-}"
OTHER_TENANT="${BB_TENANT_ID_OTHER:-}"

# Normalise target to host:port for grpcurl
HOST="${TARGET_RAW#*://}"
HOST="${HOST%%/*}"
if [[ "$HOST" =~ : ]]; then
    GRPC_HOST="$HOST"
else
    GRPC_HOST="${HOST}:${GRPC_PORT}"
fi

# grpcurl common flags
build_grpcurl_args() {
    local token="$1"
    local args=()
    [[ "$PLAINTEXT" == "true" ]] && args+=("-plaintext") || args+=("-insecure")
    [[ -n "$token" ]] && args+=(-H "Authorization: Bearer $token")
    echo "${args[@]}"
}

RESULTS=()

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 1: gRPC Reflection — Service / Method Enumeration
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 1: gRPC Reflection Enumeration"

SERVICES=()
METHODS=()
reflection_note=""

if $HAS_GRPCURL; then
    mapfile -t grpcurl_args < <(build_grpcurl_args "" | tr ' ' '\n')
    # List services via reflection
    svc_output=$(grpcurl "${grpcurl_args[@]}" "$GRPC_HOST" list 2>&1 || true)

    if echo "$svc_output" | grep -q "Failed\|error\|unavailable\|refused"; then
        reflection_note="gRPC reflection not available or connection failed: ${svc_output:0:200}"
    else
        while IFS= read -r svc; do
            [[ -z "$svc" ]] && continue
            SERVICES+=("$svc")
            # Enumerate methods for each service
            method_output=$(grpcurl "${grpcurl_args[@]}" "$GRPC_HOST" list "$svc" 2>&1 || true)
            while IFS= read -r m; do
                [[ -z "$m" ]] && continue
                METHODS+=("$m")
            done <<< "$method_output"
        done <<< "$svc_output"
        reflection_note="Found ${#SERVICES[@]} services, ${#METHODS[@]} methods via reflection"
    fi
else
    # Fallback: HTTP/2 upgrade attempt
    reflection_note="grpcurl not found; attempting HTTP/2 reflection via curl"
    http2_code=$(curl -sk --http2 -o /dev/null -w "%{http_code}" \
        --max-time 10 \
        -H "Content-Type: application/grpc" \
        "${TARGET_RAW}/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo" 2>/dev/null || echo "0")
    reflection_note="${reflection_note} — HTTP/2 probe status: $http2_code"
fi

SVC_JSON=$(printf '%s\n' "${SERVICES[@]:-none}" | jq -R . | jq -s .)
METHOD_JSON=$(printf '%s\n' "${METHODS[@]:-none}" | jq -R . | jq -s .)

RESULTS+=("$(jq -n \
    --arg test "grpc_reflection" \
    --arg tool "$(if $HAS_GRPCURL; then echo grpcurl; else echo curl_http2; fi)" \
    --argjson services "$SVC_JSON" \
    --argjson methods "$METHOD_JSON" \
    --arg note "$reflection_note" \
    '{test: $test, tool: $tool, services: $services, methods: $methods, note: $note}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 2: Unauthenticated Calls to All Discovered Methods
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 2: Unauthenticated Method Calls"

UNAUTH_RESULTS=()

call_grpc_method() {
    local method="$1"
    local token="$2"
    local extra_args=("$@")

    if $HAS_GRPCURL; then
        mapfile -t g_args < <(build_grpcurl_args "$token" | tr ' ' '\n')
        output=$(grpcurl "${g_args[@]}" -d '{}' "$GRPC_HOST" "$method" 2>&1 || true)
        if echo "$output" | grep -qi "PermissionDenied\|Unauthenticated\|PERMISSION_DENIED\|UNAUTHENTICATED"; then
            echo "DENIED"
        elif echo "$output" | grep -qi "error\|failed"; then
            echo "ERROR: ${output:0:100}"
        else
            echo "OK"
        fi
    else
        echo "SKIP:no_grpcurl"
    fi
}

for method in "${METHODS[@]:-}"; do
    [[ -z "$method" || "$method" == "none" ]] && continue
    result=$(call_grpc_method "$method" "")
    vulnerable="false"
    [[ "$result" == "OK" ]] && vulnerable="true"

    UNAUTH_RESULTS+=("$(jq -n \
        --arg method "$method" \
        --arg result "$result" \
        --argjson vulnerable "$vulnerable" \
        '{method: $method, result: $result, unauthenticated_access: $vulnerable}')")
done

if [[ ${#UNAUTH_RESULTS[@]} -eq 0 ]]; then
    UNAUTH_RESULTS+=('{"note":"No methods to test — run after reflection enumeration"}')
fi

UNAUTH_JSON=$(printf '%s\n' "${UNAUTH_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "unauthenticated_calls" \
    --argjson results "$UNAUTH_JSON" \
    '{test: $test, results: $results}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 3: User Token Calling Admin Methods
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 3: Privilege Escalation via User Token"

PRIV_RESULTS=()
ADMIN_PATTERNS=("admin" "Admin" "internal" "Internal" "manage" "Manage" "delete" "Delete" "list_all" "ListAll")

for method in "${METHODS[@]:-}"; do
    [[ -z "$method" || "$method" == "none" ]] && continue
    is_admin_method=false
    for p in "${ADMIN_PATTERNS[@]}"; do
        [[ "$method" == *"$p"* ]] && is_admin_method=true && break
    done
    $is_admin_method || continue

    user_result=$(call_grpc_method "$method" "$TOKEN_USER")
    admin_result=$(call_grpc_method "$method" "$TOKEN_ADMIN")

    priv_esc="false"
    priv_note=""
    if [[ "$user_result" == "OK" && "$admin_result" == "OK" ]]; then
        priv_esc="true"
        priv_note="User token can call admin method — privilege escalation"
    elif [[ "$user_result" == "OK" && "$admin_result" != "OK" ]]; then
        priv_esc="true"
        priv_note="User token succeeds but admin token fails — anomalous"
    fi

    PRIV_RESULTS+=("$(jq -n \
        --arg method "$method" \
        --arg user_result "$user_result" \
        --arg admin_result "$admin_result" \
        --argjson priv_esc "$priv_esc" \
        --arg note "$priv_note" \
        '{method: $method, user_result: $user_result, admin_result: $admin_result, privilege_escalation: $priv_esc, note: $note}')")
done

if [[ ${#PRIV_RESULTS[@]} -eq 0 ]]; then
    PRIV_RESULTS+=('{"note":"No admin-pattern methods identified for privilege escalation test"}')
fi

PRIV_JSON=$(printf '%s\n' "${PRIV_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "privilege_escalation" \
    --argjson results "$PRIV_JSON" \
    '{test: $test, results: $results}')")

# ═══════════════════════════════════════════════════════════════════════════════
# TEST 4: Cross-Tenant IDOR
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Test 4: Cross-Tenant Resource Access (IDOR)"

IDOR_RESULTS=()

if [[ -z "$OWN_TENANT" || -z "$OTHER_TENANT" ]]; then
    IDOR_RESULTS+=('{"note":"Set BB_TENANT_ID_OWN and BB_TENANT_ID_OTHER to enable IDOR test"}')
else
    for method in "${METHODS[@]:-}"; do
        [[ -z "$method" || "$method" == "none" ]] && continue
        if $HAS_GRPCURL; then
            mapfile -t g_args < <(build_grpcurl_args "$TOKEN_USER" | tr ' ' '\n')
            # Try accessing other tenant's resource
            idor_output=$(grpcurl "${g_args[@]}" \
                -d "{\"id\":\"${OTHER_TENANT}\"}" \
                "$GRPC_HOST" "$method" 2>&1 || true)
            idor_result="DENIED"
            idor_vulnerable="false"
            if ! echo "$idor_output" | grep -qi "PermissionDenied\|Unauthenticated\|not found\|NotFound"; then
                if ! echo "$idor_output" | grep -qi "error\|failed"; then
                    idor_result="OK"
                    idor_vulnerable="true"
                fi
            fi

            IDOR_RESULTS+=("$(jq -n \
                --arg method "$method" \
                --arg own_tenant "$OWN_TENANT" \
                --arg other_tenant "$OTHER_TENANT" \
                --arg result "$idor_result" \
                --argjson vulnerable "$idor_vulnerable" \
                '{method: $method, own_tenant: $own_tenant, other_tenant_id_used: $other_tenant, result: $result, idor_vulnerable: $vulnerable}')")
        fi
    done
fi

if [[ ${#IDOR_RESULTS[@]} -eq 0 ]]; then
    IDOR_RESULTS+=('{"note":"IDOR test requires grpcurl and tenant IDs"}')
fi

IDOR_JSON=$(printf '%s\n' "${IDOR_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "cross_tenant_idor" \
    --argjson results "$IDOR_JSON" \
    '{test: $test, results: $results}')")

# ── assemble final output ─────────────────────────────────────────────────────
RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
OUTPUT_FILE="$OUTPUT_DIR/grpc_auth_results.json"

jq -n \
    --arg target "$TARGET_RAW" \
    --arg timestamp "$TIMESTAMP" \
    --argjson has_grpcurl "$HAS_GRPCURL" \
    --argjson results "$RESULTS_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        grpcurl_available: $has_grpcurl,
        tests: $results
    }' > "$OUTPUT_FILE"

echo "[+] gRPC auth test results saved to $OUTPUT_FILE"
exit 0
