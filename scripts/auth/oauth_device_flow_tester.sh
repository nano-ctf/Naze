#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Test OAuth 2.0 Device Authorization Grant (RFC 8628) endpoint security.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_OAUTH_CLIENT_ID   Client ID for device flow requests (default: test_client)
  BB_DEVICE_CODE_PATH  Device authorization endpoint path (default: /oauth/device/code or auto-discovered)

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

CLIENT_ID="${BB_OAUTH_CLIENT_ID:-test_client}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

RESULTS=()

# ── helper: GET request returning body + status ───────────────────────────────
fetch() {
    local url="$1"
    shift
    local tmpbody
    tmpbody=$(mktemp)
    local http_code
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 "$@" "$url") || { rm -f "$tmpbody"; echo "0 "; return; }
    local body
    body=$(cat "$tmpbody")
    rm -f "$tmpbody"
    echo "$http_code $body"
}

# ── Step 1: Discover the device authorization endpoint ───────────────────────
echo "[*] Step 1: Discovering Device Authorization Endpoint"

DEVICE_CODE_URL="${BB_DEVICE_CODE_PATH:-}"
DEVICE_CODE_PATH_FOUND="manual"
DISCOVERY_NOTE=""

if [[ -z "$DEVICE_CODE_URL" ]]; then
    # Try OIDC discovery
    for discovery_path in "/.well-known/openid-configuration" "/.well-known/oauth-authorization-server"; do
        disc_result=$(fetch "${TARGET}${discovery_path}")
        disc_code="${disc_result%% *}"
        disc_body="${disc_result#* }"
        if [[ "$disc_code" =~ ^2 ]]; then
            dev_ep=$(echo "$disc_body" | jq -r '.device_authorization_endpoint // empty' 2>/dev/null || true)
            if [[ -n "$dev_ep" ]]; then
                DEVICE_CODE_URL="$dev_ep"
                DEVICE_CODE_PATH_FOUND="$discovery_path"
                DISCOVERY_NOTE="Discovered via OIDC metadata at $discovery_path"
                break
            fi
        fi
    done
fi

if [[ -z "$DEVICE_CODE_URL" ]]; then
    # Probe common paths
    for path in "/oauth/device/code" "/oauth2/device/code" "/connect/deviceauthorization" \
                "/device/code" "/api/oauth/device/code" "/auth/device"; do
        probe_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
            -X POST -d "client_id=${CLIENT_ID}" "${TARGET}${path}" 2>/dev/null || echo "0")
        if [[ "$probe_code" =~ ^(200|400|401) ]]; then
            DEVICE_CODE_URL="${TARGET}${path}"
            DEVICE_CODE_PATH_FOUND="$path"
            DISCOVERY_NOTE="Found via path probing (HTTP $probe_code)"
            break
        fi
    done
fi

if [[ -z "$DEVICE_CODE_URL" ]]; then
    DISCOVERY_NOTE="Device authorization endpoint not found"
fi

RESULTS+=("$(jq -n \
    --arg test "endpoint_discovery" \
    --arg url "$DEVICE_CODE_URL" \
    --arg path_source "$DEVICE_CODE_PATH_FOUND" \
    --arg note "$DISCOVERY_NOTE" \
    '{test: $test, device_authorization_url: $url, discovered_via: $path_source, note: $note}')")

# If no endpoint found, write out and exit gracefully
if [[ -z "$DEVICE_CODE_URL" ]]; then
    echo "[WARN] Device authorization endpoint not found — skipping further tests." >&2
    RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
    OUTPUT_FILE="$OUTPUT_DIR/oauth_device_results.json"
    jq -n \
        --arg target "$TARGET" \
        --arg timestamp "$TIMESTAMP" \
        --argjson results "$RESULTS_JSON" \
        '{target: $target, timestamp: $timestamp, tests: $results}' > "$OUTPUT_FILE"
    echo "[+] Results saved to $OUTPUT_FILE"
    exit 0
fi

# ── Step 2: Request a device code ────────────────────────────────────────────
echo "[*] Step 2: Requesting Device Code"

DEV_TMPBODY=$(mktemp)
DEV_CODE_HTTP=$(curl -sk -o "$DEV_TMPBODY" -w "%{http_code}" \
    --max-time 15 \
    -X POST \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "client_id=${CLIENT_ID}&scope=openid" \
    "$DEVICE_CODE_URL") || DEV_CODE_HTTP="0"
DEV_RESPONSE=$(cat "$DEV_TMPBODY")
rm -f "$DEV_TMPBODY"

DEVICE_CODE=$(echo "$DEV_RESPONSE" | jq -r '.device_code // empty' 2>/dev/null || true)
USER_CODE=$(echo "$DEV_RESPONSE" | jq -r '.user_code // empty' 2>/dev/null || true)
VERIFICATION_URI=$(echo "$DEV_RESPONSE" | jq -r '.verification_uri // .verification_url // empty' 2>/dev/null || true)
VERIFICATION_URI_COMPLETE=$(echo "$DEV_RESPONSE" | jq -r '.verification_uri_complete // empty' 2>/dev/null || true)
INTERVAL=$(echo "$DEV_RESPONSE" | jq -r '.interval // 5' 2>/dev/null || echo "5")
EXPIRES_IN=$(echo "$DEV_RESPONSE" | jq -r '.expires_in // 0' 2>/dev/null || echo "0")

RESULTS+=("$(jq -n \
    --arg test "device_code_request" \
    --arg status "$DEV_CODE_HTTP" \
    --arg device_code "$DEVICE_CODE" \
    --arg user_code "$USER_CODE" \
    --arg verification_uri "$VERIFICATION_URI" \
    --arg interval "$INTERVAL" \
    --arg expires_in "$EXPIRES_IN" \
    '{
        test: $test,
        http_status: $status,
        device_code_received: ($device_code | length > 0),
        user_code: $user_code,
        verification_uri: $verification_uri,
        polling_interval_secs: ($interval | tonumber),
        expires_in_secs: ($expires_in | tonumber)
    }')")

# ── Step 3: User Code Entropy Analysis ───────────────────────────────────────
echo "[*] Step 3: User Code Entropy Analysis"

user_code_entropy=0.0
user_code_len=0
user_code_weak="unknown"
user_code_note=""

if [[ -n "$USER_CODE" ]]; then
    user_code_len=${#USER_CODE}
    user_code_clean="${USER_CODE//-/}"
    user_code_entropy=$(python3 -c "
import math, collections
s = '$user_code_clean'
if not s:
    print('0.0')
else:
    freq = collections.Counter(s)
    total = len(s)
    entropy = -sum((c/total)*math.log2(c/total) for c in freq.values())
    print(f'{entropy * total:.2f}')
" 2>/dev/null || echo "0.0")

    user_code_weak="false"
    if [[ ${#user_code_clean} -lt 6 ]]; then
        user_code_weak="true"
        user_code_note="User code too short (< 6 chars excluding hyphens)"
    fi
    if python3 -c "exit(0 if float('${user_code_entropy}') < 20 else 1)" 2>/dev/null; then
        user_code_weak="true"
        user_code_note="${user_code_note:+$user_code_note; }Low entropy — potentially brute-forceable"
    fi
fi

RESULTS+=("$(jq -n \
    --arg test "user_code_entropy" \
    --arg user_code "$USER_CODE" \
    --arg length "$user_code_len" \
    --arg entropy "$user_code_entropy" \
    --arg weak "$user_code_weak" \
    --arg note "$user_code_note" \
    '{
        test: $test,
        user_code: $user_code,
        length: ($length | tonumber),
        estimated_entropy_bits: ($entropy | tonumber),
        weak: ($weak == "true"),
        note: $note
    }')")

# ── Step 4: Polling Interval (slow_down) Test ────────────────────────────────
echo "[*] Step 4: Polling Interval / slow_down Test"

TOKEN_ENDPOINT=""
for path in "/oauth/token" "/oauth2/token" "/connect/token" "/api/oauth/token"; do
    probe_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        -X POST "${TARGET}${path}" 2>/dev/null || echo "0")
    if [[ "$probe_code" =~ ^(200|400|401) ]]; then
        TOKEN_ENDPOINT="${TARGET}${path}"
        break
    fi
done

POLLING_RESULTS=()
slow_down_observed=false
if [[ -n "$DEVICE_CODE" && -n "$TOKEN_ENDPOINT" ]]; then
    for i in 1 2 3; do
        POLL_BODY=$(mktemp)
        poll_code=$(curl -sk -o "$POLL_BODY" -w "%{http_code}" \
            --max-time 15 -X POST \
            -H "Content-Type: application/x-www-form-urlencoded" \
            -d "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=${DEVICE_CODE}&client_id=${CLIENT_ID}" \
            "$TOKEN_ENDPOINT") || poll_code="0"
        poll_body=$(cat "$POLL_BODY")
        rm -f "$POLL_BODY"

        poll_error=$(echo "$poll_body" | jq -r '.error // empty' 2>/dev/null || true)
        POLLING_RESULTS+=("$(jq -n \
            --arg attempt "$i" \
            --arg status "$poll_code" \
            --arg error "$poll_error" \
            '{attempt: ($attempt | tonumber), status: $status, error: $error}')")

        [[ "$poll_error" == "slow_down" ]] && slow_down_observed=true
        # Poll faster than interval to trigger slow_down
        sleep 0.5
    done
else
    POLLING_RESULTS+=('{"note":"Cannot test polling — no device_code or token endpoint not found"}')
fi

POLL_JSON=$(printf '%s\n' "${POLLING_RESULTS[@]}" | jq -s '.')
RESULTS+=("$(jq -n \
    --arg test "polling_interval" \
    --argjson slow_down_observed "$slow_down_observed" \
    --arg token_endpoint "$TOKEN_ENDPOINT" \
    --argjson polls "$POLL_JSON" \
    '{
        test: $test,
        token_endpoint: $token_endpoint,
        slow_down_response_observed: $slow_down_observed,
        poll_attempts: $polls
    }')")

# ── Step 5: verification_uri SSRF Analysis ────────────────────────────────────
echo "[*] Step 5: verification_uri SSRF Analysis"

ssrf_note=""
ssrf_risk="low"

if [[ -n "$VERIFICATION_URI" ]]; then
    if [[ "$VERIFICATION_URI" =~ ^https?://[^/]+$ || "$VERIFICATION_URI" =~ localhost|127\.|0\.0\.0\.0|169\.254|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\. ]]; then
        ssrf_risk="high"
        ssrf_note="verification_uri points to internal/private address: $VERIFICATION_URI"
    else
        ssrf_note="verification_uri appears to be a public URL: $VERIFICATION_URI"
    fi

    # Check if server fetches the URI (DNS rebinding / SSRF)
    # We can only note that it should be validated server-side
    ssrf_note="${ssrf_note}. Verify server does not fetch verification_uri server-side."
fi

if [[ -n "$VERIFICATION_URI_COMPLETE" ]]; then
    ssrf_note="${ssrf_note} verification_uri_complete also present: $VERIFICATION_URI_COMPLETE"
fi

RESULTS+=("$(jq -n \
    --arg test "verification_uri_ssrf" \
    --arg uri "$VERIFICATION_URI" \
    --arg uri_complete "$VERIFICATION_URI_COMPLETE" \
    --arg risk "$ssrf_risk" \
    --arg note "$ssrf_note" \
    '{test: $test, verification_uri: $uri, verification_uri_complete: $uri_complete, ssrf_risk: $risk, note: $note}')")

# ── final output ──────────────────────────────────────────────────────────────
RESULTS_JSON=$(printf '%s\n' "${RESULTS[@]}" | jq -s '.')
OUTPUT_FILE="$OUTPUT_DIR/oauth_device_results.json"

jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson results "$RESULTS_JSON" \
    '{target: $target, timestamp: $timestamp, tests: $results}' > "$OUTPUT_FILE"

echo "[+] OAuth Device Flow test results saved to $OUTPUT_FILE"
exit 0
