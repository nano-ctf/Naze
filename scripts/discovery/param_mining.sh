#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Discover hidden GET/POST parameters via arjun or manual bruteforce, and detect reflections.

Arguments:
  target      Full URL to test (e.g., https://example.com/api/search)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER     Bearer token for authenticated requests
  BB_METHOD         HTTP method to use (default: GET)
  BB_EXTRA_PARAMS   Colon-separated additional parameter names to test
  BB_WORDLIST       Custom parameter wordlist file (one param per line)
  NAZE_REFLECTION_VAL Value to inject for reflection detection (default: naze_refl_7x3k)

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

TARGET="$1"
OUTPUT_DIR="$2"

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

TOKEN_USER="${BB_TOKEN_USER:-}"
METHOD="${BB_METHOD:-GET}"
REFLECTION_VAL="${NAZE_REFLECTION_VAL:-naze_refl_7x3k}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Build auth args
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

RESULTS=()
METHOD_USED="manual"

# ═══════════════════════════════════════════════════════════════════════════════
# Strategy A: arjun
# ═══════════════════════════════════════════════════════════════════════════════
if command -v arjun &>/dev/null; then
    echo "[*] arjun detected — running arjun parameter mining..."
    METHOD_USED="arjun"
    ARJUN_OUT="$OUTPUT_DIR/.arjun_raw.json"

    arjun_args=("-u" "$TARGET" "-m" "$METHOD" "--json" "-o" "$ARJUN_OUT" "-t" "5" "-d" "1")
    [[ -n "$TOKEN_USER" ]] && arjun_args+=("--headers" "Authorization: Bearer $TOKEN_USER")

    if arjun "${arjun_args[@]}" 2>/dev/null; then
        ARJUN_PARAMS=$(jq -r '.[].params[]? // empty' "$ARJUN_OUT" 2>/dev/null | sort -u || true)
    else
        echo "[WARN] arjun exited non-zero — falling through to manual mode" >&2
        METHOD_USED="manual"
    fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# Strategy B: Manual Bruteforce
# ═══════════════════════════════════════════════════════════════════════════════

# Build parameter list
PARAM_LIST=(
    id page search q query sort order limit offset filter type category status
    role admin debug test token key secret callback redirect url next return
    ref source format output action cmd command file path dir include template
    lang locale user_id account_id resource_id object_id name title content
    message subject body email username phone address country code version
    api_key access_token auth session cursor after before since until
)

if [[ -n "${BB_EXTRA_PARAMS:-}" ]]; then
    IFS=':' read -ra EXTRA <<< "$BB_EXTRA_PARAMS"
    PARAM_LIST+=("${EXTRA[@]}")
fi

if [[ -n "${BB_WORDLIST:-}" && -f "$BB_WORDLIST" ]]; then
    while IFS= read -r p; do
        [[ -z "$p" || "$p" =~ ^# ]] && continue
        PARAM_LIST+=("$p")
    done < "$BB_WORDLIST"
fi

# Baseline request (no extra params)
BASELINE_BODY=$(mktemp)
BASELINE_CODE=$(curl -sk -o "$BASELINE_BODY" -w "%{http_code}" \
    --max-time 15 -X "$METHOD" \
    "${AUTH_ARGS[@]}" "$TARGET" 2>/dev/null || echo "0")
BASELINE_LEN=$(wc -c < "$BASELINE_BODY" || echo "0")
rm -f "$BASELINE_BODY"

echo "[*] Baseline: HTTP $BASELINE_CODE, body size ${BASELINE_LEN} bytes"
echo "[*] Testing ${#PARAM_LIST[@]} parameters against $TARGET..."

FOUND_PARAMS=()
REFLECTED_PARAMS=()
ANOMALOUS_PARAMS=()

probe_param() {
    local param="$1"
    local inject_val="${REFLECTION_VAL}"
    local url_with_param

    if [[ "$METHOD" == "GET" ]]; then
        if [[ "$TARGET" == *"?"* ]]; then
            url_with_param="${TARGET}&${param}=${inject_val}"
        else
            url_with_param="${TARGET}?${param}=${inject_val}"
        fi
        local tmpbody
        tmpbody=$(mktemp)
        local http_code
        http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
            --max-time 10 -X GET \
            "${AUTH_ARGS[@]}" "$url_with_param" 2>/dev/null || echo "0")
        local body_len
        body_len=$(wc -c < "$tmpbody" || echo "0")
        local body_content
        body_content=$(cat "$tmpbody")
        rm -f "$tmpbody"
    else
        local tmpbody
        tmpbody=$(mktemp)
        local http_code
        http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
            --max-time 10 -X "$METHOD" \
            -H "Content-Type: application/x-www-form-urlencoded" \
            -d "${param}=${inject_val}" \
            "${AUTH_ARGS[@]}" "$TARGET" 2>/dev/null || echo "0")
        local body_len
        body_len=$(wc -c < "$tmpbody" || echo "0")
        local body_content
        body_content=$(cat "$tmpbody")
        rm -f "$tmpbody"
    fi

    local size_diff=$(( body_len - BASELINE_LEN ))
    [[ "$size_diff" -lt 0 ]] && size_diff=$(( -size_diff ))

    local reflected="false"
    echo "$body_content" | grep -q "$REFLECTION_VAL" 2>/dev/null && reflected="true"

    local interesting="false"
    if [[ "$http_code" != "$BASELINE_CODE" ]]; then
        interesting="true"
    elif [[ "$size_diff" -gt 20 ]]; then
        interesting="true"
    fi
    [[ "$reflected" == "true" ]] && interesting="true"

    if [[ "$interesting" == "true" || "$reflected" == "true" ]]; then
        echo "$param $http_code $body_len $reflected $interesting"
    fi
}

if [[ "$METHOD_USED" != "arjun" ]]; then
    for param in "${PARAM_LIST[@]}"; do
        result=$(probe_param "$param" || true)
        [[ -z "$result" ]] && continue

        read -r p_name p_code p_len p_reflected p_interesting <<< "$result"

        entry=$(jq -n \
            --arg param "$p_name" \
            --arg status "$p_code" \
            --arg body_len "$p_len" \
            --arg baseline_status "$BASELINE_CODE" \
            --arg baseline_len "$BASELINE_LEN" \
            --argjson reflected "$([ "$p_reflected" = "true" ] && echo true || echo false)" \
            --argjson interesting "$([ "$p_interesting" = "true" ] && echo true || echo false)" \
            '{
                parameter: $param,
                response_status: $status,
                response_size: ($body_len | tonumber),
                baseline_status: $baseline_status,
                baseline_size: ($baseline_len | tonumber),
                size_diff: (($body_len | tonumber) - ($baseline_len | tonumber)),
                reflected_in_response: $reflected,
                interesting: $interesting
            }')
        FOUND_PARAMS+=("$entry")
        [[ "$p_reflected" == "true" ]] && REFLECTED_PARAMS+=("$p_name")
        sleep 0.2
    done
fi

# ── arjun result integration ─────────────────────────────────────────────────
if [[ "$METHOD_USED" == "arjun" && -n "${ARJUN_PARAMS:-}" ]]; then
    while IFS= read -r param; do
        [[ -z "$param" ]] && continue
        FOUND_PARAMS+=("$(jq -n --arg p "$param" '{parameter: $p, source: "arjun", interesting: true}')")
    done <<< "$ARJUN_PARAMS"
fi

FOUND_JSON=$(printf '%s\n' "${FOUND_PARAMS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
REFLECTED_JSON=$(printf '%s\n' "${REFLECTED_PARAMS[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')

OUTPUT_FILE="$OUTPUT_DIR/param_results.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --arg method "$METHOD" \
    --arg discovery_tool "$METHOD_USED" \
    --arg baseline_status "$BASELINE_CODE" \
    --arg baseline_len "$BASELINE_LEN" \
    --argjson found "$FOUND_JSON" \
    --argjson reflected "$REFLECTED_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        method: $method,
        discovery_tool: $discovery_tool,
        baseline: {status: $baseline_status, size: ($baseline_len | tonumber)},
        summary: {
            parameters_tested: ($found | length),
            interesting_parameters: ($found | map(select(.interesting == true)) | length),
            reflected_parameters: ($reflected | length)
        },
        interesting_parameters: ($found | map(select(.interesting == true))),
        reflected_parameters: $reflected,
        all_parameters: $found
    }' > "$OUTPUT_FILE"

echo "[+] Parameter mining results saved to $OUTPUT_FILE"
echo "[+] Interesting params: $(echo "$FOUND_JSON" | jq '[.[] | select(.interesting == true)] | length')"
echo "[+] Reflected params: ${#REFLECTED_PARAMS[@]}"
exit 0
