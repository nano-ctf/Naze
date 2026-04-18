#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Deep framework version fingerprinting: Next.js, Nuxt.js, Rails, Laravel, Spring Boot, Django, Express.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER   Bearer token for authenticated probing (optional)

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

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

TOKEN_USER="${BB_TOKEN_USER:-}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

FRAMEWORKS=()

# ── helper: fetch URL and return "code|headers_file|body" ─────────────────────
fetch_full() {
    local url="$1"
    local tmpbody tmphdr
    tmpbody=$(mktemp)
    tmphdr=$(mktemp)
    local http_code
    http_code=$(curl -sk -D "$tmphdr" -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 "${AUTH_ARGS[@]}" "$url" 2>/dev/null || echo "0")
    echo "$http_code|$tmphdr|$tmpbody"
}

cleanup_files() {
    [[ -f "${1:-}" ]] && rm -f "$1"
    [[ -f "${2:-}" ]] && rm -f "$2"
}

get_header() {
    local hdr_file="$1"
    local name="$2"
    grep -i "^${name}:" "$hdr_file" | head -1 | cut -d: -f2- | xargs 2>/dev/null || true
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 1: Next.js
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Next.js"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"

    body=$(cat "$bdy")
    powered_by=$(get_header "$hdr" "X-Powered-By")
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    build_id=""
    evidence=()

    echo "$body" | grep -q "__NEXT_DATA__" && detected="true" && evidence+=("__NEXT_DATA__ in HTML")
    echo "$powered_by" | grep -qi "Next.js" && detected="true" && evidence+=("X-Powered-By: $powered_by")

    # Extract buildId from __NEXT_DATA__
    if echo "$body" | grep -q '"buildId"'; then
        build_id=$(echo "$body" | grep -oP '(?<="buildId":")[^"]+' | head -1 || true)
        [[ -n "$build_id" ]] && evidence+=("buildId: $build_id")
        detected="true"
    fi

    # Probe /_next/data/<buildId>/index.json
    if [[ -n "$build_id" ]]; then
        next_data_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
            "${AUTH_ARGS[@]}" "${TARGET}/_next/data/${build_id}/index.json" 2>/dev/null || echo "0")
        evidence+=("/_next/data/$build_id/index.json probe: HTTP $next_data_code")
    fi

    # Check /_next/ path
    next_static_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/_next/static/" 2>/dev/null || echo "0")
    [[ "$next_static_code" =~ ^(200|403) ]] && detected="true" && evidence+=("/_next/static/ path exists (HTTP $next_static_code)")

    # Version from X-Powered-By
    if echo "$powered_by" | grep -qiP "Next\.js/?\d"; then
        version=$(echo "$powered_by" | grep -oP '(?<=Next\.js/?)[\d.]+' | head -1 || true)
    fi

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "nextjs" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --arg build_id "$build_id" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, build_id: $build_id, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 2: Nuxt.js
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Nuxt.js"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"
    body=$(cat "$bdy")
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    evidence=()

    echo "$body" | grep -q "__NUXT__" && detected="true" && evidence+=("__NUXT__ global in HTML")
    echo "$body" | grep -qi "_nuxt/" && detected="true" && evidence+=("_nuxt/ asset paths in HTML")

    nuxt_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/_nuxt/" 2>/dev/null || echo "0")
    [[ "$nuxt_code" =~ ^(200|403) ]] && detected="true" && evidence+=("/_nuxt/ path exists (HTTP $nuxt_code)")

    # Extract version from manifest
    NUXT_MANIFEST_TMP=$(mktemp)
    nuxt_manifest_code=$(curl -sk -o "$NUXT_MANIFEST_TMP" -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/_nuxt/manifest.json" 2>/dev/null || echo "0")
    if [[ "$nuxt_manifest_code" =~ ^2 ]]; then
        nuxt_manifest=$(cat "$NUXT_MANIFEST_TMP")
        version=$(echo "$nuxt_manifest" | jq -r '.nuxtVersion // .version // empty' 2>/dev/null || true)
        [[ -n "$version" ]] && evidence+=("Version from manifest.json: $version")
        detected="true"
    fi
    rm -f "$NUXT_MANIFEST_TMP"

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "nuxtjs" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 3: Ruby on Rails
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Ruby on Rails"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"
    body=$(cat "$bdy")
    set_cookie_all=$(grep -i "^Set-Cookie:" "$hdr" || true)
    x_runtime=$(get_header "$hdr" "X-Runtime")
    x_request_id=$(get_header "$hdr" "X-Request-Id")
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    evidence=()

    [[ -n "$x_runtime" ]] && detected="true" && evidence+=("X-Runtime: $x_runtime (Rails signature)")
    [[ -n "$x_request_id" ]] && evidence+=("X-Request-Id: $x_request_id")
    echo "$set_cookie_all" | grep -qi "_session_id\|_store" && detected="true" && evidence+=("Rails session cookie detected")

    # Check /rails/info
    rails_info_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/rails/info/properties" 2>/dev/null || echo "0")
    [[ "$rails_info_code" =~ ^2 ]] && detected="true" && evidence+=("/rails/info/properties accessible (HTTP $rails_info_code) — CRITICAL information disclosure")

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "rails" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --arg x_runtime "$x_runtime" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, x_runtime_header: $x_runtime, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 4: Laravel
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Laravel"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"
    set_cookie_all=$(grep -i "^Set-Cookie:" "$hdr" || true)
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    evidence=()

    echo "$set_cookie_all" | grep -qi "XSRF-TOKEN" && detected="true" && evidence+=("XSRF-TOKEN cookie present (Laravel CSRF)")
    echo "$set_cookie_all" | grep -qi "laravel_session" && detected="true" && evidence+=("laravel_session cookie present")

    # Check .env (file exposure)
    env_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 "${TARGET}/.env" 2>/dev/null || echo "0")
    [[ "$env_code" == "200" ]] && evidence+=("CRITICAL: /.env is publicly accessible!")

    # Check telescope
    tel_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/telescope" 2>/dev/null || echo "0")
    [[ "$tel_code" =~ ^2 ]] && evidence+=("Laravel Telescope accessible (HTTP $tel_code)")

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "laravel" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 5: Spring Boot
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Spring Boot"
{
    detected="false"
    version=""
    evidence=()

    # Check /actuator
    ACT_TMP=$(mktemp)
    act_code=$(curl -sk -o "$ACT_TMP" -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/actuator" 2>/dev/null || echo "0")
    act_body=$(cat "$ACT_TMP")
    rm -f "$ACT_TMP"

    if [[ "$act_code" =~ ^2 ]]; then
        detected="true"
        evidence+=("Spring Boot Actuator accessible at /actuator (HTTP $act_code)")

        # /actuator/info
        INFO_TMP=$(mktemp)
        info_code=$(curl -sk -o "$INFO_TMP" -w "%{http_code}" --max-time 10 \
            "${AUTH_ARGS[@]}" "${TARGET}/actuator/info" 2>/dev/null || echo "0")
        info_body=$(cat "$INFO_TMP")
        rm -f "$INFO_TMP"

        if [[ "$info_code" =~ ^2 ]]; then
            version=$(echo "$info_body" | jq -r '.build.version // .app.version // .git.build.version // empty' 2>/dev/null || true)
            [[ -n "$version" ]] && evidence+=("Version from /actuator/info: $version")
        fi

        # /actuator/env (sensitive!)
        env_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
            "${AUTH_ARGS[@]}" "${TARGET}/actuator/env" 2>/dev/null || echo "0")
        [[ "$env_code" =~ ^2 ]] && evidence+=("CRITICAL: /actuator/env accessible — environment variables exposed")

        # /actuator/heapdump
        heap_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 \
            "${AUTH_ARGS[@]}" "${TARGET}/actuator/heapdump" 2>/dev/null || echo "0")
        [[ "$heap_code" =~ ^2 ]] && evidence+=("CRITICAL: /actuator/heapdump accessible — memory dump possible")
    fi

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "spring_boot" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 6: Django
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Django"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"
    body=$(cat "$bdy")
    set_cookie_all=$(grep -i "^Set-Cookie:" "$hdr" || true)
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    evidence=()

    echo "$body" | grep -qi "csrfmiddlewaretoken" && detected="true" && evidence+=("csrfmiddlewaretoken in HTML — Django CSRF")
    echo "$set_cookie_all" | grep -qi "csrftoken\|sessionid" && detected="true" && evidence+=("Django cookies (csrftoken/sessionid) present")

    # Admin panel
    admin_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/admin/" 2>/dev/null || echo "0")
    [[ "$admin_code" =~ ^(200|302) ]] && detected="true" && evidence+=("Django admin panel at /admin/ (HTTP $admin_code)")

    # Debug page (only in DEBUG=True)
    DJANGO_DEBUG_TMP=$(mktemp)
    debug_code=$(curl -sk -o "$DJANGO_DEBUG_TMP" -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "${TARGET}/intentionally-nonexistent-path-12345/" 2>/dev/null || echo "0")
    debug_body=$(cat "$DJANGO_DEBUG_TMP")
    rm -f "$DJANGO_DEBUG_TMP"

    if echo "$debug_body" | grep -qi "Django Version\|TemplateDoesNotExist\|DisallowedHost" 2>/dev/null; then
        detected="true"
        version=$(echo "$debug_body" | grep -oP '(?<=Django Version: )[\d.]+' | head -1 || true)
        evidence+=("CRITICAL: Django debug page reveals version ${version:-unknown}")
    fi

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "django" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, evidence: $evidence}')")
}

# ═══════════════════════════════════════════════════════════════════════════════
# FINGERPRINT 7: Express.js
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Fingerprinting: Express.js"
{
    result=$(fetch_full "$TARGET/")
    code="${result%%|*}"
    hdr="${result#*|}"; hdr="${hdr%%|*}"
    bdy="${result##*|}"
    powered_by=$(get_header "$hdr" "X-Powered-By")
    set_cookie_all=$(grep -i "^Set-Cookie:" "$hdr" || true)
    cleanup_files "$hdr" "$bdy"

    detected="false"
    version=""
    evidence=()

    echo "$powered_by" | grep -qi "Express" && detected="true" && evidence+=("X-Powered-By: $powered_by")
    echo "$set_cookie_all" | grep -qi "connect.sid" && detected="true" && evidence+=("connect.sid session cookie (express-session)")

    EV_JSON=$(printf '%s\n' "${evidence[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FRAMEWORKS+=("$(jq -n \
        --arg framework "express" \
        --argjson detected "$detected" \
        --arg version "${version:-unknown}" \
        --arg powered_by "$powered_by" \
        --argjson evidence "$EV_JSON" \
        '{framework: $framework, detected: $detected, version: $version, x_powered_by: $powered_by, evidence: $evidence}')")
}

# ── Assemble output ───────────────────────────────────────────────────────────
FRAMEWORKS_JSON=$(printf '%s\n' "${FRAMEWORKS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
DETECTED_COUNT=$(echo "$FRAMEWORKS_JSON" | jq '[.[] | select(.detected == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/framework_fingerprint.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson frameworks "$FRAMEWORKS_JSON" \
    --argjson detected_count "$DETECTED_COUNT" \
    '{
        target: $target,
        timestamp: $timestamp,
        summary: {
            frameworks_tested: ($frameworks | length),
            frameworks_detected: $detected_count
        },
        detected_frameworks: ($frameworks | map(select(.detected == true))),
        all_frameworks: $frameworks
    }' > "$OUTPUT_FILE"

echo "[+] Framework fingerprint results saved to $OUTPUT_FILE"
echo "[+] Frameworks detected: $DETECTED_COUNT"
exit 0
