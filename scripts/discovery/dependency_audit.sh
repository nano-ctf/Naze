#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Audit front-end JavaScript dependency vulnerabilities via package manifests and JS version comments.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER     Bearer token for authenticated probing (optional)
  BB_NPM_AUDIT      Set to "false" to skip npm audit even if npm is available (default: true)
  BB_JS_SCAN_LIMIT  Max number of JS files to scan for version comments (default: 30)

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
JS_SCAN_LIMIT="${BB_JS_SCAN_LIMIT:-30}"
RUN_NPM_AUDIT="${BB_NPM_AUDIT:-true}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

HAS_NPM=false
HAS_RETIRE=false
command -v npm &>/dev/null && HAS_NPM=true
command -v retire &>/dev/null && HAS_RETIRE=true

MANIFEST_RESULTS=()
VERSION_COMMENT_FINDINGS=()
AUDIT_RESULTS=()
NOTES=()

# ── Step 1: Fetch package manifests ──────────────────────────────────────────
echo "[*] Step 1: Fetching package manifests..."

MANIFEST_PATHS=(
    "/package.json"
    "/package-lock.json"
    "/yarn.lock"
    "/.well-known/package.json"
    "/static/package.json"
    "/public/package.json"
    "/assets/package.json"
    "/bower.json"
    "/composer.json"
    "/requirements.txt"
    "/Gemfile"
    "/Gemfile.lock"
    "/go.mod"
    "/pom.xml"
    "/build.gradle"
)

FOUND_MANIFESTS=()

for path in "${MANIFEST_PATHS[@]}"; do
    url="${TARGET}${path}"
    tmpbody=$(mktemp)
    http_code=$(curl -sk -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 "${AUTH_ARGS[@]}" "$url" 2>/dev/null || echo "0")
    body=$(cat "$tmpbody")
    body_len=$(wc -c < "$tmpbody" || echo "0")
    rm -f "$tmpbody"

    [[ "$http_code" == "0" || "$http_code" == "404" ]] && continue
    [[ "$body_len" -lt 10 ]] && continue

    if [[ "$http_code" == "429" ]]; then
        echo "[WARN] Rate limited — sleeping 5s..." >&2
        sleep 5
        continue
    fi

    if [[ "$http_code" =~ ^2 ]]; then
        echo "[+] Found manifest: $url (HTTP $http_code, ${body_len} bytes)"
        FOUND_MANIFESTS+=("$path:$body")

        # Parse dependencies from package.json
        dep_count=0
        if [[ "$path" == *"package.json" ]]; then
            if echo "$body" | jq empty 2>/dev/null; then
                dep_count=$(echo "$body" | jq '
                    (.dependencies // {} | length) +
                    (.devDependencies // {} | length) +
                    (.peerDependencies // {} | length)
                ' 2>/dev/null || echo "0")
                name=$(echo "$body" | jq -r '.name // "unknown"' 2>/dev/null || echo "unknown")
                version=$(echo "$body" | jq -r '.version // "unknown"' 2>/dev/null || echo "unknown")

                MANIFEST_RESULTS+=("$(jq -n \
                    --arg path "$path" \
                    --arg url "$url" \
                    --arg status "$http_code" \
                    --arg name "$name" \
                    --arg version "$version" \
                    --arg dep_count "$dep_count" \
                    --arg body_len "$body_len" \
                    '{
                        path: $path,
                        url: $url,
                        status: $status,
                        package_name: $name,
                        package_version: $version,
                        dependency_count: ($dep_count | tonumber),
                        size: ($body_len | tonumber),
                        note: "package.json publicly accessible — dependency list exposed"
                    }')")
                continue
            fi
        fi

        MANIFEST_RESULTS+=("$(jq -n \
            --arg path "$path" \
            --arg url "$url" \
            --arg status "$http_code" \
            --arg size "$body_len" \
            '{path: $path, url: $url, status: $status, size: ($size | tonumber), note: "Manifest file publicly accessible"}')")
    fi
    sleep 0.3
done

# ── Step 2: npm audit on fetched package.json ─────────────────────────────────
echo "[*] Step 2: Vulnerability audit..."

if [[ "$RUN_NPM_AUDIT" == "true" ]]; then
    for manifest_entry in "${FOUND_MANIFESTS[@]:-}"; do
        [[ -z "$manifest_entry" ]] && continue
        path="${manifest_entry%%:*}"
        body="${manifest_entry#*:}"

        # Only run npm audit on package.json (not lock files — those require full install)
        if [[ "$path" == *"package.json" && "$path" != *"package-lock.json" ]]; then
            if $HAS_NPM; then
                echo "[*] Running npm audit on fetched package.json..."
                AUDIT_DIR=$(mktemp -d)
                echo "$body" > "$AUDIT_DIR/package.json"
                # Initialize minimal package-lock.json for npm audit
                echo '{"lockfileVersion":2,"packages":{}}' > "$AUDIT_DIR/package-lock.json"
                cd "$AUDIT_DIR"
                AUDIT_TMP=$(mktemp)
                # npm audit --json exits non-0 when vulnerabilities found — capture both
                npm audit --json > "$AUDIT_TMP" 2>/dev/null || true
                audit_json=$(cat "$AUDIT_TMP")
                rm -f "$AUDIT_TMP"
                cd - > /dev/null
                rm -rf "$AUDIT_DIR"

                vuln_count=$(echo "$audit_json" | jq '.metadata.vulnerabilities | (if . == null then 0 else (.total // (.critical // 0) + (.high // 0) + (.moderate // 0) + (.low // 0)) end)' 2>/dev/null || echo "0")
                critical=$(echo "$audit_json" | jq '.metadata.vulnerabilities.critical // 0' 2>/dev/null || echo "0")
                high=$(echo "$audit_json" | jq '.metadata.vulnerabilities.high // 0' 2>/dev/null || echo "0")

                AUDIT_RESULTS+=("$(jq -n \
                    --arg source "$path" \
                    --arg tool "npm_audit" \
                    --arg total_vuln "$vuln_count" \
                    --arg critical "$critical" \
                    --arg high "$high" \
                    '{source: $source, tool: $tool, total_vulnerabilities: ($total_vuln | tonumber), critical: ($critical | tonumber), high: ($high | tonumber)}')")
            elif $HAS_RETIRE; then
                echo "[*] Running retire.js scan..."
                RETIRE_DIR=$(mktemp -d)
                echo "$body" > "$RETIRE_DIR/package.json"
                RETIRE_TMP=$(mktemp)
                retire --package --path "$RETIRE_DIR" --outputformat json --outputpath "$RETIRE_TMP" 2>/dev/null || true
                retire_json=$(cat "$RETIRE_TMP" 2>/dev/null || echo "[]")
                rm -f "$RETIRE_TMP"
                rm -rf "$RETIRE_DIR"

                vuln_count=$(echo "$retire_json" | jq '. | if type == "array" then length else 0 end' 2>/dev/null || echo "0")
                AUDIT_RESULTS+=("$(jq -n \
                    --arg source "$path" \
                    --arg tool "retire_js" \
                    --arg total_vuln "$vuln_count" \
                    '{source: $source, tool: $tool, total_vulnerabilities: ($total_vuln | tonumber)}')")
            else
                NOTES+=("npm and retire.js not available — install npm or retire to enable audit")
            fi
        fi
    done
fi

# ── Step 3: Scan JS files for library version comments ───────────────────────
echo "[*] Step 3: Scanning JS files for version comments..."

# Library version comment patterns (format: library_name|regex_to_extract_version)
VERSION_PATTERNS=(
    "jQuery|(?:jQuery(?:\.min)?\.js) v([\d.]+)"
    "jQuery|jQuery v([\d.]+)"
    "jQuery|/\*! jQuery v([\d.]+)"
    "React|React v([\d.]+)"
    "Vue.js|Vue\.js v([\d.]+)"
    "Angular|Angular v([\d.]+)"
    "Lodash|Lodash v([\d.]+)"
    "Bootstrap|Bootstrap v([\d.]+)"
    "moment.js|Moment\.js v([\d.]+)"
    "axios|axios v([\d.]+)"
    "underscore|Underscore\.js ([\d.]+)"
    "Backbone.js|Backbone\.js v([\d.]+)"
    "D3.js|d3 v([\d.]+)"
    "Chart.js|Chart\.js v([\d.]+)"
    "Three.js|three\.js v([\d.]+)"
    "Handlebars|Handlebars\.js v([\d.]+)"
    "Ember.js|Ember ([\d.]+)"
)

# Known vulnerable versions (library → versions with known CVEs)
declare -A KNOWN_VULNS=(
    ["jquery:1."]="CVE-2019-11358 (XSS), CVE-2020-11022/11023 (XSS)"
    ["jquery:2."]="CVE-2019-11358 (XSS), CVE-2020-11022/11023 (XSS)"
    ["jquery:3.0"]="CVE-2020-11022/11023 (XSS)"
    ["jquery:3.1"]="CVE-2020-11022/11023 (XSS)"
    ["jquery:3.2"]="CVE-2020-11022/11023 (XSS)"
    ["jquery:3.3"]="CVE-2020-11022/11023 (XSS)"
    ["jquery:3.4"]="CVE-2020-11022/11023 (XSS)"
    ["bootstrap:3."]="CVE-2018-14040, CVE-2018-14041 (XSS)"
    ["bootstrap:4.0"]="CVE-2019-8331 (XSS)"
    ["bootstrap:4.1"]="CVE-2019-8331 (XSS)"
    ["bootstrap:4.2"]="CVE-2019-8331 (XSS)"
    ["bootstrap:4.3.0"]="CVE-2019-8331 (XSS)"
    ["moment.js:2."]="ReDoS vulnerability in older versions"
    ["lodash:4.17.1"]="CVE-2021-23337 (Command Injection), CVE-2020-8203 (Prototype Pollution)"
    ["handlebars:4."]="CVE-2021-23369, CVE-2021-23383 (RCE via Template Injection)"
)

# Collect JS URLs from homepage
MAIN_TMP=$(mktemp)
curl -sk -o "$MAIN_TMP" --max-time 20 "${AUTH_ARGS[@]}" "$TARGET/" 2>/dev/null || true
JS_URLS=()

while IFS= read -r js_path; do
    [[ -z "$js_path" ]] && continue
    if [[ "$js_path" =~ ^https?:// ]]; then
        JS_URLS+=("$js_path")
    else
        js_path="${js_path#/}"
        JS_URLS+=("${TARGET}/${js_path}")
    fi
done < <(grep -oP '(?<=src=")[^"]+\.js[^"]*' "$MAIN_TMP" 2>/dev/null | head -"$JS_SCAN_LIMIT" || true)
rm -f "$MAIN_TMP"

# Add common CDN/local paths
STATIC_PATHS=(
    "/static/js/main.js" "/static/js/vendor.js" "/static/js/bundle.js"
    "/js/jquery.min.js" "/js/bootstrap.min.js" "/js/app.js"
    "/assets/js/main.js" "/public/js/app.js"
)
for p in "${STATIC_PATHS[@]}"; do
    JS_URLS+=("${TARGET}${p}")
done

JS_SCAN_COUNT=0
for js_url in "${JS_URLS[@]:-}"; do
    [[ "$JS_SCAN_COUNT" -ge "$JS_SCAN_LIMIT" ]] && break
    [[ -z "$js_url" ]] && continue

    JS_TMP=$(mktemp)
    js_code=$(curl -sk -o "$JS_TMP" -w "%{http_code}" --max-time 20 \
        "${AUTH_ARGS[@]}" "$js_url" 2>/dev/null || echo "0")

    if [[ "$js_code" == "404" || "$js_code" == "0" ]]; then
        rm -f "$JS_TMP"
        continue
    fi

    JS_TMP_CONTENT=$(cat "$JS_TMP")
    rm -f "$JS_TMP"

    # Retire.js scan on individual JS files
    if $HAS_RETIRE && [[ "$RUN_NPM_AUDIT" == "true" ]]; then
        RETIRE_JS_TMP=$(mktemp --suffix=.js)
        echo "$JS_TMP_CONTENT" > "$RETIRE_JS_TMP"
        RETIRE_OUT=$(mktemp)
        retire --js --path "$RETIRE_JS_TMP" --outputformat json --outputpath "$RETIRE_OUT" 2>/dev/null || true
        retire_result=$(cat "$RETIRE_OUT" 2>/dev/null || echo "[]")
        rm -f "$RETIRE_JS_TMP" "$RETIRE_OUT"

        vuln_count=$(echo "$retire_result" | jq '. | if type == "array" then [.[] | select(.results[].vulnerabilities | length > 0)] | length else 0 end' 2>/dev/null || echo "0")
        if [[ "$vuln_count" -gt 0 ]]; then
            VERSION_COMMENT_FINDINGS+=("$(jq -n \
                --arg url "$js_url" \
                --arg tool "retire_js" \
                --arg vuln_count "$vuln_count" \
                --argjson retire_data "$retire_result" \
                '{url: $url, tool: $tool, vulnerable_libraries: ($vuln_count | tonumber), retire_data: $retire_data}')")
        fi
    fi

    # Pattern-based version comment extraction
    for pattern_def in "${VERSION_PATTERNS[@]}"; do
        lib_name="${pattern_def%%|*}"
        regex="${pattern_def#*|}"

        version_found=$(echo "$JS_TMP_CONTENT" | grep -oP "$regex" 2>/dev/null | grep -oP '[\d.]+' | head -1 || true)
        [[ -z "$version_found" ]] && continue

        # Check against known vulnerable versions
        lib_key_lower="${lib_name,,}:${version_found:0:4}"
        cve_info=""
        for vuln_key in "${!KNOWN_VULNS[@]}"; do
            if [[ "$lib_key_lower" == "$vuln_key"* ]]; then
                cve_info="${KNOWN_VULNS[$vuln_key]}"
                break
            fi
        done

        is_vulnerable="false"
        [[ -n "$cve_info" ]] && is_vulnerable="true"

        VERSION_COMMENT_FINDINGS+=("$(jq -n \
            --arg url "$js_url" \
            --arg library "$lib_name" \
            --arg version "$version_found" \
            --argjson vulnerable "$is_vulnerable" \
            --arg cve_info "$cve_info" \
            --arg tool "regex_comment" \
            '{url: $url, library: $library, version: $version, vulnerable: $vulnerable, cve_info: $cve_info, tool: $tool}')")
        echo "[+] Found $lib_name v$version_found in $js_url$([ -n "$cve_info" ] && echo " — VULNERABLE: $cve_info" || true)"
    done

    JS_SCAN_COUNT=$(( JS_SCAN_COUNT + 1 ))
    sleep 0.2
done

# ── Assemble output ───────────────────────────────────────────────────────────
MANIFEST_JSON=$(printf '%s\n' "${MANIFEST_RESULTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
VERSION_JSON=$(printf '%s\n' "${VERSION_COMMENT_FINDINGS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
AUDIT_JSON=$(printf '%s\n' "${AUDIT_RESULTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
NOTES_JSON=$(printf '%s\n' "${NOTES[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
VULN_COUNT=$(echo "$VERSION_JSON" | jq '[.[] | select(.vulnerable == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/dependency_audit_results.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson has_npm "$HAS_NPM" \
    --argjson has_retire "$HAS_RETIRE" \
    --argjson manifests "$MANIFEST_JSON" \
    --argjson version_findings "$VERSION_JSON" \
    --argjson audit_results "$AUDIT_JSON" \
    --argjson notes "$NOTES_JSON" \
    --argjson vuln_count "$VULN_COUNT" \
    '{
        target: $target,
        timestamp: $timestamp,
        tools: {
            npm_available: $has_npm,
            retire_js_available: $has_retire
        },
        summary: {
            manifests_found: ($manifests | length),
            js_files_scanned: '"$JS_SCAN_COUNT"',
            version_comments_found: ($version_findings | length),
            vulnerable_libraries_found: $vuln_count
        },
        manifests_exposed: $manifests,
        vulnerable_libraries: ($version_findings | map(select(.vulnerable == true))),
        version_comment_findings: $version_findings,
        audit_results: $audit_results,
        notes: $notes
    }' > "$OUTPUT_FILE"

echo "[+] Dependency audit results saved to $OUTPUT_FILE"
echo "[+] Exposed manifests: ${#MANIFEST_RESULTS[@]}"
echo "[+] Vulnerable libraries: $VULN_COUNT"
exit 0
