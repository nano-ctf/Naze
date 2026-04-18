#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir> [tech_stack_json]

Select appropriate wordlists based on detected or provided tech stack.

Arguments:
  target          Base URL of the target (e.g., https://example.com)
  output_dir      Directory for output files
  tech_stack_json Path to tech_stack.json file (optional; auto-detected if omitted)

Environment variables:
  BB_TOKEN_USER   Bearer token for authenticated probing
  BB_SECLISTS     Override SecLists base path (default: /usr/share/seclists)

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
TECH_STACK_FILE="${3:-}"

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

SECLISTS="${BB_SECLISTS:-/usr/share/seclists}"
TOKEN_USER="${BB_TOKEN_USER:-}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

DETECTED_TECH=()
WORDLISTS=()
NOTES=()
MINI_LISTS_CREATED=()

# ═══════════════════════════════════════════════════════════════════════════════
# Step 1: Load or auto-detect tech stack
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Step 1: Loading tech stack..."

TECH_JSON="{}"

# Try provided file first
if [[ -n "$TECH_STACK_FILE" && -f "$TECH_STACK_FILE" ]]; then
    TECH_JSON=$(cat "$TECH_STACK_FILE")
    echo "[+] Loaded tech stack from $TECH_STACK_FILE"
elif [[ -f "$OUTPUT_DIR/../recon/tech_stack.json" ]]; then
    TECH_JSON=$(cat "$OUTPUT_DIR/../recon/tech_stack.json")
    echo "[+] Loaded tech stack from recon output"
else
    echo "[*] No tech stack file found — running lightweight auto-detection..."
fi

# Auto-detect from HTTP headers + response body
detect_from_headers() {
    local tmpbody tmphdr
    tmpbody=$(mktemp)
    tmphdr=$(mktemp)
    curl -sk -D "$tmphdr" -o "$tmpbody" --max-time 15 \
        "${AUTH_ARGS[@]}" "$TARGET/" 2>/dev/null || true

    local headers
    headers=$(cat "$tmphdr")
    local body
    body=$(cat "$tmpbody")
    rm -f "$tmpbody" "$tmphdr"

    # Check X-Powered-By
    local powered_by
    powered_by=$(echo "$headers" | grep -i "X-Powered-By" | head -1 | cut -d: -f2- | xargs || true)
    [[ "$powered_by" =~ PHP ]] && DETECTED_TECH+=("php")
    [[ "$powered_by" =~ Express ]] && DETECTED_TECH+=("express") && DETECTED_TECH+=("nodejs")
    [[ "$powered_by" =~ ASP\.NET ]] && DETECTED_TECH+=("aspnet")

    # Check cookies
    echo "$headers" | grep -qi "laravel_session\|XSRF-TOKEN" && DETECTED_TECH+=("laravel")
    echo "$headers" | grep -qi "_session_id\|_railsid" && DETECTED_TECH+=("rails")
    echo "$headers" | grep -qi "connect.sid" && DETECTED_TECH+=("express") && DETECTED_TECH+=("nodejs")
    echo "$headers" | grep -qi "JSESSIONID" && DETECTED_TECH+=("java")
    echo "$headers" | grep -qi "django\|csrfmiddlewaretoken" && DETECTED_TECH+=("django")

    # Check body patterns
    echo "$body" | grep -qi "wp-content\|wp-admin\|WordPress" && DETECTED_TECH+=("wordpress")
    echo "$body" | grep -qi "__NEXT_DATA__" && DETECTED_TECH+=("nextjs")
    echo "$body" | grep -qi "__NUXT__" && DETECTED_TECH+=("nuxtjs")
    echo "$body" | grep -qi "ng-version\|angular" && DETECTED_TECH+=("angular")
    echo "$body" | grep -qi "react\|_reactFiber" && DETECTED_TECH+=("react")

    # Probe actuator for Spring Boot
    local actuator_code
    actuator_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "${TARGET}/actuator" 2>/dev/null || echo "0")
    [[ "$actuator_code" =~ ^2 ]] && DETECTED_TECH+=("springboot")
}

detect_from_headers

# Merge auto-detected with provided tech stack
if [[ "$TECH_JSON" != "{}" ]]; then
    while IFS= read -r tech; do
        [[ -n "$tech" ]] && DETECTED_TECH+=("$tech")
    done < <(echo "$TECH_JSON" | jq -r 'to_entries[] | .key' 2>/dev/null || true)
fi

# Deduplicate
declare -A SEEN_TECH=()
UNIQUE_TECH=()
for t in "${DETECTED_TECH[@]:-}"; do
    t_lower="${t,,}"
    [[ -z "${SEEN_TECH[$t_lower]:-}" ]] && UNIQUE_TECH+=("$t_lower") && SEEN_TECH[$t_lower]=1
done

echo "[+] Detected tech: ${UNIQUE_TECH[*]:-none}"

# ═══════════════════════════════════════════════════════════════════════════════
# Step 2: Select wordlists per tech
# ═══════════════════════════════════════════════════════════════════════════════
echo "[*] Step 2: Selecting wordlists..."

add_wordlist() {
    local tech="$1"
    local label="$2"
    local path="$3"
    local note="${4:-}"

    if [[ -f "$path" ]]; then
        WORDLISTS+=("$(jq -n \
            --arg tech "$tech" \
            --arg label "$label" \
            --arg path "$path" \
            --arg note "$note" \
            '{tech: $tech, label: $label, path: $path, available: true, note: $note}')")
    else
        NOTES+=("Wordlist not found: $path ($label) — will create mini list")
        WORDLISTS+=("$(jq -n \
            --arg tech "$tech" \
            --arg label "$label" \
            --arg path "$path" \
            --arg note "File not found — use generated mini list" \
            '{tech: $tech, label: $label, path: $path, available: false, note: $note}')")
    fi
}

# Helper to write mini wordlists
write_mini() {
    local name="$1"
    local outpath="$OUTPUT_DIR/mini_${name}.txt"
    shift
    printf '%s\n' "$@" > "$outpath"
    MINI_LISTS_CREATED+=("$outpath")
    echo "$outpath"
}

for tech in "${UNIQUE_TECH[@]:-}"; do
    case "${tech,,}" in
        wordpress|wp)
            add_wordlist "wordpress" "WordPress CMS paths" \
                "${SECLISTS}/Discovery/Web-Content/CMS/wordpress.fuzz.txt"
            add_wordlist "wordpress" "WordPress plugins/themes" \
                "${SECLISTS}/Discovery/Web-Content/CMS/wordpress-plugins.fuzz.txt"
            ;;
        laravel)
            mini_path=$(write_mini "laravel" \
                ".env" ".env.example" ".env.backup" ".env.local" \
                "telescope" "telescope/requests" "telescope/events" \
                "horizon" "horizon/api/stats" \
                "debugbar" "_debugbar/open" \
                "storage/logs/laravel.log" \
                "artisan" "composer.json" "composer.lock" \
                "vendor/composer/installed.json" \
                "config/app.php" "bootstrap/cache/config.php")
            add_wordlist "laravel" "Laravel specific paths (mini)" "$mini_path"
            add_wordlist "laravel" "PHP generic" \
                "${SECLISTS}/Discovery/Web-Content/PHP.fuzz.txt"
            ;;
        springboot|spring)
            mini_path=$(write_mini "spring_actuator" \
                "actuator" "actuator/health" "actuator/info" "actuator/env" \
                "actuator/beans" "actuator/configprops" "actuator/loggers" \
                "actuator/metrics" "actuator/mappings" "actuator/threaddump" \
                "actuator/heapdump" "actuator/jolokia" "actuator/httptrace" \
                "actuator/auditevents" "actuator/caches" "actuator/sessions" \
                "swagger-ui.html" "v2/api-docs" "v3/api-docs" \
                "swagger-ui/index.html")
            add_wordlist "spring" "Spring Boot Actuator + Swagger" "$mini_path"
            ;;
        nodejs|node|express)
            mini_path=$(write_mini "nodejs" \
                "node_modules" ".env" ".env.local" ".env.development" \
                "package.json" "package-lock.json" "yarn.lock" \
                ".npmrc" ".yarnrc" "server.js" "app.js" "index.js" \
                "config/default.json" "config/production.json")
            add_wordlist "nodejs" "Node.js / Express paths (mini)" "$mini_path"
            ;;
        django)
            mini_path=$(write_mini "django" \
                "admin" "admin/login" "django-admin" \
                "debug" "silk" "silk/summary" \
                "static/admin" "media/" \
                "__debug__/" "api-auth/" "api-auth/login" \
                "robots.txt" "sitemap.xml")
            add_wordlist "django" "Django specific paths (mini)" "$mini_path"
            add_wordlist "django" "Django admin" \
                "${SECLISTS}/Discovery/Web-Content/CMS/django-cms.txt"
            ;;
        rails|rubyonrails)
            mini_path=$(write_mini "rails" \
                "rails/info" "rails/info/properties" "rails/info/routes" \
                "rails/mailers" "sidekiq" "sidekiq/queues" "sidekiq/workers" \
                "letter_opener" "flipper" "blazer" \
                "assets/application.js" "assets/application.css" \
                "Gemfile" "Gemfile.lock" "config/routes.rb")
            add_wordlist "rails" "Rails specific paths (mini)" "$mini_path"
            ;;
        nuxtjs|nuxt)
            mini_path=$(write_mini "nuxt" \
                "_nuxt/manifest.json" "_nuxt/server/client.manifest.json" \
                "api/" "api/health" "_api/" "server/api/" \
                "__nuxt/" "nuxt" ".nuxt/")
            add_wordlist "nuxt" "Nuxt.js paths (mini)" "$mini_path"
            ;;
        nextjs|next)
            mini_path=$(write_mini "nextjs" \
                "_next/static" "_next/data" "_next/image" \
                "api/health" "api/auth" "api/user" \
                "_next/static/chunks/pages/_app.js" \
                ".next/server/pages-manifest.json")
            add_wordlist "next" "Next.js paths (mini)" "$mini_path"
            ;;
        aspnet|dotnet)
            mini_path=$(write_mini "aspnet" \
                "elmah.axd" "trace.axd" "WebResource.axd" \
                "_framework/blazor.webassembly.js" \
                "api/values" "api/account" "api/home" \
                "web.config" "appsettings.json" "appsettings.Development.json" \
                "swagger" "swagger/index.html")
            add_wordlist "aspnet" "ASP.NET / .NET paths (mini)" "$mini_path"
            ;;
        php)
            add_wordlist "php" "PHP generic" \
                "${SECLISTS}/Discovery/Web-Content/PHP.fuzz.txt"
            ;;
        java)
            mini_path=$(write_mini "java" \
                "WEB-INF/web.xml" "WEB-INF/classes" \
                "jmx-console" "web-console" \
                "status" "server-status" "server-info")
            add_wordlist "java" "Java/J2EE paths (mini)" "$mini_path"
            ;;
    esac
done

# Always add generic wordlists
add_wordlist "generic" "Common web paths" \
    "${SECLISTS}/Discovery/Web-Content/common.txt"
add_wordlist "generic" "Raft medium words" \
    "${SECLISTS}/Discovery/Web-Content/raft-medium-words.txt"
add_wordlist "generic" "API paths" \
    "${SECLISTS}/Discovery/Web-Content/api/api-endpoints.txt"
add_wordlist "generic" "Backup/config files" \
    "${SECLISTS}/Discovery/Web-Content/backup-filenames.txt"

# If SecLists not present, create universal mini fallback
if [[ ! -d "$SECLISTS" ]]; then
    echo "[WARN] SecLists not found at $SECLISTS — creating universal mini wordlist" >&2
    universal_mini=$(write_mini "universal" \
        ".env" ".git/HEAD" ".git/config" "admin" "api" "swagger" \
        "robots.txt" "sitemap.xml" ".well-known" "health" "status" \
        "login" "logout" "register" "signup" "forgot-password" \
        "api/v1" "api/v2" "api/v1/users" "api/v1/admin" \
        "graphql" "graphiql" "playground" "console" \
        "phpinfo.php" "info.php" "test.php" "wp-admin" \
        "backup" "backup.sql" "dump.sql" "database.sql" \
        "config" "configuration" "settings" "setup" \
        "upload" "uploads" "files" "static" "assets" \
        ".DS_Store" "Thumbs.db" "desktop.ini")
    add_wordlist "generic" "Universal mini fallback" "$universal_mini" "SecLists not installed"
fi

# ── assemble output ───────────────────────────────────────────────────────────
WORDLISTS_JSON=$(printf '%s\n' "${WORDLISTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
TECH_JSON_OUT=$(printf '%s\n' "${UNIQUE_TECH[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
MINI_JSON=$(printf '%s\n' "${MINI_LISTS_CREATED[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
NOTES_JSON=$(printf '%s\n' "${NOTES[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
AVAILABLE_COUNT=$(echo "$WORDLISTS_JSON" | jq '[.[] | select(.available == true)] | length')

OUTPUT_FILE="$OUTPUT_DIR/wordlists.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson tech_detected "$TECH_JSON_OUT" \
    --argjson wordlists "$WORDLISTS_JSON" \
    --argjson mini_lists "$MINI_JSON" \
    --argjson notes "$NOTES_JSON" \
    --argjson available_count "$AVAILABLE_COUNT" \
    '{
        target: $target,
        timestamp: $timestamp,
        tech_detected: $tech_detected,
        summary: {
            total_wordlists: ($wordlists | length),
            available_wordlists: $available_count,
            mini_lists_generated: ($mini_lists | length)
        },
        wordlists: $wordlists,
        mini_lists_generated: $mini_lists,
        notes: $notes
    }' > "$OUTPUT_FILE"

echo "[+] Wordlist selection saved to $OUTPUT_FILE"
echo "[+] Available wordlists: $AVAILABLE_COUNT / ${#WORDLISTS[@]}"
exit 0
