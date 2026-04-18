#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for framework-specific vulnerabilities"
  echo "  output_dir - Directory for output files"
  echo ""
  echo "Input: \$output_dir/../recon/tech_stack.json (optional - for tech stack info)"
  echo ""
  echo "Exit codes:"
  echo "  0 - Success"
  echo "  1 - General error"
  echo "  3 - Rate limited"
  echo "  4 - Tool crash"
  echo "  5 - Fatal error"
  exit 1
}

[ $# -lt 2 ] && usage

TARGET="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl jq; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [[ "$TARGET" != http* ]]; then
  TARGET="https://$TARGET"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
FINDINGS=()

probe_url() {
  local url="$1"
  local expected_code="${2:-200}"
  local method="${3:-GET}"
  local data="${4:-}"
  local headers="${5:-}"

  local curl_args=(-sk -m 15 --max-redirs 3 -o /dev/null -w "%{http_code}")
  [ "$method" != "GET" ] && curl_args+=(-X "$method")
  [ -n "$data" ] && curl_args+=(-d "$data" -H "Content-Type: application/json")
  [ -n "$headers" ] && curl_args+=(-H "$headers")

  local code
  code=$(curl "${curl_args[@]}" "$url" 2>/dev/null) || true
  echo "$code"
}

get_response() {
  local url="$1"
  local extra_args=("${@:2}")

  curl -sk -m 15 --max-redirs 3 "${extra_args[@]}" "$url" 2>/dev/null || true
}

record_finding() {
  local framework="$1"
  local endpoint="$2"
  local test_name="$3"
  local http_code="$4"
  local vulnerable="$5"
  local severity="$6"
  local detail="$7"

  local endpoint_safe
  endpoint_safe=$(echo "$endpoint" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  echo "{\"framework\":\"$framework\",\"endpoint\":\"$endpoint_safe\",\"test\":\"$test_name\",\"http_code\":\"$http_code\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

# ========== NEXT.JS ==========
test_nextjs() {
  echo "[*] Testing Next.js specific endpoints..." >&2
  local base="$TARGET"

  # /_next/data/ probe
  local next_data_url="${base%/}/_next/data"
  local code
  code=$(probe_url "$next_data_url")
  FINDINGS+=("$(record_finding "Next.js" "$next_data_url" "_next_data_probe" "$code" "false" "info" "Probe: HTTP $code")")

  # Common _next/data paths (build ID needed - try common patterns)
  local build_id_url="${base%/}/_next/static/chunks/pages/_app.js"
  local app_js
  app_js=$(get_response "$build_id_url")
  local build_id
  build_id=$(echo "$app_js" | grep -oE '"buildId":"[^"]+' | head -1 | cut -d'"' -f4 || true)

  if [ -n "$build_id" ]; then
    echo "[+] Next.js Build ID found: $build_id" >&2
    local data_url="${base%/}/_next/data/${build_id}/index.json"
    code=$(probe_url "$data_url")
    if [ "$code" = "200" ]; then
      FINDINGS+=("$(record_finding "Next.js" "$data_url" "_next_data_exposed" "$code" "true" "medium" "Next.js data endpoint exposed with build ID - may leak server-side props")")
    fi
  fi

  # __NEXT_DATA__ check on homepage
  local homepage
  homepage=$(get_response "$base")
  if echo "$homepage" | grep -q "__NEXT_DATA__"; then
    local next_data
    next_data=$(echo "$homepage" | grep -oE '__NEXT_DATA__[^<]+' | head -1 | cut -c1-200)
    FINDINGS+=("$(record_finding "Next.js" "$base" "__NEXT_DATA__" "200" "true" "low" "Next.js __NEXT_DATA__ exposed in page source - may contain sensitive props")")
  fi

  # x-middleware-preflight test
  local middleware_url="${base%/}/admin"
  code=$(curl -sk -m 15 -o /dev/null -w "%{http_code}" \
    -H "x-middleware-preflight: 1" \
    "$middleware_url" 2>/dev/null) || true
  FINDINGS+=("$(record_finding "Next.js" "$middleware_url" "middleware_preflight_bypass" "$code" "false" "info" "x-middleware-preflight test: HTTP $code")")

  # Check for Next.js version disclosure
  local next_headers
  next_headers=$(curl -sk -I -m 10 "$base" 2>/dev/null) || true
  if echo "$next_headers" | grep -qi "x-powered-by.*next"; then
    local version
    version=$(echo "$next_headers" | grep -i "x-powered-by" | head -1 | tr -d '\r')
    FINDINGS+=("$(record_finding "Next.js" "$base" "version_disclosure" "200" "false" "info" "Next.js version disclosed: $version")")
  fi
}

# ========== SPRING BOOT ==========
test_spring_boot() {
  echo "[*] Testing Spring Boot Actuator endpoints..." >&2
  local base="$TARGET"

  local ACTUATOR_PATHS=(
    "/actuator"
    "/actuator/env"
    "/actuator/heapdump"
    "/actuator/mappings"
    "/actuator/beans"
    "/actuator/info"
    "/actuator/health"
    "/actuator/conditions"
    "/actuator/configprops"
    "/actuator/loggers"
    "/actuator/metrics"
    "/actuator/threaddump"
    "/actuator/httptrace"
    "/actuator/sessions"
    "/actuator/shutdown"
    "/actuator/refresh"
    "/actuator/scheduledtasks"
    "/actuator/caches"
    "/actuator/prometheus"
    "/manage/actuator/env"
    "/management/actuator/env"
    "/api/actuator/env"
  )

  for path in "${ACTUATOR_PATHS[@]}"; do
    local url="${base%/}${path}"
    local code
    code=$(probe_url "$url")

    local vulnerable=false
    local severity="info"
    local detail="HTTP $code"

    if [ "$code" = "200" ]; then
      local response
      response=$(get_response "$url" | head -c 500)

      case "$path" in
        */heapdump)
          vulnerable=true
          severity="critical"
          detail="Heap dump endpoint exposed - may contain secrets, credentials, session tokens"
          ;;
        */env)
          if echo "$response" | grep -qiE "password|secret|key|token|credential"; then
            vulnerable=true
            severity="critical"
            detail="Actuator env exposed with potential secrets"
          else
            vulnerable=true
            severity="high"
            detail="Actuator env exposed - environment variables disclosed"
          fi
          ;;
        */mappings|*/beans|*/configprops)
          vulnerable=true
          severity="medium"
          detail="Spring Boot actuator endpoint exposed: $path"
          ;;
        */shutdown)
          vulnerable=true
          severity="critical"
          detail="Actuator shutdown endpoint exposed - potential DoS"
          ;;
        *)
          [ "$code" = "200" ] && { vulnerable=true; severity="low"; detail="Actuator endpoint exposed: $path"; }
          ;;
      esac
    fi

    FINDINGS+=("$(record_finding "Spring Boot" "$url" "actuator_${path//\//_}" "$code" "$vulnerable" "$severity" "$(echo "$detail" | sed 's/"/\\"/g')")")
  done
}

# ========== RAILS ==========
test_rails() {
  echo "[*] Testing Rails specific endpoints..." >&2
  local base="$TARGET"

  declare -A RAILS_PATHS=(
    ["/rails/info"]="Rails info page"
    ["/rails/mailers"]="Rails mailer preview"
    ["/rails/info/properties"]="Rails properties"
    ["/rails/info/routes"]="Rails routes"
    ["/sidekiq"]="Sidekiq web UI"
    ["/sidekiq/queues"]="Sidekiq queues"
    ["/resque"]="Resque web"
    ["/delayed_job"]="Delayed Job web"
    ["/rails/active_storage/direct_uploads"]="Active Storage direct uploads"
  )

  for path in "${!RAILS_PATHS[@]}"; do
    local url="${base%/}${path}"
    local code
    code=$(probe_url "$url")
    local desc="${RAILS_PATHS[$path]}"

    local vulnerable=false
    local severity="info"
    local detail="HTTP $code - $desc"

    if [ "$code" = "200" ]; then
      case "$path" in
        */rails/info*|*/rails/mailers)
          vulnerable=true
          severity="high"
          detail="Rails debug page exposed: $desc (HTTP $code)"
          ;;
        */sidekiq*|*/resque*)
          vulnerable=true
          severity="high"
          detail="Background job web UI exposed: $desc (HTTP $code)"
          ;;
        */active_storage/direct_uploads)
          vulnerable=true
          severity="medium"
          detail="Active Storage direct uploads endpoint accessible"
          ;;
      esac
    fi

    FINDINGS+=("$(record_finding "Rails" "$url" "${path//\//_}" "$code" "$vulnerable" "$severity" "$(echo "$detail" | sed 's/"/\\"/g')")")
  done
}

# ========== LARAVEL ==========
test_laravel() {
  echo "[*] Testing Laravel specific endpoints..." >&2
  local base="$TARGET"

  declare -A LARAVEL_PATHS=(
    ["/.env"]="Laravel .env file"
    ["/.env.backup"]="Laravel .env backup"
    ["/.env.example"]="Laravel .env example"
    ["/telescope"]="Laravel Telescope"
    ["/telescope/api/requests"]="Laravel Telescope API"
    ["/_debugbar"]="Laravel Debugbar"
    ["/_debugbar/open"]="Laravel Debugbar open"
    ["/horizon"]="Laravel Horizon"
    ["/horizon/api/stats"]="Laravel Horizon stats"
    ["/storage/logs/laravel.log"]="Laravel log file"
    ["/api/user"]="Laravel default API user route"
  )

  for path in "${!LARAVEL_PATHS[@]}"; do
    local url="${base%/}${path}"
    local code
    code=$(probe_url "$url")
    local desc="${LARAVEL_PATHS[$path]}"

    local vulnerable=false
    local severity="info"
    local detail="HTTP $code - $desc"

    if [ "$code" = "200" ]; then
      case "$path" in
        */.env*)
          local content
          content=$(get_response "$url" | head -c 500)
          if echo "$content" | grep -qiE "APP_KEY|DB_PASSWORD|MAIL_PASSWORD|AWS_SECRET"; then
            vulnerable=true
            severity="critical"
            detail=".env file exposed with sensitive credentials"
          else
            vulnerable=true
            severity="high"
            detail=".env file accessible - may contain credentials"
          fi
          ;;
        */telescope*)
          vulnerable=true
          severity="high"
          detail="Laravel Telescope exposed - full request/response logging visible"
          ;;
        */_debugbar*)
          vulnerable=true
          severity="high"
          detail="Laravel Debugbar exposed - query details, request data visible"
          ;;
        */horizon*)
          vulnerable=true
          severity="medium"
          detail="Laravel Horizon exposed - queue worker monitoring accessible"
          ;;
        */laravel.log)
          vulnerable=true
          severity="medium"
          detail="Laravel log file accessible - may contain stack traces with sensitive info"
          ;;
      esac
    fi

    FINDINGS+=("$(record_finding "Laravel" "$url" "${path//\//_}" "$code" "$vulnerable" "$severity" "$(echo "$detail" | sed 's/"/\\"/g')")")
  done
}

# ========== DJANGO ==========
test_django() {
  echo "[*] Testing Django specific endpoints..." >&2
  local base="$TARGET"

  declare -A DJANGO_PATHS=(
    ["/admin/"]="Django admin panel"
    ["/admin/login/"]="Django admin login"
    ["/__debug__/"]="Django Debug Toolbar"
    ["/__debug__/sql/"]="Django Debug SQL"
    ["/silk/"]="Django Silk profiler"
    ["/silk/requests/"]="Django Silk requests"
    ["/api/schema/"]="Django REST framework schema"
    ["/api/docs/"]="Django REST framework docs"
    ["/swagger/"]="Swagger UI"
    ["/swagger.json"]="Swagger JSON"
    ["/openapi.json"]="OpenAPI spec"
  )

  for path in "${!DJANGO_PATHS[@]}"; do
    local url="${base%/}${path}"
    local code
    code=$(probe_url "$url")
    local desc="${DJANGO_PATHS[$path]}"

    local vulnerable=false
    local severity="info"
    local detail="HTTP $code - $desc"

    if [ "$code" = "200" ]; then
      case "$path" in
        */admin/*|*/admin)
          local content
          content=$(get_response "$url")
          if echo "$content" | grep -qi "django administration\|Log in\|Django"; then
            vulnerable=true
            severity="medium"
            detail="Django admin panel accessible - $desc"
          fi
          ;;
        */__debug__/*|*/silk/*)
          vulnerable=true
          severity="high"
          detail="Django debug/profiling tool exposed: $desc"
          ;;
        */swagger*|*/openapi*|*/api/docs*)
          vulnerable=true
          severity="low"
          detail="API documentation exposed: $desc"
          ;;
      esac
    fi

    FINDINGS+=("$(record_finding "Django" "$url" "${path//\//_}" "$code" "$vulnerable" "$severity" "$(echo "$detail" | sed 's/"/\\"/g')")")
  done
}

# ========== GENERIC FRAMEWORK DETECTION ==========
detect_framework() {
  local url="$1"
  local homepage
  homepage=$(get_response "$url")
  local headers
  headers=$(curl -sk -I -m 15 "$url" 2>/dev/null) || true

  local detected=()

  echo "$headers" | grep -qi "x-powered-by.*next" && detected+=("Next.js")
  echo "$headers" | grep -qi "x-powered-by.*php" && detected+=("PHP")
  echo "$headers" | grep -qi "x-powered-by.*express" && detected+=("Express.js")
  echo "$homepage" | grep -qi "__NEXT_DATA__\|/_next/" && detected+=("Next.js")
  echo "$homepage" | grep -qi "csrf-token.*laravel\|laravel_session" && detected+=("Laravel")
  echo "$homepage" | grep -qi "csrfmiddlewaretoken\|django" && detected+=("Django")
  echo "$homepage" | grep -qi "rails\|authenticity_token" && detected+=("Rails")
  probe_url "${url%/}/actuator/health" | grep -q "200" && detected+=("Spring Boot")

  printf '%s\n' "${detected[@]}" | sort -u | jq -R . | jq -s .
}

echo "[*] Starting framework-specific check on $TARGET" >&2

# Load tech stack from file if available
TECH_STACK_FILE="${OUTPUT_DIR}/../recon/tech_stack.json"
FRAMEWORKS_TO_TEST=()

if [ -f "$TECH_STACK_FILE" ]; then
  echo "[*] Loading tech stack from $TECH_STACK_FILE" >&2
  mapfile -t FRAMEWORKS_TO_TEST < <(jq -r '.technologies[]?' "$TECH_STACK_FILE" 2>/dev/null || true)
fi

# Auto-detect if no tech stack file
if [ ${#FRAMEWORKS_TO_TEST[@]} -eq 0 ]; then
  echo "[*] Auto-detecting frameworks..." >&2
  mapfile -t FRAMEWORKS_TO_TEST < <(detect_framework "$TARGET" | jq -r '.[]' 2>/dev/null || true)
fi

echo "[*] Frameworks to test: ${FRAMEWORKS_TO_TEST[*]:-all}" >&2

# Always test all frameworks (takes reasonable time)
test_nextjs
test_spring_boot
test_rails
test_laravel
test_django

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
CRITICAL_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "critical")] | length')
HIGH_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "high")] | length')

cat > "$OUTPUT_DIR/framework_results.json" <<EOF
{
  "scan_type": "framework_specific_check",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "frameworks_tested": ["Next.js", "Spring Boot", "Rails", "Laravel", "Django"],
  "summary": {
    "total_tests": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT,
    "critical_count": $CRITICAL_COUNT,
    "high_count": $HIGH_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] Framework-specific check complete. Results: $OUTPUT_DIR/framework_results.json" >&2
echo "[*] Vulnerable findings: $VULNERABLE_COUNT (Critical: $CRITICAL_COUNT, High: $HIGH_COUNT)" >&2

exit 0
