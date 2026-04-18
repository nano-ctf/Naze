#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - Domain to check for subdomain takeover"
  echo "  output_dir - Directory for output files"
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

for tool in curl jq dig; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

# Strip protocol if present
DOMAIN=$(echo "$TARGET" | sed -E 's~https?://~~' | cut -d'/' -f1)
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# Known takeover fingerprints: "pattern|service|fingerprint_in_response"
declare -A TAKEOVER_SERVICES=(
  ["github.io"]="GitHub Pages|There isn't a GitHub Pages site here"
  ["herokuapp.com"]="Heroku|No such app"
  ["herokudns.com"]="Heroku|No such app"
  ["s3.amazonaws.com"]="AWS S3|NoSuchBucket"
  ["s3-website"]="AWS S3 Website|NoSuchBucket"
  ["azurewebsites.net"]="Azure Web Apps|404 Web Site not found"
  ["cloudapp.azure.com"]="Azure Cloud|404 Web Site not found"
  ["cloudapp.net"]="Azure|404 Web Site not found"
  ["myshopify.com"]="Shopify|Sorry, this shop is currently unavailable"
  ["fastly.net"]="Fastly|Fastly error: unknown domain"
  ["zendesk.com"]="Zendesk|Help Center Closed"
  ["tumblr.com"]="Tumblr|There's nothing here"
  ["ghost.io"]="Ghost|The thing you were looking for is no longer here"
  ["surge.sh"]="Surge|project not found"
  ["bitbucket.io"]="Bitbucket|Repository not found"
  ["netlify.app"]="Netlify|Not Found"
  ["pantheon.io"]="Pantheon|404 error unknown site"
  ["readme.io"]="ReadMe|Project doesnt exist"
  ["statuspage.io"]="StatusPage|You are being redirected"
  ["cargo.site"]="Cargo|404 Not Found"
  ["webflow.io"]="Webflow|The page you are looking for doesn't exist"
  ["fly.dev"]="Fly.io|404 Not Found"
  ["render.com"]="Render|Service not found"
)

check_subdomain() {
  local subdomain="$1"
  local cname=""
  local vulnerable=false
  local service=""
  local fingerprint=""
  local severity="info"
  local detail=""
  local http_response=""

  # Get CNAME record
  cname=$(dig +short CNAME "$subdomain" 2>/dev/null | tr -d '.' | head -1) || true
  local cname_full
  cname_full=$(dig +short CNAME "$subdomain" 2>/dev/null | head -1 | sed 's/\.$//' || true)

  if [ -z "$cname_full" ]; then
    echo "{\"subdomain\":\"$subdomain\",\"cname\":\"\",\"vulnerable\":false,\"service\":\"\",\"severity\":\"info\",\"detail\":\"No CNAME record found\"}"
    return
  fi

  # Check against known takeover patterns
  for pattern in "${!TAKEOVER_SERVICES[@]}"; do
    if echo "$cname_full" | grep -qi "$pattern"; then
      IFS='|' read -r svc fingerprint_str <<< "${TAKEOVER_SERVICES[$pattern]}"
      service="$svc"

      # Fetch the page and check for fingerprint
      http_response=$(curl -sk -m 15 --max-redirs 0 "http://$subdomain" 2>/dev/null || true)
      if [ -z "$http_response" ]; then
        http_response=$(curl -sk -m 15 --max-redirs 0 "https://$subdomain" 2>/dev/null || true)
      fi

      if echo "$http_response" | grep -qi "$fingerprint_str"; then
        vulnerable=true
        severity="high"
        detail="CNAME points to $cname_full ($svc) and fingerprint '$fingerprint_str' confirmed in response"
        fingerprint="$fingerprint_str"
      else
        detail="CNAME points to $cname_full ($svc) but fingerprint not confirmed"
        severity="medium"
      fi
      break
    fi
  done

  if [ -z "$service" ]; then
    # Check if CNAME resolves
    local cname_resolves
    cname_resolves=$(dig +short A "$cname_full" 2>/dev/null | head -1 || true)
    if [ -z "$cname_resolves" ]; then
      detail="CNAME ($cname_full) does not resolve - potential dangling DNS"
      severity="medium"
    else
      detail="CNAME resolves to $cname_resolves - not a known takeover service"
    fi
  fi

  local cname_safe
  cname_safe=$(echo "$cname_full" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  local fingerprint_safe
  fingerprint_safe=$(echo "$fingerprint" | sed 's/"/\\"/g')

  echo "{\"subdomain\":\"$subdomain\",\"cname\":\"$cname_safe\",\"vulnerable\":$vulnerable,\"service\":\"$service\",\"fingerprint\":\"$fingerprint_safe\",\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}"
}

echo "[*] Starting subdomain takeover check on $DOMAIN" >&2

FINDINGS=()

# Collect subdomains from multiple sources
SUBDOMAINS=()

# Try to get subdomains from certificate transparency (crt.sh)
if command -v curl &>/dev/null; then
  echo "[*] Fetching subdomains from crt.sh..." >&2
  CT_RESULTS=$(curl -sk -m 30 "https://crt.sh/?q=%25.$DOMAIN&output=json" 2>/dev/null || true)
  if [ -n "$CT_RESULTS" ] && echo "$CT_RESULTS" | jq -e '.' &>/dev/null 2>&1; then
    while IFS= read -r sub; do
      sub=$(echo "$sub" | tr -d '*' | sed 's/^\.//')
      [[ "$sub" =~ \  ]] && continue
      [[ -z "$sub" ]] && continue
      SUBDOMAINS+=("$sub")
    done < <(echo "$CT_RESULTS" | jq -r '.[].name_value' 2>/dev/null | grep -v '^\*\.' | sort -u || true)
  fi
fi

# Add common subdomains as fallback
COMMON_SUBS=("www" "mail" "ftp" "dev" "staging" "test" "api" "cdn" "app" "admin" "blog" "shop" "store" "portal")
for sub in "${COMMON_SUBS[@]}"; do
  SUBDOMAINS+=("${sub}.${DOMAIN}")
done

# Deduplicate
mapfile -t SUBDOMAINS < <(printf '%s\n' "${SUBDOMAINS[@]}" | sort -u)

echo "[*] Checking ${#SUBDOMAINS[@]} subdomains..." >&2

for sub in "${SUBDOMAINS[@]}"; do
  [ -z "$sub" ] && continue
  echo "[*] Checking: $sub" >&2
  RESULT=$(check_subdomain "$sub")
  FINDINGS+=("$RESULT")
done

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
HIGH_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "high")] | length')
MEDIUM_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "medium")] | length')

cat > "$OUTPUT_DIR/takeover_results.json" <<EOF
{
  "scan_type": "subdomain_takeover",
  "target": "$DOMAIN",
  "timestamp": "$TIMESTAMP",
  "summary": {
    "subdomains_checked": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT,
    "high_severity": $HIGH_COUNT,
    "medium_severity": $MEDIUM_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] Subdomain takeover check complete. Results: $OUTPUT_DIR/takeover_results.json" >&2
echo "[*] Vulnerable subdomains: $VULNERABLE_COUNT" >&2

exit 0
