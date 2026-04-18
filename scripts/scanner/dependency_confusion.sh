#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to check for dependency confusion"
  echo "  output_dir - Directory for output files"
  echo ""
  echo "NOTE: Detection only - no malicious packages are published."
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
PACKAGES_FOUND=()

DOMAIN=$(echo "$TARGET" | sed -E 's~https?://~~' | cut -d'/' -f1)

# Paths where package.json might be exposed
PACKAGE_JSON_PATHS=(
  "/package.json"
  "/package-lock.json"
  "/.well-known/package.json"
  "/node_modules/.package-lock.json"
  "/static/package.json"
  "/public/package.json"
  "/assets/package.json"
  "/js/package.json"
  "/dist/package.json"
  "/build/package.json"
  "/app/package.json"
  "/frontend/package.json"
  "/client/package.json"
  "/ui/package.json"
  "/web/package.json"
  "/src/package.json"
  "/bower.json"
  "/yarn.lock"
  "/.npmrc"
  "/.yarnrc"
  "/.yarnrc.yml"
  "/lerna.json"
  "/pnpm-lock.yaml"
  "/composer.json"
  "/requirements.txt"
  "/Pipfile"
  "/Pipfile.lock"
  "/Gemfile"
  "/Gemfile.lock"
  "/go.mod"
)

check_package_on_npm() {
  local package_name="$1"
  local scope=""
  local pkg_name="$package_name"

  # Handle scoped packages
  if echo "$package_name" | grep -q "^@"; then
    scope=$(echo "$package_name" | cut -d'/' -f1)
    pkg_name=$(echo "$package_name" | cut -d'/' -f2-)
  fi

  local npm_url="https://registry.npmjs.org/${package_name}"
  local encoded_name
  encoded_name=$(echo "$package_name" | sed 's/@/%40/g;s/\//%2F/g')
  npm_url="https://registry.npmjs.org/${encoded_name}"

  local response http_code
  response=$(curl -sk -m 15 -w "\nHTTP_CODE:%{http_code}" "$npm_url" 2>/dev/null) || true
  http_code=$(echo "$response" | grep "HTTP_CODE:" | sed 's/HTTP_CODE://')
  local body
  body=$(echo "$response" | grep -v "HTTP_CODE:")

  if [ "$http_code" = "404" ]; then
    echo "not_found"
  elif [ "$http_code" = "200" ]; then
    local latest_version
    latest_version=$(echo "$body" | jq -r '."dist-tags".latest // "unknown"' 2>/dev/null || echo "unknown")
    echo "exists:$latest_version"
  elif [ "$http_code" = "429" ]; then
    echo "rate_limited"
  else
    echo "unknown:$http_code"
  fi
}

extract_packages_from_json() {
  local json_content="$1"

  local packages=()

  # Extract dependencies from package.json
  while IFS= read -r pkg; do
    [ -n "$pkg" ] && packages+=("$pkg")
  done < <(echo "$json_content" | jq -r '
    (.dependencies // {}) +
    (.devDependencies // {}) +
    (.peerDependencies // {}) +
    (.optionalDependencies // {}) |
    keys[]
  ' 2>/dev/null || true)

  printf '%s\n' "${packages[@]}"
}

echo "[*] Starting dependency confusion check on $TARGET" >&2

# Find exposed package files
for path in "${PACKAGE_JSON_PATHS[@]}"; do
  url="${TARGET%/}${path}"
  http_code=$(curl -sk -m 10 -o /dev/null -w "%{http_code}" "$url" 2>/dev/null) || true

  if [ "$http_code" = "200" ]; then
    echo "[+] Found package file: $url" >&2

    local_packages=$(curl -sk -m 20 "$url" 2>/dev/null) || true

    if [ -z "$local_packages" ]; then
      FINDINGS+=("{\"type\":\"exposed_file\",\"url\":\"$(echo "$url" | sed 's/"/\\"/g')\",\"file\":\"$path\",\"vulnerable\":false,\"severity\":\"low\",\"detail\":\"File accessible but empty\"}")
      continue
    fi

    # Check for .npmrc with private registry
    if echo "$path" | grep -q ".npmrc"; then
      if echo "$local_packages" | grep -qi "registry=\|@.*:registry="; then
        local registry
        registry=$(echo "$local_packages" | grep -i "registry=" | head -1)
        FINDINGS+=("{\"type\":\"npmrc_found\",\"url\":\"$(echo "$url" | sed 's/"/\\"/g')\",\"vulnerable\":true,\"severity\":\"high\",\"detail\":\"Private npm registry configuration exposed: $(echo "$registry" | sed 's/"/\\"/g')\"}")
      fi
    fi

    # Parse package.json for dependencies
    if echo "$path" | grep -q "package.json\|package-lock.json"; then
      # Extract scoped packages (most interesting for dependency confusion)
      while IFS= read -r pkg; do
        [ -z "$pkg" ] && continue

        # Only check scoped packages or internal-looking names
        if echo "$pkg" | grep -qE "^@[a-z]"; then
          PACKAGES_FOUND+=("$pkg:$url")
        fi

        # Check for internal-sounding package names
        if echo "$pkg" | grep -qiE "internal|private|company|corp|enterprise|${DOMAIN%%.*}"; then
          PACKAGES_FOUND+=("$pkg:$url")
        fi
      done < <(extract_packages_from_json "$local_packages")

      FINDINGS+=("{\"type\":\"package_json_exposed\",\"url\":\"$(echo "$url" | sed 's/"/\\"/g')\",\"vulnerable\":false,\"severity\":\"medium\",\"detail\":\"package.json exposed - checking packages for dependency confusion\"}")
    fi
  fi
done

# Check each found package on npm
echo "[*] Checking ${#PACKAGES_FOUND[@]} packages on npm registry..." >&2

declare -A CHECKED_PACKAGES
for pkg_source in "${PACKAGES_FOUND[@]}"; do
  pkg="${pkg_source%:*}"
  source="${pkg_source#*:}"

  # Skip already checked
  [ "${CHECKED_PACKAGES[$pkg]+_}" ] && continue
  CHECKED_PACKAGES["$pkg"]=1

  echo "[*] Checking npm: $pkg" >&2

  npm_result=$(check_package_on_npm "$pkg")

  local vulnerable=false
  local severity="info"
  local detail=""

  case "${npm_result%%:*}" in
    "not_found")
      vulnerable=true
      severity="high"
      detail="Package '$pkg' not found on public npm registry - potential dependency confusion attack vector (DETECTION ONLY - no package published)"
      ;;
    "exists")
      local version="${npm_result#*:}"
      detail="Package '$pkg' exists on npm (latest: $version) - not vulnerable to basic dependency confusion"
      ;;
    "rate_limited")
      detail="Rate limited by npm registry while checking '$pkg'"
      sleep 5
      ;;
    *)
      detail="Inconclusive npm check for '$pkg': $npm_result"
      ;;
  esac

  local pkg_safe detail_safe source_safe
  pkg_safe=$(echo "$pkg" | sed 's/"/\\"/g')
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')
  source_safe=$(echo "$source" | sed 's/"/\\"/g')

  FINDINGS+=("{\"type\":\"dependency_confusion_check\",\"package\":\"$pkg_safe\",\"source_file\":\"$source_safe\",\"npm_status\":\"$npm_result\",\"vulnerable\":$vulnerable,\"severity\":\"$severity\",\"detail\":\"$detail_safe\"}")

  # Small delay to avoid npm rate limiting
  sleep 0.5
done

# Check for dependency confusion via other registries
# PyPI check for Python packages
if curl -sk -m 10 "${TARGET%/}/requirements.txt" 2>/dev/null | grep -q "."; then
  REQUIREMENTS=$(curl -sk -m 15 "${TARGET%/}/requirements.txt" 2>/dev/null || true)
  if [ -n "$REQUIREMENTS" ]; then
    FINDINGS+=("{\"type\":\"requirements_exposed\",\"url\":\"$(echo "${TARGET%/}/requirements.txt" | sed 's/"/\\"/g')\",\"vulnerable\":false,\"severity\":\"medium\",\"detail\":\"requirements.txt exposed - may reveal internal PyPI packages\"}")
  fi
fi

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')
HIGH_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.severity == "high")] | length')

cat > "$OUTPUT_DIR/dependency_results.json" <<EOF
{
  "scan_type": "dependency_confusion",
  "target": "$TARGET",
  "domain": "$DOMAIN",
  "timestamp": "$TIMESTAMP",
  "note": "Detection only - no malicious packages published. Report findings responsibly.",
  "summary": {
    "package_files_found": $(echo "$FINDINGS_JSON" | jq '[.[] | select(.type == "package_json_exposed" or .type == "exposed_file")] | length'),
    "packages_checked": ${#CHECKED_PACKAGES[@]},
    "vulnerable_packages": $VULNERABLE_COUNT,
    "high_severity": $HIGH_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] Dependency confusion check complete. Results: $OUTPUT_DIR/dependency_results.json" >&2
echo "[*] Vulnerable packages: $VULNERABLE_COUNT" >&2
echo "[*] IMPORTANT: Detection only - do not publish packages to public registries" >&2

exit 0
