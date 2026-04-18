#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <target> <output_dir>"
  echo "  target     - URL or domain to test for timing attacks"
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
SAMPLE_SIZE=30

measure_request_time() {
  local url="$1"
  local method="$2"
  local data="$3"
  local start end elapsed

  start=$(date +%s%N)
  curl -sk -m 20 -o /dev/null \
    -X "$method" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "$data" \
    "$url" 2>/dev/null || true
  end=$(date +%s%N)
  elapsed=$(( (end - start) / 1000000 ))
  echo "$elapsed"
}

measure_json_request_time() {
  local url="$1"
  local json_data="$2"
  local start end elapsed

  start=$(date +%s%N)
  curl -sk -m 20 -o /dev/null \
    -X POST \
    -H "Content-Type: application/json" \
    -d "$json_data" \
    "$url" 2>/dev/null || true
  end=$(date +%s%N)
  elapsed=$(( (end - start) / 1000000 ))
  echo "$elapsed"
}

calculate_stats() {
  local times=("$@")
  local n=${#times[@]}
  local sum=0
  local min=${times[0]}
  local max=${times[0]}

  for t in "${times[@]}"; do
    sum=$((sum + t))
    [ "$t" -lt "$min" ] && min=$t
    [ "$t" -gt "$max" ] && max=$t
  done

  local mean=$((sum / n))

  # Calculate variance
  local variance_sum=0
  for t in "${times[@]}"; do
    local diff=$((t - mean))
    variance_sum=$((variance_sum + diff * diff))
  done
  local variance=$((variance_sum / n))

  # Approximate stddev (integer sqrt)
  local stddev=0
  if [ "$variance" -gt 0 ]; then
    stddev=$(echo "scale=0; sqrt($variance)" | bc 2>/dev/null || echo "$((variance / mean + 1))")
  fi

  echo "$mean $stddev $min $max"
}

# Welch's t-test approximation (simplified)
t_test_significant() {
  local mean1="$1"
  local std1="$2"
  local n1="$3"
  local mean2="$4"
  local std2="$5"
  local n2="$6"
  local threshold_ms="${7:-100}"

  local diff=$(( mean1 - mean2 ))
  [ "$diff" -lt 0 ] && diff=$(( -diff ))

  # If the means differ by more than threshold_ms, consider significant
  if [ "$diff" -gt "$threshold_ms" ]; then
    echo "true"
  else
    echo "false"
  fi
}

test_timing_on_endpoint() {
  local endpoint="$1"
  local valid_user="$2"
  local invalid_user="$3"
  local test_type="$4"

  echo "[*] Testing timing on: $endpoint ($test_type)" >&2

  local valid_times=()
  local invalid_times=()

  # Collect timing samples for valid username
  for i in $(seq 1 "$SAMPLE_SIZE"); do
    local t
    if [ "$test_type" = "form" ]; then
      t=$(measure_request_time "$endpoint" "POST" "username=${valid_user}&password=DefinitelyWrongPassword1234!&email=${valid_user}")
    else
      t=$(measure_json_request_time "$endpoint" "{\"username\":\"${valid_user}\",\"password\":\"DefinitelyWrongPassword1234!\"}")
    fi
    valid_times+=("$t")
    sleep 0.1
  done

  # Small pause between test sets
  sleep 1

  # Collect timing samples for invalid username
  for i in $(seq 1 "$SAMPLE_SIZE"); do
    local t
    if [ "$test_type" = "form" ]; then
      t=$(measure_request_time "$endpoint" "POST" "username=${invalid_user}&password=DefinitelyWrongPassword1234!&email=${invalid_user}")
    else
      t=$(measure_json_request_time "$endpoint" "{\"username\":\"${invalid_user}\",\"password\":\"DefinitelyWrongPassword1234!\"}")
    fi
    invalid_times+=("$t")
    sleep 0.1
  done

  # Calculate statistics
  local valid_stats invalid_stats
  valid_stats=$(calculate_stats "${valid_times[@]}")
  invalid_stats=$(calculate_stats "${invalid_times[@]}")

  local valid_mean valid_std valid_min valid_max
  local invalid_mean invalid_std invalid_min invalid_max

  read -r valid_mean valid_std valid_min valid_max <<< "$valid_stats"
  read -r invalid_mean invalid_std invalid_min invalid_max <<< "$invalid_stats"

  local significant
  significant=$(t_test_significant "$valid_mean" "$valid_std" "$SAMPLE_SIZE" "$invalid_mean" "$invalid_std" "$SAMPLE_SIZE" 100)

  local vulnerable=false
  local severity="info"
  local detail=""

  if [ "$significant" = "true" ]; then
    vulnerable=true
    severity="medium"
    local diff=$(( valid_mean - invalid_mean ))
    [ "$diff" -lt 0 ] && diff=$(( -diff ))
    detail="Timing difference of ${diff}ms between valid/invalid usernames - user enumeration via timing possible"
  fi

  local valid_times_json invalid_times_json
  valid_times_json=$(printf '%s\n' "${valid_times[@]}" | jq -R 'tonumber' | jq -s '.')
  invalid_times_json=$(printf '%s\n' "${invalid_times[@]}" | jq -R 'tonumber' | jq -s '.')

  local url_safe
  url_safe=$(echo "$endpoint" | sed 's/"/\\"/g')
  local detail_safe
  detail_safe=$(echo "$detail" | sed 's/"/\\"/g')

  cat <<JSON
{
  "url": "$url_safe",
  "test_type": "$test_type",
  "sample_size": $SAMPLE_SIZE,
  "valid_user": {
    "username": "$(echo "$valid_user" | sed 's/"/\\"/g')",
    "mean_ms": $valid_mean,
    "stddev_ms": $valid_std,
    "min_ms": $valid_min,
    "max_ms": $valid_max,
    "samples": $valid_times_json
  },
  "invalid_user": {
    "username": "$(echo "$invalid_user" | sed 's/"/\\"/g')",
    "mean_ms": $invalid_mean,
    "stddev_ms": $invalid_std,
    "min_ms": $invalid_min,
    "max_ms": $invalid_max,
    "samples": $invalid_times_json
  },
  "timing_difference_ms": $(( valid_mean > invalid_mean ? valid_mean - invalid_mean : invalid_mean - valid_mean )),
  "statistically_significant": $significant,
  "vulnerable": $vulnerable,
  "severity": "$severity",
  "detail": "$detail_safe"
}
JSON
}

echo "[*] Starting timing attack analysis on $TARGET" >&2

# Common login endpoints
LOGIN_PATHS=(
  "/login"
  "/signin"
  "/api/login"
  "/api/auth"
  "/api/auth/login"
  "/api/v1/login"
  "/api/v1/auth"
  "/auth/login"
  "/user/login"
  "/account/login"
)

RESET_PATHS=(
  "/forgot-password"
  "/reset-password"
  "/api/forgot-password"
  "/api/auth/forgot"
  "/api/password-reset"
)

VALID_USERS=("admin" "administrator" "test@example.com" "user@example.com")
INVALID_USER="zzz_nonexistent_user_xyzzy_12345"
INVALID_EMAIL="zzz_nonexistent_$(date +%s)@fakeemail.invalid"

# Test login endpoints
for path in "${LOGIN_PATHS[@]}"; do
  url="${TARGET%/}${path}"
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 "$url" 2>/dev/null) || true

  if [ -n "$http_code" ] && [ "$http_code" != "000" ] && [ "$http_code" != "404" ]; then
    echo "[+] Found login endpoint: $url (HTTP $http_code)" >&2
    valid_user="${VALID_USERS[0]}"

    # Determine if it accepts JSON or form
    json_check=$(curl -sk -m 10 \
      -X POST \
      -H "Content-Type: application/json" \
      -d '{"username":"test","password":"test"}' \
      -o /dev/null -w "%{http_code}" \
      "$url" 2>/dev/null) || true

    test_type="form"
    [ "$json_check" != "415" ] && [ "$json_check" != "000" ] && test_type="json"

    RESULT=$(test_timing_on_endpoint "$url" "$valid_user" "$INVALID_USER" "$test_type")
    FINDINGS+=("$RESULT")
    break  # Test first found endpoint only to save time
  fi
done

# Test password reset endpoints for timing
for path in "${RESET_PATHS[@]}"; do
  url="${TARGET%/}${path}"
  http_code=$(curl -sk -o /dev/null -w "%{http_code}" -m 10 "$url" 2>/dev/null) || true

  if [ -n "$http_code" ] && [ "$http_code" != "000" ] && [ "$http_code" != "404" ]; then
    echo "[+] Found password reset endpoint: $url (HTTP $http_code)" >&2
    valid_email="${VALID_USERS[2]}"

    RESULT=$(test_timing_on_endpoint "$url" "$valid_email" "$INVALID_EMAIL" "form")
    FINDINGS+=("$RESULT")
    break
  fi
done

if [ ${#FINDINGS[@]} -eq 0 ]; then
  echo "[*] No authentication endpoints found. Recording scan attempt." >&2
  FINDINGS+=("{\"url\":\"$TARGET\",\"test_type\":\"none\",\"vulnerable\":false,\"severity\":\"info\",\"detail\":\"No login/reset endpoints discovered\"}")
fi

FINDINGS_JSON=$(printf '%s\n' "${FINDINGS[@]}" | jq -s '.')
VULNERABLE_COUNT=$(echo "$FINDINGS_JSON" | jq '[.[] | select(.vulnerable == true)] | length')

cat > "$OUTPUT_DIR/timing_results.json" <<EOF
{
  "scan_type": "timing_attack",
  "target": "$TARGET",
  "timestamp": "$TIMESTAMP",
  "sample_size_per_condition": $SAMPLE_SIZE,
  "note": "Statistical timing analysis. 100ms threshold used for significance. Network jitter may cause false positives.",
  "summary": {
    "endpoints_tested": ${#FINDINGS[@]},
    "vulnerable_count": $VULNERABLE_COUNT
  },
  "findings": $FINDINGS_JSON
}
EOF

echo "[*] Timing attack check complete. Results: $OUTPUT_DIR/timing_results.json" >&2
echo "[*] Vulnerable endpoints: $VULNERABLE_COUNT" >&2

exit 0
