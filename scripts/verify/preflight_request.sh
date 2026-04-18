#!/usr/bin/env bash
# preflight_request.sh — Phase 4 テスト実行前の cheap HTTP preflight
# Usage: preflight_request.sh <domain> <hypothesis_id>
#
# 未検証 required precondition に対して最大 3 リクエストを発行し verdict を確定。
# 全通過 → tester 起動許可 (exit 0)
# いずれか refuted → tester スキップ推奨 (exit 2, stderr に詳細)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DOMAIN="${1:-}"
HYP_ID="${2:-}"
MAX_REQUESTS="${PREFLIGHT_MAX_REQUESTS:-3}"

if [[ -z "$DOMAIN" || -z "$HYP_ID" ]]; then
  echo "Usage: preflight_request.sh <domain> <hypothesis_id>" >&2
  exit 1
fi

HYPO_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/hypotheses"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Locate the hypothesis record
HYP_FILE=""
HYP_JSON=""
for HF in "$HYPO_DIR"/prioritized_hypotheses.json "$HYPO_DIR"/hypotheses.json "$HYPO_DIR"/*/hypotheses.json; do
  [[ -f "$HF" ]] || continue
  FOUND=$(jq --arg id "$HYP_ID" '
    (if type=="array" then . elif (.hypotheses? // false) then .hypotheses else [] end) |
    map(select(.id == $id)) | first // empty
  ' "$HF" 2>/dev/null)
  if [[ -n "$FOUND" && "$FOUND" != "null" ]]; then
    HYP_FILE="$HF"
    HYP_JSON="$FOUND"
    break
  fi
done

if [[ -z "$HYP_JSON" ]]; then
  echo "[ERROR] Hypothesis $HYP_ID not found in $HYPO_DIR" >&2
  exit 1
fi

HOST=$(echo "$HYP_JSON" | jq -r '.target.host // ""')
ENDPOINT=$(echo "$HYP_JSON" | jq -r '.target.endpoint // .target.url // ""')

if [[ -z "$HOST" || -z "$ENDPOINT" ]]; then
  echo "[WARN] $HYP_ID: missing target.host or target.endpoint, cannot preflight" >&2
  exit 0
fi

URL_BASE="https://$HOST"
ENDPOINT_CLEAN="${ENDPOINT%%\?*}"
# Replace path params with placeholder values
PREFLIGHT_URL=$(echo "$ENDPOINT_CLEAN" | sed -E 's/\{[a-z_]+\}/1/g')

REQUEST_COUNT=0
REFUTED=0
CONFIRMED=0

run_probe() {
  local method="$1" path="$2" expected_pattern="$3"
  REQUEST_COUNT=$((REQUEST_COUNT + 1))
  if (( REQUEST_COUNT > MAX_REQUESTS )); then
    echo "[preflight] request budget exceeded, skipping remaining probes" >&2
    return 1
  fi
  local code
  code=$(curl -skL --max-time 8 -o /dev/null -w "%{http_code}" -X "$method" "$URL_BASE$path" 2>/dev/null || echo "000")
  echo "[preflight] $HYP_ID probe $method $path → $code"
  if [[ "$code" == "000" ]]; then
    return 1
  fi
  echo "$code"
}

# Probe 1: endpoint reachability (required for all hypotheses)
PROBE_CODE=$(curl -skL --max-time 8 -o /dev/null -w "%{http_code}" "$URL_BASE$PREFLIGHT_URL" 2>/dev/null || echo "000")
REQUEST_COUNT=$((REQUEST_COUNT + 1))
REACHABLE_VERDICT="unknown"
if [[ "$PROBE_CODE" == "200" || "$PROBE_CODE" == "401" || "$PROBE_CODE" == "403" || "$PROBE_CODE" == "400" || "$PROBE_CODE" == "422" ]]; then
  REACHABLE_VERDICT="confirmed"
  CONFIRMED=$((CONFIRMED + 1))
elif [[ "$PROBE_CODE" == "404" || "$PROBE_CODE" == "000" ]]; then
  REACHABLE_VERDICT="refuted"
  REFUTED=$((REFUTED + 1))
fi

# Probe 2 (optional): check for specific hypothesis-type preconditions
HYP_TYPE=$(echo "$HYP_JSON" | jq -r '.type // ""')
case "$HYP_TYPE" in
  idor|broken_access_control)
    # Verify that response actually contains user data-like fields (so IDOR makes sense)
    if [[ "$REACHABLE_VERDICT" == "confirmed" && "$REQUEST_COUNT" -lt "$MAX_REQUESTS" ]]; then
      BODY=$(curl -skL --max-time 8 "$URL_BASE$PREFLIGHT_URL" 2>/dev/null | head -c 4096 || true)
      REQUEST_COUNT=$((REQUEST_COUNT + 1))
      if echo "$BODY" | grep -qiE '"(id|user_id|email|owner|tenant)"\s*:'; then
        CONFIRMED=$((CONFIRMED + 1))
      fi
    fi
    ;;
  xss|injection)
    # Check reflection with a harmless canary
    if [[ "$REACHABLE_VERDICT" == "confirmed" && "$REQUEST_COUNT" -lt "$MAX_REQUESTS" ]]; then
      CANARY="bbhunter$(date +%s)"
      BODY=$(curl -skL --max-time 8 "$URL_BASE$PREFLIGHT_URL?q=$CANARY" 2>/dev/null | head -c 8192 || true)
      REQUEST_COUNT=$((REQUEST_COUNT + 1))
      if echo "$BODY" | grep -q "$CANARY"; then
        CONFIRMED=$((CONFIRMED + 1))
      else
        REFUTED=$((REFUTED + 1))
      fi
    fi
    ;;
  ssrf)
    # Cannot meaningfully preflight SSRF with 1 request; skip and defer
    :
    ;;
esac

# Record preflight result back into hypothesis file
FINAL_VERDICT="passed"
if [[ "$REFUTED" -gt 0 && "$REACHABLE_VERDICT" == "refuted" ]]; then
  FINAL_VERDICT="rejected_preflight"
fi

TMP="$(mktemp)"
cp "$HYP_FILE" "$TMP"
WRAP=$(jq -r 'if type=="array" then "array" elif (.hypotheses? // false) then "object" else "unknown" end' "$TMP")
if [[ "$WRAP" == "array" ]]; then
  jq --arg id "$HYP_ID" --arg v "$FINAL_VERDICT" --arg rc "$REACHABLE_VERDICT" \
     --arg req "$REQUEST_COUNT" --arg now "$NOW" \
     '(.[] | select(.id == $id)) |= (
       . + {preflight_result: {verdict: $v, reachable: $rc, requests: ($req|tonumber), at: $now}}
     )' "$TMP" > "$TMP.new"
else
  jq --arg id "$HYP_ID" --arg v "$FINAL_VERDICT" --arg rc "$REACHABLE_VERDICT" \
     --arg req "$REQUEST_COUNT" --arg now "$NOW" \
     '(.hypotheses[] | select(.id == $id)) |= (
       . + {preflight_result: {verdict: $v, reachable: $rc, requests: ($req|tonumber), at: $now}}
     )' "$TMP" > "$TMP.new"
fi
mv "$TMP.new" "$HYP_FILE"
rm -f "$TMP"

# Update granular metrics
if [[ -x "$SCRIPT_DIR/accuracy_tracker_granular.sh" ]]; then
  if [[ "$FINAL_VERDICT" == "rejected_preflight" ]]; then
    bash "$SCRIPT_DIR/accuracy_tracker_granular.sh" preflight_update rejected || true
  else
    bash "$SCRIPT_DIR/accuracy_tracker_granular.sh" preflight_update passed || true
  fi
fi

echo "[preflight] $HYP_ID verdict=$FINAL_VERDICT requests_used=$REQUEST_COUNT"

if [[ "$FINAL_VERDICT" == "rejected_preflight" ]]; then
  exit 2
fi
exit 0
