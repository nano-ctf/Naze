#!/usr/bin/env bash
# refine_loop.sh — Mythos 流の iterative refine loop driver
# Usage:
#   refine_loop.sh --hypothesis-id <id> --vuln-type <type> --domain <domain>
#                  [--max-iterations N] [--initial-oracle-result <path>]
#                  [--initial-tier N]
#
# tier 1 から順に payload を試し、pt-oracle の verdict が confirmed になるまで
# 最大 N 回 (default=4) 繰り返す。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

HYP_ID=""
VULN_TYPE=""
DOMAIN=""
MAX_ITER=4
INITIAL_ORACLE=""
INITIAL_TIER=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hypothesis-id) HYP_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --max-iterations) MAX_ITER="$2"; shift 2 ;;
    --initial-oracle-result) INITIAL_ORACLE="$2"; shift 2 ;;
    --initial-tier) INITIAL_TIER="$2"; shift 2 ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$HYP_ID" || -z "$VULN_TYPE" || -z "$DOMAIN" ]]; then
  cat >&2 <<EOF
Usage: refine_loop.sh --hypothesis-id <id> --vuln-type <type> --domain <domain>
                      [--max-iterations N] [--initial-oracle-result <path>]
EOF
  exit 1
fi

HYPO_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/hypotheses"
REFINE_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/refinement/$HYP_ID"
STRATEGY_FILE="$PROJECT_ROOT/references/refinement_strategies/${VULN_TYPE}_refinement.md"
[[ -f "$STRATEGY_FILE" ]] || STRATEGY_FILE="$PROJECT_ROOT/references/refinement_strategies/generic_refinement.md"

mkdir -p "$REFINE_DIR"
NOW() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

# Locate the hypothesis file
HYP_FILE=""
for hf in "$HYPO_DIR"/prioritized_hypotheses.json "$HYPO_DIR"/hypotheses.json "$HYPO_DIR"/*/hypotheses.json; do
  [[ -f "$hf" ]] || continue
  if jq -e --arg id "$HYP_ID" '
    (if type=="array" then . elif (.hypotheses? // false) then .hypotheses else [] end) |
    any(.id == $id)' "$hf" >/dev/null 2>&1; then
    HYP_FILE="$hf"
    break
  fi
done

if [[ -z "$HYP_FILE" ]]; then
  echo "[ERROR] hypothesis $HYP_ID not found under $HYPO_DIR" >&2
  exit 1
fi

append_refinement_history() {
  local iter="$1" tier="$2" payload="$3" verdict="$4" reason="$5" next_tier="$6"
  local now="$(NOW)"
  local tmp="$(mktemp)"
  cp "$HYP_FILE" "$tmp"
  local wrap=$(jq -r 'if type=="array" then "array" elif (.hypotheses? // false) then "object" else "unknown" end' "$tmp")

  local entry
  entry=$(jq -nc --arg iter "$iter" --arg tier "$tier" --arg p "$payload" --arg v "$verdict" \
                --arg reason "$reason" --arg nt "$next_tier" --arg now "$now" '{
    iteration: ($iter|tonumber),
    tier: ($tier|tonumber),
    payload_used: $p,
    oracle_verdict: $v,
    refute_reason: $reason,
    next_tier_decision: $nt,
    at: $now
  }')

  if [[ "$wrap" == "array" ]]; then
    jq --arg id "$HYP_ID" --argjson e "$entry" '
      map(if .id == $id then
        . + {refinement_history: ((.refinement_history // []) + [$e])}
      else . end)' "$tmp" > "$tmp.new"
  else
    jq --arg id "$HYP_ID" --argjson e "$entry" '
      .hypotheses |= map(if .id == $id then
        . + {refinement_history: ((.refinement_history // []) + [$e])}
      else . end)' "$tmp" > "$tmp.new"
  fi
  mv "$tmp.new" "$HYP_FILE"
  rm -f "$tmp"
}

set_final_verdict() {
  local verdict="$1" iterations="$2"
  local tmp="$(mktemp)"
  cp "$HYP_FILE" "$tmp"
  local wrap=$(jq -r 'if type=="array" then "array" elif (.hypotheses? // false) then "object" else "unknown" end' "$tmp")

  if [[ "$wrap" == "array" ]]; then
    jq --arg id "$HYP_ID" --arg v "$verdict" --argjson iter "$iterations" '
      map(if .id == $id then . + {final_verdict: $v, total_iterations: $iter} else . end)' "$tmp" > "$tmp.new"
  else
    jq --arg id "$HYP_ID" --arg v "$verdict" --argjson iter "$iterations" '
      .hypotheses |= map(if .id == $id then . + {final_verdict: $v, total_iterations: $iter} else . end)' "$tmp" > "$tmp.new"
  fi
  mv "$tmp.new" "$HYP_FILE"
  rm -f "$tmp"
}

select_next_tier() {
  # Args: current_tier, oracle_refute_reason
  # Reads Tier Priority Rules from strategy file and returns next tier number.
  local cur="$1" reason="$2"
  python3 - "$STRATEGY_FILE" "$cur" "$reason" <<'PYEOF'
import re, sys
from pathlib import Path
strategy, cur, reason = sys.argv[1], int(sys.argv[2]), sys.argv[3].lower()
body = Path(strategy).read_text(encoding="utf-8")
rules_match = re.search(r"## Tier Priority Rules\s*(.+)", body, re.DOTALL)
if rules_match:
    for line in rules_match.group(1).splitlines():
        m = re.search(r"\*\*([^*]+?)\*\*.*?Tier\s*(\d)", line, re.IGNORECASE)
        if m:
            keyword, tier = m.group(1).strip().lower(), int(m.group(2))
            if keyword.lower() in reason:
                print(tier); sys.exit(0)
# Fallback: next tier sequentially
print(min(cur + 1, 4))
PYEOF
}

extract_payload_for_tier() {
  # Args: tier
  # Extracts a representative payload for the given tier from the strategy file.
  local tier="$1"
  python3 - "$STRATEGY_FILE" "$tier" <<'PYEOF'
import re, sys
from pathlib import Path
strategy, tier = sys.argv[1], int(sys.argv[2])
body = Path(strategy).read_text(encoding="utf-8")
pattern = rf"## Tier {tier}:.*?(?=## Tier |\Z)"
m = re.search(pattern, body, re.DOTALL)
if not m:
    print(""); sys.exit(0)
# Extract first code block in this tier
cb = re.search(r"```[a-z]*\n(.+?)```", m.group(0), re.DOTALL)
if cb:
    # Return first non-comment, non-empty line
    for line in cb.group(1).splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            print(line); sys.exit(0)
print("")
PYEOF
}

# Main loop
CUR_TIER=$INITIAL_TIER
ITERATION=0
FINAL_VERDICT="inconclusive"
PREV_REASON="initial"

echo "[refine_loop] $HYP_ID type=$VULN_TYPE max_iter=$MAX_ITER strategy=$STRATEGY_FILE"

while (( ITERATION < MAX_ITER )); do
  ITERATION=$((ITERATION + 1))
  PAYLOAD=$(extract_payload_for_tier "$CUR_TIER")
  if [[ -z "$PAYLOAD" ]]; then
    echo "[refine_loop] no payload for tier $CUR_TIER, stopping"
    break
  fi

  echo "[refine_loop] iter=$ITERATION tier=$CUR_TIER payload=$(echo "$PAYLOAD" | head -c 80)..."

  # NOTE: actual tester invocation is delegated to the tester-agent via Claude.
  # This script ONLY records the attempt; the tester is expected to re-run with
  # the new payload and produce a fresh oracle_result.json. We fake the oracle
  # file path convention: refinement/<HYP-ID>/iter_<N>/oracle_result.json
  ITER_DIR="$REFINE_DIR/iter_$ITERATION"
  mkdir -p "$ITER_DIR"
  ORACLE_RESULT="$ITER_DIR/oracle_result.json"

  if [[ ! -f "$ORACLE_RESULT" ]]; then
    # No fresh oracle result yet — emit a request for the tester
    cat > "$ITER_DIR/tester_request.json" <<JSON
{
  "hypothesis_id": "$HYP_ID",
  "vuln_type": "$VULN_TYPE",
  "iteration": $ITERATION,
  "tier": $CUR_TIER,
  "payload": "$PAYLOAD",
  "domain": "$DOMAIN",
  "expected_output": "$ITER_DIR/test_result.json",
  "created_at": "$(NOW)"
}
JSON
    echo "[refine_loop] wrote tester request to $ITER_DIR/tester_request.json"
    echo "[refine_loop] tester-agent should run payload and write oracle_result.json here"
    # In caller orchestration, tester runs, writes oracle_result.json, and we resume.
    # Here we break and require the caller to re-invoke refine_loop.sh once oracle is ready.
    append_refinement_history "$ITERATION" "$CUR_TIER" "$PAYLOAD" "pending" "waiting for tester" ""
    exit 3  # exit code 3 = needs tester execution
  fi

  VERDICT=$(jq -r '.verdict' "$ORACLE_RESULT")
  EVIDENCE=$(jq -r '[.matched_signals[] | select(.value) | .evidence] | join(" | ")' "$ORACLE_RESULT" 2>/dev/null || echo "")
  REFUTE_REASON=$(jq -r '[.matched_signals[] | select(.category=="refutation" and .value) | .id] | join(",")' "$ORACLE_RESULT" 2>/dev/null || echo "")

  echo "[refine_loop] iter=$ITERATION verdict=$VERDICT refute=$REFUTE_REASON"

  case "$VERDICT" in
    confirmed)
      append_refinement_history "$ITERATION" "$CUR_TIER" "$PAYLOAD" "confirmed" "$EVIDENCE" "-"
      FINAL_VERDICT="confirmed"
      break
      ;;
    refuted)
      append_refinement_history "$ITERATION" "$CUR_TIER" "$PAYLOAD" "refuted" "$REFUTE_REASON" "-"
      FINAL_VERDICT="refuted"
      break
      ;;
    inconclusive)
      NEXT_TIER=$(select_next_tier "$CUR_TIER" "$REFUTE_REASON $EVIDENCE")
      append_refinement_history "$ITERATION" "$CUR_TIER" "$PAYLOAD" "inconclusive" "$REFUTE_REASON" "tier-$NEXT_TIER"
      if (( NEXT_TIER == CUR_TIER )); then
        # Same tier again — means no better option, escalate to next
        NEXT_TIER=$((CUR_TIER + 1))
      fi
      CUR_TIER=$NEXT_TIER
      PREV_REASON="$REFUTE_REASON"
      ;;
    *)
      echo "[refine_loop] unexpected verdict: $VERDICT"
      break
      ;;
  esac

  # Sleep between iterations to respect rate limits
  sleep 2
done

if [[ "$FINAL_VERDICT" == "inconclusive" ]]; then
  FINAL_VERDICT="refuted_with_all_tiers"
fi

set_final_verdict "$FINAL_VERDICT" "$ITERATION"

# Update metrics
if [[ -x "$PROJECT_ROOT/scripts/verify/accuracy_tracker_granular.sh" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/accuracy_tracker_granular.sh" refinement_update "$VULN_TYPE" "$FINAL_VERDICT" "$ITERATION" || true
fi

echo "[refine_loop] $HYP_ID final=$FINAL_VERDICT iterations=$ITERATION"
case "$FINAL_VERDICT" in
  confirmed) exit 0 ;;
  refuted|refuted_with_all_tiers) exit 1 ;;
  *) exit 2 ;;
esac
