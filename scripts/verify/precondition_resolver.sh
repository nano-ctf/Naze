#!/usr/bin/env bash
# precondition_resolver.sh — Hypothesis Stage 2.5 / 4.5 の precondition 突合
# Usage:
#   precondition_resolver.sh <domain> [<hypothesis_file>]
#   precondition_resolver.sh <domain> --chains
#
# Stage 2.5: 仮説の preconditions[] を discovery の inferences[] と突合
# Stage 4.5: chains.json の各 step の precondition を確認
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DOMAIN="${1:-}"
TARGET="${2:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "Usage: precondition_resolver.sh <domain> [<hypothesis_file>|--chains]" >&2
  exit 1
fi

HYPO_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/hypotheses"
DISC_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

collect_all_inferences() {
  # Collect inferences from recon/assets.json and discovery/*/endpoints.json
  local tmp="$(mktemp)"
  echo "[]" > "$tmp"

  if [[ -f "$RECON_DIR/assets.json" ]]; then
    jq '(.inferences // [])' "$RECON_DIR/assets.json" > "$tmp.r" 2>/dev/null || echo "[]" > "$tmp.r"
    jq -s '.[0] + .[1]' "$tmp" "$tmp.r" > "$tmp.merged" && mv "$tmp.merged" "$tmp"
    rm -f "$tmp.r"
  fi

  for EP in "$DISC_DIR"/*/endpoints.json; do
    [[ -f "$EP" ]] || continue
    jq '[.. | objects | select(.inferences?) | .inferences // []] | add // []' "$EP" > "$tmp.d" 2>/dev/null || echo "[]" > "$tmp.d"
    jq -s '.[0] + (.[1] // [])' "$tmp" "$tmp.d" > "$tmp.merged" && mv "$tmp.merged" "$tmp"
    rm -f "$tmp.d"
  done

  cat "$tmp"
  rm -f "$tmp"
}

resolve_hypothesis_file() {
  local hyp_file="$1"
  [[ -f "$hyp_file" ]] || { echo "[WARN] $hyp_file not found" >&2; return 0; }

  local all_inf="$(collect_all_inferences)"
  local tmp="$(mktemp)"
  cp "$hyp_file" "$tmp"

  # Detect structure
  local wrap=$(jq -r 'if type=="array" then "array" elif (.hypotheses? // false) then "object" else "unknown" end' "$tmp")
  [[ "$wrap" == "unknown" ]] && { echo "[WARN] $hyp_file: unknown shape" >&2; return 0; }

  local count=$(jq "if \"$wrap\"==\"array\" then length else (.hypotheses|length) end" "$tmp")
  local refuted_count=0 confirmed_count=0 unknown_count=0 boosted_count=0

  for i in $(seq 0 $((count - 1))); do
    local preconditions=$(jq "if \"$wrap\"==\"array\" then (.[$i].preconditions // []) else (.hypotheses[$i].preconditions // []) end" "$tmp")
    local hyp_id=$(jq -r "if \"$wrap\"==\"array\" then (.[$i].id // \"HYP-?\") else (.hypotheses[$i].id // \"HYP-?\") end" "$tmp")
    local hyp_type=$(jq -r "if \"$wrap\"==\"array\" then (.[$i].type // \"?\") else (.hypotheses[$i].type // \"?\") end" "$tmp")

    [[ "$(echo "$preconditions" | jq 'length')" == "0" ]] && continue

    # Resolve each precondition: if inference_ref is set, look it up; else keep verdict
    local resolved=$(jq --argjson all "$all_inf" '
      map(
        if .inference_ref then
          . as $p |
          ($all | map(select(.id == $p.inference_ref)) | first) as $matched |
          if $matched then
            $p + {verdict: $matched.verdict, resolved_from: $matched.id}
          else
            $p + {verdict: (.verdict // "unknown")}
          end
        else . end
      )
    ' <<<"$preconditions")

    # Compute overall verdict from required preconditions
    local required_refuted=$(echo "$resolved" | jq '[.[] | select(.required == true and .verdict == "refuted")] | length')
    local required_total=$(echo "$resolved" | jq '[.[] | select(.required == true)] | length')
    local required_confirmed=$(echo "$resolved" | jq '[.[] | select(.required == true and .verdict == "confirmed")] | length')

    local hypothesis_verdict="pending"
    local delta=0
    local reason=""

    if [[ "$required_refuted" -gt 0 ]]; then
      hypothesis_verdict="refuted"
      delta=0
      reason="required precondition refuted ($required_refuted)"
      refuted_count=$((refuted_count + 1))
    elif [[ "$required_total" -gt 0 && "$required_confirmed" == "$required_total" ]]; then
      hypothesis_verdict="preconditions_confirmed"
      delta="0.10"
      reason="all required preconditions confirmed"
      confirmed_count=$((confirmed_count + 1))
      boosted_count=$((boosted_count + 1))
    else
      hypothesis_verdict="preconditions_unknown"
      delta=0
      reason="some preconditions still unknown"
      unknown_count=$((unknown_count + 1))
    fi

    # Update the hypothesis record
    if [[ "$wrap" == "array" ]]; then
      jq --argjson res "$resolved" --arg v "$hypothesis_verdict" --arg d "$delta" \
         --arg reason "$reason" --arg now "$NOW" \
         ".[$i] = (.[$i] + {preconditions: \$res,
            preflight_verdict: \$v,
            confidence_history: ((.[$i].confidence_history // []) + [{stage:\"preflight_stage25\", delta: (\$d|tonumber), reason: \$reason, at: \$now}]),
            confidence_posterior: ((.[$i].confidence // 0.5) + (\$d|tonumber))
         })" "$tmp" > "$tmp.new"
    else
      jq --argjson res "$resolved" --arg v "$hypothesis_verdict" --arg d "$delta" \
         --arg reason "$reason" --arg now "$NOW" \
         ".hypotheses[$i] = (.hypotheses[$i] + {preconditions: \$res,
            preflight_verdict: \$v,
            confidence_history: ((.hypotheses[$i].confidence_history // []) + [{stage:\"preflight_stage25\", delta: (\$d|tonumber), reason: \$reason, at: \$now}]),
            confidence_posterior: ((.hypotheses[$i].confidence // 0.5) + (\$d|tonumber))
         })" "$tmp" > "$tmp.new"
    fi
    mv "$tmp.new" "$tmp"
  done

  mv "$tmp" "$hyp_file"
  echo "[precondition_resolver] file=$hyp_file total=$count refuted=$refuted_count boosted=$boosted_count still_unknown=$unknown_count"

  # Metric update
  if [[ -x "$SCRIPT_DIR/accuracy_tracker_granular.sh" ]]; then
    bash "$SCRIPT_DIR/accuracy_tracker_granular.sh" stage_update hypothesis_preflight "$count" "$confirmed_count" "$refuted_count" "$unknown_count" || true
  fi
}

resolve_chains() {
  local chains_file="$HYPO_DIR/chains.json"
  [[ -f "$chains_file" ]] || { echo "[INFO] no chains.json" >&2; return 0; }

  local tmp="$(mktemp)"
  cp "$chains_file" "$tmp"

  # For each chain, mark step_verdict based on whether its component hypotheses have refuted verdict
  # Collect all hypothesis verdicts from all hypothesis JSONs
  local verdicts="$(mktemp)"
  echo "{}" > "$verdicts"
  for HF in "$HYPO_DIR"/*/hypotheses.json "$HYPO_DIR"/hypotheses.json "$HYPO_DIR"/prioritized_hypotheses.json; do
    [[ -f "$HF" ]] || continue
    jq -r '
      (if type=="array" then . elif (.hypotheses? // false) then .hypotheses else [] end) |
      map({(.id): (.preflight_verdict // .verdict // "pending")}) | add // {}
    ' "$HF" > "$verdicts.tmp"
    jq -s '.[0] + .[1]' "$verdicts" "$verdicts.tmp" > "$verdicts.m" && mv "$verdicts.m" "$verdicts"
    rm -f "$verdicts.tmp"
  done

  jq --argjson v "$(cat "$verdicts")" --arg now "$NOW" '
    .chains |= map(
      . as $chain |
      .steps |= map(
        . + {step_verdict: ($v[.hypothesis_id] // "pending")}
      ) |
      .chain_verdict = (
        if any(.steps[]; .step_verdict == "refuted") then "refuted"
        elif all(.steps[]; .step_verdict == "preconditions_confirmed" or .step_verdict == "confirmed") then "all_steps_ready"
        else "partial"
        end
      ) |
      .chain_verdict_at = $now
    )
  ' "$tmp" > "$tmp.new"
  mv "$tmp.new" "$tmp"
  mv "$tmp" "$chains_file"
  rm -f "$verdicts"

  local total=$(jq '.chains | length' "$chains_file")
  local refuted=$(jq '[.chains[] | select(.chain_verdict=="refuted")] | length' "$chains_file")
  echo "[precondition_resolver] chains total=$total refuted=$refuted"
}

if [[ "$TARGET" == "--chains" ]]; then
  resolve_chains
elif [[ -n "$TARGET" ]]; then
  resolve_hypothesis_file "$TARGET"
else
  # Resolve all hypothesis files in $HYPO_DIR
  for HF in "$HYPO_DIR"/*/hypotheses.json "$HYPO_DIR"/hypotheses.json "$HYPO_DIR"/prioritized_hypotheses.json; do
    [[ -f "$HF" ]] && resolve_hypothesis_file "$HF"
  done
fi
