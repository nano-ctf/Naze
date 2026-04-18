#!/usr/bin/env bash
# accuracy_tracker_granular.sh — 段階別・推論クラス別の精度メトリクス更新
# 既存 accuracy_tracker.sh の by_type/by_app_type には触れない (後方互換)
# Usage:
#   stage_update <stage> <total> <confirmed> <refuted> <unknown>
#   inference_class_update <claim_type> <confirmed|refuted|unknown> [predicted_confidence]
#   chain_step_update <chain_template_id> <step_index> <confirmed|refuted>
#   preflight_update <rejected|passed> [avoided_requests]
#   report
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
METRICS="$PROJECT_ROOT/workspace/metrics/hypothesis_accuracy.json"

if [[ ! -f "$METRICS" ]]; then
  echo "[ERROR] metrics file missing: $METRICS" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
SUBCMD="${1:-}"
shift || true

write_metrics() {
  local content="$1"
  echo "$content" > "$METRICS.new" && mv "$METRICS.new" "$METRICS"
}

case "$SUBCMD" in
  stage_update)
    STAGE="${1:-}"
    TOTAL="${2:-0}"
    CONFIRMED="${3:-0}"
    REFUTED="${4:-0}"
    UNKNOWN="${5:-0}"
    if [[ -z "$STAGE" ]]; then
      echo "Usage: stage_update <stage> <total> <confirmed> <refuted> <unknown>" >&2
      exit 1
    fi
    UPDATED=$(jq --arg s "$STAGE" --arg now "$NOW" \
                 --argjson t "$TOTAL" --argjson c "$CONFIRMED" --argjson r "$REFUTED" --argjson u "$UNKNOWN" \
      '.by_stage[$s] = ((.by_stage[$s] // {inferences_made:0, confirmed:0, refuted:0, unknown:0}) | {
         inferences_made: (.inferences_made + $t),
         confirmed: (.confirmed + $c),
         refuted: (.refuted + $r),
         unknown: (.unknown + $u)
       }) | .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  inference_class_update)
    CT="${1:-}"
    RESULT="${2:-}"
    PRED="${3:-0.5}"
    if [[ -z "$CT" || -z "$RESULT" ]]; then
      echo "Usage: inference_class_update <claim_type> <confirmed|refuted|unknown> [pred_conf]" >&2
      exit 1
    fi
    UPDATED=$(jq --arg ct "$CT" --arg r "$RESULT" --argjson p "$PRED" --arg now "$NOW" '
      .by_inference_class[$ct] = ((.by_inference_class[$ct] // {total:0,confirmed:0,refuted:0,unknown:0,accuracy:0.0,avg_predicted_confidence:0.0,calibration_gap:0.0}) |
        (.total = .total + 1) |
        (if $r == "confirmed" then .confirmed = .confirmed + 1
         elif $r == "refuted" then .refuted = .refuted + 1
         else .unknown = .unknown + 1 end) |
        (.accuracy = (if (.confirmed + .refuted) > 0 then (.confirmed / (.confirmed + .refuted)) else 0.0 end)) |
        (.avg_predicted_confidence = (((.avg_predicted_confidence * (.total - 1)) + $p) / .total)) |
        (.calibration_gap = (.accuracy - .avg_predicted_confidence))
      ) | .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  chain_step_update)
    CID="${1:-}"
    STEP="${2:-1}"
    RESULT="${3:-}"
    if [[ -z "$CID" || -z "$RESULT" ]]; then
      echo "Usage: chain_step_update <chain_id> <step_index> <confirmed|refuted>" >&2
      exit 1
    fi
    KEY="step_${STEP}_success_rate"
    UPDATED=$(jq --arg cid "$CID" --arg k "$KEY" --arg r "$RESULT" --arg now "$NOW" '
      .by_chain_step[$cid] = ((.by_chain_step[$cid] // {}) |
        (.["_total_" + $k] = ((.["_total_" + $k] // 0) + 1)) |
        (if $r == "confirmed" then (.["_confirmed_" + $k] = ((.["_confirmed_" + $k] // 0) + 1)) else . end) |
        (.[$k] = (if .["_total_" + $k] > 0 then (.["_confirmed_" + $k] // 0) / .["_total_" + $k] else 0 end))
      ) | .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  preflight_update)
    RESULT="${1:-passed}"
    AVOIDED="${2:-0}"
    UPDATED=$(jq --arg r "$RESULT" --argjson a "$AVOIDED" --arg now "$NOW" '
      .preflight_savings.total_hypotheses = (.preflight_savings.total_hypotheses + 1) |
      (if $r == "rejected" then
        .preflight_savings.preflight_rejected = (.preflight_savings.preflight_rejected + 1) |
        .preflight_savings.full_tester_avoided_requests_estimate = (.preflight_savings.full_tester_avoided_requests_estimate + 50 + $a)
      else . end) |
      .by_stage.test_preflight.inferences_made = (.by_stage.test_preflight.inferences_made + 1) |
      (if $r == "rejected" then
        .by_stage.test_preflight.refuted = (.by_stage.test_preflight.refuted + 1)
      else
        .by_stage.test_preflight.confirmed = (.by_stage.test_preflight.confirmed + 1)
      end) |
      .by_stage.test_preflight.preflight_skip_rate = (
        if .preflight_savings.total_hypotheses > 0
        then (.preflight_savings.preflight_rejected / .preflight_savings.total_hypotheses)
        else 0.0 end
      ) |
      .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  refinement_update)
    VULN_TYPE="${1:-}"
    FINAL_VERDICT="${2:-}"
    ITERATIONS="${3:-1}"
    if [[ -z "$VULN_TYPE" || -z "$FINAL_VERDICT" ]]; then
      echo "Usage: refinement_update <vuln_type> <final_verdict> <iterations>" >&2
      exit 1
    fi
    UPDATED=$(jq --arg vt "$VULN_TYPE" --arg v "$FINAL_VERDICT" --argjson i "$ITERATIONS" --arg now "$NOW" '
      .refinement_metrics = (.refinement_metrics // {by_vuln_type: {}}) |
      .refinement_metrics.by_vuln_type[$vt] = (
        (.refinement_metrics.by_vuln_type[$vt] // {
           total_hypotheses_refined: 0,
           confirmed_at_iter_1: 0,
           confirmed_at_iter_2: 0,
           confirmed_at_iter_3: 0,
           confirmed_at_iter_4: 0,
           refuted_after_all_tiers: 0,
           avg_iterations_to_confirm: 0.0,
           _total_iter_to_confirm: 0,
           _confirmed_count: 0
        }) |
        .total_hypotheses_refined += 1 |
        (if $v == "confirmed" then
          (.["confirmed_at_iter_" + ($i|tostring)] += 1) |
          .["_total_iter_to_confirm"] += $i |
          .["_confirmed_count"] += 1 |
          .avg_iterations_to_confirm = (.["_total_iter_to_confirm"] / .["_confirmed_count"])
        elif $v == "refuted_with_all_tiers" then
          .refuted_after_all_tiers += 1
        else . end)
      ) | .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  oracle_update)
    VULN_TYPE="${1:-}"
    VERDICT="${2:-}"
    if [[ -z "$VULN_TYPE" || -z "$VERDICT" ]]; then
      echo "Usage: oracle_update <vuln_type> <verdict>" >&2
      exit 1
    fi
    UPDATED=$(jq --arg vt "$VULN_TYPE" --arg v "$VERDICT" --arg now "$NOW" '
      .oracle_metrics = (.oracle_metrics // {by_vuln_type: {}, guard_trigger_rate: 0.0}) |
      .oracle_metrics.by_vuln_type[$vt] = ((.oracle_metrics.by_vuln_type[$vt] // {
        oracle_applied: 0, confirmed: 0, refuted: 0, inconclusive: 0
      }) |
        .oracle_applied += 1 |
        (if $v == "confirmed" then .confirmed += 1
         elif $v == "refuted" then .refuted += 1
         else .inconclusive += 1 end)
      ) | .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  poc_update)
    VULN_TYPE="${1:-}"
    RESULT="${2:-generated}"
    UPDATED=$(jq --arg vt "$VULN_TYPE" --arg r "$RESULT" --arg now "$NOW" '
      .poc_metrics = (.poc_metrics // {total_generated: 0, by_vuln_type: {}}) |
      .poc_metrics.total_generated += 1 |
      .poc_metrics.by_vuln_type[$vt] = ((.poc_metrics.by_vuln_type[$vt] // 0) + 1) |
      .last_updated = $now' "$METRICS")
    write_metrics "$UPDATED"
    ;;

  report)
    jq '{
      by_inference_class: .by_inference_class,
      by_stage: .by_stage,
      by_chain_step: .by_chain_step,
      preflight_savings: .preflight_savings,
      refinement_metrics: .refinement_metrics,
      oracle_metrics: .oracle_metrics,
      poc_metrics: .poc_metrics
    }' "$METRICS"
    ;;

  *)
    cat >&2 <<EOF
Usage: $(basename "$0") <subcommand> [args]

Subcommands:
  stage_update <stage> <total> <confirmed> <refuted> <unknown>
  inference_class_update <claim_type> <confirmed|refuted|unknown> [pred_conf]
  chain_step_update <chain_id> <step_index> <confirmed|refuted>
  preflight_update <rejected|passed> [avoided_requests]
  oracle_update <vuln_type> <confirmed|refuted|inconclusive>
  refinement_update <vuln_type> <confirmed|refuted|refuted_with_all_tiers> <iterations>
  poc_update <vuln_type> [generated|skipped]
  report

Stages: recon, discovery, hypothesis_preflight, test_preflight
Claim types: archetype, framework, endpoint_role, precondition, chain_step
EOF
    exit 1
    ;;
esac

echo "[accuracy_tracker_granular] $SUBCMD OK"
