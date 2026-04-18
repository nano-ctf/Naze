#!/usr/bin/env bash
set -euo pipefail

# accuracy_tracker.sh - Hypothesis accuracy tracking and calibration
# Usage: accuracy_tracker.sh <subcommand> [args...]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"
ACCURACY_FILE="${WORKSPACE}/metrics/hypothesis_accuracy.json"

usage() {
  cat <<EOF
Usage: $(basename "$0") <subcommand> [args...]

Subcommands:
  update <type> <result>   Record an outcome for a hypothesis type
                           result: confirmed | rejected | partial
  report                   Print accuracy report to stdout
  calibrate                Identify miscalibrated types and suggest corrections

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing subcommand." >&2
  usage >&2
  exit 1
fi

SUBCMD="$1"
shift

if [[ ! -f "$ACCURACY_FILE" ]]; then
  echo "[ERROR] Accuracy file not found: $ACCURACY_FILE" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

case "$SUBCMD" in

  update)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'update' requires <type> <result>" >&2
      usage >&2
      exit 1
    fi
    HYPO_TYPE="$1"
    RESULT="$2"

    if [[ "$RESULT" != "confirmed" && "$RESULT" != "rejected" && "$RESULT" != "partial" ]]; then
      echo "[ERROR] result must be: confirmed | rejected | partial" >&2
      exit 1
    fi

    python3 - <<PYEOF
import json, sys

accuracy_file = "${ACCURACY_FILE}"
hypo_type = "${HYPO_TYPE}"
result = "${RESULT}"
now = "${NOW}"

with open(accuracy_file) as f:
    data = json.load(f)

# Ensure type entry exists
if hypo_type not in data.get("by_type", {}):
    data.setdefault("by_type", {})[hypo_type] = {
        "total": 0, "confirmed": 0, "rejected": 0, "partial": 0,
        "pending": 0, "accuracy": 0.0, "avg_predicted_confidence": 0.0,
        "calibration_gap": 0.0, "trend": "insufficient_data",
        "recent_results": []
    }

bt = data["by_type"][hypo_type]

# Update counts
bt["total"] = bt.get("total", 0) + 1
bt[result]  = bt.get(result, 0) + 1

# Update global totals
data["total_hypotheses"] = data.get("total_hypotheses", 0) + 1
data[f"total_{result}"]  = data.get(f"total_{result}", 0) + 1

# Recalculate accuracy for this type (confirmed + 0.5*partial out of resolved)
resolved = bt.get("confirmed", 0) + bt.get("rejected", 0) + bt.get("partial", 0)
if resolved > 0:
    bt["accuracy"] = round(
        (bt.get("confirmed", 0) + 0.5 * bt.get("partial", 0)) / resolved, 4
    )
else:
    bt["accuracy"] = 0.0

# Track recent results for trend (keep last 10)
recent = bt.get("recent_results", [])
recent.append(result)
bt["recent_results"] = recent[-10:]

# Trend: compare first half vs second half of recent
if len(recent) >= 6:
    half = len(recent) // 2
    def score_result(r):
        return {"confirmed": 1.0, "partial": 0.5, "rejected": 0.0}.get(r, 0.0)
    first_half  = sum(score_result(r) for r in recent[:half]) / half
    second_half = sum(score_result(r) for r in recent[half:]) / (len(recent) - half)
    delta = second_half - first_half
    if delta > 0.1:
        bt["trend"] = "improving"
    elif delta < -0.1:
        bt["trend"] = "declining"
    else:
        bt["trend"] = "stable"
elif len(recent) >= 2:
    bt["trend"] = "insufficient_data"
else:
    bt["trend"] = "insufficient_data"

# Calibration gap: difference between avg predicted confidence and actual accuracy
# (avg_predicted_confidence is updated externally when hypotheses are created)
bt["calibration_gap"] = round(
    bt.get("avg_predicted_confidence", 0.5) - bt["accuracy"], 4
)

# Overall accuracy
total_resolved = (data.get("total_confirmed", 0) +
                  data.get("total_rejected", 0) +
                  data.get("total_partial", 0))
if total_resolved > 0:
    data["overall_accuracy"] = round(
        (data.get("total_confirmed", 0) + 0.5 * data.get("total_partial", 0)) / total_resolved, 4
    )

data["last_updated"] = now

with open(accuracy_file, "w") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "status": "updated",
    "type": hypo_type,
    "result": result,
    "type_accuracy": bt["accuracy"],
    "overall_accuracy": data.get("overall_accuracy", 0.0),
    "trend": bt["trend"],
    "calibration_gap": bt["calibration_gap"]
}, indent=2))
PYEOF
    ;;

  report)
    python3 - <<PYEOF
import json, sys

accuracy_file = "${ACCURACY_FILE}"

with open(accuracy_file) as f:
    data = json.load(f)

total_h   = data.get("total_hypotheses", 0)
confirmed = data.get("total_confirmed", 0)
rejected  = data.get("total_rejected", 0)
partial   = data.get("total_partial", 0)
overall   = data.get("overall_accuracy", 0.0)

by_type = data.get("by_type", {})

# Sort by accuracy descending (types with data first)
ranked = sorted(
    [(t, v) for t, v in by_type.items() if v.get("total", 0) > 0],
    key=lambda x: x[1].get("accuracy", 0.0),
    reverse=True
)

# Calibration gap worst 3
gap_ranked = sorted(
    [(t, v) for t, v in by_type.items() if v.get("total", 0) > 0],
    key=lambda x: abs(x[1].get("calibration_gap", 0.0)),
    reverse=True
)[:3]

# Trend analysis
improving = [t for t, v in by_type.items() if v.get("trend") == "improving"]
declining = [t for t, v in by_type.items() if v.get("trend") == "declining"]
stable    = [t for t, v in by_type.items() if v.get("trend") == "stable"]

report = {
    "generated_at": "${NOW}",
    "overall": {
        "total_hypotheses": total_h,
        "confirmed":        confirmed,
        "rejected":         rejected,
        "partial":          partial,
        "overall_accuracy": overall
    },
    "by_type_ranking": [
        {
            "type": t,
            "accuracy": v.get("accuracy", 0.0),
            "total": v.get("total", 0),
            "confirmed": v.get("confirmed", 0),
            "rejected": v.get("rejected", 0),
            "partial": v.get("partial", 0),
            "trend": v.get("trend", "insufficient_data")
        }
        for t, v in ranked
    ],
    "calibration_gap_worst3": [
        {
            "type": t,
            "calibration_gap": v.get("calibration_gap", 0.0),
            "avg_predicted_confidence": v.get("avg_predicted_confidence", 0.5),
            "actual_accuracy": v.get("accuracy", 0.0)
        }
        for t, v in gap_ranked
    ],
    "trend_analysis": {
        "improving": improving,
        "declining": declining,
        "stable": stable
    }
}

print(json.dumps(report, indent=2))
PYEOF
    ;;

  calibrate)
    python3 - <<PYEOF
import json, sys

accuracy_file = "${ACCURACY_FILE}"
CALIBRATION_THRESHOLD = 0.3

with open(accuracy_file) as f:
    data = json.load(f)

by_type = data.get("by_type", {})

miscalibrated = []
for t, v in by_type.items():
    if v.get("total", 0) < 3:
        continue  # Not enough data
    gap = v.get("calibration_gap", 0.0)
    if abs(gap) > CALIBRATION_THRESHOLD:
        predicted = v.get("avg_predicted_confidence", 0.5)
        actual    = v.get("accuracy", 0.0)
        direction = "lower" if gap > 0 else "higher"
        recommended = round(predicted - gap * 0.5, 2)
        recommended = max(0.05, min(0.95, recommended))
        miscalibrated.append({
            "type": t,
            "calibration_gap": round(gap, 4),
            "avg_predicted_confidence": round(predicted, 4),
            "actual_accuracy": round(actual, 4),
            "recommendation": (
                f"Set {t} confidence {direction} by "
                f"{abs(round(gap * 0.5, 2))} "
                f"(suggested: {recommended})"
            ),
            "suggested_confidence_adjustment": round(-gap * 0.5, 4)
        })

miscalibrated.sort(key=lambda x: abs(x["calibration_gap"]), reverse=True)

print(json.dumps({
    "status": "ok",
    "calibration_threshold": CALIBRATION_THRESHOLD,
    "miscalibrated_count": len(miscalibrated),
    "miscalibrated_types": miscalibrated
}, indent=2))
PYEOF
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
