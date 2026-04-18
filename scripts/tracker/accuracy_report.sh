#!/usr/bin/env bash
set -euo pipefail

# accuracy_report.sh - Generate formatted hypothesis accuracy report
# Usage: accuracy_report.sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"
ACCURACY_FILE="${WORKSPACE}/metrics/hypothesis_accuracy.json"

usage() {
  cat <<EOF
Usage: $(basename "$0")

Reads:
  workspace/metrics/hypothesis_accuracy.json

Outputs a JSON accuracy report containing:
  - Overall hit rate
  - Per-type accuracy ranking
  - Calibration gap worst 3
  - Trend analysis
  - Improvement suggestions

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ ! -f "$ACCURACY_FILE" ]]; then
  echo "[ERROR] Accuracy file not found: $ACCURACY_FILE" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, sys

accuracy_file = "${ACCURACY_FILE}"
now = "${NOW}"

with open(accuracy_file) as f:
    data = json.load(f)

total_h   = data.get("total_hypotheses", 0)
confirmed = data.get("total_confirmed", 0)
rejected  = data.get("total_rejected", 0)
partial   = data.get("total_partial", 0)
overall   = data.get("overall_accuracy", 0.0)

by_type = data.get("by_type", {})

# Filter types with data
typed_with_data = [(t, v) for t, v in by_type.items() if v.get("total", 0) > 0]

# Sort by accuracy descending
ranked = sorted(typed_with_data, key=lambda x: x[1].get("accuracy", 0.0), reverse=True)

# Calibration gap worst 3 (abs)
gap_ranked = sorted(typed_with_data, key=lambda x: abs(x[1].get("calibration_gap", 0.0)), reverse=True)[:3]

# Trend analysis
improving  = [t for t, v in by_type.items() if v.get("trend") == "improving"]
declining  = [t for t, v in by_type.items() if v.get("trend") == "declining"]
stable     = [t for t, v in by_type.items() if v.get("trend") == "stable"]
no_data    = [t for t, v in by_type.items() if v.get("total", 0) == 0]

# Improvement suggestions
suggestions = []
for t, v in gap_ranked:
    gap = v.get("calibration_gap", 0.0)
    avg_conf = v.get("avg_predicted_confidence", 0.5)
    actual   = v.get("accuracy", 0.0)
    if abs(gap) < 0.05:
        continue
    if gap > 0:
        # Over-confident
        adj = round(-gap * 0.5, 2)
        suggestions.append({
            "type": t,
            "issue": "over_confident",
            "calibration_gap": round(gap, 4),
            "suggestion": (
                f"{t} の confidence を {abs(adj)} 下げるべき "
                f"(予測 {round(avg_conf, 2)} vs 実績 {round(actual, 2)})"
            ),
            "recommended_adjustment": adj
        })
    else:
        # Under-confident
        adj = round(-gap * 0.5, 2)
        suggestions.append({
            "type": t,
            "issue": "under_confident",
            "calibration_gap": round(gap, 4),
            "suggestion": (
                f"{t} の confidence を {abs(adj)} 上げてよい "
                f"(予測 {round(avg_conf, 2)} vs 実績 {round(actual, 2)})"
            ),
            "recommended_adjustment": adj
        })

# Additional suggestions from declining types
for t in declining:
    if not any(s["type"] == t for s in suggestions):
        v = by_type[t]
        suggestions.append({
            "type": t,
            "issue": "declining_accuracy",
            "calibration_gap": v.get("calibration_gap", 0.0),
            "suggestion": f"{t} の精度が低下傾向 - アプローチの見直しを推奨",
            "recommended_adjustment": None
        })

report = {
    "generated_at": now,
    "overall": {
        "total_hypotheses": total_h,
        "confirmed": confirmed,
        "rejected":  rejected,
        "partial":   partial,
        "overall_accuracy": round(overall, 4),
        "accuracy_pct": f"{overall*100:.1f}%"
    },
    "by_type_ranking": [
        {
            "rank":     i + 1,
            "type":     t,
            "accuracy": round(v.get("accuracy", 0.0), 4),
            "accuracy_pct": f"{v.get('accuracy', 0.0)*100:.1f}%",
            "total":    v.get("total", 0),
            "confirmed":v.get("confirmed", 0),
            "rejected": v.get("rejected", 0),
            "partial":  v.get("partial", 0),
            "trend":    v.get("trend", "insufficient_data")
        }
        for i, (t, v) in enumerate(ranked)
    ],
    "calibration_gap_worst3": [
        {
            "type":                    t,
            "calibration_gap":         round(v.get("calibration_gap", 0.0), 4),
            "avg_predicted_confidence":round(v.get("avg_predicted_confidence", 0.5), 4),
            "actual_accuracy":         round(v.get("accuracy", 0.0), 4),
            "direction":               "over_confident" if v.get("calibration_gap", 0.0) > 0 else "under_confident"
        }
        for t, v in gap_ranked
    ],
    "trend_analysis": {
        "improving": improving,
        "declining": declining,
        "stable":    stable,
        "insufficient_data": no_data
    },
    "improvement_suggestions": suggestions
}

print(json.dumps(report, indent=2, ensure_ascii=False))
PYEOF
