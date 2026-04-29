#!/usr/bin/env bash
# update_registry_maturity.sh — Read hypothesis_accuracy.json (by_type stats)
# and write a `maturity` field per vuln_type into vuln_registry.json.
#
# Maturity rules (mirrors skills/pt-tracker.md):
#   validated  — total >= 5 AND accuracy >= 0.40
#   noisy      — total >= 20 AND accuracy < 0.10
#   developing — 1 <= total < 5
#   baseline   — no observation yet (default)
#
# Stage 2 dispatcher reads `maturity` and adjusts baseline confidence:
#   validated:  +0.10
#   developing:  0.00
#   noisy:      -0.20
#   baseline:    0.00
#
# Usage:
#   update_registry_maturity.sh                # update registry in place
#   update_registry_maturity.sh --dry-run      # print result, don't write
#   update_registry_maturity.sh --json         # emit summary JSON to stdout
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REGISTRY="$PROJECT_ROOT/references/vuln_registry.json"
ACCURACY="$PROJECT_ROOT/workspace/metrics/hypothesis_accuracy.json"

DRY_RUN=0
EMIT_JSON=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --json) EMIT_JSON=1; shift ;;
    -h|--help)
      sed -n '1,22p' "$0"
      exit 0
      ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ ! -f "$REGISTRY" ]]; then
  echo "[ERROR] registry not found: $REGISTRY" >&2
  exit 1
fi

if [[ ! -f "$ACCURACY" ]]; then
  echo "[WARN] accuracy file not found: $ACCURACY — all types will be 'baseline'" >&2
  ACCURACY=""
fi

python3 - "$REGISTRY" "$ACCURACY" "$DRY_RUN" "$EMIT_JSON" <<'PYEOF'
import json
import os
import sys
from datetime import datetime, timezone

registry_path, accuracy_path, dry_run, emit_json = sys.argv[1:5]
dry_run = int(dry_run)
emit_json = int(emit_json)

with open(registry_path, "r", encoding="utf-8") as fh:
    reg = json.load(fh)

by_type = {}
if accuracy_path and os.path.isfile(accuracy_path):
    with open(accuracy_path, "r", encoding="utf-8") as fh:
        acc = json.load(fh)
    by_type = acc.get("by_type", {})


def determine_maturity(stats: dict) -> tuple[str, float]:
    """Returns (maturity, confidence_adjustment)."""
    if not stats:
        return "baseline", 0.0
    total = stats.get("total", 0)
    accuracy = stats.get("accuracy", 0.0)
    if total >= 5 and accuracy >= 0.40:
        return "validated", 0.10
    if total >= 20 and accuracy < 0.10:
        return "noisy", -0.20
    if total >= 1:
        return "developing", 0.0
    return "baseline", 0.0


changes = []
counts = {"validated": 0, "developing": 0, "noisy": 0, "baseline": 0}

for vtype, meta in reg["vuln_types"].items():
    stats = by_type.get(vtype, {})
    maturity, adj = determine_maturity(stats)
    prev = meta.get("maturity")
    meta["maturity"] = maturity
    meta["maturity_confidence_adjustment"] = adj
    counts[maturity] += 1
    if prev != maturity:
        changes.append({
            "vuln_type": vtype,
            "from": prev,
            "to": maturity,
            "total": stats.get("total", 0),
            "accuracy": stats.get("accuracy", 0.0),
        })

reg["maturity_summary"] = {
    "validated": counts["validated"],
    "developing": counts["developing"],
    "noisy": counts["noisy"],
    "baseline": counts["baseline"],
    "last_evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}

if dry_run:
    print(json.dumps(reg, indent=2, ensure_ascii=False))
else:
    with open(registry_path, "w", encoding="utf-8") as fh:
        json.dump(reg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

# Always emit summary to stderr
print(f"[update_maturity] validated={counts['validated']} "
      f"developing={counts['developing']} noisy={counts['noisy']} "
      f"baseline={counts['baseline']}", file=sys.stderr)
if changes:
    print("[update_maturity] changes:", file=sys.stderr)
    for c in changes:
        print(f"  - {c['vuln_type']}: {c['from']} -> {c['to']} "
              f"(total={c['total']} accuracy={c['accuracy']:.2f})", file=sys.stderr)

if emit_json:
    out = {
        "summary": reg["maturity_summary"],
        "changes": changes,
        "by_maturity": {
            m: [t for t, meta in reg["vuln_types"].items() if meta.get("maturity") == m]
            for m in ("validated", "developing", "noisy", "baseline")
        },
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
PYEOF
