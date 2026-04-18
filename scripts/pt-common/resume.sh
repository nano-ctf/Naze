#!/usr/bin/env bash
set -euo pipefail

# resume.sh - Session recovery / checkpoint resume helper
# Usage: resume.sh <domain> <skill_name>
# Reads workspace/checkpoints/<domain>/<skill_name>/state.json
# and emits a JSON resume descriptor to stdout.

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <skill_name>

Analyze the checkpoint state for a domain/skill and emit a JSON
resume descriptor to stdout.

Arguments:
  domain      Target domain (e.g., example.com)
  skill_name  Skill identifier (e.g., pt-recon, pt-scanner)

Output JSON fields:
  resume              true if a prior checkpoint exists
  completed_phases    list of phases with status "completed"
  current_phase       the in-progress phase (if any)
  remaining_phases    phases still pending
  partial_results     partial_results from the in-progress phase
  retry_targets       phases/steps marked as errors
  message             human-readable status (when resume=false)
EOF
}

if [[ $# -lt 2 ]]; then
  echo "[ERROR] Missing required arguments." >&2
  usage >&2
  exit 1
fi

DOMAIN="$1"
SKILL_NAME="$2"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STATE_FILE="${SCRIPT_DIR}/../../workspace/checkpoints/${DOMAIN}/${SKILL_NAME}/state.json"

# Normalize path
STATE_FILE="$(realpath -m "$STATE_FILE")"

if [[ ! -f "$STATE_FILE" ]]; then
  python3 -c "
import json, sys
print(json.dumps({
    'resume': False,
    'message': 'No previous checkpoint found'
}, indent=2))
"
  exit 0
fi

python3 - <<PYEOF
import json, sys

state_file = "${STATE_FILE}"

try:
    with open(state_file, "r") as f:
        state = json.load(f)
except (json.JSONDecodeError, OSError) as e:
    print(json.dumps({
        "resume": False,
        "message": f"Failed to read checkpoint: {e}"
    }, indent=2))
    sys.exit(0)

# --- Extract phase data ---
# Support both flat state and phases-list state schemas
phases = state.get("phases", None)

completed_phases = []
current_phase = None
remaining_phases = []
partial_results = {}
retry_targets = []

if phases and isinstance(phases, list):
    # Structured phases schema
    for ph in phases:
        ph_name = ph.get("name", ph.get("phase", "unknown"))
        ph_status = ph.get("status", "pending")

        if ph_status == "completed":
            completed_phases.append(ph_name)
        elif ph_status in ("in_progress", "running"):
            current_phase = ph_name
            partial_results = ph.get("partial_results", {})
        elif ph_status == "pending":
            remaining_phases.append(ph_name)
        elif ph_status == "error":
            retry_targets.append(ph_name)

elif phases and isinstance(phases, dict):
    # Dict-keyed phases schema
    for ph_name, ph_data in phases.items():
        ph_status = ph_data.get("status", "pending") if isinstance(ph_data, dict) else str(ph_data)

        if ph_status == "completed":
            completed_phases.append(ph_name)
        elif ph_status in ("in_progress", "running"):
            current_phase = ph_name
            partial_results = ph_data.get("partial_results", {}) if isinstance(ph_data, dict) else {}
        elif ph_status == "pending":
            remaining_phases.append(ph_name)
        elif ph_status == "error":
            retry_targets.append(ph_name)

else:
    # Flat/legacy schema: single phase stored at top level
    phase = state.get("phase", None)
    progress = state.get("progress", None)
    errors = state.get("errors", [])
    partial = state.get("partial_results", {})

    if phase:
        current_phase = phase
        partial_results = partial if partial else {}

    if isinstance(errors, list) and errors:
        retry_targets = errors
    elif isinstance(errors, dict) and errors:
        retry_targets = list(errors.keys())

# --- Check errors at top level (legacy flat schema) ---
if not retry_targets:
    top_errors = state.get("errors", [])
    if isinstance(top_errors, list):
        retry_targets = top_errors
    elif isinstance(top_errors, dict):
        retry_targets = list(top_errors.keys())

result = {
    "resume": True,
    "domain": state.get("domain", "${DOMAIN}"),
    "skill": state.get("skill", "${SKILL_NAME}"),
    "updated_at": state.get("updated_at", None),
    "completed_phases": completed_phases,
    "current_phase": current_phase,
    "remaining_phases": remaining_phases,
    "partial_results": partial_results,
    "retry_targets": retry_targets
}

print(json.dumps(result, indent=2, ensure_ascii=False))
PYEOF

exit 0
