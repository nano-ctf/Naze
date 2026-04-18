#!/usr/bin/env bash
set -euo pipefail

# PostToolUse hook: checkpoint-save.sh
# Reads JSON from stdin. Saves progress state to
# workspace/checkpoints/$BB_DOMAIN/$BB_SKILL/state.json
# when BB_DOMAIN, BB_SKILL, and BB_PHASE are set.

# If required environment variables are not set, do nothing
if [[ -z "${BB_DOMAIN:-}" || -z "${BB_SKILL:-}" || -z "${BB_PHASE:-}" ]]; then
  exit 0
fi

# Consume stdin (required by hook protocol, even if unused here)
INPUT="$(cat)"

CHECKPOINT_DIR="$(dirname "$0")/../workspace/checkpoints/${BB_DOMAIN}/${BB_SKILL}"
mkdir -p "$CHECKPOINT_DIR"

STATE_FILE="${CHECKPOINT_DIR}/state.json"

# Build the progress value: parse BB_PROGRESS as JSON if set, else use null
PROGRESS_JSON="$(python3 -c "
import sys, json, os

raw = os.environ.get('BB_PROGRESS', '')
if not raw:
    print('null')
else:
    try:
        parsed = json.loads(raw)
        print(json.dumps(parsed))
    except json.JSONDecodeError:
        print(json.dumps(raw))
")"

# Build errors value: parse BB_ERRORS as JSON if set, else use empty list
ERRORS_JSON="$(python3 -c "
import sys, json, os

raw = os.environ.get('BB_ERRORS', '')
if not raw:
    print('[]')
else:
    try:
        parsed = json.loads(raw)
        print(json.dumps(parsed))
    except json.JSONDecodeError:
        # Treat plain string as a single-element list
        print(json.dumps([raw]))
")"

# Build partial_results value: parse BB_PARTIAL_RESULTS as JSON if set, else use null
PARTIAL_RESULTS_JSON="$(python3 -c "
import sys, json, os

raw = os.environ.get('BB_PARTIAL_RESULTS', '')
if not raw:
    print('null')
else:
    try:
        parsed = json.loads(raw)
        print(json.dumps(parsed))
    except json.JSONDecodeError:
        print(json.dumps(raw))
")"

UPDATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, os

state_file = "${STATE_FILE}"
is_new_file = not os.path.exists(state_file)

# Load existing state if it exists (to preserve started_at)
existing_state = {}
if not is_new_file:
    try:
        with open(state_file, "r") as f:
            existing_state = json.load(f)
    except (json.JSONDecodeError, OSError):
        is_new_file = True  # treat as new if unreadable

state = {
    "skill":           "${BB_SKILL}",
    "domain":          "${BB_DOMAIN}",
    "phase":           "${BB_PHASE}",
    "updated_at":      "${UPDATED_AT}",
    "progress":        ${PROGRESS_JSON},
    "errors":          ${ERRORS_JSON},
    "partial_results": ${PARTIAL_RESULTS_JSON},
}

# Set started_at only when creating a new checkpoint file
if is_new_file:
    state["started_at"] = "${UPDATED_AT}"
else:
    # Preserve the original started_at from prior state
    if "started_at" in existing_state:
        state["started_at"] = existing_state["started_at"]

with open(state_file, "w") as f:
    json.dump(state, f, indent=2, ensure_ascii=False)
    f.write("\n")
PYEOF

exit 0
