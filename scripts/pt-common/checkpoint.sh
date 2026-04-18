#!/usr/bin/env bash
set -euo pipefail

# checkpoint.sh - Checkpoint management utility
# Usage: checkpoint.sh <subcommand> [args...]
#
# Subcommands:
#   save  <domain> <skill> <phase> <progress_json>  Save checkpoint state
#   load  <domain> <skill>                           Load checkpoint state (stdout)
#   exists <domain> <skill>                          Check if checkpoint exists
#   clear <domain> <skill>                           Delete checkpoint state
#
# Unlike hooks/checkpoint-save.sh (which reads from stdin and env vars as a
# PostToolUse hook), this script is a standalone utility that can be called
# directly from other scripts.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CHECKPOINT_BASE="${SCRIPT_DIR}/../../workspace/checkpoints"

usage() {
  cat <<EOF
Usage: $(basename "$0") <subcommand> [args]

Subcommands:
  save  <domain> <skill> <phase> <progress_json>
        Save checkpoint state to workspace/checkpoints/<domain>/<skill>/state.json
        started_at is set only when creating a new file.
        updated_at is always set to current UTC time.
        progress_json is a JSON string stored as-is.

  load  <domain> <skill>
        Print state.json to stdout.
        If no checkpoint exists, prints {"exists": false}.

  exists <domain> <skill>
        Exit 0 if checkpoint exists, exit 1 otherwise.

  clear <domain> <skill>
        Delete the checkpoint state.json file.

Checkpoint directory:
  ${CHECKPOINT_BASE}/<domain>/<skill>/state.json
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing subcommand." >&2
  usage >&2
  exit 1
fi

SUBCMD="$1"
shift

case "$SUBCMD" in

  save)
    if [[ $# -lt 4 ]]; then
      echo "[ERROR] 'save' requires <domain> <skill> <phase> <progress_json>" >&2
      usage >&2
      exit 1
    fi
    DOMAIN="$1"
    SKILL="$2"
    PHASE="$3"
    PROGRESS_RAW="$4"

    CHECKPOINT_DIR="${CHECKPOINT_BASE}/${DOMAIN}/${SKILL}"
    mkdir -p "$CHECKPOINT_DIR"
    STATE_FILE="${CHECKPOINT_DIR}/state.json"
    UPDATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

    python3 - <<PYEOF
import json, os, sys

state_file = "${STATE_FILE}"
updated_at = "${UPDATED_AT}"
domain = "${DOMAIN}"
skill = "${SKILL}"
phase = "${PHASE}"

# Parse progress JSON
progress_raw = '''${PROGRESS_RAW}'''
try:
    progress = json.loads(progress_raw)
except (json.JSONDecodeError, ValueError):
    progress = progress_raw

# Load existing state to preserve started_at
is_new = not os.path.exists(state_file)
existing = {}
if not is_new:
    try:
        with open(state_file, "r") as f:
            existing = json.load(f)
    except (json.JSONDecodeError, OSError):
        is_new = True

state = {
    "domain": domain,
    "skill": skill,
    "phase": phase,
    "updated_at": updated_at,
    "progress": progress,
}

if is_new:
    state["started_at"] = updated_at
else:
    state["started_at"] = existing.get("started_at", updated_at)

with open(state_file, "w") as f:
    json.dump(state, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"saved": True, "file": state_file}, indent=2))
PYEOF
    ;;

  load)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'load' requires <domain> <skill>" >&2
      usage >&2
      exit 1
    fi
    DOMAIN="$1"
    SKILL="$2"
    STATE_FILE="${CHECKPOINT_BASE}/${DOMAIN}/${SKILL}/state.json"

    if [[ ! -f "$STATE_FILE" ]]; then
      echo '{"exists": false}'
      exit 0
    fi

    python3 - <<PYEOF
import json, sys

state_file = "${STATE_FILE}"
try:
    with open(state_file, "r") as f:
        state = json.load(f)
    state["exists"] = True
    print(json.dumps(state, indent=2, ensure_ascii=False))
except (json.JSONDecodeError, OSError) as e:
    print(json.dumps({"exists": False, "error": str(e)}, indent=2))
PYEOF
    ;;

  exists)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'exists' requires <domain> <skill>" >&2
      usage >&2
      exit 1
    fi
    DOMAIN="$1"
    SKILL="$2"
    STATE_FILE="${CHECKPOINT_BASE}/${DOMAIN}/${SKILL}/state.json"

    if [[ -f "$STATE_FILE" ]]; then
      exit 0
    else
      exit 1
    fi
    ;;

  clear)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'clear' requires <domain> <skill>" >&2
      usage >&2
      exit 1
    fi
    DOMAIN="$1"
    SKILL="$2"
    STATE_FILE="${CHECKPOINT_BASE}/${DOMAIN}/${SKILL}/state.json"

    if [[ -f "$STATE_FILE" ]]; then
      rm -f "$STATE_FILE"
      echo "[INFO] Checkpoint cleared: ${STATE_FILE}"
    else
      echo "[INFO] No checkpoint to clear: ${STATE_FILE}"
    fi
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
