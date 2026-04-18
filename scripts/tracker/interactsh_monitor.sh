#!/usr/bin/env bash
set -euo pipefail

# interactsh_monitor.sh - OOB callback monitoring via interactsh
# Usage: interactsh_monitor.sh <subcommand> [domain]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"
NOTIFY_SCRIPT="${SCRIPT_DIR}/../pt-common/notify.sh"
PID_FILE="${WORKSPACE}/.interactsh_pid"
LOG_FILE="${WORKSPACE}/.interactsh.log"
SEEN_FILE="${WORKSPACE}/.interactsh_seen"

usage() {
  cat <<EOF
Usage: $(basename "$0") <subcommand> [domain]

Subcommands:
  start [domain]   Start interactsh-client in background
  check [domain]   Check log for new callbacks; record findings
  stop             Stop the background interactsh-client

Notes:
  - Requires interactsh-client in PATH
  - PID stored at: $PID_FILE
  - Log stored at:  $LOG_FILE
  - Findings recorded in workspace/programs/<domain>/findings.json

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
DOMAIN="${2:-}"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

case "$SUBCMD" in

  start)
    if ! command -v interactsh-client &>/dev/null; then
      echo "[ERROR] interactsh-client not found in PATH." >&2
      echo "[INFO] Install: go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest" >&2
      exit 1
    fi

    if [[ -f "$PID_FILE" ]]; then
      OLD_PID="$(cat "$PID_FILE")"
      if kill -0 "$OLD_PID" 2>/dev/null; then
        echo "[WARN] interactsh-client already running (PID $OLD_PID)" >&2
        echo '{"status":"already_running","pid":'"$OLD_PID"'}'
        exit 0
      else
        rm -f "$PID_FILE"
      fi
    fi

    # Start in background, redirect output to log
    interactsh-client -o "$LOG_FILE" -json 2>&1 &
    BG_PID=$!
    echo "$BG_PID" > "$PID_FILE"
    # Reset seen marker
    rm -f "$SEEN_FILE"
    touch "$SEEN_FILE"

    echo "{\"status\":\"started\",\"pid\":$BG_PID,\"log\":\"$LOG_FILE\",\"pid_file\":\"$PID_FILE\"}"
    ;;

  check)
    if [[ ! -f "$LOG_FILE" ]]; then
      echo '{"status":"ok","message":"No log file found; interactsh may not be running","new_callbacks":0}'
      exit 0
    fi

    python3 - <<PYEOF
import json, sys, os

log_file   = "${LOG_FILE}"
seen_file  = "${SEEN_FILE}"
domain     = "${DOMAIN}"
workspace  = "${WORKSPACE}"
now        = "${NOW}"

# Load last-seen position
seen_pos = 0
if os.path.isfile(seen_file):
    try:
        seen_pos = int(open(seen_file).read().strip())
    except ValueError:
        seen_pos = 0

with open(log_file, "r", errors="replace") as f:
    f.seek(seen_pos)
    new_content = f.read()
    new_pos = f.tell()

# Update seen position
with open(seen_file, "w") as f:
    f.write(str(new_pos))

# Parse JSON lines for callbacks
callbacks = []
for line in new_content.splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        # Plain text line — wrap it
        obj = {"raw": line}
    # interactsh JSON has "unique-id", "protocol", "remote-address", "timestamp"
    if "unique-id" in obj or "protocol" in obj or "raw" in obj:
        callbacks.append(obj)

new_findings = []
if callbacks and domain:
    # Record in findings.json
    findings_file = os.path.join(workspace, "programs", domain, "findings.json")
    if os.path.isfile(findings_file):
        with open(findings_file) as f:
            store = json.load(f)
    else:
        store = {"domain": domain, "findings": [], "updated_at": ""}

    findings = store.get("findings", [])
    max_num = 0
    for fnd in findings:
        eid = fnd.get("id", "")
        if eid.startswith("FIND-"):
            try:
                max_num = max(max_num, int(eid[5:]))
            except ValueError:
                pass

    for cb in callbacks:
        max_num += 1
        find_id = f"FIND-{max_num:03d}"
        protocol  = cb.get("protocol", "unknown")
        remote    = cb.get("remote-address", cb.get("remote_address", "unknown"))
        uid       = cb.get("unique-id", cb.get("unique_id", ""))
        new_finding = {
            "id":          find_id,
            "type":        "oob_callback",
            "severity":    "medium",
            "title":       f"OOB {protocol.upper()} callback from {remote}",
            "endpoint":    uid,
            "description": f"interactsh callback: {json.dumps(cb)}",
            "poc":         "",
            "hypothesis_id": None,
            "status":      "discovered",
            "created_at":  now,
            "updated_at":  now,
            "callback_data": cb
        }
        findings.append(new_finding)
        new_findings.append(new_finding)

    if new_findings:
        store["findings"]   = findings
        store["updated_at"] = now
        os.makedirs(os.path.dirname(findings_file), exist_ok=True)
        with open(findings_file, "w") as f:
            json.dump(store, f, indent=2, ensure_ascii=False)
            f.write("\n")

# Notify if applicable
notify_script = "${NOTIFY_SCRIPT}"
if new_findings and os.path.isfile(notify_script):
    for nf in new_findings:
        os.system(f'bash "{notify_script}" "OOB Callback detected: {nf[\"title\"]}" 2>/dev/null || true')

print(json.dumps({
    "status": "ok",
    "new_callbacks": len(callbacks),
    "new_findings_recorded": len(new_findings),
    "callbacks": callbacks[:20],  # cap output
    "checked_at": now
}, indent=2))
PYEOF
    ;;

  stop)
    if [[ ! -f "$PID_FILE" ]]; then
      echo '{"status":"ok","message":"No PID file found; interactsh may not be running"}'
      exit 0
    fi

    PID="$(cat "$PID_FILE")"
    if kill -0 "$PID" 2>/dev/null; then
      kill "$PID"
      rm -f "$PID_FILE"
      echo "{\"status\":\"stopped\",\"pid\":$PID}"
    else
      rm -f "$PID_FILE"
      echo "{\"status\":\"ok\",\"message\":\"Process $PID was not running; PID file cleaned up\"}"
    fi
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
