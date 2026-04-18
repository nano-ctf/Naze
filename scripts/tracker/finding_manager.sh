#!/usr/bin/env bash
set -euo pipefail

# finding_manager.sh - Finding CRUD and status management
# Usage: finding_manager.sh <domain> <subcommand> [args...]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <subcommand> [args...]

Subcommands:
  create                   Read finding JSON from stdin, append to store
  read <id>                Print a specific finding by ID
  update <id> <field> <v>  Update a field (status, severity, etc.)
  list                     List all findings
  stats                    Show status breakdown statistics

Finding fields:
  id, type, severity, title, endpoint, description,
  poc, hypothesis_id, status, created_at, updated_at

Status transitions:
  discovered -> verified -> reported -> accepted | rejected | duplicate

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  echo "[ERROR] Missing required arguments." >&2
  usage >&2
  exit 1
fi

DOMAIN="$1"
SUBCMD="$2"
shift 2

PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"
FINDINGS_FILE="${PROGRAM_DIR}/findings.json"

if [[ ! -d "$PROGRAM_DIR" ]]; then
  echo "[ERROR] Program directory not found: $PROGRAM_DIR" >&2
  echo "[INFO] Run init_program.sh first." >&2
  exit 1
fi

if [[ ! -f "$FINDINGS_FILE" ]]; then
  printf '{"domain":"%s","findings":[],"updated_at":""}\n' "$DOMAIN" > "$FINDINGS_FILE"
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

case "$SUBCMD" in

  create)
    TMP_INPUT="$(mktemp)"
    cat > "$TMP_INPUT"
    python3 - <<PYEOF
import json, sys

findings_file = "${FINDINGS_FILE}"
tmp_input     = "${TMP_INPUT}"
now           = "${NOW}"

try:
    with open(tmp_input) as _f:
        new_finding = json.load(_f)
except (json.JSONDecodeError, OSError) as e:
    print(json.dumps({"status": "error", "message": f"Invalid JSON: {e}"}), file=sys.stderr)
    sys.exit(1)
finally:
    import os as _os
    _os.unlink(tmp_input) if _os.path.exists(tmp_input) else None

with open(findings_file) as f:
    store = json.load(f)

findings = store.get("findings", [])

# Auto-assign ID
existing_ids = [fnd.get("id", "") for fnd in findings]
max_num = 0
for eid in existing_ids:
    if eid.startswith("FIND-"):
        try:
            max_num = max(max_num, int(eid[5:]))
        except ValueError:
            pass
new_id = f"FIND-{max_num + 1:03d}"

new_finding["id"]         = new_id
new_finding.setdefault("status", "discovered")
new_finding.setdefault("created_at", now)
new_finding["updated_at"] = now

findings.append(new_finding)
store["findings"]    = findings
store["updated_at"]  = now

with open(findings_file, "w") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"status": "created", "id": new_id, "finding": new_finding}, indent=2))
PYEOF
    ;;

  read)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'read' requires <id>" >&2
      usage >&2
      exit 1
    fi
    FIND_ID="$1"
    python3 - <<PYEOF
import json, sys

findings_file = "${FINDINGS_FILE}"
target_id = "${FIND_ID}"

with open(findings_file) as f:
    store = json.load(f)

for fnd in store.get("findings", []):
    if fnd.get("id") == target_id:
        print(json.dumps(fnd, indent=2))
        sys.exit(0)

print(json.dumps({"status": "error", "message": f"Finding {target_id} not found"}), file=sys.stderr)
sys.exit(1)
PYEOF
    ;;

  update)
    if [[ $# -lt 3 ]]; then
      echo "[ERROR] 'update' requires <id> <field> <value>" >&2
      usage >&2
      exit 1
    fi
    FIND_ID="$1"
    FIELD="$2"
    VALUE="$3"
    python3 - <<PYEOF
import json, sys

findings_file = "${FINDINGS_FILE}"
target_id = "${FIND_ID}"
field = "${FIELD}"
raw_value = "${VALUE}"
now = "${NOW}"

VALID_STATUSES = {"discovered", "verified", "reported", "accepted", "rejected", "duplicate"}
TRANSITIONS = {
    "discovered": {"verified"},
    "verified":   {"reported"},
    "reported":   {"accepted", "rejected", "duplicate"},
    "accepted":   set(),
    "rejected":   set(),
    "duplicate":  set(),
}

with open(findings_file) as f:
    store = json.load(f)

found = False
for fnd in store.get("findings", []):
    if fnd.get("id") == target_id:
        found = True
        if field == "status":
            if raw_value not in VALID_STATUSES:
                print(json.dumps({"status": "error",
                    "message": f"Invalid status: {raw_value}. Valid: {sorted(VALID_STATUSES)}"}),
                    file=sys.stderr)
                sys.exit(1)
            current_status = fnd.get("status", "discovered")
            allowed = TRANSITIONS.get(current_status, set())
            if raw_value not in allowed:
                print(json.dumps({"status": "error",
                    "message": f"Invalid transition: {current_status} -> {raw_value}. Allowed: {sorted(allowed)}"}),
                    file=sys.stderr)
                sys.exit(1)
        fnd[field]        = raw_value
        fnd["updated_at"] = now
        break

if not found:
    print(json.dumps({"status": "error", "message": f"Finding {target_id} not found"}),
          file=sys.stderr)
    sys.exit(1)

store["updated_at"] = now
with open(findings_file, "w") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"status": "updated", "id": target_id, "field": field, "value": raw_value}, indent=2))
PYEOF
    ;;

  list)
    python3 - <<PYEOF
import json

findings_file = "${FINDINGS_FILE}"

with open(findings_file) as f:
    store = json.load(f)

rows = []
for fnd in store.get("findings", []):
    rows.append({
        "id":           fnd.get("id", ""),
        "type":         fnd.get("type", ""),
        "severity":     fnd.get("severity", ""),
        "title":        fnd.get("title", ""),
        "endpoint":     fnd.get("endpoint", ""),
        "status":       fnd.get("status", ""),
        "created_at":   fnd.get("created_at", "")
    })

print(json.dumps({
    "domain": store.get("domain", ""),
    "count": len(rows),
    "findings": rows
}, indent=2))
PYEOF
    ;;

  stats)
    python3 - <<PYEOF
import json
from collections import Counter

findings_file = "${FINDINGS_FILE}"

with open(findings_file) as f:
    store = json.load(f)

findings = store.get("findings", [])

status_counts   = Counter(fnd.get("status", "unknown") for fnd in findings)
severity_counts = Counter(fnd.get("severity", "unknown") for fnd in findings)
type_counts     = Counter(fnd.get("type", "unknown") for fnd in findings)

print(json.dumps({
    "domain": store.get("domain", ""),
    "total": len(findings),
    "by_status": dict(status_counts),
    "by_severity": dict(severity_counts),
    "by_type": dict(type_counts),
    "updated_at": store.get("updated_at", "")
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
