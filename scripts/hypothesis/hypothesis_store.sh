#!/usr/bin/env bash
set -euo pipefail

# hypothesis_store.sh - Hypothesis CRUD + status management
# Usage: hypothesis_store.sh <domain> <subcommand> [args...]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <subcommand> [args...]

Subcommands:
  create                   Read hypothesis JSON from stdin, append to store
  read <id>                Print a specific hypothesis by ID
  update <id> <field> <v>  Update a field on a hypothesis (status, confidence, etc.)
  delete <id>              Remove a hypothesis by ID
  list                     List all hypotheses (id, type, title, status, priority_score)
  filter <type>            Filter hypotheses by type (idor, xss, ssrf, etc.)

Status transitions:
  pending -> testing -> confirmed | rejected | partial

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

HYPO_DIR="${WORKSPACE}/programs/${DOMAIN}/hypotheses"
HYPO_FILE="${HYPO_DIR}/hypotheses.json"

# Ensure hypothesis directory and file exist
mkdir -p "$HYPO_DIR"
if [[ ! -f "$HYPO_FILE" ]]; then
  printf '{"domain":"%s","hypotheses":[]}\n' "$DOMAIN" > "$HYPO_FILE"
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

case "$SUBCMD" in

  create)
    TMP_INPUT="$(mktemp)"
    cat > "$TMP_INPUT"
    python3 - <<PYEOF
import json, sys

hypo_file  = "${HYPO_FILE}"
tmp_input  = "${TMP_INPUT}"
now        = "${NOW}"

try:
    with open(tmp_input) as _f:
        new_hyp = json.load(_f)
except (json.JSONDecodeError, OSError) as e:
    print(json.dumps({"status": "error", "message": f"Invalid JSON: {e}"}), file=sys.stderr)
    sys.exit(1)
finally:
    import os as _os
    _os.unlink(tmp_input) if _os.path.exists(tmp_input) else None

with open(hypo_file) as f:
    store = json.load(f)

hypotheses = store.get("hypotheses", [])

# Auto-assign ID
existing_ids = [h.get("id", "") for h in hypotheses]
max_num = 0
for eid in existing_ids:
    if eid.startswith("HYP-"):
        try:
            max_num = max(max_num, int(eid[4:]))
        except ValueError:
            pass
new_id = f"HYP-{max_num + 1:03d}"

new_hyp["id"] = new_id
new_hyp.setdefault("status", "pending")
new_hyp.setdefault("created_at", now)
new_hyp["updated_at"] = now

hypotheses.append(new_hyp)
store["hypotheses"] = hypotheses
store["updated_at"] = now

with open(hypo_file, "w") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"status": "created", "id": new_id, "hypothesis": new_hyp}, indent=2))
PYEOF
    ;;

  read)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'read' requires <id>" >&2
      usage >&2
      exit 1
    fi
    HYP_ID="$1"
    python3 - <<PYEOF
import json, sys

hypo_file = "${HYPO_FILE}"
target_id = "${HYP_ID}"

with open(hypo_file) as f:
    store = json.load(f)

for h in store.get("hypotheses", []):
    if h.get("id") == target_id:
        print(json.dumps(h, indent=2))
        sys.exit(0)

print(json.dumps({"status": "error", "message": f"Hypothesis {target_id} not found"}), file=sys.stderr)
sys.exit(1)
PYEOF
    ;;

  update)
    if [[ $# -lt 3 ]]; then
      echo "[ERROR] 'update' requires <id> <field> <value>" >&2
      usage >&2
      exit 1
    fi
    HYP_ID="$1"
    FIELD="$2"
    VALUE="$3"
    python3 - <<PYEOF
import json, sys

hypo_file = "${HYPO_FILE}"
target_id = "${HYP_ID}"
field = "${FIELD}"
raw_value = "${VALUE}"
now = "${NOW}"

VALID_STATUSES = {"pending", "testing", "confirmed", "rejected", "partial"}
TRANSITIONS = {
    "pending":  {"testing"},
    "testing":  {"confirmed", "rejected", "partial"},
    "confirmed": set(),
    "rejected":  set(),
    "partial":   set(),
}

with open(hypo_file) as f:
    store = json.load(f)

found = False
for h in store.get("hypotheses", []):
    if h.get("id") == target_id:
        found = True
        # Type-coerce value
        if field == "status":
            if raw_value not in VALID_STATUSES:
                print(json.dumps({"status": "error",
                    "message": f"Invalid status: {raw_value}. Valid: {sorted(VALID_STATUSES)}"}),
                    file=sys.stderr)
                sys.exit(1)
            current_status = h.get("status", "pending")
            allowed = TRANSITIONS.get(current_status, set())
            if raw_value not in allowed:
                print(json.dumps({"status": "error",
                    "message": f"Invalid transition: {current_status} -> {raw_value}. Allowed: {sorted(allowed)}"}),
                    file=sys.stderr)
                sys.exit(1)
            h[field] = raw_value
        elif field in ("confidence", "priority_score"):
            try:
                h[field] = float(raw_value)
            except ValueError:
                h[field] = raw_value
        else:
            h[field] = raw_value
        h["updated_at"] = now
        break

if not found:
    print(json.dumps({"status": "error", "message": f"Hypothesis {target_id} not found"}),
          file=sys.stderr)
    sys.exit(1)

store["updated_at"] = now
with open(hypo_file, "w") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"status": "updated", "id": target_id, "field": field, "value": raw_value}, indent=2))
PYEOF
    ;;

  delete)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'delete' requires <id>" >&2
      usage >&2
      exit 1
    fi
    HYP_ID="$1"
    python3 - <<PYEOF
import json, sys

hypo_file = "${HYPO_FILE}"
target_id = "${HYP_ID}"
now = "${NOW}"

with open(hypo_file) as f:
    store = json.load(f)

before = len(store.get("hypotheses", []))
store["hypotheses"] = [h for h in store.get("hypotheses", []) if h.get("id") != target_id]
after = len(store["hypotheses"])

if before == after:
    print(json.dumps({"status": "error", "message": f"Hypothesis {target_id} not found"}),
          file=sys.stderr)
    sys.exit(1)

store["updated_at"] = now
with open(hypo_file, "w") as f:
    json.dump(store, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({"status": "deleted", "id": target_id}, indent=2))
PYEOF
    ;;

  list)
    python3 - <<PYEOF
import json

hypo_file = "${HYPO_FILE}"

with open(hypo_file) as f:
    store = json.load(f)

rows = []
for h in store.get("hypotheses", []):
    rows.append({
        "id":             h.get("id", ""),
        "type":           h.get("type", ""),
        "title":          h.get("title", ""),
        "status":         h.get("status", ""),
        "priority_score": h.get("priority_score", None)
    })

print(json.dumps({"domain": store.get("domain", ""), "count": len(rows), "hypotheses": rows}, indent=2))
PYEOF
    ;;

  filter)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'filter' requires <type>" >&2
      usage >&2
      exit 1
    fi
    FILTER_TYPE="$1"
    python3 - <<PYEOF
import json

hypo_file = "${HYPO_FILE}"
filter_type = "${FILTER_TYPE}"

with open(hypo_file) as f:
    store = json.load(f)

matched = [h for h in store.get("hypotheses", []) if h.get("type", "") == filter_type]
print(json.dumps({"domain": store.get("domain", ""), "type": filter_type, "count": len(matched), "hypotheses": matched}, indent=2))
PYEOF
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
