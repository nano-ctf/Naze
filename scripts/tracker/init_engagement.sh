#!/usr/bin/env bash
set -euo pipefail

# init_engagement.sh - Register a new penetration test engagement
# Usage: init_engagement.sh <engagement_id> <engagement_type> <target>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <engagement_id> <engagement_type> <target>

Arguments:
  engagement_id    Engagement identifier (e.g. ENG-001)
  engagement_type  Type of engagement: external | internal | web_app | api | mobile | cloud | full_scope
  target           Primary target domain or IP range (e.g. example.com or 10.0.0.0/24)

Creates:
  workspace/engagements/<engagement_id>/engagement.json
  workspace/engagements/<engagement_id>/assets.json
  workspace/engagements/<engagement_id>/findings.json
  workspace/engagements/<engagement_id>/hypotheses/hypotheses.json
  workspace/config/scope.json  (merged)

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 3 ]]; then
  echo "[ERROR] Missing required arguments." >&2
  usage >&2
  exit 1
fi

ENGAGEMENT_ID="$1"
ENGAGEMENT_TYPE="$2"
TARGET="$3"

VALID_TYPES=("external" "internal" "web_app" "api" "mobile" "cloud" "full_scope")
TYPE_VALID=false
for t in "${VALID_TYPES[@]}"; do
  [[ "$ENGAGEMENT_TYPE" == "$t" ]] && TYPE_VALID=true && break
done

if [[ "$TYPE_VALID" == "false" ]]; then
  echo "[WARN] Unknown engagement type '$ENGAGEMENT_TYPE'. Accepted: ${VALID_TYPES[*]}" >&2
fi

ENGAGEMENT_DIR="${WORKSPACE}/engagements/${ENGAGEMENT_ID}"

if [[ -d "$ENGAGEMENT_DIR" ]]; then
  echo "[WARN] Engagement directory already exists: $ENGAGEMENT_DIR" >&2
fi

# Create directory structure
mkdir -p "${ENGAGEMENT_DIR}/recon"
mkdir -p "${ENGAGEMENT_DIR}/discovery"
mkdir -p "${ENGAGEMENT_DIR}/hypotheses"
mkdir -p "${ENGAGEMENT_DIR}/reports"
mkdir -p "${ENGAGEMENT_DIR}/evidence"
mkdir -p "${ENGAGEMENT_DIR}/post-exploitation"
mkdir -p "${ENGAGEMENT_DIR}/compliance"
mkdir -p "${ENGAGEMENT_DIR}/logs"
mkdir -p "${WORKSPACE}/config"

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
TODAY="$(date -u +"%Y-%m-%d")"

# --- engagement.json ---
cat > "${ENGAGEMENT_DIR}/engagement.json" <<EOF
{
  "id": "${ENGAGEMENT_ID}",
  "engagement_type": "${ENGAGEMENT_TYPE}",
  "target": "${TARGET}",
  "created_at": "${NOW}",
  "updated_at": "${NOW}",
  "status": "active",
  "client_name": "",
  "start_date": "${TODAY}",
  "end_date": "",
  "rules_of_engagement": {
    "testing_hours": "",
    "prohibited_actions": [],
    "emergency_contact": "",
    "max_severity_auto": "high"
  }
}
EOF

# --- assets.json ---
cat > "${ENGAGEMENT_DIR}/assets.json" <<EOF
{
  "engagement_id": "${ENGAGEMENT_ID}",
  "hosts": [],
  "endpoints": [],
  "technologies": [],
  "updated_at": ""
}
EOF

# --- findings.json ---
cat > "${ENGAGEMENT_DIR}/findings.json" <<EOF
{
  "engagement_id": "${ENGAGEMENT_ID}",
  "findings": [],
  "updated_at": ""
}
EOF

# --- hypotheses.json ---
cat > "${ENGAGEMENT_DIR}/hypotheses/hypotheses.json" <<EOF
{
  "engagement_id": "${ENGAGEMENT_ID}",
  "hypotheses": [],
  "updated_at": ""
}
EOF

# --- Merge scope into workspace/config/scope.json ---
SCOPE_FILE="${WORKSPACE}/config/scope.json"
python3 - <<PYEOF
import json, os

scope_file = "${SCOPE_FILE}"
engagement_id = "${ENGAGEMENT_ID}"
engagement_type = "${ENGAGEMENT_TYPE}"
target = "${TARGET}"
now = "${NOW}"

if os.path.isfile(scope_file):
    with open(scope_file) as f:
        try:
            scope_data = json.load(f)
        except json.JSONDecodeError:
            scope_data = {"engagements": []}
else:
    scope_data = {"engagements": []}

if "engagements" not in scope_data:
    scope_data["engagements"] = []

# Check if engagement already exists
existing = [e for e in scope_data["engagements"] if e.get("id") == engagement_id]
if existing:
    # Update existing
    for e in scope_data["engagements"]:
        if e.get("id") == engagement_id:
            e["engagement_type"] = engagement_type
            e["in_scope"] = [target]
            e["updated_at"] = now
else:
    scope_data["engagements"].append({
        "id": engagement_id,
        "engagement_type": engagement_type,
        "in_scope": [target],
        "out_of_scope": [],
        "added_at": now,
        "updated_at": now
    })

scope_data["updated_at"] = now

with open(scope_file, "w") as f:
    json.dump(scope_data, f, indent=2, ensure_ascii=False)
    f.write("\n")

print("scope_merged")
PYEOF

python3 - <<PYEOF
import json

engagement_id = "${ENGAGEMENT_ID}"
engagement_type = "${ENGAGEMENT_TYPE}"
target = "${TARGET}"
engagement_dir = "${ENGAGEMENT_DIR}"
now = "${NOW}"

print(json.dumps({
    "status": "ok",
    "engagement_id": engagement_id,
    "engagement_type": engagement_type,
    "target": target,
    "created_at": now,
    "engagement_dir": engagement_dir,
    "files_created": [
        f"{engagement_dir}/engagement.json",
        f"{engagement_dir}/assets.json",
        f"{engagement_dir}/findings.json",
        f"{engagement_dir}/hypotheses/hypotheses.json"
    ]
}, indent=2))
PYEOF
