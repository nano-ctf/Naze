#!/usr/bin/env bash
set -euo pipefail

# init_program.sh - Register a new bug bounty program
# Usage: init_program.sh <domain> <platform> <scope>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <platform> <scope>

Arguments:
  domain    Target domain (e.g. example.com)
  platform  Platform name: hackerone | bugcrowd | intigriti | self
  scope     Wildcard scope pattern (e.g. "*.example.com")

Creates:
  workspace/programs/<domain>/program.json
  workspace/programs/<domain>/assets.json
  workspace/programs/<domain>/findings.json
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

DOMAIN="$1"
PLATFORM="$2"
SCOPE="$3"

VALID_PLATFORMS=("hackerone" "bugcrowd" "intigriti" "self")
PLATFORM_VALID=false
for p in "${VALID_PLATFORMS[@]}"; do
  [[ "$PLATFORM" == "$p" ]] && PLATFORM_VALID=true && break
done

if [[ "$PLATFORM_VALID" == "false" ]]; then
  echo "[WARN] Unknown platform '$PLATFORM'. Accepted: ${VALID_PLATFORMS[*]}" >&2
fi

PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"

if [[ -d "$PROGRAM_DIR" ]]; then
  echo "[WARN] Program directory already exists: $PROGRAM_DIR" >&2
fi

# Create directory structure
mkdir -p "${PROGRAM_DIR}/recon"
mkdir -p "${PROGRAM_DIR}/discovery"
mkdir -p "${PROGRAM_DIR}/hypotheses"
mkdir -p "${PROGRAM_DIR}/reports"
mkdir -p "${WORKSPACE}/config"

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# --- program.json ---
cat > "${PROGRAM_DIR}/program.json" <<EOF
{
  "name": "${DOMAIN}",
  "platform": "${PLATFORM}",
  "url": "https://${DOMAIN}",
  "scope": "${SCOPE}",
  "created_at": "${NOW}",
  "updated_at": "${NOW}",
  "status": "active"
}
EOF

# --- assets.json ---
cat > "${PROGRAM_DIR}/assets.json" <<EOF
{
  "domain": "${DOMAIN}",
  "hosts": [],
  "endpoints": [],
  "technologies": [],
  "updated_at": ""
}
EOF

# --- findings.json ---
cat > "${PROGRAM_DIR}/findings.json" <<EOF
{
  "domain": "${DOMAIN}",
  "findings": [],
  "updated_at": ""
}
EOF

# --- hypotheses.json ---
cat > "${PROGRAM_DIR}/hypotheses/hypotheses.json" <<EOF
{
  "domain": "${DOMAIN}",
  "hypotheses": [],
  "updated_at": ""
}
EOF

# --- Merge scope into workspace/config/scope.json ---
SCOPE_FILE="${WORKSPACE}/config/scope.json"
python3 - <<PYEOF
import json, os

scope_file = "${SCOPE_FILE}"
domain = "${DOMAIN}"
platform = "${PLATFORM}"
scope_pattern = "${SCOPE}"
now = "${NOW}"

if os.path.isfile(scope_file):
    with open(scope_file) as f:
        try:
            scope_data = json.load(f)
        except json.JSONDecodeError:
            scope_data = {"programs": []}
else:
    scope_data = {"programs": []}

if "programs" not in scope_data:
    scope_data["programs"] = []

# Check if domain already exists
existing = [p for p in scope_data["programs"] if p.get("name") == domain]
if existing:
    # Update existing
    for p in scope_data["programs"]:
        if p.get("name") == domain:
            p["platform"] = platform
            p["in_scope"] = [scope_pattern]
            p["updated_at"] = now
else:
    scope_data["programs"].append({
        "name": domain,
        "platform": platform,
        "in_scope": [scope_pattern],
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

domain = "${DOMAIN}"
platform = "${PLATFORM}"
scope = "${SCOPE}"
program_dir = "${PROGRAM_DIR}"
now = "${NOW}"

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "platform": platform,
    "scope": scope,
    "created_at": now,
    "program_dir": program_dir,
    "files_created": [
        f"{program_dir}/program.json",
        f"{program_dir}/assets.json",
        f"{program_dir}/findings.json",
        f"{program_dir}/hypotheses/hypotheses.json"
    ]
}, indent=2))
PYEOF
