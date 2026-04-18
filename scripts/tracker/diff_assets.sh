#!/usr/bin/env bash
set -euo pipefail

# diff_assets.sh - Detect asset changes between current and previous snapshot
# Usage: diff_assets.sh <domain>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain>

Arguments:
  domain    Target domain

Compares current assets.json with the most recent backup
(assets.json.bak) to detect additions and removals.

Creates backup of current assets before diffing.

Writes:
  workspace/programs/<domain>/asset_diff.json

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing required argument: domain" >&2
  usage >&2
  exit 1
fi

DOMAIN="$1"
PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"
ASSETS_FILE="${PROGRAM_DIR}/assets.json"
BACKUP_FILE="${PROGRAM_DIR}/assets.json.bak"
DIFF_FILE="${PROGRAM_DIR}/asset_diff.json"

if [[ ! -f "$ASSETS_FILE" ]]; then
  echo "[ERROR] assets.json not found: $ASSETS_FILE" >&2
  echo "[INFO] Run update_assets.sh first." >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Try git diff first, fall back to .bak file
PREV_ASSETS=""
if git -C "$PROGRAM_DIR" rev-parse --git-dir &>/dev/null 2>&1; then
  GIT_PREV="$(git -C "$(git -C "$PROGRAM_DIR" rev-parse --show-toplevel)" \
    show HEAD:programs/${DOMAIN}/assets.json 2>/dev/null || true)"
  if [[ -n "$GIT_PREV" ]]; then
    PREV_ASSETS="$GIT_PREV"
  fi
fi

# Fall back to backup file
if [[ -z "$PREV_ASSETS" && -f "$BACKUP_FILE" ]]; then
  PREV_ASSETS="$(cat "$BACKUP_FILE")"
fi

# Create backup of current state (for next run)
cp "$ASSETS_FILE" "$BACKUP_FILE"

python3 - <<PYEOF
import json, sys, os

domain = "${DOMAIN}"
assets_file = "${ASSETS_FILE}"
diff_file = "${DIFF_FILE}"
now = "${NOW}"

prev_json = """${PREV_ASSETS}"""

with open(assets_file) as f:
    current = json.load(f)

# Parse previous state
if prev_json.strip():
    try:
        previous = json.loads(prev_json)
    except json.JSONDecodeError:
        previous = {"hosts": [], "endpoints": [], "technologies": []}
else:
    previous = {"hosts": [], "endpoints": [], "technologies": []}

# Hosts
def normalise_host(h):
    if isinstance(h, str):
        return h
    return h.get("host", h.get("url", str(h)))

cur_hosts  = set(normalise_host(h) for h in current.get("hosts", []))
prev_hosts = set(normalise_host(h) for h in previous.get("hosts", []))

new_hosts     = sorted(cur_hosts - prev_hosts)
removed_hosts = sorted(prev_hosts - cur_hosts)

# Endpoints
def normalise_ep(e):
    if isinstance(e, str):
        return e
    return e.get("url", e.get("endpoint", str(e)))

cur_eps  = set(normalise_ep(e) for e in current.get("endpoints", []))
prev_eps = set(normalise_ep(e) for e in previous.get("endpoints", []))

new_endpoints     = sorted(cur_eps - prev_eps)
removed_endpoints = sorted(prev_eps - cur_eps)

# Technologies
cur_techs  = set(current.get("technologies", []))
prev_techs = set(previous.get("technologies", []))

new_technologies     = sorted(cur_techs - prev_techs)
removed_technologies = sorted(prev_techs - cur_techs)

diff = {
    "domain": domain,
    "changed_at": now,
    "summary": {
        "new_hosts":             len(new_hosts),
        "removed_hosts":         len(removed_hosts),
        "new_endpoints":         len(new_endpoints),
        "removed_endpoints":     len(removed_endpoints),
        "new_technologies":      len(new_technologies),
        "removed_technologies":  len(removed_technologies)
    },
    "new_hosts":             new_hosts,
    "removed_hosts":         removed_hosts,
    "new_endpoints":         new_endpoints,
    "removed_endpoints":     removed_endpoints,
    "new_technologies":      new_technologies,
    "removed_technologies":  removed_technologies
}

with open(diff_file, "w") as f:
    json.dump(diff, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "diff_file": diff_file,
    "summary": diff["summary"],
    "changed_at": now
}, indent=2))
PYEOF
