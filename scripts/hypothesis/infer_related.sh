#!/usr/bin/env bash
# infer_related.sh — Given a confirmed finding, generate related hypotheses for
# similar endpoints on the same target. Closes the learning loop horizontally:
# one IDOR confirmed on /api/users/{id} → auto-generate hypotheses for every
# other endpoint matching `{id}` pattern on the same domain.
#
# Inputs:
#   --finding-id <id>
#   --vuln-type <slug>
#   --domain <domain>
#   --hypothesis <path>   The original confirmed hypothesis JSON
#
# Output:
#   Appends new hypotheses to workspace/programs/<domain>/hypotheses/related/<finding_id>.json
#   These are reviewed at the next /engage cycle (or piped into Stage 5 retest).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

FINDING_ID=""
VULN_TYPE=""
DOMAIN=""
HYP_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --finding-id) FINDING_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --hypothesis) HYP_PATH="$2"; shift 2 ;;
    -h|--help)
      sed -n '1,17p' "$0"
      exit 0
      ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$FINDING_ID" || -z "$VULN_TYPE" || -z "$DOMAIN" || -z "$HYP_PATH" ]]; then
  echo "Usage: $(basename "$0") --finding-id <id> --vuln-type <slug> --domain <d> --hypothesis <path>" >&2
  exit 1
fi

[[ -f "$HYP_PATH" ]] || { echo "[ERROR] hypothesis not found: $HYP_PATH" >&2; exit 1; }

python3 - "$PROJECT_ROOT" "$FINDING_ID" "$VULN_TYPE" "$DOMAIN" "$HYP_PATH" <<'PYEOF'
import json
import os
import re
import sys
from datetime import datetime, timezone

project_root, finding_id, vuln_type, domain, hyp_path = sys.argv[1:6]

with open(hyp_path, "r", encoding="utf-8") as fh:
    hyp = json.load(fh)

target = hyp.get("target", {})
host = target.get("host") or domain
endpoint = target.get("endpoint", "")
method = target.get("method", "GET")
parameter = target.get("parameter", "")
parameter_type = target.get("parameter_type", "")

# Load discovery endpoints for the same domain
domain_safe = re.sub(r"[^a-zA-Z0-9._-]", "_", domain)
disc_root = os.path.join(project_root, "workspace", "programs", domain, "discovery")
if not os.path.isdir(disc_root):
    # try with safe domain
    disc_root_alt = os.path.join(project_root, "workspace", "programs", domain_safe, "discovery")
    if os.path.isdir(disc_root_alt):
        disc_root = disc_root_alt

if not os.path.isdir(disc_root):
    print(f"[infer_related] discovery dir not found, skipping inference: {disc_root}", file=sys.stderr)
    sys.exit(0)

# Build a regex for the path-id pattern
# e.g. /api/users/123 → /api/[^/]+/{id}
def normalize_pattern(path):
    return re.sub(r"/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[a-z0-9]{20,})", "/{id}", path)

target_pattern = normalize_pattern(endpoint)
target_id_position = target_pattern.count("/")

candidates = []
for host_dir in os.listdir(disc_root):
    ep_path = os.path.join(disc_root, host_dir, "endpoints.json")
    if not os.path.isfile(ep_path):
        continue
    try:
        with open(ep_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        continue
    endpoints = data.get("endpoints", []) if isinstance(data, dict) else data
    for ep in endpoints:
        ep_path_str = ep.get("path") or ep.get("url") or ""
        ep_method = ep.get("method", "GET")
        norm = normalize_pattern(ep_path_str)
        # Skip the original
        if norm == target_pattern and ep_method.upper() == method.upper():
            continue
        # Match: same template depth and contains {id}
        if "{id}" in norm and norm.count("/") == target_id_position:
            candidates.append({
                "host": host_dir,
                "endpoint": ep_path_str,
                "method": ep_method,
                "normalized": norm,
            })

# Deduplicate
seen = set()
unique_candidates = []
for c in candidates:
    key = (c["host"], c["normalized"], c["method"])
    if key in seen:
        continue
    seen.add(key)
    unique_candidates.append(c)

if not unique_candidates:
    print(f"[infer_related] no related endpoints found for pattern {target_pattern}", file=sys.stderr)
    sys.exit(0)

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
related_hyps = []
for i, c in enumerate(unique_candidates[:30]):  # cap at 30 to avoid explosion
    rid = f"HYP-RELATED-{finding_id}-{i+1:03d}"
    related_hyps.append({
        "id": rid,
        "vuln_type": vuln_type,
        "type": vuln_type,
        "category": hyp.get("category", ""),
        "title": f"Inferred {vuln_type} on {c['endpoint']} (related to {finding_id})",
        "target": {
            "host": c["host"],
            "endpoint": c["endpoint"],
            "method": c["method"],
            "parameter_type": parameter_type,
        },
        "confidence": min(0.85, hyp.get("confidence", 0.5) + 0.15),
        "confidence_raw": hyp.get("confidence", 0.5) + 0.15,
        "confidence_history": [
            {"stage": "inferred_from_confirmed", "value": hyp.get("confidence", 0.5) + 0.15,
             "reason": f"Same parameter pattern as confirmed {finding_id}", "at": now},
        ],
        "preconditions": [
            {"id": f"PRE-{rid}-a", "claim": f"Endpoint matches {target_pattern} pattern",
             "claim_type": "precondition", "required": True, "verdict": "confirmed"},
        ],
        "preflight_verdict": "preconditions_confirmed",
        "severity_estimate": hyp.get("severity_estimate", "medium"),
        "duplication_risk": 0.10,
        "duplication_rationale": "Inferred from confirmed finding on same target — high uniqueness",
        "rationale": f"Related to confirmed {vuln_type} on {endpoint}. Same pattern, likely same authorization model.",
        "related_hypotheses": [finding_id],
        "source": "infer_related",
        "source_finding": finding_id,
    })

# Write to workspace/programs/<domain>/hypotheses/related/<finding_id>.json
out_dir = os.path.join(project_root, "workspace", "programs", domain, "hypotheses", "related")
os.makedirs(out_dir, exist_ok=True)
out_path = os.path.join(out_dir, f"{finding_id}.json")
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({
        "source_finding": finding_id,
        "source_vuln_type": vuln_type,
        "source_endpoint": endpoint,
        "generated_at": now,
        "candidate_count": len(unique_candidates),
        "emitted_count": len(related_hyps),
        "hypotheses": related_hyps,
    }, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

print(f"[infer_related] generated {len(related_hyps)} related hypotheses → {os.path.relpath(out_path, project_root)}", file=sys.stderr)
PYEOF
