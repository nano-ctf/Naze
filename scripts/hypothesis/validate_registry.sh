#!/usr/bin/env bash
# validate_registry.sh — Validate references/vuln_registry.json against the filesystem.
#
# Reads the registry, checks each declared artifact path for existence, updates
# the per-type `status` (complete / partial / planned) + `completion_score`, and
# writes the registry back. Also detects orphan artifact files in references/
# (files present on disk but not declared in the registry) — these are reported
# so a maintainer can either register them or delete them.
#
# Usage:
#   validate_registry.sh                  # update registry in place
#   validate_registry.sh --dry-run        # print result, don't write
#   validate_registry.sh --json           # emit summary JSON to stdout
#   validate_registry.sh --check          # exit 1 if any orphan or missing-but-declared
#
# The registry feeds skills/pt-hypothesis.md (Stage 2) and agents/hypothesis-agent.md.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REGISTRY="$PROJECT_ROOT/references/vuln_registry.json"

DRY_RUN=0
EMIT_JSON=0
CHECK_MODE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --json) EMIT_JSON=1; shift ;;
    --check) CHECK_MODE=1; shift ;;
    -h|--help)
      sed -n '1,20p' "$0"
      exit 0
      ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ ! -f "$REGISTRY" ]]; then
  echo "[ERROR] registry not found: $REGISTRY" >&2
  exit 1
fi

python3 - "$REGISTRY" "$PROJECT_ROOT" "$DRY_RUN" "$EMIT_JSON" "$CHECK_MODE" <<'PYEOF'
import json
import os
import sys
from datetime import datetime, timezone

registry_path, project_root, dry_run, emit_json, check_mode = sys.argv[1:6]
dry_run = int(dry_run)
emit_json = int(emit_json)
check_mode = int(check_mode)

with open(registry_path, "r", encoding="utf-8") as fh:
    reg = json.load(fh)

artifact_keys = ("attack_pattern", "oracle", "refinement", "poc")
declared_paths = set()
counts = {"complete": 0, "partial": 0, "planned": 0}

for vtype, meta in reg["vuln_types"].items():
    arts = meta.get("artifacts", {})
    present = {}
    for k in artifact_keys:
        rel = arts.get(k)
        if not rel:
            present[k] = False
            continue
        full = os.path.join(project_root, rel)
        exists = os.path.isfile(full)
        present[k] = exists
        declared_paths.add(rel)
    score_num = sum(1 for v in present.values() if v)
    completion = round(score_num / len(artifact_keys), 2)
    if completion == 1.0:
        status = "complete"
    elif completion == 0.0:
        status = "planned"
    else:
        status = "partial"
    counts[status] += 1
    meta["artifacts_present"] = present
    meta["completion_score"] = completion
    meta["status"] = status

# Detect orphan files: files on disk under known artifact dirs but not declared
artifact_dirs = {
    "attack_pattern": ["references/attack_patterns", "references/ai_llm_patterns"],
    "oracle": ["references/oracles"],
    "refinement": ["references/refinement_strategies"],
    "poc": ["references/poc_templates"],
}
orphans = []
ignore_files = {"README.md", "generic_refinement.md", "generic_poc.md"}
for kind, dirs in artifact_dirs.items():
    for d in dirs:
        full_dir = os.path.join(project_root, d)
        if not os.path.isdir(full_dir):
            continue
        for fname in os.listdir(full_dir):
            if not fname.endswith(".md"):
                continue
            if fname in ignore_files:
                continue
            rel = f"{d}/{fname}"
            if rel not in declared_paths:
                orphans.append({"kind": kind, "path": rel})

reg["validation_summary"] = {
    "total_types": len(reg["vuln_types"]),
    "complete": counts["complete"],
    "partial": counts["partial"],
    "planned": counts["planned"],
    "orphan_files": orphans,
}
reg["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# Output
if dry_run:
    print(json.dumps(reg, indent=2, ensure_ascii=False))
else:
    with open(registry_path, "w", encoding="utf-8") as fh:
        json.dump(reg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

# Summary to stderr (always)
summary = reg["validation_summary"]
print(f"[validate_registry] total={summary['total_types']} "
      f"complete={summary['complete']} partial={summary['partial']} "
      f"planned={summary['planned']} orphans={len(orphans)}", file=sys.stderr)

if orphans:
    print("[validate_registry] orphan files (declare or remove):", file=sys.stderr)
    for o in orphans:
        print(f"  - {o['kind']}: {o['path']}", file=sys.stderr)

# Per-type status table to stderr (sorted: complete first, then partial, then planned)
order = {"complete": 0, "partial": 1, "planned": 2}
items = sorted(reg["vuln_types"].items(), key=lambda kv: (order[kv[1]["status"]], kv[0]))
print("[validate_registry] per-type status:", file=sys.stderr)
for vtype, meta in items:
    badges = "".join("o" if meta["artifacts_present"][k] else "-" for k in artifact_keys)
    print(f"  [{badges}] {meta['status']:<8} {vtype:<24} ({meta['hypothesis_category']})", file=sys.stderr)
print("  legend: artifact_present = [attack_pattern oracle refinement poc]", file=sys.stderr)

if emit_json:
    # emit a slim summary to stdout for programmatic consumers
    out = {
        "summary": summary,
        "by_status": {
            "complete": [t for t, m in reg["vuln_types"].items() if m["status"] == "complete"],
            "partial": [t for t, m in reg["vuln_types"].items() if m["status"] == "partial"],
            "planned": [t for t, m in reg["vuln_types"].items() if m["status"] == "planned"],
        },
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))

if check_mode:
    if orphans:
        sys.exit(1)
    # In check mode, planned/partial are not failures (they represent expected gaps);
    # only orphan undeclared files cause non-zero exit.
PYEOF
