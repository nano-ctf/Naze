#!/usr/bin/env bash
set -euo pipefail

# update_assets.sh - Consolidate recon/discovery results into assets.json
# Usage: update_assets.sh <domain>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain>

Arguments:
  domain    Target domain (must exist under workspace/programs/)

Reads:
  workspace/programs/<domain>/recon/alive_hosts.json
  workspace/programs/<domain>/recon/tech_stack.json
  workspace/programs/<domain>/discovery/crawl_results.json
  workspace/programs/<domain>/discovery/fuzz_results.json
  workspace/programs/<domain>/discovery/api_spec.json

Writes:
  workspace/programs/<domain>/assets.json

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

if [[ ! -d "$PROGRAM_DIR" ]]; then
  echo "[ERROR] Program directory not found: $PROGRAM_DIR" >&2
  echo "[INFO] Run init_program.sh first." >&2
  exit 1
fi

ASSETS_FILE="${PROGRAM_DIR}/assets.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, os, sys
from urllib.parse import urlparse

domain = "${DOMAIN}"
program_dir = "${PROGRAM_DIR}"
assets_file = "${ASSETS_FILE}"
now = "${NOW}"

def load_json_safe(path, default=None):
    if default is None:
        default = {}
    if not os.path.isfile(path):
        return default
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"[WARN] Could not load {path}: {e}", file=sys.stderr)
        return default

# --- Load alive_hosts ---
alive_raw = load_json_safe(os.path.join(program_dir, "recon", "alive_hosts.json"), [])
if isinstance(alive_raw, list):
    hosts = alive_raw
elif isinstance(alive_raw, dict):
    hosts = alive_raw.get("hosts", alive_raw.get("alive_hosts", []))
else:
    hosts = []

# Normalise host entries to strings
hosts = [h if isinstance(h, str) else h.get("host", h.get("url", str(h))) for h in hosts]
hosts = list(dict.fromkeys(hosts))  # deduplicate preserving order

# --- Load tech_stack ---
tech_raw = load_json_safe(os.path.join(program_dir, "recon", "tech_stack.json"), {})
technologies = []
if isinstance(tech_raw, dict):
    for host_key, val in tech_raw.items():
        if isinstance(val, list):
            technologies.extend(val)
        elif isinstance(val, dict):
            technologies.extend(val.get("technologies", []))
elif isinstance(tech_raw, list):
    technologies = tech_raw
technologies = list(dict.fromkeys(str(t) for t in technologies))

# --- Load endpoints from multiple sources ---
endpoint_set = set()

def extract_endpoints(raw):
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        for key in ("endpoints", "urls", "paths", "results", "routes"):
            if key in raw:
                v = raw[key]
                if isinstance(v, list):
                    return v
    return []

sources = {
    "crawl":   os.path.join(program_dir, "discovery", "crawl_results.json"),
    "fuzz":    os.path.join(program_dir, "discovery", "fuzz_results.json"),
    "api_spec":os.path.join(program_dir, "discovery", "api_spec.json"),
}

endpoint_objects = []
seen_urls = set()

for source_name, path in sources.items():
    raw = load_json_safe(path, [])
    eps = extract_endpoints(raw)
    for ep in eps:
        if isinstance(ep, str):
            url = ep
            obj = {"url": url, "source": source_name}
        elif isinstance(ep, dict):
            url = ep.get("url", ep.get("endpoint", ep.get("path", "")))
            obj = dict(ep)
            obj["source"] = obj.get("source", source_name)
        else:
            continue
        if url and url not in seen_urls:
            seen_urls.add(url)
            endpoint_objects.append(obj)

# --- Load existing assets and merge ---
existing = load_json_safe(assets_file, {"domain": domain, "hosts": [], "endpoints": [], "technologies": []})

# Merge hosts
existing_hosts = set(existing.get("hosts", []))
new_hosts = [h for h in hosts if h not in existing_hosts]
merged_hosts = existing.get("hosts", []) + new_hosts

# Merge endpoints
existing_urls = {ep if isinstance(ep, str) else ep.get("url", "") for ep in existing.get("endpoints", [])}
new_eps = [e for e in endpoint_objects if e.get("url", "") not in existing_urls]
merged_endpoints = existing.get("endpoints", []) + new_eps

# Merge technologies
existing_techs = set(existing.get("technologies", []))
new_techs = [t for t in technologies if t not in existing_techs]
merged_techs = existing.get("technologies", []) + new_techs

assets = {
    "domain": domain,
    "hosts": merged_hosts,
    "endpoints": merged_endpoints,
    "technologies": merged_techs,
    "updated_at": now
}

with open(assets_file, "w") as f:
    json.dump(assets, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "assets_file": assets_file,
    "hosts_total": len(merged_hosts),
    "new_hosts": len(new_hosts),
    "endpoints_total": len(merged_endpoints),
    "new_endpoints": len(new_eps),
    "technologies_total": len(merged_techs),
    "updated_at": now
}, indent=2))
PYEOF
