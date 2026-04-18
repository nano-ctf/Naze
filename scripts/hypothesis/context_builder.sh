#!/usr/bin/env bash
set -euo pipefail

# context_builder.sh - Chunk splitting + summary generation for LLM context
# Usage: context_builder.sh <domain> <data_dir>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <data_dir>

Arguments:
  domain    Target domain (e.g. example.com)
  data_dir  Path to workspace/programs/<domain>/ directory

Output:
  <data_dir>/context/chunks/          - Chunked endpoint files
  <data_dir>/context/chunk_manifest.json - Manifest of all chunks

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
DATA_DIR="$2"

if [[ ! -d "$DATA_DIR" ]]; then
  echo "[ERROR] data_dir does not exist: $DATA_DIR" >&2
  exit 1
fi

OUTPUT_DIR="${DATA_DIR}/context"
CHUNKS_DIR="${OUTPUT_DIR}/chunks"
mkdir -p "$CHUNKS_DIR"

ALIVE_HOSTS="${DATA_DIR}/recon/alive_hosts.json"
TECH_STACK="${DATA_DIR}/recon/tech_stack.json"
ENDPOINTS="${DATA_DIR}/discovery/endpoints.json"

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

python3 - <<PYEOF
import json, os, sys, math

domain = "${DOMAIN}"
data_dir = "${DATA_DIR}"
output_dir = "${OUTPUT_DIR}"
chunks_dir = "${CHUNKS_DIR}"
now = "${NOW}"

alive_hosts_path = "${ALIVE_HOSTS}"
tech_stack_path  = "${TECH_STACK}"
endpoints_path   = "${ENDPOINTS}"

# --- Load alive_hosts ---
alive_hosts = []
if os.path.isfile(alive_hosts_path):
    with open(alive_hosts_path) as f:
        raw = json.load(f)
    if isinstance(raw, list):
        alive_hosts = raw
    elif isinstance(raw, dict):
        alive_hosts = raw.get("hosts", raw.get("alive_hosts", []))
else:
    print(f"[WARN] alive_hosts.json not found: {alive_hosts_path}", file=sys.stderr)

# --- Load tech_stack ---
tech_stack = {}
if os.path.isfile(tech_stack_path):
    with open(tech_stack_path) as f:
        tech_stack = json.load(f)
else:
    print(f"[WARN] tech_stack.json not found: {tech_stack_path}", file=sys.stderr)

# --- Build summary ---
host_count = len(alive_hosts)
host_samples = alive_hosts[:10] if isinstance(alive_hosts, list) else []

technologies = []
if isinstance(tech_stack, dict):
    for host, techs in tech_stack.items():
        if isinstance(techs, list):
            technologies.extend(techs)
        elif isinstance(techs, dict):
            technologies.extend(techs.get("technologies", []))
tech_unique = list(set(str(t) for t in technologies))[:30]

summary = {
    "domain": domain,
    "generated_at": now,
    "alive_hosts": {
        "total": host_count,
        "samples": host_samples
    },
    "technologies": tech_unique,
    "tech_stack_raw": tech_stack
}

with open(os.path.join(output_dir, "summary.json"), "w") as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)
    f.write("\n")

# --- Load and chunk endpoints ---
endpoints = []
if os.path.isfile(endpoints_path):
    with open(endpoints_path) as f:
        raw = json.load(f)
    if isinstance(raw, list):
        endpoints = raw
    elif isinstance(raw, dict):
        endpoints = raw.get("endpoints", raw.get("urls", []))
else:
    print(f"[WARN] endpoints.json not found: {endpoints_path}", file=sys.stderr)

CHUNK_THRESHOLD = 100
chunk_manifest = {
    "domain": domain,
    "generated_at": now,
    "total_endpoints": len(endpoints),
    "chunked": len(endpoints) > CHUNK_THRESHOLD,
    "chunks": []
}

if len(endpoints) <= CHUNK_THRESHOLD:
    # No chunking needed — write single chunk
    chunk_path = os.path.join(chunks_dir, "chunk_001.json")
    chunk_data = {
        "chunk_id": "chunk_001",
        "domain": domain,
        "group": "all",
        "endpoint_count": len(endpoints),
        "endpoints": endpoints
    }
    with open(chunk_path, "w") as f:
        json.dump(chunk_data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    chunk_manifest["chunks"].append({
        "chunk_id": "chunk_001",
        "file": chunk_path,
        "group": "all",
        "size": len(endpoints)
    })
else:
    # Group by functional path prefix
    groups = {}
    for ep in endpoints:
        url = ep if isinstance(ep, str) else ep.get("url", ep.get("endpoint", str(ep)))
        # Extract first path segment as group key
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            parts = [p for p in parsed.path.split("/") if p]
            group_key = parts[0] if parts else "root"
        except Exception:
            group_key = "misc"
        groups.setdefault(group_key, []).append(ep)

    chunk_num = 1
    for group_key, group_eps in sorted(groups.items()):
        # Sub-chunk if group is still large
        sub_chunks = [group_eps[i:i+CHUNK_THRESHOLD]
                      for i in range(0, len(group_eps), CHUNK_THRESHOLD)]
        for sub in sub_chunks:
            chunk_id = f"chunk_{chunk_num:03d}"
            chunk_path = os.path.join(chunks_dir, f"{chunk_id}.json")
            chunk_data = {
                "chunk_id": chunk_id,
                "domain": domain,
                "group": group_key,
                "endpoint_count": len(sub),
                "endpoints": sub
            }
            with open(chunk_path, "w") as f:
                json.dump(chunk_data, f, indent=2, ensure_ascii=False)
                f.write("\n")
            chunk_manifest["chunks"].append({
                "chunk_id": chunk_id,
                "file": chunk_path,
                "group": group_key,
                "size": len(sub)
            })
            chunk_num += 1

# Write manifest
manifest_path = os.path.join(output_dir, "chunk_manifest.json")
with open(manifest_path, "w") as f:
    json.dump(chunk_manifest, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "summary_file": os.path.join(output_dir, "summary.json"),
    "manifest_file": manifest_path,
    "chunks_dir": chunks_dir,
    "total_endpoints": len(endpoints),
    "chunk_count": len(chunk_manifest["chunks"]),
    "chunked": chunk_manifest["chunked"],
    "alive_hosts_count": host_count,
    "technologies_count": len(tech_unique)
}, indent=2))
PYEOF
