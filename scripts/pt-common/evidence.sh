#!/usr/bin/env bash
set -euo pipefail

# evidence.sh - Evidence collection framework for pentest findings
# Provides functions to capture timestamped evidence with integrity hashes.
#
# Usage (source in other scripts):
#   source "$(dirname "$0")/../pt-common/evidence.sh"
#   evidence_start "FIND-001" "/path/to/engagements/ENG-001"
#   evidence_capture "request"  "GET /admin HTTP/1.1..."
#   evidence_capture "response" "HTTP/1.1 200 OK..."
#   evidence_capture "screenshot" "/path/to/screenshot.png"
#   evidence_capture "command" "nmap -sV 10.0.0.1"
#   evidence_end

EVIDENCE_SESSION_ACTIVE=false
EVIDENCE_FINDING_ID=""
EVIDENCE_DIR=""
EVIDENCE_COUNTER=0
EVIDENCE_MANIFEST=""
EVIDENCE_START_TIME=""

evidence_start() {
  local finding_id="$1"
  local engagement_dir="$2"

  EVIDENCE_FINDING_ID="$finding_id"
  EVIDENCE_DIR="${engagement_dir}/evidence/${finding_id}"
  EVIDENCE_COUNTER=0
  EVIDENCE_START_TIME="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  EVIDENCE_SESSION_ACTIVE=true

  mkdir -p "$EVIDENCE_DIR"

  EVIDENCE_MANIFEST="${EVIDENCE_DIR}/manifest.json"

  # Initialize manifest
  python3 -c "
import json
manifest = {
    'finding_id': '${finding_id}',
    'session_start': '${EVIDENCE_START_TIME}',
    'session_end': None,
    'items': [],
    'integrity': {}
}
with open('${EVIDENCE_MANIFEST}', 'w') as f:
    json.dump(manifest, f, indent=2)
"
  echo "[evidence] Session started for ${finding_id} at ${EVIDENCE_START_TIME}" >&2
}

evidence_capture() {
  if [[ "$EVIDENCE_SESSION_ACTIVE" != "true" ]]; then
    echo "[evidence] ERROR: No active session. Call evidence_start first." >&2
    return 1
  fi

  local etype="$1"  # request, response, screenshot, command, output, note
  local data="$2"   # content string or file path (for screenshot)

  EVIDENCE_COUNTER=$((EVIDENCE_COUNTER + 1))
  local padded
  padded=$(printf "%03d" "$EVIDENCE_COUNTER")
  local timestamp
  timestamp="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  local filename=""
  local sha256_hash=""

  case "$etype" in
    screenshot|file)
      # data is a file path - copy it
      if [[ -f "$data" ]]; then
        local ext="${data##*.}"
        filename="${padded}_${etype}.${ext}"
        cp "$data" "${EVIDENCE_DIR}/${filename}"
        sha256_hash="$(sha256sum "${EVIDENCE_DIR}/${filename}" | awk '{print $1}')"
      else
        echo "[evidence] WARNING: File not found: $data" >&2
        return 1
      fi
      ;;
    request|response|command|output|note)
      filename="${padded}_${etype}.txt"
      printf '%s' "$data" > "${EVIDENCE_DIR}/${filename}"
      sha256_hash="$(sha256sum "${EVIDENCE_DIR}/${filename}" | awk '{print $1}')"
      ;;
    *)
      filename="${padded}_${etype}.txt"
      printf '%s' "$data" > "${EVIDENCE_DIR}/${filename}"
      sha256_hash="$(sha256sum "${EVIDENCE_DIR}/${filename}" | awk '{print $1}')"
      ;;
  esac

  # Append to manifest
  python3 -c "
import json

manifest_file = '${EVIDENCE_MANIFEST}'
with open(manifest_file) as f:
    manifest = json.load(f)

manifest['items'].append({
    'index': ${EVIDENCE_COUNTER},
    'type': '${etype}',
    'filename': '${filename}',
    'timestamp': '${timestamp}',
    'sha256': '${sha256_hash}'
})

with open(manifest_file, 'w') as f:
    json.dump(manifest, f, indent=2)
"
  echo "[evidence] Captured ${etype} -> ${filename}" >&2
}

evidence_end() {
  if [[ "$EVIDENCE_SESSION_ACTIVE" != "true" ]]; then
    echo "[evidence] ERROR: No active session." >&2
    return 1
  fi

  local end_time
  end_time="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  # Compute overall manifest hash and finalize
  python3 -c "
import json, hashlib

manifest_file = '${EVIDENCE_MANIFEST}'
with open(manifest_file) as f:
    manifest = json.load(f)

manifest['session_end'] = '${end_time}'
manifest['total_items'] = len(manifest['items'])

# Compute integrity hash over all item hashes
all_hashes = ''.join(item['sha256'] for item in manifest['items'])
manifest['integrity'] = {
    'algorithm': 'sha256',
    'chain_hash': hashlib.sha256(all_hashes.encode()).hexdigest()
}

with open(manifest_file, 'w') as f:
    json.dump(manifest, f, indent=2)

print(f'[evidence] Session closed. {len(manifest[\"items\"])} items captured.')
print(f'[evidence] Chain hash: {manifest[\"integrity\"][\"chain_hash\"]}')
" >&2

  EVIDENCE_SESSION_ACTIVE=false
  EVIDENCE_FINDING_ID=""
  EVIDENCE_DIR=""
  EVIDENCE_COUNTER=0
}
