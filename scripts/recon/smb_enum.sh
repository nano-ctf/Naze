#!/usr/bin/env bash
set -euo pipefail

# smb_enum.sh - SMB enumeration: shares, null sessions, signing, users
# Usage: smb_enum.sh <target> <output_dir>

usage() {
  cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Arguments:
  target      IP or hostname with SMB service
  output_dir  Directory to write results

Checks: null sessions, share listing, SMB signing, user enumeration.
Tools: enum4linux-ng, smbclient, nmap scripts

Exit codes:
  0  Success
  1  Error
EOF
}

if [[ $# -lt 2 ]]; then
  usage >&2
  exit 1
fi

TARGET="$1"
OUTPUT_DIR="$2"
mkdir -p "$OUTPUT_DIR"

OUTPUT_FILE="${OUTPUT_DIR}/smb_enum.json"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "[smb_enum] Enumerating SMB on ${TARGET}..." >&2

# Results accumulator
RESULTS_TMP="$(mktemp)"
trap 'rm -f "$RESULTS_TMP"' EXIT

cat > "$RESULTS_TMP" <<EOF
{"target":"$TARGET","scan_time":"$NOW","shares":[],"users":[],"signing":null,"null_session":null,"os_info":"","domain_info":""}
EOF

# 1. SMB signing check via nmap
echo "[smb_enum] Checking SMB signing..." >&2
SIGNING_RESULT=""
SIGNING_OUT="$(nmap --script smb2-security-mode -p 445 "$TARGET" 2>/dev/null || true)"
if echo "$SIGNING_OUT" | grep -qi "not required"; then
  SIGNING_RESULT="not_required"
elif echo "$SIGNING_OUT" | grep -qi "required"; then
  SIGNING_RESULT="required"
else
  SIGNING_RESULT="unknown"
fi

# 2. Null session / share enumeration via smbclient
echo "[smb_enum] Testing null session and listing shares..." >&2
NULL_SESSION=false
SHARES_JSON="[]"

SHARES_OUT="$(smbclient -L "//${TARGET}" -N 2>/dev/null || true)"
if echo "$SHARES_OUT" | grep -qi "Sharename"; then
  NULL_SESSION=true
  SHARES_JSON="$(echo "$SHARES_OUT" | python3 -c "
import sys, json, re
lines = sys.stdin.read().split('\n')
shares = []
in_shares = False
for line in lines:
    if 'Sharename' in line:
        in_shares = True
        continue
    if in_shares and '---' in line:
        continue
    if in_shares and line.strip():
        parts = line.strip().split()
        if len(parts) >= 2:
            shares.append({'name': parts[0], 'type': parts[1], 'comment': ' '.join(parts[2:])})
    elif in_shares and not line.strip():
        in_shares = False
print(json.dumps(shares))
" 2>/dev/null || echo "[]")"
fi

# 3. enum4linux-ng if available
ENUM4LINUX_DATA="{}"
if command -v enum4linux-ng &>/dev/null; then
  echo "[smb_enum] Running enum4linux-ng..." >&2
  ENUM4LINUX_JSON="${OUTPUT_DIR}/enum4linux_raw.json"
  enum4linux-ng -A -oJ "${OUTPUT_DIR}/enum4linux" "$TARGET" 2>/dev/null || true
  if [[ -f "${OUTPUT_DIR}/enum4linux.json" ]]; then
    ENUM4LINUX_DATA="$(cat "${OUTPUT_DIR}/enum4linux.json")"
  fi
elif command -v enum4linux &>/dev/null; then
  echo "[smb_enum] Running enum4linux (legacy)..." >&2
  enum4linux -a "$TARGET" > "${OUTPUT_DIR}/enum4linux.txt" 2>/dev/null || true
fi

# 4. Compile results
python3 - "$TARGET" "$NOW" "$SIGNING_RESULT" "$NULL_SESSION" "$SHARES_JSON" "$OUTPUT_FILE" <<'PYEOF'
import sys, json

target = sys.argv[1]
scan_time = sys.argv[2]
signing = sys.argv[3]
null_session = sys.argv[4] == "true"
shares = json.loads(sys.argv[5])
output_file = sys.argv[6]

result = {
    "target": target,
    "scan_time": scan_time,
    "smb_signing": signing,
    "null_session": null_session,
    "shares": shares,
    "findings": []
}

# Auto-detect findings
if signing == "not_required":
    result["findings"].append({
        "type": "smb_signing_not_required",
        "severity": "medium",
        "description": "SMB signing is not required, enabling potential relay attacks"
    })

if null_session:
    result["findings"].append({
        "type": "smb_null_session",
        "severity": "medium",
        "description": "SMB null session is allowed, enabling unauthenticated enumeration"
    })

with open(output_file, 'w') as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

print(json.dumps({"status": "ok", "shares": len(shares), "signing": signing, "null_session": null_session}))
PYEOF

echo "[smb_enum] Done. Results: ${OUTPUT_FILE}" >&2
