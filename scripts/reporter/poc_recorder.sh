#!/usr/bin/env bash
set -euo pipefail

# poc_recorder.sh - Generate PoC curl script from a finding's HTTP request
# Usage: poc_recorder.sh <domain> <finding_id>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain> <finding_id>

Arguments:
  domain      Target domain
  finding_id  Finding ID (e.g. FIND-001)

Reads:
  workspace/programs/<domain>/findings.json

Writes:
  workspace/programs/<domain>/reports/<finding_id>_poc.sh

If asciinema is installed, also generates:
  workspace/programs/<domain>/reports/<finding_id>_record.sh
  (a script that records the PoC session with asciinema)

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
FIND_ID="$2"

PROGRAM_DIR="${WORKSPACE}/programs/${DOMAIN}"
FINDINGS_FILE="${PROGRAM_DIR}/findings.json"
REPORTS_DIR="${PROGRAM_DIR}/reports"

if [[ ! -f "$FINDINGS_FILE" ]]; then
  echo "[ERROR] findings.json not found: $FINDINGS_FILE" >&2
  exit 1
fi

mkdir -p "$REPORTS_DIR"
NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Check if asciinema is available
ASCIINEMA_AVAILABLE=false
if command -v asciinema &>/dev/null; then
  ASCIINEMA_AVAILABLE=true
fi

# Pass via environment to avoid heredoc expansion issues
export BB_FINDINGS_FILE="$FINDINGS_FILE"
export BB_REPORTS_DIR="$REPORTS_DIR"
export BB_DOMAIN="$DOMAIN"
export BB_FIND_ID="$FIND_ID"
export BB_NOW="$NOW"
export BB_ASCIINEMA_AVAILABLE="$ASCIINEMA_AVAILABLE"

python3 - <<'PYEOF'
import json, sys, os, re, shlex

findings_file   = os.environ["BB_FINDINGS_FILE"]
reports_dir     = os.environ["BB_REPORTS_DIR"]
domain          = os.environ["BB_DOMAIN"]
find_id         = os.environ["BB_FIND_ID"]
now             = os.environ["BB_NOW"]
asciinema_avail = os.environ.get("BB_ASCIINEMA_AVAILABLE", "false") == "true"

# Load finding
with open(findings_file) as f:
    store = json.load(f)

finding = None
for fnd in store.get("findings", []):
    if fnd.get("id") == find_id:
        finding = fnd
        break

if not finding:
    print(json.dumps({"status": "error", "message": "Finding " + find_id + " not found"}),
          file=sys.stderr)
    sys.exit(1)

poc         = finding.get("poc", "")
endpoint    = finding.get("endpoint", "")
title       = finding.get("title", "Untitled")
ftype       = finding.get("type", "")
severity    = finding.get("severity", "medium")
description = finding.get("description", "")

def parse_http_request_to_curl(raw_request, fallback_url="", target_domain=""):
    """
    Convert a raw HTTP request string to a curl command.
    Handles common formats: "METHOD URL\nHeader: value\n\nbody"
    Also handles already-formatted curl commands.
    Falls back to a template if parsing fails.
    """
    if not raw_request:
        return "curl -v '" + (fallback_url or "https://" + target_domain) + "'"

    raw = raw_request.strip()

    # Already a curl command?
    if raw.startswith("curl "):
        return raw

    lines = raw.splitlines()
    if not lines:
        return "curl -v '" + (fallback_url or "https://" + target_domain) + "'"

    # Parse request line
    request_line = lines[0].strip()
    parts = request_line.split()
    method = parts[0].upper() if parts else "GET"
    path   = parts[1]          if len(parts) > 1 else "/"
    # Path may be full URL or just path
    if path.startswith("http"):
        url = path
    else:
        url = "https://" + target_domain + path

    # Parse headers and body
    headers = {}
    body = ""
    in_body = False
    for line in lines[1:]:
        if in_body:
            body += line + "\n"
        elif line == "":
            in_body = True
        else:
            if ":" in line:
                hname, _, hval = line.partition(":")
                headers[hname.strip()] = hval.strip()

    # Build curl command
    cmd_parts = ["curl", "-v"]
    if method not in ("GET", "HEAD"):
        cmd_parts += ["-X", method]
    for hname, hval in headers.items():
        cmd_parts += ["-H", hname + ": " + hval]
    if body.strip():
        cmd_parts += ["--data-raw", body.strip()]
    cmd_parts.append(url)

    # Quote arguments safely
    quoted = []
    for part in cmd_parts:
        if part.startswith("-"):
            quoted.append(part)
        else:
            quoted.append(shlex.quote(part))
    return " ".join(quoted)

curl_cmd = parse_http_request_to_curl(poc, endpoint, domain)

# Escape description for shell comment (replace newlines with newline + #)
desc_commented = description.replace("\n", "\n#   ")

# PoC shell script content (built via list of lines, no f-strings with braces)
poc_lines = [
    "#!/usr/bin/env bash",
    "# PoC Script: " + title,
    "# Finding ID: " + find_id,
    "# Domain:     " + domain,
    "# Type:       " + ftype,
    "# Severity:   " + severity,
    "# Generated:  " + now,
    "#",
    "# Description:",
    "#   " + desc_commented,
    "#",
    "# Usage: bash " + find_id + "_poc.sh",
    "# WARNING: Run only against systems you have explicit permission to test.",
    "",
    'set -euo pipefail',
    "",
    'echo "=== PoC: ' + title + ' ==="',
    'echo "Finding ID: ' + find_id + '"',
    'echo "Severity:   ' + severity.upper() + '"',
    'echo ""',
    "",
    "# ---------- Step 1: Send the vulnerable request ----------",
    'echo "[*] Sending PoC request..."',
    curl_cmd,
    "",
    'echo ""',
    'echo "[*] PoC complete. Review response for evidence of exploitation."',
]

poc_content = "\n".join(poc_lines) + "\n"

poc_file = os.path.join(reports_dir, find_id + "_poc.sh")
with open(poc_file, "w") as f:
    f.write(poc_content)
os.chmod(poc_file, 0o755)

result = {
    "status":       "ok",
    "domain":       domain,
    "finding_id":   find_id,
    "poc_file":     poc_file,
    "curl_command": curl_cmd,
    "generated_at": now
}

# asciinema recording script
if asciinema_avail:
    cast_file = os.path.join(reports_dir, find_id + "_poc.cast")
    record_lines = [
        "#!/usr/bin/env bash",
        "# asciinema PoC recorder for " + find_id,
        "# Generated: " + now,
        "#",
        "# Records the PoC execution using asciinema.",
        "# The recording will be saved to: " + cast_file,
        "",
        'set -euo pipefail',
        "",
        'CAST_FILE="' + cast_file + '"',
        'POC_SCRIPT="' + poc_file + '"',
        "",
        'echo "=== Recording PoC for ' + find_id + ' with asciinema ==="',
        'echo "Cast file: $CAST_FILE"',
        'echo ""',
        'echo "Press Ctrl+D or type exit when done."',
        'echo ""',
        "",
        "asciinema rec \\",
        '  --command "bash \\"$POC_SCRIPT\\"" \\',
        '  --title "' + title + '" \\',
        '  "$CAST_FILE"',
        "",
        'echo ""',
        'echo "[*] Recording saved to: $CAST_FILE"',
        'echo "[*] Upload with: asciinema upload \\"$CAST_FILE\\""',
    ]
    record_content = "\n".join(record_lines) + "\n"
    record_file = os.path.join(reports_dir, find_id + "_record.sh")
    with open(record_file, "w") as f:
        f.write(record_content)
    os.chmod(record_file, 0o755)
    result["asciinema_record_script"] = record_file
    result["asciinema_cast_file"]     = cast_file
else:
    result["asciinema_available"] = False
    result["message"] = "asciinema not found; install with: pip install asciinema"

print(json.dumps(result, indent=2))
PYEOF
