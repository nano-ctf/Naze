#!/usr/bin/env bash
set -euo pipefail

# PreToolUse hook: scope-guard.sh
# Reads JSON from stdin, extracts URLs/domains/IPs from tool_input.command,
# and validates them against workspace/config/scope.json.
# Supports both legacy "programs" key and new "engagements" key.
# Enforces testing hours from rules_of_engagement.testing_hours.

SCOPE_FILE="$(dirname "$0")/../workspace/config/scope.json"

# If scope.json does not exist, skip (allow) - initial setup
if [[ ! -f "$SCOPE_FILE" ]]; then
  exit 0
fi

# Read the full JSON payload from stdin
INPUT="$(cat)"

# Extract the command string from tool_input.command
COMMAND="$(printf '%s' "$INPUT" | python3 -c "
import sys, json
data = json.load(sys.stdin)
cmd = data.get('tool_input', {}).get('command', '')
print(cmd)
" 2>/dev/null || true)"

if [[ -z "$COMMAND" ]]; then
  # No command field found; allow through
  exit 0
fi

# Use Python to extract domains/URLs/IPs from the command string and check scope
RESULT="$(python3 - "$COMMAND" "$SCOPE_FILE" <<'PYEOF'
import sys
import json
import re
import fnmatch
import ipaddress
import os
from datetime import datetime, timezone, timedelta

command = sys.argv[1]
scope_file = sys.argv[2]

# Common file extensions that should NOT be treated as domains
FILE_EXTENSIONS = {
    'sh', 'py', 'js', 'ts', 'go', 'rs', 'rb', 'pl', 'java', 'c', 'cpp', 'h',
    'json', 'yaml', 'yml', 'xml', 'toml', 'ini', 'cfg', 'conf',
    'txt', 'md', 'log', 'csv', 'tsv',
    'zip', 'tar', 'gz', 'bz2', 'xz', 'zst',
    'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico',
    'html', 'css', 'scss', 'less',
    'so', 'dll', 'exe', 'bin', 'elf',
    'bak', 'tmp', 'lock', 'pid',
}

# --- Load scope ---
with open(scope_file) as f:
    scope = json.load(f)

# --- Collect scope patterns from engagements (new) and programs (legacy) ---
in_scope_patterns = list(scope.get("in_scope", []))
out_of_scope_patterns = list(scope.get("out_of_scope", []))
testing_hours = ""

# Helper: extract scope patterns and testing_hours from an engagement/program entry
def collect_from_entry(entry):
    global testing_hours
    patterns_in = entry.get("in_scope", [])
    patterns_out = entry.get("out_of_scope", [])
    # Pick up testing_hours from rules_of_engagement if present
    roe = entry.get("rules_of_engagement", {})
    if isinstance(roe, dict):
        th = roe.get("testing_hours", "")
        if th:
            testing_hours = th
    return patterns_in, patterns_out

# If no top-level patterns, aggregate from engagements (preferred) or programs (legacy)
if not in_scope_patterns:
    for key in ("engagements", "programs"):
        if key in scope:
            for entry in scope[key]:
                p_in, p_out = collect_from_entry(entry)
                in_scope_patterns.extend(p_in)
                out_of_scope_patterns.extend(p_out)
            break  # use whichever key we found first
else:
    # Even with top-level patterns, still read testing_hours from entries
    for key in ("engagements", "programs"):
        if key in scope:
            for entry in scope[key]:
                collect_from_entry(entry)
            break

# --- Testing hours enforcement ---
def check_testing_hours(testing_hours_str):
    """
    Parse "HH:MM-HH:MM TZ" and return True if current time is within window.
    Returns (allowed: bool, message: str).
    """
    if not testing_hours_str or not testing_hours_str.strip():
        return True, ""

    # Common timezone abbreviations to UTC offset (hours)
    tz_offsets = {
        "UTC": 0, "GMT": 0,
        "EST": -5, "EDT": -4,
        "CST": -6, "CDT": -5,
        "MST": -7, "MDT": -6,
        "PST": -8, "PDT": -7,
        "JST": 9, "KST": 9,
        "IST": 5.5,
        "CET": 1, "CEST": 2,
        "EET": 2, "EEST": 3,
        "AEST": 10, "AEDT": 11,
        "NZST": 12, "NZDT": 13,
        "HST": -10, "AKST": -9, "AKDT": -8,
        "SGT": 8, "HKT": 8, "CST_ASIA": 8,
        "WET": 0, "WEST": 1,
        "BRT": -3, "ART": -3,
    }

    m = re.match(r'^(\d{2}:\d{2})-(\d{2}:\d{2})\s+(\S+)$', testing_hours_str.strip())
    if not m:
        # Cannot parse; skip enforcement
        return True, ""

    start_str, end_str, tz_name = m.group(1), m.group(2), m.group(3)

    offset_hours = tz_offsets.get(tz_name)
    if offset_hours is None:
        # Try parsing as +HH:MM or -HH:MM
        tz_m = re.match(r'^([+-])(\d{1,2})(?::(\d{2}))?$', tz_name)
        if tz_m:
            sign = 1 if tz_m.group(1) == '+' else -1
            h = int(tz_m.group(2))
            mins = int(tz_m.group(3)) if tz_m.group(3) else 0
            offset_hours = sign * (h + mins / 60.0)
        else:
            # Unknown timezone; skip enforcement
            return True, ""

    tz = timezone(timedelta(hours=offset_hours))
    now = datetime.now(tz)

    start_h, start_m = map(int, start_str.split(':'))
    end_h, end_m = map(int, end_str.split(':'))

    current_minutes = now.hour * 60 + now.minute
    start_minutes = start_h * 60 + start_m
    end_minutes = end_h * 60 + end_m

    if start_minutes <= end_minutes:
        # Normal range (e.g., 09:00-18:00)
        allowed = start_minutes <= current_minutes < end_minutes
    else:
        # Overnight range (e.g., 22:00-06:00)
        allowed = current_minutes >= start_minutes or current_minutes < end_minutes

    if not allowed:
        return False, (
            f"outside_testing_hours:{testing_hours_str.strip()} "
            f"(current: {now.strftime('%H:%M')} {tz_name})"
        )
    return True, ""

# Check testing hours first
allowed, msg = check_testing_hours(testing_hours)
if not allowed:
    print(msg)
    sys.exit(0)

# --- Extract URLs and bare hostnames from the command ---
url_pattern = re.compile(
    r'(?:https?://)?'
    r'((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})'
)
raw_domains = url_pattern.findall(command)

# Filter out file paths (anything that looks like a filename with a common extension)
domains = []
for d in raw_domains:
    ext = d.rsplit('.', 1)[-1].lower() if '.' in d else ''
    if ext in FILE_EXTENSIONS:
        continue
    # Also skip if it appears as part of a file path in the command
    if '/' + d in command or d + '/' in command:
        continue
    domains.append(d)

# --- Extract IP addresses from the command ---
ip_pattern = re.compile(
    r'(?<![0-9a-zA-Z.:/])'
    r'((?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)'
    r'(?![0-9a-zA-Z.:])'
)
raw_ips = ip_pattern.findall(command)

# Validate extracted IPs
ips = []
for ip_str in raw_ips:
    try:
        if '/' in ip_str:
            ipaddress.ip_network(ip_str, strict=False)
        else:
            ipaddress.ip_address(ip_str)
        ips.append(ip_str)
    except ValueError:
        continue

if not domains and not ips:
    # No domain or IP found in command; allow through
    print("allow")
    sys.exit(0)

# --- Matching helpers ---
def domain_matches_any(domain, patterns):
    for pat in patterns:
        if fnmatch.fnmatch(domain, pat):
            return True
    return False

def ip_matches_any(ip_str, patterns):
    """Check if an IP (or CIDR) matches any scope pattern that is an IP or CIDR."""
    try:
        if '/' in ip_str:
            target = ipaddress.ip_network(ip_str, strict=False)
        else:
            target = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    for pat in patterns:
        # Only consider patterns that look like IPs or CIDRs
        try:
            if '/' in pat:
                net = ipaddress.ip_network(pat, strict=False)
                if isinstance(target, ipaddress.IPv4Address):
                    if target in net:
                        return True
                else:
                    # target is a network; check if it's a subnet of pat
                    if target.subnet_of(net):
                        return True
            else:
                pat_ip = ipaddress.ip_address(pat)
                if isinstance(target, ipaddress.IPv4Address):
                    if target == pat_ip:
                        return True
                else:
                    if pat_ip in target:
                        return True
        except ValueError:
            # Not an IP/CIDR pattern; skip
            continue
    return False

# --- Check domains ---
for domain in domains:
    in_scope = domain_matches_any(domain, in_scope_patterns)
    out = domain_matches_any(domain, out_of_scope_patterns)

    if not in_scope:
        print(f"out_of_scope:{domain}")
        sys.exit(0)
    if out:
        print(f"excluded:{domain}")
        sys.exit(0)

# --- Check IPs ---
for ip_str in ips:
    in_scope = ip_matches_any(ip_str, in_scope_patterns)
    out = ip_matches_any(ip_str, out_of_scope_patterns)

    if not in_scope:
        print(f"ip_out_of_scope:{ip_str}")
        sys.exit(0)
    if out:
        print(f"ip_excluded:{ip_str}")
        sys.exit(0)

print("allow")
PYEOF
)"

if [[ "$RESULT" == "allow" ]]; then
  exit 0
elif [[ "$RESULT" == out_of_scope:* ]]; then
  DOMAIN="${RESULT#out_of_scope:}"
  echo "[scope-guard] BLOCKED: domain '${DOMAIN}' is not in engagement scope." >&2
  exit 2
elif [[ "$RESULT" == excluded:* ]]; then
  DOMAIN="${RESULT#excluded:}"
  echo "[scope-guard] BLOCKED: domain '${DOMAIN}' is explicitly out of engagement scope." >&2
  exit 2
elif [[ "$RESULT" == ip_out_of_scope:* ]]; then
  IP="${RESULT#ip_out_of_scope:}"
  echo "[scope-guard] BLOCKED: IP '${IP}' is not in engagement scope." >&2
  exit 2
elif [[ "$RESULT" == ip_excluded:* ]]; then
  IP="${RESULT#ip_excluded:}"
  echo "[scope-guard] BLOCKED: IP '${IP}' is explicitly out of engagement scope." >&2
  exit 2
elif [[ "$RESULT" == outside_testing_hours:* ]]; then
  DETAILS="${RESULT#outside_testing_hours:}"
  echo "[scope-guard] BLOCKED: current time is outside allowed testing hours for this engagement. Testing window: ${DETAILS}" >&2
  exit 2
else
  # Unknown result; allow through
  exit 0
fi
