#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 <url> <output_dir>"
  echo "  url        - Target URL to check"
  echo "  output_dir - Directory for output files"
  echo ""
  echo "Exit codes:"
  echo "  0 - Success"
  echo "  1 - General error"
  echo "  5 - Fatal error"
  exit 1
}

[ $# -lt 2 ] && usage

TARGET="$1"
OUTPUT_DIR="$2"

mkdir -p "$OUTPUT_DIR"

for tool in curl python3; do
  if ! command -v "$tool" &>/dev/null; then
    echo "[ERROR] Required tool not found: $tool" >&2
    exit 5
  fi
done

if [[ "$TARGET" != http* ]]; then
  TARGET="https://$TARGET"
fi

TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HEADERS_FILE=$(mktemp)

echo "[*] Checking security headers on $TARGET" >&2

curl -sk -m 20 -D "$HEADERS_FILE" -o /dev/null "$TARGET" 2>/dev/null || {
  echo "[ERROR] Failed to connect to $TARGET" >&2
  rm -f "$HEADERS_FILE"
  exit 1
}

python3 - "$HEADERS_FILE" "$OUTPUT_DIR/security_headers_results.json" "$TARGET" "$TIMESTAMP" <<'PYEOF'
import json, sys, re

headers_file, output_file, target, ts = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

with open(headers_file, errors="replace") as f:
    raw = f.read()

# Parse response headers into dict (lowercase keys)
hdrs = {}
for line in raw.splitlines():
    if ":" in line:
        k, v = line.split(":", 1)
        hdrs[k.strip().lower()] = v.strip()

CHECKS = {
    "X-Frame-Options": {
        "key": "x-frame-options",
        "recommended": ["DENY", "SAMEORIGIN"],
        "desc": "Prevents clickjacking by controlling iframe embedding"
    },
    "X-Content-Type-Options": {
        "key": "x-content-type-options",
        "recommended": ["nosniff"],
        "desc": "Prevents MIME-type sniffing"
    },
    "Strict-Transport-Security": {
        "key": "strict-transport-security",
        "recommended": None,
        "desc": "Enforces HTTPS connections"
    },
    "Content-Security-Policy": {
        "key": "content-security-policy",
        "recommended": None,
        "desc": "Controls resource loading to prevent XSS"
    },
    "X-XSS-Protection": {
        "key": "x-xss-protection",
        "recommended": ["1; mode=block"],
        "desc": "Legacy XSS filter (deprecated but still useful)"
    },
    "Referrer-Policy": {
        "key": "referrer-policy",
        "recommended": ["no-referrer", "strict-origin-when-cross-origin", "same-origin", "strict-origin", "no-referrer-when-downgrade"],
        "desc": "Controls referrer information sent with requests"
    },
    "Permissions-Policy": {
        "key": "permissions-policy",
        "recommended": None,
        "desc": "Controls browser feature access (camera, mic, geolocation)"
    },
}

results = []
missing = 0
weak = 0
for name, check in CHECKS.items():
    val = hdrs.get(check["key"], "")
    if not val:
        status = "missing"
        missing += 1
        severity = "medium" if name in ("Content-Security-Policy", "Strict-Transport-Security") else "low"
        note = f"{name} header is not set"
    elif check["recommended"] and not any(r.lower() in val.lower() for r in check["recommended"]):
        status = "weak"
        weak += 1
        severity = "low"
        note = f"Value '{val}' may not be optimal"
    else:
        status = "present"
        severity = "info"
        note = f"Set to: {val}"

    # HSTS-specific checks
    if name == "Strict-Transport-Security" and val:
        ma = re.search(r"max-age=(\d+)", val)
        if ma and int(ma.group(1)) < 31536000:
            status = "weak"
            weak += 1
            severity = "low"
            note = f"max-age={ma.group(1)} is below recommended 31536000"
        elif "includeSubDomains" not in val:
            status = "weak"
            note += " (missing includeSubDomains)"

    # CSP unsafe checks
    if name == "Content-Security-Policy" and val:
        if "unsafe-inline" in val or "unsafe-eval" in val:
            status = "weak"
            weak += 1
            severity = "medium"
            note = "CSP contains unsafe directives"

    results.append({"header": name, "value": val if val else None, "status": status,
                     "severity": severity, "description": check["desc"], "notes": note})

present = len(CHECKS) - missing
grade = "A" if missing == 0 and weak == 0 else "B" if missing <= 1 else "C" if missing <= 3 else "D" if missing <= 5 else "F"

output = {"scan_type": "security_headers_check", "target": target, "timestamp": ts,
          "summary": {"total_headers_checked": len(CHECKS), "present": present,
                       "missing": missing, "weak": weak, "grade": grade},
          "findings": results}
with open(output_file, "w") as f:
    json.dump(output, f, indent=2)
print(f"[*] Headers check complete: {output_file}", file=sys.stderr)
print(f"[*] Grade: {grade} | Present: {present} | Missing: {missing} | Weak: {weak}", file=sys.stderr)
PYEOF

rm -f "$HEADERS_FILE"
exit 0
