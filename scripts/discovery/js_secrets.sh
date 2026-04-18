#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing js_files/ subdirectory"
    echo ""
    echo "Input:  <output_dir>/js_files/ (from js_analysis.sh)"
    echo "Output: <output_dir>/js_secrets.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

JS_FILES_DIR="$OUTPUT_DIR/js_files"

if [[ ! -d "$JS_FILES_DIR" ]]; then
    echo "[ERROR] JS files directory not found: $JS_FILES_DIR" >&2
    echo "        Run js_analysis.sh first." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

HAVE_GITLEAKS=false
HAVE_TRUFFLEHOG=false

if command -v gitleaks &>/dev/null; then
    HAVE_GITLEAKS=true
    echo "[*] gitleaks found"
else
    echo "[WARN] gitleaks not found - skipping" >&2
fi

if command -v trufflehog &>/dev/null; then
    HAVE_TRUFFLEHOG=true
    echo "[*] trufflehog found"
else
    echo "[WARN] trufflehog not found - skipping" >&2
fi

if [[ "$HAVE_GITLEAKS" == "false" && "$HAVE_TRUFFLEHOG" == "false" ]]; then
    echo "[WARN] Neither gitleaks nor trufflehog found. Falling back to regex-only scanning." >&2
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

GITLEAKS_OUT="$TMPDIR_WORK/gitleaks.json"
TRUFFLEHOG_OUT="$TMPDIR_WORK/trufflehog.json"

echo "[]" > "$GITLEAKS_OUT"
echo "[]" > "$TRUFFLEHOG_OUT"

# gitleaks
if [[ "$HAVE_GITLEAKS" == "true" ]]; then
    echo "[*] Running gitleaks..."
    gitleaks detect \
        --source "$JS_FILES_DIR" \
        --report-format json \
        --report-path "$GITLEAKS_OUT" \
        --no-git \
        2>/dev/null || {
            echo "[WARN] gitleaks exited non-zero (may still have findings)" >&2
        }
fi

# trufflehog
if [[ "$HAVE_TRUFFLEHOG" == "true" ]]; then
    echo "[*] Running trufflehog filesystem scan..."
    trufflehog filesystem \
        --directory "$JS_FILES_DIR" \
        --json \
        > "$TRUFFLEHOG_OUT" \
        2>/dev/null || {
            echo "[WARN] trufflehog exited non-zero (may still have findings)" >&2
        }
fi

# Regex fallback - common secret patterns
echo "[*] Running regex pattern scan..."

REGEX_OUT="$TMPDIR_WORK/regex_secrets.ndjson"
touch "$REGEX_OUT"

find "$JS_FILES_DIR" -name "*.js" -size +0c | while read -r js_file; do
    python3 - "$js_file" "$REGEX_OUT" <<'PYEOF'
import sys
import re
import json
import os

js_file = sys.argv[1]
out_file = sys.argv[2]

SECRET_PATTERNS = [
    ("aws_access_key",       r'AKIA[0-9A-Z]{16}'),
    ("aws_secret_key",       r'(?i)aws.{0,20}secret.{0,20}["\']([A-Za-z0-9/+]{40})["\']'),
    ("google_api_key",       r'AIza[0-9A-Za-z\-_]{35}'),
    ("github_token",         r'ghp_[0-9A-Za-z]{36}'),
    ("github_oauth",         r'gho_[0-9A-Za-z]{36}'),
    ("slack_token",          r'xox[baprs]-[0-9A-Za-z\-]+'),
    ("stripe_key",           r'(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{24,}'),
    ("sendgrid_key",         r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}'),
    ("jwt_token",            r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+'),
    ("private_key_header",   r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
    ("generic_api_key",      r'(?i)(?:api[_\-]?key|apikey|api_secret|client_secret)\s*[:=]\s*["\']([A-Za-z0-9\-_]{16,64})["\']'),
    ("generic_password",     r'(?i)(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']'),
    ("bearer_token",         r'Bearer\s+([A-Za-z0-9\-_\.]{20,})'),
    ("basic_auth",           r'(?i)authorization:\s*Basic\s+([A-Za-z0-9+/=]{16,})'),
    ("firebase_url",         r'https://[a-z0-9\-]+\.firebaseio\.com'),
    ("mongodb_uri",          r'mongodb(?:\+srv)?://[^"\'<>\s]+'),
    ("postgres_uri",         r'postgres(?:ql)?://[^"\'<>\s]+'),
    ("mysql_uri",            r'mysql://[^"\'<>\s]+'),
]

findings = []
try:
    with open(js_file, encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()

    for lineno, line in enumerate(lines, 1):
        for pattern_name, pattern in SECRET_PATTERNS:
            matches = re.findall(pattern, line)
            if matches:
                findings.append({
                    "file": os.path.basename(js_file),
                    "line": lineno,
                    "pattern": pattern_name,
                    "match": matches[0] if isinstance(matches[0], str) else str(matches[0]),
                    "context": line.strip()[:200],
                    "tool": "regex"
                })
except Exception:
    pass

with open(out_file, "a") as f:
    for finding in findings:
        f.write(json.dumps(finding) + "\n")

if findings:
    print(f"    {os.path.basename(js_file)}: {len(findings)} potential secret(s)")
PYEOF
done

echo "[*] Merging all findings..."

python3 - "$GITLEAKS_OUT" "$TRUFFLEHOG_OUT" "$REGEX_OUT" "$DOMAIN" "$OUTPUT_DIR/js_secrets.json" <<'PYEOF'
import sys
import json

gitleaks_file = sys.argv[1]
trufflehog_file = sys.argv[2]
regex_file = sys.argv[3]
domain = sys.argv[4]
out_file = sys.argv[5]

gitleaks_findings = []
try:
    with open(gitleaks_file) as f:
        data = json.load(f)
    if isinstance(data, list):
        for item in data:
            gitleaks_findings.append({
                "tool": "gitleaks",
                "rule_id": item.get("RuleID", ""),
                "description": item.get("Description", ""),
                "file": item.get("File", ""),
                "line": item.get("StartLine"),
                "secret": item.get("Secret", "")[:50] + "..." if len(item.get("Secret", "")) > 50 else item.get("Secret", ""),
                "match": item.get("Match", "")
            })
except (FileNotFoundError, json.JSONDecodeError):
    pass

trufflehog_findings = []
try:
    with open(trufflehog_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                trufflehog_findings.append({
                    "tool": "trufflehog",
                    "detector": item.get("DetectorName", ""),
                    "verified": item.get("Verified", False),
                    "raw": str(item.get("Raw", ""))[:50],
                    "source": item.get("SourceMetadata", {})
                })
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

regex_findings = []
try:
    with open(regex_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                regex_findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

all_findings = gitleaks_findings + trufflehog_findings + regex_findings
verified_count = len([f for f in trufflehog_findings if f.get("verified")])

output = {
    "domain": domain,
    "summary": {
        "total_findings": len(all_findings),
        "gitleaks": len(gitleaks_findings),
        "trufflehog": len(trufflehog_findings),
        "trufflehog_verified": verified_count,
        "regex": len(regex_findings)
    },
    "gitleaks_findings": gitleaks_findings,
    "trufflehog_findings": trufflehog_findings,
    "regex_findings": regex_findings,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] JS secrets scan: {len(all_findings)} total findings ({verified_count} verified)")
PYEOF

echo "[+] JS secrets scan complete."
echo "    Output: $OUTPUT_DIR/js_secrets.json"
exit 0
