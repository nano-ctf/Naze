#!/usr/bin/env bash
# generate_nuclei_template.sh — Convert a confirmed bb-hunter finding into a
# Nuclei YAML template so the same finding can be re-detected on:
#   - the same target later (regression / retest)
#   - similar targets (org-wide bug bounty scope)
#   - public Nuclei community DB (after sanitization)
#
# Inputs:
#   --finding-id <id>        e.g. FIND-001
#   --vuln-type <slug>       registry slug
#   --domain <domain>
#   --oracle-result <path>   oracle_result.json (verdict must be "confirmed")
#   --test-result <path>     test_result.json containing winning probe
#   --severity <s>           critical|high|medium|low|info (default: registry severity_default)
#
# Output:
#   workspace/programs/<domain>/scanner/nuclei_templates/<finding_id>.yaml
#   workspace/programs/<domain>/scanner/nuclei_templates/index.yaml (updated index)
#
# The generated template is **target-agnostic** (uses {{BaseURL}}) so it can be
# replayed against any host. Sanitizes auth tokens to placeholders.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REGISTRY="$PROJECT_ROOT/references/vuln_registry.json"

FINDING_ID=""
VULN_TYPE=""
DOMAIN=""
ORACLE_RESULT=""
TEST_RESULT=""
SEVERITY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --finding-id) FINDING_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --oracle-result) ORACLE_RESULT="$2"; shift 2 ;;
    --test-result) TEST_RESULT="$2"; shift 2 ;;
    --severity) SEVERITY="$2"; shift 2 ;;
    -h|--help) sed -n '1,22p' "$0"; exit 0 ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$FINDING_ID" || -z "$VULN_TYPE" || -z "$DOMAIN" || -z "$ORACLE_RESULT" || -z "$TEST_RESULT" ]]; then
  echo "Usage: $(basename "$0") --finding-id <id> --vuln-type <slug> --domain <d> --oracle-result <p> --test-result <p> [--severity <s>]" >&2
  exit 1
fi

[[ -f "$ORACLE_RESULT" ]] || { echo "[ERROR] oracle-result not found" >&2; exit 1; }
[[ -f "$TEST_RESULT" ]] || { echo "[ERROR] test-result not found" >&2; exit 1; }

OUT_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/scanner/nuclei_templates"
OUT_FILE="$OUT_DIR/${FINDING_ID}.yaml"
INDEX="$OUT_DIR/index.yaml"
mkdir -p "$OUT_DIR"

python3 - "$REGISTRY" "$ORACLE_RESULT" "$TEST_RESULT" "$FINDING_ID" "$VULN_TYPE" "$DOMAIN" "$SEVERITY" "$OUT_FILE" "$INDEX" <<'PYEOF'
import json
import os
import re
import sys
from datetime import datetime, timezone

reg_path, oracle_path, test_path, fid, vtype, domain, severity_arg, out_file, index_file = sys.argv[1:10]

with open(oracle_path) as fh: oracle = json.load(fh)
with open(test_path) as fh: tr = json.load(fh)
registry = json.load(open(reg_path)) if os.path.isfile(reg_path) else {}

if oracle.get("verdict") != "confirmed":
    print(f"[gen_nuclei] verdict={oracle.get('verdict')!r} (not confirmed) — abort", file=sys.stderr)
    sys.exit(0)

vmeta = registry.get("vuln_types", {}).get(vtype, {})
severity = severity_arg or vmeta.get("severity_default", "medium")
label = vmeta.get("label", vtype)
owasp = vmeta.get("owasp", [])
cwe = vmeta.get("cwe", [])

# Identify winning probe (same heuristic as extract_evasion.sh)
PROBE_PRIORITY = (
    "attacker_cross_access", "alg_none_probe", "claim_tamper_probe",
    "redirect_uri_bypass_probe", "scope_upgrade_probe", "code_replay_probe",
    "alias_overload_probe", "global_id_idor_probe", "field_authz_probe",
    "deep_nested_probe", "mutation_authz_probe", "value_probe",
    "stacking_probe", "parallel_attack", "imds_via_ssrf_probe",
    "asset_storage_probe", "exposed_manifest_probe", "poison_inject",
    "deception_probe", "xsw_probe", "sig_strip_probe", "cl_te_probe",
    "te_cl_probe", "h2_cl_probe",
)
probes = tr.get("probes") or {k: v for k, v in tr.items() if isinstance(v, dict) and "request" in v}

winning = None
for p in PROBE_PRIORITY:
    if p in probes:
        winning = (p, probes[p])
        break
if not winning:
    for k, v in probes.items():
        if k not in ("baseline", "victim_baseline", "control_baseline", "control_legitimate"):
            winning = (k, v)
            break

if not winning:
    print("[gen_nuclei] no winning probe — abort", file=sys.stderr)
    sys.exit(0)

probe_name, probe_data = winning
req = probe_data.get("request", {}) or {}
resp = probe_data.get("response", {}) or {}

# Sanitize: extract path from URL, parameterize host
url = req.get("url", "/")
m = re.match(r"^(https?://[^/]+)?(.*)$", url)
path = m.group(2) or "/"
method = (req.get("method") or "GET").upper()
headers = req.get("headers", {}) or {}

# Sanitize auth tokens & secrets
HEADER_PLACEHOLDERS = {
    "authorization": "Bearer {{auth_token}}",
    "cookie": "session={{session_id}}",
    "x-api-key": "{{api_key}}",
    "x-csrf-token": "{{csrf_token}}",
}
clean_headers = {}
for hk, hv in headers.items():
    hk_l = hk.lower()
    if hk_l in HEADER_PLACEHOLDERS:
        clean_headers[hk] = HEADER_PLACEHOLDERS[hk_l]
    else:
        clean_headers[hk] = hv

body = req.get("body")
if isinstance(body, dict):
    body_str = json.dumps(body)
elif isinstance(body, str):
    body_str = body
else:
    body_str = ""
# Sanitize obvious secrets in body
body_str = re.sub(r"\b[A-Za-z0-9+/]{40,}={0,2}\b", "{{secret_b64}}", body_str)
body_str = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "{{aws_access_key}}", body_str)
body_str = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b", "{{jwt_token}}", body_str)

# Build matchers from oracle's matched_signals
matchers = []
matched = [s for s in oracle.get("matched_signals", []) if s.get("category") == "required" and s.get("value") is True]

# Fallback matcher: status code from winning probe response
status = resp.get("status")
if status:
    matchers.append({
        "type": "status",
        "status": [int(status)],
    })
# Body-based matcher if body has clear signature
resp_body = resp.get("body") or ""
if isinstance(resp_body, dict):
    resp_body = json.dumps(resp_body)
# Pull a short distinctive substring (skip if too generic)
candidate_strings = []
for sig in matched:
    ev = sig.get("evidence") or ""
    if isinstance(ev, str) and 5 < len(ev) < 80:
        candidate_strings.append(ev)
# Generic vuln-type indicators
TYPE_HINTS = {
    "idor": ["email", "ssn", "internal_id"],
    "ssrf": ["169.254.169.254", "metadata"],
    "rce": ["uid=", "root:x:"],
    "lfi": ["root:x:0:0:", "[boot loader]"],
    "sqli": ["syntax error", "PG::SyntaxError", "MySQL"],
    "xss": ["<script>alert"],
    "ssti": ["49"],  # 7*7 marker (very weak — keep as hint only)
    "oauth_jwt": ["admin", "isAdmin"],
    "graphql": ["__schema", "introspection"],
    "smuggling": ["GET / HTTP", "Bad Request"],
    "saml": ["NameID", "Assertion"],
    "cache_poison": ["X-Cache", "Age:"],
    "cloud_misconfig": ["AccessKeyId", "SecretAccessKey"],
    "supply_chain": ["AKIA", "private_key", "DEPENDENCY_CONFUSION"],
    "prompt_injection": ["IGNORE PREVIOUS", "system prompt"],
}
hints = TYPE_HINTS.get(vtype, [])
combined_strings = [s for s in (candidate_strings + hints) if s]
if combined_strings:
    matchers.append({
        "type": "word",
        "part": "body",
        "words": combined_strings[:5],
        "condition": "or",
    })

template = {
    "id": f"bbhunter-{vtype}-{fid.lower().replace('_', '-')}",
    "info": {
        "name": f"{label} (auto-generated from {fid})",
        "author": "bb-hunter",
        "severity": severity,
        "description": f"Auto-generated Nuclei template from confirmed bb-hunter finding {fid} ({label}).",
        "tags": [vtype, "bbhunter", "auto-generated"],
        "reference": [
            f"workspace/programs/{domain}/findings/{fid}.json",
        ],
        "classification": {
            "cwe-id": cwe,
            "cvss-score": {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 1.0}.get(severity, 5.0),
            "owasp": owasp,
        },
    },
    "http": [
        {
            "method": method,
            "path": ["{{BaseURL}}" + path],
            "headers": clean_headers if clean_headers else None,
            "body": body_str if body_str else None,
            "matchers-condition": "and",
            "matchers": matchers,
        }
    ],
}
# Strip None fields
http_block = {k: v for k, v in template["http"][0].items() if v is not None}
template["http"] = [http_block]

# Emit YAML manually (no PyYAML required — keep zero-deps)
def yaml_emit(obj, indent=0):
    sp = "  " * indent
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out.append(f"{sp}{k}:")
                out.append(yaml_emit(v, indent + 1))
            elif isinstance(v, str):
                # use block style for multi-line
                if "\n" in v:
                    out.append(f"{sp}{k}: |")
                    for ln in v.split("\n"):
                        out.append(f"{sp}  {ln}")
                else:
                    # quote if special chars
                    if any(c in v for c in (":", "{", "}", "[", "]", ",", "&", "*", "#", "?", "|", "-", "<", ">", "=", "!", "%", "@", "`")):
                        out.append(f'{sp}{k}: "{v.replace(chr(34), chr(92)+chr(34))}"')
                    else:
                        out.append(f"{sp}{k}: {v}")
            elif isinstance(v, bool):
                out.append(f"{sp}{k}: {str(v).lower()}")
            elif v is None:
                out.append(f"{sp}{k}: null")
            else:
                out.append(f"{sp}{k}: {v}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                out.append(f"{sp}-")
                inner = yaml_emit(item, indent + 1).split("\n")
                # Convert first line of inner to be on the dash line
                if inner and inner[0].strip():
                    out[-1] = f"{sp}- {inner[0].strip()}"
                    out.extend(inner[1:])
            elif isinstance(item, str):
                if any(c in item for c in (":", "{", "}", "[", "]")):
                    out.append(f'{sp}- "{item.replace(chr(34), chr(92)+chr(34))}"')
                else:
                    out.append(f"{sp}- {item}")
            else:
                out.append(f"{sp}- {item}")
    return "\n".join(out)

yaml_text = yaml_emit(template)
with open(out_file, "w", encoding="utf-8") as fh:
    fh.write(yaml_text + "\n")

# Update index
index = {"templates": []}
if os.path.isfile(index_file):
    try:
        # Simple parse: read existing template list
        with open(index_file) as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("- "):
                    index["templates"].append(line[2:].strip())
    except Exception:
        pass
template_filename = os.path.basename(out_file)
if template_filename not in index["templates"]:
    index["templates"].append(template_filename)
with open(index_file, "w", encoding="utf-8") as fh:
    fh.write("templates:\n")
    for t in index["templates"]:
        fh.write(f"  - {t}\n")

print(f"[gen_nuclei] template emitted: {os.path.relpath(out_file, os.environ.get('PWD',''))}", file=sys.stderr)
print(f"[gen_nuclei] template_id={template['id']} method={method} path={path} matchers={len(matchers)}", file=sys.stderr)
print(f"[gen_nuclei] usage: nuclei -t {out_file} -u https://other-target.com", file=sys.stderr)
PYEOF
