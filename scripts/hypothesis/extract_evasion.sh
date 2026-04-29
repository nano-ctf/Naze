#!/usr/bin/env bash
# extract_evasion.sh — Extract evasion / bypass markers from a confirmed finding
# and persist them so future engagements (same or different target) can leverage
# the learned bypass without re-discovering it.
#
# Inputs:
#   --finding-id <id>    e.g. FIND-001
#   --vuln-type <slug>   registry slug (idor / sqli / oauth_jwt / ...)
#   --domain <domain>    target domain (for per-domain context)
#   --oracle-result <p>  oracle_result.json from pt-oracle
#   --test-result <p>    test_result.json from tester
#
# Outputs:
#   1. Appends a Tier 3 (bypass) entry to references/refinement_strategies/<type>_refinement.md
#      (if the entry doesn't already exist; idempotent)
#   2. Updates workspace/metrics/<domain>/learning_context.json with the winning
#      payload features so subsequent runs of /engage on the same domain start
#      with elevated baseline confidence for similar attack vectors.
#   3. Updates workspace/metrics/cross_domain_evasion.json (anonymized) so other
#      targets can benefit from the payload pattern (no domain-specific data).
#
# This closes the Mythos learning loop: confirmed findings improve future hypotheses.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

FINDING_ID=""
VULN_TYPE=""
DOMAIN=""
ORACLE_RESULT=""
TEST_RESULT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --finding-id) FINDING_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --oracle-result) ORACLE_RESULT="$2"; shift 2 ;;
    --test-result) TEST_RESULT="$2"; shift 2 ;;
    -h|--help)
      sed -n '1,28p' "$0"
      exit 0
      ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$FINDING_ID" || -z "$VULN_TYPE" || -z "$DOMAIN" || -z "$ORACLE_RESULT" || -z "$TEST_RESULT" ]]; then
  echo "Usage: $(basename "$0") --finding-id <id> --vuln-type <slug> --domain <d> --oracle-result <p> --test-result <p>" >&2
  exit 1
fi

[[ -f "$ORACLE_RESULT" ]] || { echo "[ERROR] oracle-result not found: $ORACLE_RESULT" >&2; exit 1; }
[[ -f "$TEST_RESULT" ]] || { echo "[ERROR] test-result not found: $TEST_RESULT" >&2; exit 1; }

python3 - "$PROJECT_ROOT" "$FINDING_ID" "$VULN_TYPE" "$DOMAIN" "$ORACLE_RESULT" "$TEST_RESULT" <<'PYEOF'
import json
import os
import re
import sys
from datetime import datetime, timezone

project_root, finding_id, vuln_type, domain, oracle_path, test_path = sys.argv[1:7]

with open(oracle_path, "r", encoding="utf-8") as fh:
    oracle = json.load(fh)
with open(test_path, "r", encoding="utf-8") as fh:
    tr = json.load(fh)

if oracle.get("verdict") != "confirmed":
    print(f"[extract_evasion] verdict={oracle.get('verdict')!r} (not confirmed) — nothing to extract", file=sys.stderr)
    sys.exit(0)

# 1. Identify the winning probe — the one whose required_signals matched
matched = [s for s in oracle.get("matched_signals", []) if s.get("category") == "required" and s.get("value") is True]
matched_signal_ids = [s["id"] for s in matched]

# Heuristic: pick the probe whose name contains 'attack' or 'tamper' or 'cross' or 'bypass'
probe_priority = ("attacker_cross_access", "alg_none_probe", "claim_tamper_probe", "redirect_uri_bypass_probe",
                  "scope_upgrade_probe", "code_replay_probe", "alias_overload_probe", "global_id_idor_probe",
                  "field_authz_probe", "deep_nested_probe", "mutation_authz_probe", "value_probe",
                  "stacking_probe", "parallel_attack")
probes = tr.get("probes") or {k: v for k, v in tr.items() if isinstance(v, dict) and "request" in v}
winning_probe = None
for p in probe_priority:
    if p in probes:
        winning_probe = (p, probes[p])
        break
if winning_probe is None:
    # Fallback: any probe with non-baseline name
    for k, v in probes.items():
        if k not in ("baseline", "victim_baseline", "control_baseline", "control_legitimate"):
            winning_probe = (k, v)
            break

if winning_probe is None:
    print("[extract_evasion] no winning probe identified — abort", file=sys.stderr)
    sys.exit(0)

probe_name, probe_data = winning_probe
req = probe_data.get("request", {})

# 2. Extract evasion markers
markers = []
url = req.get("url", "")
body = json.dumps(req.get("body", "")) if req.get("body") else ""
headers = req.get("headers", {})
combined = f"{url} {body} {' '.join(headers.values()) if headers else ''}"

evasion_patterns = {
    "double_url_encoding": r"%25[0-9a-fA-F]{2}",
    "null_byte": r"%00",
    "unicode_normalization": r"\\u[0-9a-fA-F]{4}",
    "case_variation": r"[A-Z].*[a-z].*[A-Z]",
    "comment_injection": r"<!--|-->|/\*|\*/",
    "alg_none_jwt": r"\"alg\":\"none\"",
    "kid_path_traversal": r"\"kid\":\"\.\./",
    "dot_double_dot": r"\.\./|\.\.\\",
    "negative_qty": r"\"qty\":\s*-\d+",
    "graphql_alias_overload": r"\b[a-z]\d+:\s*\w+\(",
    "http2_single_packet": r"http2_single_packet|asyncio\.gather",
    "redirect_uri_attacker": r"redirect_uri=https?://[^/]+\.(xyz|com|net|org)/",
}

for marker_name, pattern in evasion_patterns.items():
    if re.search(pattern, combined):
        markers.append(marker_name)

# Headers-based markers
if "X-Forwarded-For" in headers or "X-Original-URL" in headers:
    markers.append("header_smuggling")
if "Content-Type" in headers and headers["Content-Type"] not in ("application/json", "application/x-www-form-urlencoded"):
    markers.append("content_type_confusion")

if not markers:
    markers.append("plain_payload")

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
record = {
    "finding_id": finding_id,
    "vuln_type": vuln_type,
    "winning_probe": probe_name,
    "matched_signals": matched_signal_ids,
    "markers": markers,
    "request_summary": {
        "method": req.get("method"),
        "url_pattern": re.sub(r"\d{3,}", "<NUM>", url) if url else "",
        "headers_keys": list(headers.keys()) if headers else [],
        "body_keys": list(req.get("body", {}).keys()) if isinstance(req.get("body"), dict) else [],
    },
    "extracted_at": now,
}

# 3. Append to references/refinement_strategies/<type>_refinement.md (Tier 3 section)
refine_path = os.path.join(project_root, "references", "refinement_strategies", f"{vuln_type}_refinement.md")
generic_refine = os.path.join(project_root, "references", "refinement_strategies", "generic_refinement.md")
target_refine = refine_path if os.path.isfile(refine_path) else generic_refine
appended = False
if os.path.isfile(target_refine):
    with open(target_refine, "r", encoding="utf-8") as fh:
        body_md = fh.read()
    # Check if this exact marker set is already documented (idempotency)
    fp_marker = f"<!-- learned:{finding_id}:{','.join(sorted(markers))} -->"
    if fp_marker not in body_md:
        block = (f"\n\n<!-- learned-evasion:{finding_id} -->\n"
                 f"### Learned bypass — {vuln_type} ({now})\n\n"
                 f"From confirmed finding `{finding_id}` on `{domain}`, the following payload pattern bypassed defenses:\n\n"
                 f"- Winning probe: `{probe_name}`\n"
                 f"- Matched oracle signals: {matched_signal_ids}\n"
                 f"- Evasion markers: {markers}\n"
                 f"- URL pattern: `{record['request_summary']['url_pattern']}`\n"
                 f"- Header keys used: {record['request_summary']['headers_keys']}\n\n"
                 f"**Tier 3 hint**: When generic Tier 2 (encoding) refinement fails for this vuln type, attempt the marker combination `{markers}`.\n\n"
                 f"{fp_marker}\n")
        with open(target_refine, "a", encoding="utf-8") as fh:
            fh.write(block)
        appended = True

# 4. Update workspace/metrics/<domain>/learning_context.json (per-domain)
metrics_dir = os.path.join(project_root, "workspace", "metrics")
domain_safe = re.sub(r"[^a-zA-Z0-9._-]", "_", domain)
domain_dir = os.path.join(metrics_dir, "domains", domain_safe)
os.makedirs(domain_dir, exist_ok=True)
ctx_path = os.path.join(domain_dir, "learning_context.json")
if os.path.isfile(ctx_path):
    with open(ctx_path, "r", encoding="utf-8") as fh:
        ctx = json.load(fh)
else:
    ctx = {"domain": domain, "confirmed_findings": [], "learned_payload_features": {}}
ctx.setdefault("confirmed_findings", []).append(record)
ctx.setdefault("learned_payload_features", {}).setdefault(vuln_type, [])
for m in markers:
    if m not in ctx["learned_payload_features"][vuln_type]:
        ctx["learned_payload_features"][vuln_type].append(m)
ctx["last_updated"] = now
with open(ctx_path, "w", encoding="utf-8") as fh:
    json.dump(ctx, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

# 5. Update workspace/metrics/cross_domain_evasion.json (anonymized — no domain-specific data)
xd_path = os.path.join(metrics_dir, "cross_domain_evasion.json")
if os.path.isfile(xd_path):
    with open(xd_path, "r", encoding="utf-8") as fh:
        xd = json.load(fh)
else:
    xd = {"by_vuln_type": {}, "schema_version": "1.0"}
slot = xd.setdefault("by_vuln_type", {}).setdefault(vuln_type, {"markers_seen": {}, "total_confirmed": 0})
slot["total_confirmed"] += 1
for m in markers:
    slot["markers_seen"][m] = slot["markers_seen"].get(m, 0) + 1
xd["last_updated"] = now
with open(xd_path, "w", encoding="utf-8") as fh:
    json.dump(xd, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

print(f"[extract_evasion] finding={finding_id} vuln_type={vuln_type} markers={markers}", file=sys.stderr)
if appended:
    print(f"[extract_evasion] appended Tier 3 hint to {os.path.relpath(target_refine, project_root)}", file=sys.stderr)
print(f"[extract_evasion] per-domain context: {os.path.relpath(ctx_path, project_root)}", file=sys.stderr)
print(f"[extract_evasion] cross-domain stats: {os.path.relpath(xd_path, project_root)}", file=sys.stderr)
PYEOF
