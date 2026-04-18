#!/usr/bin/env bash
# generate_poc.sh — Mythos 流の PoC 自動生成エントリ
# Usage:
#   generate_poc.sh --hypothesis-id <id> --vuln-type <type> \
#                   --oracle-result <path> --domain <domain> \
#                   [--finding-id <FIND-XXX>]
#
# Reads the vuln-type-specific template from references/poc_templates/,
# resolves placeholders from the hypothesis + oracle result,
# writes poc.sh / poc.py / burp.xml / README.md to
# workspace/programs/<domain>/findings/<FIND-ID>/poc/
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

HYP_ID=""
VULN_TYPE=""
ORACLE_RESULT=""
DOMAIN=""
FINDING_ID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hypothesis-id) HYP_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --oracle-result) ORACLE_RESULT="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --finding-id) FINDING_ID="$2"; shift 2 ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$HYP_ID" || -z "$VULN_TYPE" || -z "$DOMAIN" ]]; then
  cat >&2 <<EOF
Usage: generate_poc.sh --hypothesis-id <id> --vuln-type <type> --domain <domain>
                       [--oracle-result <path>] [--finding-id <id>]
EOF
  exit 1
fi

TEMPLATE_FILE="$PROJECT_ROOT/references/poc_templates/${VULN_TYPE}_poc.md"
[[ -f "$TEMPLATE_FILE" ]] || TEMPLATE_FILE="$PROJECT_ROOT/references/poc_templates/generic_poc.md"

HYPO_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/hypotheses"
FIND_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/findings"
mkdir -p "$FIND_DIR"

# Auto-assign FINDING_ID if not provided
if [[ -z "$FINDING_ID" ]]; then
  EXISTING=$(ls "$FIND_DIR" 2>/dev/null | grep -c '^FIND-' || true)
  NEXT=$((EXISTING + 1))
  FINDING_ID=$(printf "FIND-%03d" "$NEXT")
fi

POC_DIR="$FIND_DIR/$FINDING_ID/poc"
EVIDENCE_DIR="$FIND_DIR/$FINDING_ID/evidence"
mkdir -p "$POC_DIR" "$EVIDENCE_DIR"

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Locate hypothesis JSON
HYP_JSON=""
HYP_FILE=""
for hf in "$HYPO_DIR"/prioritized_hypotheses.json "$HYPO_DIR"/hypotheses.json "$HYPO_DIR"/*/hypotheses.json; do
  [[ -f "$hf" ]] || continue
  FOUND=$(jq --arg id "$HYP_ID" '
    (if type=="array" then . elif (.hypotheses? // false) then .hypotheses else [] end) |
    map(select(.id == $id)) | first // empty' "$hf" 2>/dev/null)
  if [[ -n "$FOUND" && "$FOUND" != "null" ]]; then
    HYP_JSON="$FOUND"
    HYP_FILE="$hf"
    break
  fi
done

if [[ -z "$HYP_JSON" ]]; then
  echo "[ERROR] hypothesis $HYP_ID not found" >&2
  exit 1
fi

# Save oracle result to evidence dir
if [[ -n "$ORACLE_RESULT" && -f "$ORACLE_RESULT" ]]; then
  cp "$ORACLE_RESULT" "$EVIDENCE_DIR/oracle_result.json"
fi

# Dispatch placeholder resolution + template rendering to Python
python3 "$SCRIPT_DIR/placeholder_resolver.py" \
  --template "$TEMPLATE_FILE" \
  --hypothesis-json <(echo "$HYP_JSON") \
  --oracle-result "${ORACLE_RESULT:-/dev/null}" \
  --out-dir "$POC_DIR" \
  --timestamp "$NOW"

# Update findings.json
FINDINGS_JSON="$PROJECT_ROOT/workspace/programs/$DOMAIN/findings.json"
if [[ ! -f "$FINDINGS_JSON" ]]; then
  echo '{"findings":[]}' > "$FINDINGS_JSON"
fi

FIND_ENTRY=$(jq -n --arg id "$FINDING_ID" --arg hid "$HYP_ID" --arg vt "$VULN_TYPE" \
                   --arg poc "$POC_DIR" --arg ev "$EVIDENCE_DIR" --arg now "$NOW" '{
  id: $id,
  hypothesis_id: $hid,
  vuln_type: $vt,
  poc_dir: $poc,
  evidence_dir: $ev,
  created_at: $now,
  status: "verified_with_poc"
}')
jq --argjson e "$FIND_ENTRY" '.findings += [$e]' "$FINDINGS_JSON" > "$FINDINGS_JSON.new"
mv "$FINDINGS_JSON.new" "$FINDINGS_JSON"

# Mark hypothesis as confirmed with PoC
if [[ -n "$HYP_FILE" ]]; then
  TMP="$(mktemp)"
  cp "$HYP_FILE" "$TMP"
  WRAP=$(jq -r 'if type=="array" then "array" elif (.hypotheses? // false) then "object" else "unknown" end' "$TMP")
  if [[ "$WRAP" == "array" ]]; then
    jq --arg id "$HYP_ID" --arg fid "$FINDING_ID" --arg now "$NOW" \
       'map(if .id == $id then . + {status: "confirmed", finding_id: $fid, poc_generated_at: $now} else . end)' \
       "$TMP" > "$TMP.new"
  else
    jq --arg id "$HYP_ID" --arg fid "$FINDING_ID" --arg now "$NOW" \
       '.hypotheses |= map(if .id == $id then . + {status: "confirmed", finding_id: $fid, poc_generated_at: $now} else . end)' \
       "$TMP" > "$TMP.new"
  fi
  mv "$TMP.new" "$HYP_FILE"
  rm -f "$TMP"
fi

# Update PoC metrics
if [[ -x "$PROJECT_ROOT/scripts/verify/accuracy_tracker_granular.sh" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/accuracy_tracker_granular.sh" poc_update "$VULN_TYPE" generated || true
fi

echo "[generate_poc] $FINDING_ID generated at $POC_DIR"
ls -la "$POC_DIR"
