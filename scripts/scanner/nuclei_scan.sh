#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Run nuclei scan against target with common vulnerability templates.

Arguments:
  target       Target URL or domain (use -l for file list)
  output_dir   Directory to store results

Options:
  -l <file>       Input file containing list of URLs
  -t <dir>        Custom template directory (can be specified multiple times)
  -s <severity>   Severity filter (e.g., critical,high,medium) [default: critical,high,medium,low]
  -h              Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

# --- Defaults ---
INPUT_FILE=""
CUSTOM_TEMPLATES=()
SEVERITY="critical,high,medium,low"
TARGET=""
OUTPUT_DIR=""

# --- Argument parsing ---
while getopts ":l:t:s:h" opt; do
    case $opt in
        l) INPUT_FILE="$OPTARG" ;;
        t) CUSTOM_TEMPLATES+=("$OPTARG") ;;
        s) SEVERITY="$OPTARG" ;;
        h) usage ;;
        :) echo "[ERROR] Option -$OPTARG requires an argument." >&2; exit 1 ;;
        \?) echo "[ERROR] Unknown option: -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))

TARGET="${1:-}"
OUTPUT_DIR="${2:-}"

if [[ -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    echo "[ERROR] target and output_dir are required." >&2
    usage
fi

# --- Tool check ---
if ! command -v nuclei &>/dev/null; then
    echo "[ERROR] nuclei is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v jq &>/dev/null; then
    echo "[ERROR] jq is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/nuclei_results.json"
RAW_FILE="$OUTPUT_DIR/nuclei_raw.jsonl"

# --- Build nuclei command ---
NUCLEI_ARGS=()

if [[ -n "$INPUT_FILE" ]]; then
    if [[ ! -f "$INPUT_FILE" ]]; then
        echo "[ERROR] Input file not found: $INPUT_FILE" >&2
        exit 1
    fi
    NUCLEI_ARGS+=(-l "$INPUT_FILE")
else
    NUCLEI_ARGS+=(-u "$TARGET")
fi

# Default templates
NUCLEI_ARGS+=(-t cves/ -t exposures/ -t misconfiguration/ -t technologies/)

# Custom templates
for tmpl_dir in "${CUSTOM_TEMPLATES[@]}"; do
    if [[ ! -d "$tmpl_dir" ]]; then
        echo "[WARN] Custom template directory not found: $tmpl_dir" >&2
    else
        NUCLEI_ARGS+=(-t "$tmpl_dir")
    fi
done

NUCLEI_ARGS+=(
    -severity "$SEVERITY"
    -json
    -o "$RAW_FILE"
    -silent
    -stats
    -timeout 30
    -retries 1
)

echo "[INFO] Starting nuclei scan against $TARGET" >&2
echo "[INFO] Severity filter: $SEVERITY" >&2
echo "[INFO] Output: $RESULT_FILE" >&2

# --- Run nuclei ---
EXIT_CODE=0
nuclei "${NUCLEI_ARGS[@]}" 2>"$OUTPUT_DIR/nuclei_stderr.log" || EXIT_CODE=$?

# nuclei exit code 2 = rate limited in some versions
if [[ $EXIT_CODE -eq 2 ]]; then
    echo "[WARN] Possible rate limit detected (nuclei exit $EXIT_CODE)" >&2
    EXIT_CODE=3
elif [[ $EXIT_CODE -gt 2 ]]; then
    echo "[ERROR] nuclei crashed with exit code $EXIT_CODE" >&2
    # Still try to produce output from partial results
    EXIT_CODE=4
fi

# --- Convert JSONL to JSON array ---
FINDINGS=()
if [[ -f "$RAW_FILE" ]]; then
    mapfile -t FINDINGS < <(cat "$RAW_FILE")
fi

FINDING_COUNT=${#FINDINGS[@]}
echo "[INFO] nuclei findings: $FINDING_COUNT" >&2

# Build final JSON output
python3 - <<PYEOF > "$RESULT_FILE"
import json, sys

raw_file = "$RAW_FILE"
findings = []

try:
    with open(raw_file, 'r') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
except FileNotFoundError:
    pass

output = {
    "scan_type": "nuclei",
    "target": "$TARGET",
    "severity_filter": "$SEVERITY",
    "total_findings": len(findings),
    "findings": findings,
    "meta": {
        "templates": ["cves/", "exposures/", "misconfiguration/", "technologies/"] + [$(printf '"%s",' "${CUSTOM_TEMPLATES[@]}" 2>/dev/null || true)],
        "raw_output": "$RAW_FILE"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit $EXIT_CODE
