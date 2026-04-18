#!/usr/bin/env bash
# apply_oracle.sh — Mythos 流の crash oracle を仮説テスト結果に適用
# Usage:
#   apply_oracle.sh --hypothesis-id <id> --vuln-type <type> --test-result <path> [--domain <domain>]
#
# test_result.json を読み込み、references/oracles/<type>_oracle.md の
# required/refutation/inconclusive signals を評価する。
# 出力: oracle_result.json を stdout へ (+ workspace に永続化)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ORACLES_DIR="$PROJECT_ROOT/references/oracles"

HYP_ID=""
VULN_TYPE=""
TEST_RESULT=""
DOMAIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hypothesis-id) HYP_ID="$2"; shift 2 ;;
    --vuln-type) VULN_TYPE="$2"; shift 2 ;;
    --test-result) TEST_RESULT="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    *) echo "[ERROR] unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$HYP_ID" || -z "$VULN_TYPE" || -z "$TEST_RESULT" ]]; then
  echo "Usage: apply_oracle.sh --hypothesis-id <id> --vuln-type <type> --test-result <path> [--domain <domain>]" >&2
  exit 1
fi

ORACLE_FILE="$ORACLES_DIR/${VULN_TYPE}_oracle.md"
if [[ ! -f "$ORACLE_FILE" ]]; then
  echo "[ERROR] oracle file not found for $VULN_TYPE: $ORACLE_FILE" >&2
  echo "Available oracles:" >&2
  ls "$ORACLES_DIR" >&2
  exit 1
fi

if [[ ! -f "$TEST_RESULT" ]]; then
  echo "[ERROR] test result not found: $TEST_RESULT" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

# Dispatch evaluator — shell-based for simple signals, fall back to python for JSON-heavy
run_evaluator() {
  local eval_type="$1"
  local args="$2"    # JSON string with signal params
  local probes="$3"  # test_result.probes section

  case "$eval_type" in
    http_status)
      bash "$SCRIPT_DIR/eval_http_status.sh" "$args" "$probes"
      ;;
    body_grep)
      bash "$SCRIPT_DIR/eval_body_grep.sh" "$args" "$probes"
      ;;
    header_grep)
      bash "$SCRIPT_DIR/eval_header_grep.sh" "$args" "$probes"
      ;;
    timing_delta)
      bash "$SCRIPT_DIR/eval_timing.sh" "$args" "$probes"
      ;;
    oob_callback)
      bash "$SCRIPT_DIR/eval_oob.sh" "$args" "$probes"
      ;;
    response_hash_diff)
      bash "$SCRIPT_DIR/eval_hash_diff.sh" "$args" "$probes"
      ;;
    json_path)
      bash "$SCRIPT_DIR/eval_jsonpath.sh" "$args" "$probes"
      ;;
    dom_sink)
      bash "$SCRIPT_DIR/eval_dom_sink.sh" "$args" "$probes"
      ;;
    *)
      echo '{"result":"error","reason":"unknown evaluator: '"$eval_type"'"}'
      ;;
  esac
}

# The oracle file has YAML frontmatter + markdown body. We can't easily parse
# YAML in pure bash. Instead, we use a Python helper to extract signals, then
# dispatch to shell evaluators (or run a pure-python oracle runner).
# For simplicity & robustness, delegate the entire evaluation to a Python script.

python3 "$SCRIPT_DIR/oracle_runner.py" \
  --oracle "$ORACLE_FILE" \
  --test-result "$TEST_RESULT" \
  --hypothesis-id "$HYP_ID" \
  --vuln-type "$VULN_TYPE" \
  --eval-dir "$SCRIPT_DIR" \
  --now "$NOW"
