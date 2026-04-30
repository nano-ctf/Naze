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

# All evaluator implementations live in oracle_runner.py (http_status,
# body_grep, header_grep, timing_delta, oob_callback, response_hash_diff,
# json_path, dom_sink). YAML-frontmatter parsing also happens there because
# it is much less error-prone in Python than in pure shell.

python3 "$SCRIPT_DIR/oracle_runner.py" \
  --oracle "$ORACLE_FILE" \
  --test-result "$TEST_RESULT" \
  --hypothesis-id "$HYP_ID" \
  --vuln-type "$VULN_TYPE" \
  --eval-dir "$SCRIPT_DIR" \
  --now "$NOW"
