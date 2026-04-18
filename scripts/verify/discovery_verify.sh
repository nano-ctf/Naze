#!/usr/bin/env bash
# discovery_verify.sh — Discovery 段階の cheap_grep 検証
# Usage: discovery_verify.sh <domain>
#
# 読み込み: workspace/programs/<domain>/discovery/<host>/endpoints.json
# 出力: 同 endpoints.json に各エンドポイントの inferences[] を追記
# 新規 HTTP リクエストは発行しない (既取得レスポンスのみ使用)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DOMAIN="${1:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "Usage: discovery_verify.sh <domain>" >&2
  exit 1
fi

DISC_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
if [[ ! -d "$DISC_DIR" ]]; then
  echo "[WARN] Discovery dir missing: $DISC_DIR" >&2
  exit 0
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
TOTAL_INF=0
CONFIRMED=0
REFUTED=0
UNKNOWN=0

classify_endpoint() {
  # Args: url, method
  # Emits JSON object: {endpoint_role, preconditions:[{claim,verdict}...]}
  local url="$1" method="$2"
  local role="public_static"
  local preconditions='[]'

  # endpoint_role classification
  if echo "$url" | grep -qE '/(login|signup|register|auth|oauth|token|password-reset|mfa|2fa|verify)'; then
    role="auth"
  elif echo "$url" | grep -qE '/(webhook|callback|hook)'; then
    role="webhook"
  elif echo "$url" | grep -qE '/(chat|complete|generate|summarize|translate|assistant|llm)'; then
    role="ai_feature"
  elif echo "$url" | grep -qE '/(upload|file|attachment|media)'; then
    role="upload"
  elif [[ "$method" == "POST" || "$method" == "PUT" || "$method" == "PATCH" || "$method" == "DELETE" ]]; then
    role="crud_write"
  elif [[ "$method" == "GET" ]] && echo "$url" | grep -qE '\{[a-z_]+\}|/[0-9a-f-]{8,}'; then
    role="crud_read"
  fi

  # precondition checks (from URL structure, no HTTP)
  local path_param=""
  path_param=$(echo "$url" | grep -oE '\{[a-z_]+\}|/[0-9]+(/|$)|/[0-9a-f-]{32,}' | head -1 || true)

  local id_verdict="unknown" id_claim="" id_type=""
  if [[ -n "$path_param" ]]; then
    if echo "$path_param" | grep -qE '^/[0-9]+'; then
      id_type="id_numeric_sequential"
      id_verdict="confirmed"
      id_claim="Path parameter is numeric (sequential ID)"
    elif echo "$path_param" | grep -qE '[0-9a-f-]{32,}'; then
      id_type="id_uuid"
      id_verdict="confirmed"
      id_claim="Path parameter is UUID-like"
    fi
  fi

  preconditions=$(jq -n --arg role "$role" --arg idt "$id_type" --arg idc "$id_claim" --arg idv "$id_verdict" '
    [{id:"PRE-role", claim:("endpoint_role="+$role), claim_type:"endpoint_role", verdict:"confirmed"}]
    + (if $idt != "" then [{id:("PRE-"+$idt), claim:$idc, claim_type:"precondition", verdict:$idv}] else [] end)
  ')

  echo "$preconditions"
}

for EP_FILE in "$DISC_DIR"/*/endpoints.json; do
  [[ -f "$EP_FILE" ]] || continue
  HOST="$(basename "$(dirname "$EP_FILE")")"

  # Detect shape: array of endpoints OR {endpoints: [...]}
  WRAP="$(jq -r 'if type=="array" then "array" elif type=="object" and (.endpoints? // false) then "object" else "unknown" end' "$EP_FILE" 2>/dev/null || echo "unknown")"
  if [[ "$WRAP" == "unknown" ]]; then
    echo "[WARN] $EP_FILE: unrecognized shape, skipping" >&2
    continue
  fi

  TMP="$(mktemp)"
  cp "$EP_FILE" "$TMP"

  # Iterate endpoints and add inferences[] per endpoint
  COUNT=$(jq "if \"$WRAP\"==\"array\" then length else (.endpoints|length) end" "$TMP")
  for i in $(seq 0 $((COUNT - 1))); do
    URL=$(jq -r "if \"$WRAP\"==\"array\" then .[$i].url // .[$i].path // \"\" else .endpoints[$i].url // .endpoints[$i].path // \"\" end" "$TMP")
    METHOD=$(jq -r "if \"$WRAP\"==\"array\" then (.[$i].method // \"GET\") else (.endpoints[$i].method // \"GET\") end" "$TMP")
    [[ -z "$URL" ]] && continue

    PRECS=$(classify_endpoint "$URL" "$METHOD")
    ROLE=$(echo "$PRECS" | jq -r '.[0].claim | split("=")[1]')

    # Check for reflection / cacheable from recorded response if present
    RESP_BODY_FIELD=$(jq -r "if \"$WRAP\"==\"array\" then (.[$i].response_body // .[$i].body // \"\") else (.endpoints[$i].response_body // .endpoints[$i].body // \"\") end" "$TMP" 2>/dev/null || echo "")
    RESP_HEADERS_FIELD=$(jq -r "if \"$WRAP\"==\"array\" then (.[$i].response_headers // {}) else (.endpoints[$i].response_headers // {}) end" "$TMP" 2>/dev/null || echo "{}")

    # cacheable precondition
    CACHE_VERDICT="unknown"
    if echo "$RESP_HEADERS_FIELD" | grep -qiE 'cache-control.*(public|max-age=[1-9])'; then
      CACHE_VERDICT="confirmed"
    elif echo "$RESP_HEADERS_FIELD" | grep -qiE 'cache-control.*(no-store|no-cache|private)'; then
      CACHE_VERDICT="refuted"
    fi

    # auth_required precondition
    AUTH_VERDICT="unknown"
    UNAUTH_STATUS=$(jq -r "if \"$WRAP\"==\"array\" then (.[$i].unauth_status // .[$i].status // 0) else (.endpoints[$i].unauth_status // .endpoints[$i].status // 0) end" "$TMP" 2>/dev/null || echo "0")
    if [[ "$UNAUTH_STATUS" == "401" || "$UNAUTH_STATUS" == "403" ]]; then
      AUTH_VERDICT="confirmed"
    elif [[ "$UNAUTH_STATUS" == "200" ]]; then
      AUTH_VERDICT="refuted"
    fi

    INF_JSON=$(jq -n --arg host "$HOST" --arg url "$URL" --arg method "$METHOD" --arg role "$ROLE" \
                     --arg cache_v "$CACHE_VERDICT" --arg auth_v "$AUTH_VERDICT" --arg now "$NOW" \
                     --argjson precs "$PRECS" '
      [{
        id: ("INF-disc-"+($host|gsub("[.:]";"_"))+"-"+($url|gsub("[^a-zA-Z0-9]";"_"))+"-role"),
        stage: "discovery",
        claim: ("Endpoint "+$method+" "+$url+" role is "+$role),
        claim_type: "endpoint_role",
        derived_from: [("discovery/"+$host+"/endpoints.json")],
        confidence_prior: 0.80,
        confidence_posterior: 0.80,
        verdict: "confirmed",
        verified_at: $now,
        verifier: "pt-verify:cheap_grep"
      }]
      + ($precs | map(select(.claim_type=="precondition")) | map({
          id: ("INF-disc-"+($host|gsub("[.:]";"_"))+"-"+($url|gsub("[^a-zA-Z0-9]";"_"))+"-"+.id),
          stage: "discovery",
          claim: .claim,
          claim_type: "precondition",
          derived_from: [("discovery/"+$host+"/endpoints.json")],
          confidence_prior: 0.75,
          confidence_posterior: 0.75,
          verdict: .verdict,
          verified_at: $now,
          verifier: "pt-verify:cheap_grep"
        }))
      + (if $cache_v != "unknown" then [{
          id: ("INF-disc-"+($host|gsub("[.:]";"_"))+"-"+($url|gsub("[^a-zA-Z0-9]";"_"))+"-cacheable"),
          stage: "discovery",
          claim: "Response is cacheable",
          claim_type: "precondition",
          derived_from: [("discovery/"+$host+"/endpoints.json#response_headers")],
          confidence_prior: 0.85,
          confidence_posterior: 0.85,
          verdict: $cache_v,
          verified_at: $now,
          verifier: "pt-verify:cheap_grep"
        }] else [] end)
      + (if $auth_v != "unknown" then [{
          id: ("INF-disc-"+($host|gsub("[.:]";"_"))+"-"+($url|gsub("[^a-zA-Z0-9]";"_"))+"-auth_required"),
          stage: "discovery",
          claim: "Endpoint requires authentication",
          claim_type: "precondition",
          derived_from: [("discovery/"+$host+"/endpoints.json#unauth_status")],
          confidence_prior: 0.90,
          confidence_posterior: 0.90,
          verdict: $auth_v,
          verified_at: $now,
          verifier: "pt-verify:cheap_grep"
        }] else [] end)
    ')

    # Inject inferences into the endpoint record
    if [[ "$WRAP" == "array" ]]; then
      jq --argjson inf "$INF_JSON" ".[$i].inferences = \$inf" "$TMP" > "$TMP.new"
    else
      jq --argjson inf "$INF_JSON" ".endpoints[$i].inferences = \$inf" "$TMP" > "$TMP.new"
    fi
    mv "$TMP.new" "$TMP"

    CNT=$(echo "$INF_JSON" | jq 'length')
    TOTAL_INF=$((TOTAL_INF + CNT))
    CONFIRMED=$((CONFIRMED + $(echo "$INF_JSON" | jq '[.[] | select(.verdict=="confirmed")] | length')))
    REFUTED=$((REFUTED + $(echo "$INF_JSON" | jq '[.[] | select(.verdict=="refuted")] | length')))
    UNKNOWN=$((UNKNOWN + $(echo "$INF_JSON" | jq '[.[] | select(.verdict=="unknown")] | length')))
  done

  mv "$TMP" "$EP_FILE"
  echo "[discovery_verify] host=$HOST endpoints=$COUNT"
done

if [[ -x "$SCRIPT_DIR/accuracy_tracker_granular.sh" ]]; then
  bash "$SCRIPT_DIR/accuracy_tracker_granular.sh" stage_update discovery "$TOTAL_INF" "$CONFIRMED" "$REFUTED" "$UNKNOWN" || true
fi

echo "[discovery_verify] domain=$DOMAIN total_inferences=$TOTAL_INF confirmed=$CONFIRMED refuted=$REFUTED unknown=$UNKNOWN"
