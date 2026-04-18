#!/usr/bin/env bash
# recon_verify.sh — Recon 段階の cheap_grep / cheap_http 検証
# Usage:
#   recon_verify.sh <domain> [--mode cheap_grep|cheap_http|all]
#
# 読み込み: workspace/programs/<domain>/recon/{alive_hosts.json,tech_stack.json,assets.json}
# 出力: 同ディレクトリの assets.json に inferences[] を追記 (冪等)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CATALOG="$PROJECT_ROOT/references/verify/cheap_check_catalog.md"
METRICS="$PROJECT_ROOT/workspace/metrics/hypothesis_accuracy.json"

DOMAIN="${1:-}"
MODE="all"
shift || true
while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    *) echo "[ERROR] Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$DOMAIN" ]]; then
  echo "Usage: recon_verify.sh <domain> [--mode cheap_grep|cheap_http|all]" >&2
  exit 1
fi

RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
ASSETS="$RECON_DIR/assets.json"
ALIVE="$RECON_DIR/alive_hosts.json"
TECH="$RECON_DIR/tech_stack.json"

if [[ ! -d "$RECON_DIR" ]]; then
  echo "[ERROR] Recon dir missing: $RECON_DIR" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
TMP_INF="$(mktemp)"
trap 'rm -f "$TMP_INF"' EXIT

echo "[]" > "$TMP_INF"

add_inference() {
  local claim_type="$1" claim="$2" prior="$3" verdict="$4" signal="$5" cheap="$6" derived="$7"
  local id="INF-recon-$(jq 'length' "$TMP_INF")"
  jq --arg id "$id" --arg claim "$claim" --arg ct "$claim_type" \
     --arg prior "$prior" --arg verdict "$verdict" --arg signal "$signal" \
     --arg cheap "$cheap" --arg now "$NOW" --arg derived "$derived" \
     '. += [{
        id: $id,
        stage: "recon",
        claim: $claim,
        claim_type: $ct,
        derived_from: ($derived | split(",")),
        confidence_prior: ($prior|tonumber),
        confidence_posterior: ($prior|tonumber),
        falsification: {cheap_check: $cheap, expected_true_signal: $signal},
        evidence: [],
        verdict: $verdict,
        verified_at: $now,
        verifier: "pt-verify:cheap_grep"
      }]' "$TMP_INF" > "$TMP_INF.new"
  mv "$TMP_INF.new" "$TMP_INF"
}

# ---- Mode: cheap_grep against alive_hosts.json + tech_stack.json ----
if [[ "$MODE" == "cheap_grep" || "$MODE" == "all" ]]; then

  # Framework: Express
  if [[ -f "$ALIVE" ]] && grep -qi 'X-Powered-By.*Express' "$ALIVE" 2>/dev/null; then
    add_inference "framework" "Target uses Express/Node.js" "0.85" "confirmed" \
      "X-Powered-By: Express header detected" "grep:'X-Powered-By: Express'@recon/alive_hosts.json" "recon/alive_hosts.json"
  fi

  # Framework: Next.js
  if [[ -f "$ALIVE" ]] && grep -qi 'X-Powered-By.*Next' "$ALIVE" 2>/dev/null; then
    add_inference "framework" "Target uses Next.js" "0.85" "confirmed" \
      "X-Powered-By: Next.js header detected" "grep:'X-Powered-By: Next'@recon/alive_hosts.json" "recon/alive_hosts.json"
  fi

  # Framework: Rails (tech_stack or server header)
  if { [[ -f "$TECH" ]] && grep -qi 'rails\|ruby\|passenger\|puma' "$TECH" 2>/dev/null; } \
     || { [[ -f "$ALIVE" ]] && grep -qiE '^\s*"server":\s*".*(passenger|puma)' "$ALIVE" 2>/dev/null; }; then
    add_inference "framework" "Target likely runs Ruby on Rails" "0.70" "unknown" \
      "Rails/Ruby/Passenger/Puma signature present" "head:/rails/info/routes" "recon/tech_stack.json"
  fi

  # Framework: Django
  if [[ -f "$ALIVE" ]] && grep -qi 'csrftoken\|django' "$ALIVE" 2>/dev/null; then
    add_inference "framework" "Target uses Django" "0.80" "confirmed" \
      "csrftoken cookie or Django string detected" "grep:'csrftoken|django'@recon/alive_hosts.json" "recon/alive_hosts.json"
  fi

  # Framework: Spring Boot
  if [[ -f "$TECH" ]] && grep -qi 'spring\|tomcat\|actuator' "$TECH" 2>/dev/null; then
    add_inference "framework" "Target likely runs Spring Boot" "0.70" "unknown" \
      "Spring/Tomcat signature present" "head:/actuator" "recon/tech_stack.json"
  fi
fi

# ---- Mode: cheap_http for unknown-verdict framework inferences ----
if [[ "$MODE" == "cheap_http" || "$MODE" == "all" ]]; then
  # Pick the top alive host to probe
  TOP_HOST=""
  if [[ -f "$ALIVE" ]]; then
    TOP_HOST="$(jq -r 'if type=="array" then .[0].url // .[0].host // empty
                       elif type=="object" and (.hosts? // false) then .hosts[0].url // .hosts[0].host // empty
                       else empty end' "$ALIVE" 2>/dev/null || true)"
  fi

  if [[ -n "$TOP_HOST" ]]; then
    TOP_HOST="${TOP_HOST%/}"
    # Ensure scheme
    [[ "$TOP_HOST" =~ ^https?:// ]] || TOP_HOST="https://$TOP_HOST"

    probe() {
      local path="$1"
      curl -skL --max-time 8 -o /dev/null -w "%{http_code}" "$TOP_HOST$path" 2>/dev/null || echo "000"
    }

    # Rails /rails/info/routes
    if jq -e '.[] | select(.claim_type=="framework" and .verdict=="unknown" and (.claim|test("Rails")))' "$TMP_INF" >/dev/null 2>&1; then
      CODE="$(probe '/rails/info/routes')"
      VERDICT="unknown"
      [[ "$CODE" == "200" || "$CODE" == "403" ]] && VERDICT="confirmed"
      [[ "$CODE" == "404" ]] && VERDICT="refuted"
      jq --arg v "$VERDICT" --arg code "$CODE" --arg now "$NOW" \
         '(.[] | select(.claim_type=="framework" and (.claim|test("Rails")))) |= (
            .verdict = $v
            | .verified_at = $now
            | .verifier = "pt-verify:cheap_http"
            | .evidence += [{ref:"HEAD /rails/info/routes", excerpt:("status="+$code), supports:($v=="confirmed")}]
         )' "$TMP_INF" > "$TMP_INF.new" && mv "$TMP_INF.new" "$TMP_INF"
    fi

    # Spring Boot /actuator
    if jq -e '.[] | select(.claim_type=="framework" and .verdict=="unknown" and (.claim|test("Spring")))' "$TMP_INF" >/dev/null 2>&1; then
      CODE="$(probe '/actuator')"
      VERDICT="unknown"
      [[ "$CODE" == "200" || "$CODE" == "401" || "$CODE" == "403" ]] && VERDICT="confirmed"
      [[ "$CODE" == "404" ]] && VERDICT="refuted"
      jq --arg v "$VERDICT" --arg code "$CODE" --arg now "$NOW" \
         '(.[] | select(.claim_type=="framework" and (.claim|test("Spring")))) |= (
            .verdict = $v
            | .verified_at = $now
            | .verifier = "pt-verify:cheap_http"
            | .evidence += [{ref:"HEAD /actuator", excerpt:("status="+$code), supports:($v=="confirmed")}]
         )' "$TMP_INF" > "$TMP_INF.new" && mv "$TMP_INF.new" "$TMP_INF"
    fi
  fi
fi

# ---- Archetype inferences (cheap_grep only, needs discovery data too) ----
DISC_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
if [[ -d "$DISC_DIR" ]]; then
  # SaaS multi-tenant
  if find "$DISC_DIR" -name 'endpoints.json' -exec grep -qlE '/(tenants|orgs|organizations|workspaces)/' {} + 2>/dev/null; then
    add_inference "archetype" "Target is a SaaS multi-tenant application" "0.80" "confirmed" \
      "Tenant/Org endpoint paths observed" "grep:'/(tenants|orgs|organizations|workspaces)/'@discovery/*/endpoints.json" \
      "discovery/*/endpoints.json"
  fi
  # Ecommerce
  if find "$DISC_DIR" -name 'endpoints.json' -exec grep -qlE '/(cart|checkout|orders|products|inventory)/' {} + 2>/dev/null; then
    add_inference "archetype" "Target is an ecommerce application" "0.75" "confirmed" \
      "Cart/Checkout/Orders endpoints observed" "grep:'/(cart|checkout|orders|products)/'@discovery/*/endpoints.json" \
      "discovery/*/endpoints.json"
  fi
  # Fintech
  if find "$DISC_DIR" -name 'endpoints.json' -exec grep -qlE '/(balance|transfer|payout|transaction|withdraw|deposit)/' {} + 2>/dev/null; then
    add_inference "archetype" "Target involves financial operations" "0.70" "confirmed" \
      "Financial endpoint paths observed" "grep:'/(balance|transfer|payout)/'@discovery/*/endpoints.json" \
      "discovery/*/endpoints.json"
  fi
  # AI integrated
  if find "$DISC_DIR" -name 'endpoints.json' -exec grep -qlE '/(chat|complete|generate|assistant|llm|ai)/' {} + 2>/dev/null; then
    add_inference "archetype" "Target has AI/LLM features" "0.75" "confirmed" \
      "AI/LLM endpoint paths observed" "grep:'/(chat|complete|generate|assistant)/'@discovery/*/endpoints.json" \
      "discovery/*/endpoints.json"
  fi
fi

# ---- Merge into assets.json (preserve existing keys) ----
if [[ -f "$ASSETS" ]]; then
  jq --slurpfile inf "$TMP_INF" '.inferences = $inf[0]' "$ASSETS" > "$ASSETS.new"
  mv "$ASSETS.new" "$ASSETS"
else
  jq --slurpfile inf "$TMP_INF" '{domain: "'"$DOMAIN"'", inferences: $inf[0]}' <(echo '{}') > "$ASSETS"
fi

TOTAL=$(jq 'length' "$TMP_INF")
CONFIRMED=$(jq '[.[] | select(.verdict=="confirmed")] | length' "$TMP_INF")
REFUTED=$(jq '[.[] | select(.verdict=="refuted")] | length' "$TMP_INF")
UNKNOWN=$(jq '[.[] | select(.verdict=="unknown")] | length' "$TMP_INF")

# Update granular metrics
if [[ -x "$SCRIPT_DIR/accuracy_tracker_granular.sh" ]]; then
  bash "$SCRIPT_DIR/accuracy_tracker_granular.sh" stage_update recon "$TOTAL" "$CONFIRMED" "$REFUTED" "$UNKNOWN" || true
fi

echo "[recon_verify] domain=$DOMAIN inferences=$TOTAL confirmed=$CONFIRMED refuted=$REFUTED unknown=$UNKNOWN"
echo "[recon_verify] output: $ASSETS"
