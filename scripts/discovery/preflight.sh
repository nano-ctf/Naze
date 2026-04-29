#!/usr/bin/env bash
# preflight.sh — Cheap pre-discovery filtering. Before launching expensive
# crawl/fuzz/JS-analysis on every alive_hosts entry, send 1 HEAD per host to:
#  - drop hosts that 404/connection-error on root
#  - drop static-only hosts (Content-Type: image/* / font/*) that have no
#    interactive surface
#  - flag hosts that look like CDN-only edges (no app behind them)
#  - reduce per-host weight for hosts with strict WAF (CloudFront/Akamai)
#
# Inputs:
#   --domain <domain>       (required)
#   --rate <req/sec>        (default 5)
#   --timeout <sec>         (default 5)
#
# Outputs:
#   workspace/programs/<domain>/discovery/preflight.json — per-host verdict
#   workspace/programs/<domain>/discovery/active_hosts.txt — filtered host list
#     (only hosts marked "discover": true)
#
# Discovery agent should iterate over active_hosts.txt (not alive_hosts.json)
# after this script runs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DOMAIN=""
RATE=5
TIMEOUT=5
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --rate) RATE="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    -h|--help) sed -n '1,22p' "$0"; exit 0 ;;
    *) DOMAIN="$1"; shift ;;
  esac
done

if [[ -z "$DOMAIN" ]]; then
  echo "Usage: $(basename "$0") <domain> [--rate N] [--timeout N]" >&2
  exit 1
fi

RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
DISC_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
OUTPUT="$DISC_DIR/preflight.json"
ACTIVE_LIST="$DISC_DIR/active_hosts.txt"
ALIVE_HOSTS="$RECON_DIR/alive_hosts.json"

if [[ ! -f "$ALIVE_HOSTS" ]]; then
  echo "[ERROR] alive_hosts.json not found: $ALIVE_HOSTS" >&2
  echo "       Run /recon first." >&2
  exit 1
fi

mkdir -p "$DISC_DIR"

# Extract host list (handle both array and {hosts: [...]} schemas)
HOSTS=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
if isinstance(d, list):
    for h in d:
        if isinstance(h, str): print(h)
        elif isinstance(h, dict): print(h.get("host") or h.get("url") or h.get("name") or "")
elif isinstance(d, dict):
    items = d.get("hosts") or d.get("alive") or []
    if isinstance(items, dict):
        for k in items: print(k)
    elif isinstance(items, list):
        for h in items:
            if isinstance(h, str): print(h)
            elif isinstance(h, dict): print(h.get("host") or h.get("url") or h.get("name") or "")
' "$ALIVE_HOSTS" | grep -v '^$' | sort -u)

if [[ -z "$HOSTS" ]]; then
  echo "[ERROR] no hosts extracted from $ALIVE_HOSTS" >&2
  exit 1
fi

TOTAL=$(echo "$HOSTS" | wc -l)
echo "[preflight] $TOTAL hosts → probing at $RATE req/sec, ${TIMEOUT}s timeout" >&2

# Use httpx if available, else curl loop
if command -v httpx >/dev/null 2>&1; then
  echo "$HOSTS" | sed 's|^|https://|' | httpx \
    -silent -no-color \
    -timeout "$TIMEOUT" -rate-limit "$RATE" \
    -status-code -content-type -content-length -title -tech-detect \
    -follow-redirects -location \
    -json \
    > "$DISC_DIR/preflight_raw.jsonl" 2>/dev/null || true
else
  echo "[preflight] httpx not found, falling back to curl (slower)" >&2
  : > "$DISC_DIR/preflight_raw.jsonl"
  while IFS= read -r h; do
    [[ -z "$h" ]] && continue
    URL="https://$h"
    RESP=$(curl -sS -I -L --max-time "$TIMEOUT" "$URL" 2>/dev/null || echo "")
    STATUS=$(echo "$RESP" | grep -oE '^HTTP/[0-9.]+ [0-9]+' | tail -1 | awk '{print $2}' || echo "0")
    CT=$(echo "$RESP" | grep -i '^content-type:' | head -1 | awk -F': ' '{print $2}' | tr -d '\r\n' || echo "")
    SERVER=$(echo "$RESP" | grep -i '^server:' | head -1 | awk -F': ' '{print $2}' | tr -d '\r\n' || echo "")
    python3 -c "import json; print(json.dumps({'url': '$URL', 'host': '$h', 'status_code': int('$STATUS' or '0'), 'content_type': '''$CT''', 'webserver': '''$SERVER'''}))" >> "$DISC_DIR/preflight_raw.jsonl"
    sleep "$(python3 -c "print(1/$RATE)")"
  done <<< "$HOSTS"
fi

# Apply preflight verdicts
python3 - "$DISC_DIR/preflight_raw.jsonl" "$OUTPUT" "$ACTIVE_LIST" <<'PYEOF'
import json
import sys
from datetime import datetime, timezone

raw_path, output, active_list = sys.argv[1:4]

results = []
with open(raw_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue

# Verdict rules
def verdict(r):
    status = r.get("status_code", 0)
    ct = (r.get("content_type") or "").lower()
    server = (r.get("webserver") or "").lower()
    title = (r.get("title") or "").lower()
    tech = r.get("tech") or []
    if isinstance(tech, str):
        tech = [tech]
    tech_lower = [t.lower() for t in tech]

    reasons = []
    discover = True
    weight = 1.0

    # Drop: connection error / DNS fail
    if status == 0:
        return {"discover": False, "weight": 0, "reasons": ["connection_error_or_dns_fail"]}

    # Drop: 4xx/5xx on root (probably no interactive surface)
    if 400 <= status < 600 and status not in (401, 403):
        # 401/403 are often interesting (auth-protected = real app)
        return {"discover": False, "weight": 0, "reasons": [f"status_{status}_no_app"]}

    # Drop: static-only content types
    if any(p in ct for p in ("image/", "font/", "audio/", "video/", "application/pdf", "application/octet-stream")):
        return {"discover": False, "weight": 0, "reasons": [f"static_content_type_{ct[:30]}"]}

    # Lower weight: looks like static landing
    if status == 200 and "text/html" in ct and (r.get("content_length", 0) or 0) < 500:
        weight = 0.5
        reasons.append("small_html_landing")

    # Lower weight: WAF/CDN-heavy (still discover, but reduced priority)
    if any(c in server for c in ("cloudfront", "akamai", "fastly", "cloudflare")):
        weight = max(weight, 0.7)  # don't drop, just lower priority slightly
        reasons.append(f"cdn_edge_{server[:30]}")

    # Boost: 401/403 (auth-protected = high-value)
    if status in (401, 403):
        weight = 1.2
        reasons.append(f"auth_protected_{status}")

    # Boost: API endpoint indicators
    if "application/json" in ct or any(k in title for k in ("api", "swagger", "graphql")) or any(k in tech_lower for k in ("graphql", "swagger")):
        weight = max(weight, 1.3)
        reasons.append("api_indicator")

    return {"discover": discover, "weight": round(weight, 2), "reasons": reasons or ["default_active"]}

verdicts = []
active = []
counts = {"discover_yes": 0, "discover_no": 0, "boosted": 0, "lowered": 0, "static_dropped": 0, "auth_protected": 0}
for r in results:
    v = verdict(r)
    rec = {**r, **v}
    verdicts.append(rec)
    if v["discover"]:
        counts["discover_yes"] += 1
        host = r.get("host") or r.get("url", "").split("//")[-1].split("/")[0]
        active.append(host)
        if v["weight"] > 1.0:
            counts["boosted"] += 1
        elif v["weight"] < 1.0:
            counts["lowered"] += 1
    else:
        counts["discover_no"] += 1
        if any("static" in r for r in v["reasons"]):
            counts["static_dropped"] += 1
    if any("auth_protected" in r for r in v["reasons"]):
        counts["auth_protected"] += 1

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
out = {
    "generated_at": now,
    "total_probed": len(results),
    "active_count": counts["discover_yes"],
    "dropped_count": counts["discover_no"],
    "summary": counts,
    "results": verdicts,
}
with open(output, "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

with open(active_list, "w", encoding="utf-8") as fh:
    for h in sorted(set(active)):
        fh.write(h + "\n")

print(f"[preflight] total={len(results)} discover={counts['discover_yes']} dropped={counts['discover_no']} "
      f"boosted={counts['boosted']} lowered={counts['lowered']} auth_protected={counts['auth_protected']}", file=sys.stderr)
print(f"[preflight] active hosts list → {active_list}", file=sys.stderr)
PYEOF
