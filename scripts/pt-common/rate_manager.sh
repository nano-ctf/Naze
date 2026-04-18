#!/usr/bin/env bash
set -euo pipefail

# rate_manager.sh - Dynamic rate limit management
# Usage: rate_manager.sh <subcommand> [args...]
#
# Subcommands:
#   get <host>               Print current RPS for host
#   adjust <host> <direction> Adjust RPS (direction: up|down)
#   reset <host>             Remove host override (revert to default)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RATE_FILE="${SCRIPT_DIR}/../../workspace/config/rate_limits.json"
RATE_FILE="$(realpath -m "$RATE_FILE")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <subcommand> [args]

Subcommands:
  get <host>                  Get current RPS for <host>
  adjust <host> <direction>   Adjust RPS for <host> (direction: up|down)
  reset <host>                Remove per-host override for <host>

The configuration is stored in:
  $RATE_FILE
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing subcommand." >&2
  usage >&2
  exit 1
fi

SUBCMD="$1"
shift

# Ensure config file exists
if [[ ! -f "$RATE_FILE" ]]; then
  echo "[ERROR] Rate limits config not found: $RATE_FILE" >&2
  exit 1
fi

case "$SUBCMD" in

  get)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'get' requires <host>" >&2
      usage >&2
      exit 1
    fi
    HOST="$1"

    python3 - <<PYEOF
import json, sys

with open("${RATE_FILE}", "r") as f:
    cfg = json.load(f)

default_rps = cfg.get("default", {}).get("requests_per_second", 10)
overrides = cfg.get("per_host_overrides", {})
host = "${HOST}"

if host in overrides:
    rps = overrides[host].get("requests_per_second", default_rps)
    source = "per_host_override"
else:
    rps = default_rps
    source = "default"

print(json.dumps({
    "host": host,
    "requests_per_second": rps,
    "source": source
}, indent=2))
PYEOF
    ;;

  adjust)
    if [[ $# -lt 2 ]]; then
      echo "[ERROR] 'adjust' requires <host> <direction>" >&2
      usage >&2
      exit 1
    fi
    HOST="$1"
    DIRECTION="$2"

    if [[ "$DIRECTION" != "up" && "$DIRECTION" != "down" ]]; then
      echo "[ERROR] direction must be 'up' or 'down', got: $DIRECTION" >&2
      exit 1
    fi

    UPDATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

    python3 - <<PYEOF
import json, sys, math

with open("${RATE_FILE}", "r") as f:
    cfg = json.load(f)

default_rps = cfg.get("default", {}).get("requests_per_second", 10)
adaptive = cfg.get("adaptive", {})
min_rps = adaptive.get("min_rps", 1)
max_rps = adaptive.get("max_rps", 20)
overrides = cfg.setdefault("per_host_overrides", {})

host = "${HOST}"
direction = "${DIRECTION}"
updated_at = "${UPDATED_AT}"

# Get current RPS for this host
current_rps = overrides.get(host, {}).get("requests_per_second", default_rps) \
    if isinstance(overrides.get(host, None), dict) else default_rps

if direction == "down":
    new_rps = max(min_rps, current_rps / 2.0)
else:  # up
    new_rps = min(max_rps, current_rps * 1.5)

# Round to 2 decimal places, but use int if whole number
new_rps = round(new_rps, 2)
if new_rps == int(new_rps):
    new_rps = int(new_rps)

overrides[host] = {
    "requests_per_second": new_rps,
    "updated_at": updated_at
}

with open("${RATE_FILE}", "w") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")

print(json.dumps({
    "host": host,
    "direction": direction,
    "previous_rps": current_rps,
    "new_rps": new_rps,
    "min_rps": min_rps,
    "max_rps": max_rps,
    "updated_at": updated_at
}, indent=2))
PYEOF
    ;;

  reset)
    if [[ $# -lt 1 ]]; then
      echo "[ERROR] 'reset' requires <host>" >&2
      usage >&2
      exit 1
    fi
    HOST="$1"

    python3 - <<PYEOF
import json, sys

with open("${RATE_FILE}", "r") as f:
    cfg = json.load(f)

overrides = cfg.setdefault("per_host_overrides", {})
host = "${HOST}"

if host in overrides:
    removed = overrides.pop(host)
    with open("${RATE_FILE}", "w") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(json.dumps({
        "host": host,
        "action": "reset",
        "removed_override": removed,
        "now_using": "default"
    }, indent=2))
else:
    print(json.dumps({
        "host": host,
        "action": "reset",
        "message": "No override existed; already using default"
    }, indent=2))
PYEOF
    ;;

  *)
    echo "[ERROR] Unknown subcommand: $SUBCMD" >&2
    usage >&2
    exit 1
    ;;
esac

exit 0
