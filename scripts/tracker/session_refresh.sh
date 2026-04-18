#!/usr/bin/env bash
set -euo pipefail

# session_refresh.sh - Auto-refresh authentication tokens
# Usage: session_refresh.sh <domain>

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$(realpath -m "${SCRIPT_DIR}/../../workspace")"

usage() {
  cat <<EOF
Usage: $(basename "$0") <domain>

Arguments:
  domain    Target domain

Reads:
  workspace/sessions/<domain>/sessions.json

For each session:
  - Decodes JWT exp claim
  - If token expires within 5 minutes, uses refresh_token to refresh
  - Writes updated token back to sessions.json
  - Warns to stderr on failure

Exit codes:
  0  Success (all sessions OK or refreshed)
  1  Error (could not load sessions or critical failure)
EOF
}

if [[ $# -lt 1 ]]; then
  echo "[ERROR] Missing required argument: domain" >&2
  usage >&2
  exit 1
fi

DOMAIN="$1"
SESSIONS_DIR="${WORKSPACE}/sessions/${DOMAIN}"
SESSIONS_FILE="${SESSIONS_DIR}/sessions.json"

if [[ ! -f "$SESSIONS_FILE" ]]; then
  echo "[ERROR] Sessions file not found: $SESSIONS_FILE" >&2
  exit 1
fi

NOW="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
NOW_EPOCH="$(date -u +%s)"

python3 - <<PYEOF
import json, sys, os, base64, time, subprocess, urllib.request, urllib.error

sessions_file = "${SESSIONS_FILE}"
now = "${NOW}"
now_epoch = int("${NOW_EPOCH}")
domain = "${DOMAIN}"
REFRESH_WINDOW = 300  # 5 minutes

def decode_jwt_exp(token):
    """Decode JWT payload and return exp field (epoch int), or None on failure."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        # Add padding
        payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        return payload.get("exp")
    except Exception:
        return None

def refresh_token(session):
    """Attempt to refresh token using refresh_endpoint and refresh_token."""
    refresh_ep = session.get("refresh_endpoint", "")
    rt = session.get("refresh_token", "")

    if not refresh_ep or not rt:
        return None, "No refresh_endpoint or refresh_token configured"

    payload = json.dumps({"refresh_token": rt}).encode("utf-8")
    req = urllib.request.Request(
        refresh_ep,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            new_token = body.get("access_token") or body.get("token") or body.get("jwt")
            new_rt    = body.get("refresh_token", rt)
            return (new_token, new_rt), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except Exception as ex:
        return None, str(ex)

with open(sessions_file) as f:
    data = json.load(f)

sessions = data.get("sessions", [])
if not isinstance(sessions, list):
    sessions = [sessions]

results = []
changed = False

for session in sessions:
    session_id   = session.get("id", session.get("name", "unnamed"))
    access_token = session.get("access_token") or session.get("token") or session.get("jwt", "")

    result_entry = {
        "session_id": session_id,
        "action":     "ok",
        "message":    "Token valid"
    }

    if not access_token:
        result_entry["action"]  = "skip"
        result_entry["message"] = "No access_token found in session"
        results.append(result_entry)
        continue

    exp = decode_jwt_exp(access_token)

    if exp is None:
        # Non-JWT token; check expires_at field if present
        expires_at_str = session.get("expires_at", "")
        if expires_at_str:
            try:
                from datetime import datetime, timezone
                dt = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                exp = int(dt.timestamp())
            except Exception:
                exp = None

    if exp is not None:
        time_left = exp - now_epoch
        result_entry["expires_in_seconds"] = time_left

        if time_left <= REFRESH_WINDOW:
            # Needs refresh
            if time_left <= 0:
                result_entry["message"] = "Token expired"
            else:
                result_entry["message"] = f"Token expires in {time_left}s (within refresh window)"

            new_tokens, err = refresh_token(session)
            if err:
                print(f"[WARN] Failed to refresh session '{session_id}': {err}", file=sys.stderr)
                result_entry["action"]  = "refresh_failed"
                result_entry["error"]   = err
            else:
                new_access, new_rt = new_tokens
                if new_access:
                    for key in ("access_token", "token", "jwt"):
                        if key in session:
                            session[key] = new_access
                            break
                    else:
                        session["access_token"] = new_access
                    if "refresh_token" in session:
                        session["refresh_token"] = new_rt
                    session["refreshed_at"] = now
                    changed = True
                    result_entry["action"]  = "refreshed"
                    result_entry["message"] = "Token successfully refreshed"
                else:
                    result_entry["action"]  = "refresh_failed"
                    result_entry["error"]   = "Refresh response missing token"
                    print(f"[WARN] Session '{session_id}': refresh response had no token", file=sys.stderr)
    else:
        result_entry["message"] = "Token has no exp claim; skipping expiry check"

    results.append(result_entry)

if changed:
    data["sessions"]    = sessions
    data["updated_at"]  = now
    with open(sessions_file, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")

print(json.dumps({
    "status": "ok",
    "domain": domain,
    "sessions_checked": len(results),
    "changed": changed,
    "results": results,
    "checked_at": now
}, indent=2))
PYEOF
