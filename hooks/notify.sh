#!/usr/bin/env bash
set -euo pipefail

# notify.sh
# Usage: notify.sh [message]
# Sends a notification via Slack webhook if BB_SLACK_WEBHOOK is set,
# otherwise prints to stdout.
# Falls back to reading from stdin if no argument is provided.

# Determine message source
if [[ $# -ge 1 ]]; then
  MESSAGE="$*"
elif [[ ! -t 0 ]]; then
  # Read from stdin if it's not a terminal
  MESSAGE="$(cat)"
else
  MESSAGE=""
fi

if [[ -z "$MESSAGE" ]]; then
  echo "[BB-NOTIFY] (no message)" >&1
  exit 0
fi

TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

if [[ -n "${BB_SLACK_WEBHOOK:-}" ]]; then
  PAYLOAD="$(python3 -c "
import json, sys
msg = sys.argv[1]
ts  = sys.argv[2]
payload = {
    'text': f'[BB-Hunter] {ts}',
    'attachments': [
        {
            'color': '#ff4444',
            'text': msg,
            'footer': 'bb-hunter',
            'ts': ts
        }
    ]
}
print(json.dumps(payload))
" "$MESSAGE" "$TIMESTAMP")"

  curl -s -X POST \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD" \
    "${BB_SLACK_WEBHOOK}" \
    > /dev/null
else
  echo "[BB-NOTIFY] ${TIMESTAMP} ${MESSAGE}"
fi

exit 0
