#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain (used for context)"
    echo "  output_dir  - Directory containing alive_hosts.json"
    echo ""
    echo "Input:  <output_dir>/alive_hosts.json"
    echo "Output: <output_dir>/websocket_endpoints.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

INPUT_FILE="$OUTPUT_DIR/alive_hosts.json"

if [[ ! -f "$INPUT_FILE" ]]; then
    echo "[ERROR] Input file not found: $INPUT_FILE" >&2
    echo "        Run dns_resolve.sh first." >&2
    exit 1
fi

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is required." >&2
    exit 1
fi

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

URLS_FILE="$TMPDIR_WORK/urls.txt"

python3 - "$INPUT_FILE" "$URLS_FILE" <<'PYEOF'
import sys
import json

input_file = sys.argv[1]
output_file = sys.argv[2]

urls = []
with open(input_file) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            url = obj.get("url") or obj.get("input") or obj.get("host")
            if url:
                urls.append(url.rstrip("/"))
        except json.JSONDecodeError:
            continue

with open(output_file, "w") as f:
    f.write("\n".join(urls))

print(f"[*] Probing {len(urls)} hosts for WebSocket/SSE endpoints")
PYEOF

WEBSOCKET_PATHS=(
    "/ws"
    "/websocket"
    "/wss"
    "/socket"
    "/socket.io/"
    "/socket.io/?EIO=4&transport=websocket"
    "/realtime"
    "/rt"
    "/hub"
    "/signalr"
    "/live"
    "/stream"
    "/events"
    "/subscribe"
    "/push"
    "/notify"
    "/ws/v1"
    "/api/ws"
    "/api/socket"
    "/cable"
    "/action_cable"
    "/chat"
    "/notifications"
)

SSE_PATHS=(
    "/events"
    "/sse"
    "/stream"
    "/api/events"
    "/api/stream"
    "/api/sse"
    "/live"
    "/feed"
    "/updates"
)

FINDINGS_FILE="$TMPDIR_WORK/findings.ndjson"
touch "$FINDINGS_FILE"

probe_websocket() {
    local base_url="$1"
    local path="$2"
    local full_url="${base_url}${path}"

    # Convert http/https to ws/wss for display
    local ws_url
    ws_url=$(echo "$full_url" | sed 's|^https://|wss://|; s|^http://|ws://|')

    # Send WebSocket upgrade request via curl
    local response_headers
    response_headers=$(curl -s \
        --max-time 10 \
        --connect-timeout 5 \
        -i \
        -N \
        -H "Connection: Upgrade" \
        -H "Upgrade: websocket" \
        -H "Sec-WebSocket-Version: 13" \
        -H "Sec-WebSocket-Key: $(python3 -c 'import base64,os; print(base64.b64encode(os.urandom(16)).decode())')" \
        -H "Host: $(echo "$full_url" | python3 -c 'import sys,urllib.parse; print(urllib.parse.urlparse(sys.stdin.read().strip()).netloc)')" \
        "$full_url" 2>/dev/null | head -50 || echo "")

    local status_line
    status_line=$(echo "$response_headers" | head -1 | tr -d '\r')

    local is_ws=false
    local ws_type="unknown"

    if echo "$response_headers" | grep -qi "101 Switching Protocols"; then
        is_ws=true
        ws_type="websocket"
    elif echo "$response_headers" | grep -qi "Upgrade: websocket"; then
        is_ws=true
        ws_type="websocket"
    elif echo "$response_headers" | grep -qi "websocket"; then
        is_ws=true
        ws_type="websocket_hint"
    fi

    if [[ "$is_ws" == "true" ]]; then
        echo "[FOUND] WebSocket: $ws_url"
        echo "{\"url\":\"$full_url\",\"ws_url\":\"$ws_url\",\"path\":\"$path\",\"type\":\"$ws_type\",\"status\":\"$status_line\"}" >> "$FINDINGS_FILE"
    fi
}

probe_sse() {
    local base_url="$1"
    local path="$2"
    local full_url="${base_url}${path}"

    local response_file
    response_file="$(mktemp)"

    local http_code
    http_code=$(curl -s \
        --max-time 8 \
        --connect-timeout 5 \
        -H "Accept: text/event-stream" \
        -H "Cache-Control: no-cache" \
        -o "$response_file" \
        -w "%{http_code}" \
        "$full_url" 2>/dev/null || echo "000")

    local content_type
    content_type=$(curl -s -o /dev/null -w "%{content_type}" \
        --max-time 5 --connect-timeout 3 \
        -H "Accept: text/event-stream" \
        "$full_url" 2>/dev/null || echo "")

    local is_sse=false

    if [[ "$http_code" == "200" ]]; then
        if echo "$content_type" | grep -qi "event-stream"; then
            is_sse=true
        elif [[ -s "$response_file" ]] && head -c 100 "$response_file" | grep -q "^data:"; then
            is_sse=true
        fi
    fi

    if [[ "$is_sse" == "true" ]]; then
        echo "[FOUND] SSE endpoint: $full_url"
        echo "{\"url\":\"$full_url\",\"path\":\"$path\",\"type\":\"sse\",\"http_code\":$http_code,\"content_type\":\"$content_type\"}" >> "$FINDINGS_FILE"
    fi

    rm -f "$response_file"
}

echo "[*] Probing WebSocket paths..."
while IFS= read -r base_url; do
    [[ -z "$base_url" ]] && continue
    for path in "${WEBSOCKET_PATHS[@]}"; do
        probe_websocket "$base_url" "$path" &
    done
done < "$URLS_FILE"

wait

echo "[*] Probing SSE paths..."
while IFS= read -r base_url; do
    [[ -z "$base_url" ]] && continue
    for path in "${SSE_PATHS[@]}"; do
        probe_sse "$base_url" "$path" &
    done
done < "$URLS_FILE"

wait

python3 - "$FINDINGS_FILE" "$DOMAIN" "$OUTPUT_DIR/websocket_endpoints.json" <<'PYEOF'
import sys
import json

findings_file = sys.argv[1]
domain = sys.argv[2]
out_file = sys.argv[3]

findings = []
try:
    with open(findings_file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                findings.append(json.loads(line))
            except json.JSONDecodeError:
                continue
except FileNotFoundError:
    pass

ws_endpoints = [f for f in findings if f.get("type") in ("websocket", "websocket_hint")]
sse_endpoints = [f for f in findings if f.get("type") == "sse"]

output = {
    "domain": domain,
    "summary": {
        "websocket_endpoints": len(ws_endpoints),
        "sse_endpoints": len(sse_endpoints),
        "total": len(findings)
    },
    "websocket_endpoints": ws_endpoints,
    "sse_endpoints": sse_endpoints,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] WebSocket/SSE: {len(ws_endpoints)} WS, {len(sse_endpoints)} SSE endpoint(s)")
PYEOF

echo "[+] WebSocket discovery complete."
echo "    Output: $OUTPUT_DIR/websocket_endpoints.json"
exit 0
