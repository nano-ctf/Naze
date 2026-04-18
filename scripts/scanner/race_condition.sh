#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] <target> <output_dir>

Test for race condition vulnerabilities using HTTP/2 single-packet attack.

Arguments:
  target       Target URL (state-changing endpoint)
  output_dir   Directory to store results

Options:
  -n <count>   Number of concurrent requests [default: 20]
  -m <method>  HTTP method [default: POST]
  -d <data>    POST body data
  -H <header>  Extra header (can be specified multiple times)
  -A <token>   Auth token (Bearer)
  -C <cookie>  Cookie string
  -h           Show this help message

Exit codes:
  0  Success
  1  General error
  3  Rate limit detected
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

N_REQUESTS=20
METHOD="POST"
POST_DATA=""
EXTRA_HEADERS=()
AUTH_TOKEN=""
COOKIE=""
TARGET=""
OUTPUT_DIR=""

while getopts ":n:m:d:H:A:C:h" opt; do
    case $opt in
        n) N_REQUESTS="$OPTARG" ;;
        m) METHOD="${OPTARG^^}" ;;
        d) POST_DATA="$OPTARG" ;;
        H) EXTRA_HEADERS+=("$OPTARG") ;;
        A) AUTH_TOKEN="$OPTARG" ;;
        C) COOKIE="$OPTARG" ;;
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
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is not installed or not in PATH." >&2
    exit 5
fi

if ! command -v curl &>/dev/null; then
    echo "[ERROR] curl is not installed or not in PATH." >&2
    exit 5
fi

mkdir -p "$OUTPUT_DIR"
RESULT_FILE="$OUTPUT_DIR/race_results.json"
RESPONSES_DIR="$OUTPUT_DIR/race_responses"
mkdir -p "$RESPONSES_DIR"

# --- Check for h2 library (for HTTP/2 single-packet attack) ---
H2_AVAILABLE=false
if python3 -c "import h2, hpack" &>/dev/null 2>&1; then
    H2_AVAILABLE=true
    echo "[INFO] h2 library available - using HTTP/2 single-packet attack" >&2
else
    echo "[WARN] h2 library not available - falling back to curl parallel requests" >&2
fi

RACE_RESULTS=()

if [[ "$H2_AVAILABLE" == "true" ]]; then
    # --- HTTP/2 Single-Packet Attack ---
    echo "[INFO] Executing HTTP/2 single-packet attack with $N_REQUESTS requests..." >&2

    # Build extra headers string for Python
    HEADERS_PY=""
    for H in "${EXTRA_HEADERS[@]}"; do
        KEY="${H%%:*}"
        VAL="${H#*: }"
        HEADERS_PY+="    '${KEY}': '${VAL}',"$'\n'
    done
    [[ -n "$AUTH_TOKEN" ]] && HEADERS_PY+="    'Authorization': 'Bearer ${AUTH_TOKEN}',"$'\n'
    [[ -n "$COOKIE" ]] && HEADERS_PY+="    'Cookie': '${COOKIE}',"$'\n'

    PYTHON_SCRIPT="$OUTPUT_DIR/h2_race.py"
    cat > "$PYTHON_SCRIPT" <<PYEOF
#!/usr/bin/env python3
"""HTTP/2 single-packet attack for race condition testing."""
import h2.connection
import h2.config
import h2.events
import socket
import ssl
import json
import time
import threading
from urllib.parse import urlparse

TARGET = "$TARGET"
N = $N_REQUESTS
METHOD = "$METHOD"
BODY = """$POST_DATA"""
OUTPUT_DIR = "$OUTPUT_DIR"

parsed = urlparse(TARGET)
host = parsed.hostname
port = parsed.port or (443 if parsed.scheme == "https" else 80)
path = parsed.path or "/"
if parsed.query:
    path += "?" + parsed.query

extra_headers = {
$HEADERS_PY
}

def create_ssl_context():
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def single_packet_attack():
    results = []
    try:
        sock = socket.create_connection((host, port), timeout=30)
        if parsed.scheme == "https":
            ctx = create_ssl_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)

        config = h2.config.H2Configuration(client_side=True, header_encoding='utf-8')
        conn = h2.connection.H2Connection(config=config)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send(65535))

        # Queue all N streams before sending
        for i in range(N):
            headers = [
                (':method', METHOD),
                (':path', path),
                (':scheme', parsed.scheme),
                (':authority', f'{host}:{port}'),
                ('content-type', 'application/x-www-form-urlencoded'),
                ('content-length', str(len(BODY.encode()))),
            ]
            for k, v in extra_headers.items():
                headers.append((k.lower(), v))

            stream_id = conn.get_next_available_stream_id()
            end_stream = not bool(BODY)
            conn.send_headers(stream_id, headers, end_stream=end_stream)
            if BODY:
                conn.send_data(stream_id, BODY.encode(), end_stream=True)

        # Send all queued frames in one shot (single packet)
        t_send = time.time()
        sock.sendall(conn.data_to_send(65535))
        t_sent = time.time()
        print(f"[INFO] All {N} requests sent in {t_sent - t_send:.4f}s", flush=True)

        # Collect responses
        responses = {}
        deadline = time.time() + 30
        while len(responses) < N and time.time() < deadline:
            data = sock.recv(65535)
            if not data:
                break
            events = conn.receive_data(data)
            sock.sendall(conn.data_to_send(65535))

            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    status = dict(event.headers).get(b':status', b'000').decode()
                    sid = event.stream_id
                    responses[sid] = {'status': status, 'body': b''}
                elif isinstance(event, h2.events.DataReceived):
                    sid = event.stream_id
                    conn.acknowledge_received_data(event.flow_controlled_length, sid)
                    if sid in responses:
                        responses[sid]['body'] += event.data
                elif isinstance(event, h2.events.StreamEnded):
                    sid = event.stream_id
                    if sid in responses:
                        body = responses[sid]['body'].decode('utf-8', errors='replace')
                        results.append({
                            'stream_id': sid,
                            'status': responses[sid]['status'],
                            'body_preview': body[:500],
                            'body_length': len(body)
                        })

        sock.close()
    except Exception as e:
        print(f"[ERROR] H2 attack failed: {e}", flush=True)

    return results

results = single_packet_attack()

# Analyze for race condition indicators
status_counts = {}
for r in results:
    s = r.get('status', '000')
    status_counts[s] = status_counts.get(s, 0) + 1

# Anomaly: more than 1 unique success (e.g., coupon applied twice)
race_detected = False
race_evidence = ""
success_count = status_counts.get('200', 0) + status_counts.get('201', 0)
if success_count > 1:
    # Check if bodies differ (indicating different state)
    bodies = [r.get('body_preview', '') for r in results if r.get('status') in ['200', '201']]
    unique_bodies = len(set(bodies))
    if unique_bodies > 1:
        race_detected = True
        race_evidence = f"Multiple success responses with different bodies: {unique_bodies} unique"
    elif success_count > N // 2:
        race_detected = True
        race_evidence = f"Unexpectedly high success rate: {success_count}/{N}"

output = {
    "method": "h2_single_packet",
    "target": TARGET,
    "requests_sent": N,
    "responses_received": len(results),
    "status_distribution": status_counts,
    "race_detected": race_detected,
    "race_evidence": race_evidence,
    "results": results[:50]  # cap at 50
}

with open(f"{OUTPUT_DIR}/h2_race_results.json", "w") as f:
    json.dump(output, f, indent=2, ensure_ascii=False)

print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

    RACE_OUTPUT=$(python3 "$PYTHON_SCRIPT" 2>"$OUTPUT_DIR/h2_race_stderr.log" || echo '{"error": "h2 attack failed"}')
    echo "$RACE_OUTPUT" > "$OUTPUT_DIR/h2_race_raw.json"
    RACE_RESULTS+=("$RACE_OUTPUT")

else
    # --- Fallback: curl parallel requests ---
    echo "[INFO] Executing curl parallel race attack with $N_REQUESTS requests..." >&2

    CURL_CONFIG="$OUTPUT_DIR/curl_race_config.txt"
    > "$CURL_CONFIG"

    CURL_BASE_ARGS=""
    [[ -n "$AUTH_TOKEN" ]] && CURL_BASE_ARGS+=" -H 'Authorization: Bearer $AUTH_TOKEN'"
    [[ -n "$COOKIE" ]] && CURL_BASE_ARGS+=" -b '$COOKIE'"
    for H in "${EXTRA_HEADERS[@]}"; do
        CURL_BASE_ARGS+=" -H '$H'"
    done

    for i in $(seq 1 "$N_REQUESTS"); do
        RESP_FILE="$RESPONSES_DIR/race_curl_${i}.txt"
        echo "url = \"$TARGET\"" >> "$CURL_CONFIG"
        echo "output = \"$RESP_FILE\"" >> "$CURL_CONFIG"
        [[ "$METHOD" != "GET" ]] && echo "request = \"$METHOD\"" >> "$CURL_CONFIG"
        [[ -n "$POST_DATA" ]] && echo "data = \"$POST_DATA\"" >> "$CURL_CONFIG"
        echo "write-out = \"%{http_code}\"" >> "$CURL_CONFIG"
        echo "" >> "$CURL_CONFIG"
    done

    START_TIME=$(date +%s%3N)
    curl --parallel --parallel-immediate --parallel-max "$N_REQUESTS" \
        -s -m 30 -K "$CURL_CONFIG" \
        > "$OUTPUT_DIR/curl_race_raw.txt" 2>"$OUTPUT_DIR/curl_race_stderr.log" || true
    END_TIME=$(date +%s%3N)
    ELAPSED=$((END_TIME - START_TIME))

    # Count status codes
    CODES=()
    for i in $(seq 1 "$N_REQUESTS"); do
        RESP_FILE="$RESPONSES_DIR/race_curl_${i}.txt"
        if [[ -f "$RESP_FILE" ]]; then
            # Try to extract status code from the write-out
            CODE=$(tail -c 3 "$RESP_FILE" 2>/dev/null || echo "000")
            CODES+=("$CODE")
        fi
    done

    python3 - <<PYEOF > "$OUTPUT_DIR/curl_race_results.json"
import json
import os

codes = "${CODES[*]:-}".split() if "${CODES[*]:-}" else []
status_counts = {}
for c in codes:
    c = c.strip()
    if c:
        status_counts[c] = status_counts.get(c, 0) + 1

success_count = status_counts.get('200', 0) + status_counts.get('201', 0)
race_detected = success_count > 1 and success_count > $N_REQUESTS // 2

output = {
    "method": "curl_parallel",
    "target": "$TARGET",
    "requests_sent": $N_REQUESTS,
    "elapsed_ms": $ELAPSED,
    "status_distribution": status_counts,
    "race_detected": race_detected,
    "race_evidence": f"Success rate: {success_count}/$N_REQUESTS" if race_detected else ""
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

    RACE_RESULTS+=("$(cat "$OUTPUT_DIR/curl_race_results.json")")
fi

# --- Build final JSON ---
python3 - <<PYEOF > "$RESULT_FILE"
import json
import os

race_file_h2 = "$OUTPUT_DIR/h2_race_results.json"
race_file_curl = "$OUTPUT_DIR/curl_race_results.json"

race_data = None
for f in [race_file_h2, race_file_curl]:
    if os.path.exists(f):
        with open(f) as fp:
            try:
                race_data = json.load(fp)
                break
            except:
                pass

if not race_data:
    race_data = {}

output = {
    "scan_type": "race_condition",
    "target": "$TARGET",
    "n_requests": $N_REQUESTS,
    "method": "$METHOD",
    "h2_available": $H2_AVAILABLE,
    "race_detected": race_data.get("race_detected", False),
    "race_evidence": race_data.get("race_evidence", ""),
    "status_distribution": race_data.get("status_distribution", {}),
    "details": race_data,
    "meta": {
        "responses_dir": "$RESPONSES_DIR"
    }
}
print(json.dumps(output, indent=2, ensure_ascii=False))
PYEOF

echo "[INFO] Results written to $RESULT_FILE" >&2
exit 0
