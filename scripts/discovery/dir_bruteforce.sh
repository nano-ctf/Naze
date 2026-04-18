#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <domain> <output_dir>"
    echo ""
    echo "  domain      - Target domain to bruteforce"
    echo "  output_dir  - Directory to store output"
    echo ""
    echo "Output: <output_dir>/dir_results.json"
    exit 1
}

if [[ $# -lt 2 ]]; then
    usage
fi

DOMAIN="$1"
OUTPUT_DIR="$2"

if ! command -v python3 &>/dev/null; then
    echo "[ERROR] python3 is required." >&2
    exit 1
fi

HAVE_FEROXBUSTER=false
HAVE_FFUF=false

if command -v feroxbuster &>/dev/null; then
    HAVE_FEROXBUSTER=true
else
    echo "[WARN] feroxbuster not found" >&2
fi

if command -v ffuf &>/dev/null; then
    HAVE_FFUF=true
else
    echo "[WARN] ffuf not found" >&2
fi

if [[ "$HAVE_FEROXBUSTER" == "false" && "$HAVE_FFUF" == "false" ]]; then
    echo "[ERROR] Neither feroxbuster nor ffuf is installed. Install one:" >&2
    echo "        feroxbuster: https://github.com/epi052/feroxbuster" >&2
    echo "        ffuf: go install github.com/ffuf/ffuf/v2@latest" >&2
    exit 1
fi

# Find best wordlist
WORDLIST=""
for wl in \
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt" \
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt" \
    "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt" \
    "/usr/share/wordlists/dirb/common.txt" \
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"; do
    if [[ -f "$wl" ]]; then
        WORDLIST="$wl"
        break
    fi
done

if [[ -z "$WORDLIST" ]]; then
    echo "[ERROR] No wordlist found. Install seclists or dirb wordlists." >&2
    exit 1
fi

echo "[*] Using wordlist: $WORDLIST"

mkdir -p "$OUTPUT_DIR"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

TOOL_USED=""
RAW_OUTPUT="$TMPDIR_WORK/raw_output.json"

if [[ "$HAVE_FEROXBUSTER" == "true" ]]; then
    echo "[*] Running feroxbuster..."
    TOOL_USED="feroxbuster"

    feroxbuster \
        -u "https://$DOMAIN" \
        -w "$WORDLIST" \
        --json \
        -o "$RAW_OUTPUT" \
        --status-codes 200,201,204,301,302,307,308,401,403,405 \
        --threads 50 \
        --timeout 10 \
        --silent \
        --no-recursion \
        2>/dev/null || {
            echo "[WARN] feroxbuster exited with error. Trying HTTP fallback..." >&2
            feroxbuster \
                -u "http://$DOMAIN" \
                -w "$WORDLIST" \
                --json \
                -o "$RAW_OUTPUT" \
                --status-codes 200,201,204,301,302,307,308,401,403,405 \
                --threads 50 \
                --timeout 10 \
                --silent \
                --no-recursion \
                2>/dev/null || true
        }

elif [[ "$HAVE_FFUF" == "true" ]]; then
    echo "[*] Falling back to ffuf..."
    TOOL_USED="ffuf"

    ffuf \
        -w "$WORDLIST" \
        -u "https://${DOMAIN}/FUZZ" \
        -mc 200,201,204,301,302,307,308,401,403,405 \
        -o "$RAW_OUTPUT" \
        -of json \
        -t 50 \
        -timeout 10 \
        -silent \
        2>/dev/null || {
            ffuf \
                -w "$WORDLIST" \
                -u "http://${DOMAIN}/FUZZ" \
                -mc 200,201,204,301,302,307,308,401,403,405 \
                -o "$RAW_OUTPUT" \
                -of json \
                -t 50 \
                -timeout 10 \
                -silent \
                2>/dev/null || true
        }
fi

echo "[*] Parsing results..."

python3 - "$RAW_OUTPUT" "$DOMAIN" "$WORDLIST" "$TOOL_USED" "$OUTPUT_DIR/dir_results.json" <<'PYEOF'
import sys
import json

raw_file = sys.argv[1]
domain = sys.argv[2]
wordlist = sys.argv[3]
tool = sys.argv[4]
out_file = sys.argv[5]

results = []

try:
    with open(raw_file) as f:
        content = f.read().strip()
    if not content:
        raise ValueError("empty file")

    try:
        data = json.loads(content)
        # Handle both feroxbuster and ffuf output formats
        if isinstance(data, list):
            # feroxbuster outputs list of result objects
            raw_results = data
        elif isinstance(data, dict):
            # ffuf outputs {"results": [...]}
            raw_results = data.get("results", [])
        else:
            raw_results = []

        for r in raw_results:
            # Normalize fields across tools
            url = r.get("url") or r.get("url", "")
            status = r.get("status") or r.get("status_code")
            size = r.get("content_length") or r.get("length") or r.get("size")
            word_count = r.get("word_count") or r.get("words")
            line_count = r.get("line_count") or r.get("lines")

            if url and status:
                results.append({
                    "url": url,
                    "status": status,
                    "size": size,
                    "words": word_count,
                    "lines": line_count,
                    "redirect": r.get("redirectlocation") or r.get("redirect_url", "")
                })

    except json.JSONDecodeError:
        # Try NDJSON (feroxbuster line-by-line)
        with open(raw_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    url = r.get("url", "")
                    status = r.get("status") or r.get("status_code")
                    if url and status:
                        results.append({
                            "url": url,
                            "status": status,
                            "size": r.get("content_length") or r.get("length"),
                            "words": r.get("word_count") or r.get("words"),
                            "lines": r.get("line_count") or r.get("lines"),
                            "redirect": r.get("redirectlocation", "")
                        })
                except json.JSONDecodeError:
                    continue

except (FileNotFoundError, ValueError):
    pass

# Group by status
by_status = {}
for r in results:
    s = str(r.get("status", "unknown"))
    if s not in by_status:
        by_status[s] = []
    by_status[s].append(r)

output = {
    "domain": domain,
    "tool": tool,
    "wordlist": wordlist,
    "summary": {
        "total_hits": len(results),
        "by_status": {k: len(v) for k, v in by_status.items()}
    },
    "results": results,
    "by_status": by_status,
    "timestamp": __import__('datetime').datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
}

with open(out_file, "w") as f:
    json.dump(output, f, indent=2)

print(f"[+] Dir bruteforce ({tool}): {len(results)} hits")
PYEOF

echo "[+] Directory bruteforce complete."
echo "    Tool used: $TOOL_USED"
echo "    Output: $OUTPUT_DIR/dir_results.json"
exit 0
