#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Detect AI/LLM integration endpoints: chat completions, RAG, streaming SSE, and JS keyword analysis.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER         Bearer token for authenticated probing
  BB_EXTRA_LLM_PATHS    Colon-separated additional paths to probe
  BB_JS_SCAN_LIMIT      Max number of JS files to scan for AI keywords (default: 20)

Exit codes:
  0  Success
  1  General error
  3  Rate limited
  4  Tool crash
  5  Fatal error
EOF
    exit 1
}

[[ $# -lt 2 ]] && usage

TARGET="${1%/}"
OUTPUT_DIR="$2"

for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[FATAL] Required tool not found: $tool" >&2
        exit 5
    fi
done

mkdir -p "$OUTPUT_DIR"

TOKEN_USER="${BB_TOKEN_USER:-}"
JS_SCAN_LIMIT="${BB_JS_SCAN_LIMIT:-20}"
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

# ── LLM endpoint paths ────────────────────────────────────────────────────────
LLM_PATHS=(
    "/api/chat"
    "/api/chat/completions"
    "/api/assistant"
    "/api/assistant/chat"
    "/api/ai"
    "/api/ai/chat"
    "/api/copilot"
    "/api/copilot/chat"
    "/api/generate"
    "/api/generate/text"
    "/api/complete"
    "/api/completion"
    "/api/completions"
    "/api/ask"
    "/api/ask/question"
    "/chat"
    "/chat/message"
    "/assistant"
    "/assistant/message"
    "/api/v1/chat/completions"
    "/api/v1/completions"
    "/api/v1/engines"
    "/v1/chat/completions"
    "/v1/completions"
    "/v1/models"
    "/api/search"
    "/api/semantic-search"
    "/api/knowledge"
    "/api/knowledge-base"
    "/api/embed"
    "/api/embeddings"
    "/api/v1/embeddings"
    "/api/rag"
    "/api/rag/query"
    "/api/qa"
    "/api/qa/ask"
    "/api/llm"
    "/api/llm/chat"
    "/api/gpt"
    "/api/claude"
    "/api/gemini"
    "/api/ollama"
    "/api/openai"
    "/api/anthropic"
    "/llm/api/generate"
    "/ollama/api/generate"
    "/api/agent"
    "/api/agents"
    "/api/workflow"
    "/api/stream"
    "/stream/chat"
)

if [[ -n "${BB_EXTRA_LLM_PATHS:-}" ]]; then
    IFS=':' read -ra EXTRA <<< "$BB_EXTRA_LLM_PATHS"
    LLM_PATHS+=("${EXTRA[@]}")
fi

# AI keywords for JS scanning
AI_KEYWORDS=(
    "openai"
    "anthropic"
    "langchain"
    "llamaindex"
    "llm"
    "gpt-4"
    "gpt-3"
    "claude-"
    "gemini"
    "mistral"
    "huggingface"
    "transformers"
    "embeddings"
    "vectorstore"
    "pinecone"
    "weaviate"
    "chromadb"
    "qdrant"
    "langsmith"
    "ollama"
    "cohere"
    "vertexai"
    "bedrock"
    "openrouter"
)

FOUND_ENDPOINTS=()
STREAMING_ENDPOINTS=()
JS_FINDINGS=()

# ── Step 1: Probe LLM endpoint paths ─────────────────────────────────────────
echo "[*] Step 1: Probing ${#LLM_PATHS[@]} LLM endpoint paths..."

for path in "${LLM_PATHS[@]}"; do
    url="${TARGET}${path}"

    # Standard probe
    tmpbody=$(mktemp)
    tmphdr=$(mktemp)
    http_code=$(curl -sk -D "$tmphdr" -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 \
        "${AUTH_ARGS[@]}" \
        -H "Accept: application/json" \
        "$url" 2>/dev/null || echo "0")
    body=$(cat "$tmpbody")
    body_len=$(wc -c < "$tmpbody" || echo "0")
    content_type=$(grep -i "^Content-Type:" "$tmphdr" | head -1 | cut -d: -f2- | xargs || true)
    rm -f "$tmpbody" "$tmphdr"

    # Skip obvious 404s
    if [[ "$http_code" == "404" && "$body_len" -lt 100 ]]; then
        continue
    fi
    if [[ "$http_code" == "000" || "$http_code" == "0" ]]; then
        continue
    fi

    # Rate limit
    if [[ "$http_code" == "429" ]]; then
        echo "[WARN] Rate limited — sleeping 5s..." >&2
        sleep 5
        continue
    fi

    is_llm="false"
    endpoint_type=""
    llm_library_hint=""
    notes_list=()

    # Classify response
    if [[ "$http_code" =~ ^(200|400|401|403|405|422) ]]; then
        is_llm="true"
        endpoint_type="probe_response_${http_code}"
    fi

    # Check body for LLM-specific signatures
    if echo "$body" | jq empty 2>/dev/null; then
        # OpenAI-compatible response
        if echo "$body" | jq -e '.choices // .model // .usage' &>/dev/null 2>&1; then
            is_llm="true"
            endpoint_type="openai_compatible_response"
            llm_library_hint="OpenAI API format"
        fi
        # Error messages revealing LLM usage
        if echo "$body" | grep -qi "model\|prompt\|token\|context\|completion\|embedding" 2>/dev/null; then
            is_llm="true"
            endpoint_type="${endpoint_type:-llm_keyword_in_response}"
        fi
    fi

    # Stream-capable endpoints (try SSE probe)
    if [[ "$http_code" =~ ^(200|405) ]]; then
        sse_code=$(curl -sk -o /dev/null -w "%{http_code}" \
            --max-time 10 \
            "${AUTH_ARGS[@]}" \
            -H "Accept: text/event-stream" \
            -X POST \
            -H "Content-Type: application/json" \
            -d '{"messages":[{"role":"user","content":"hi"}],"stream":true}' \
            "$url" 2>/dev/null || echo "0")

        sse_tmphdr=$(mktemp)
        sse_code2=$(curl -sk -D "$sse_tmphdr" -o /dev/null -w "%{http_code}" \
            --max-time 10 \
            "${AUTH_ARGS[@]}" \
            -H "Accept: text/event-stream" \
            "$url" 2>/dev/null || echo "0")
        sse_ct=$(grep -i "^Content-Type:" "$sse_tmphdr" | head -1 | cut -d: -f2- | xargs || true)
        rm -f "$sse_tmphdr"

        if echo "$sse_ct" | grep -qi "event-stream\|text/stream" 2>/dev/null; then
            STREAMING_ENDPOINTS+=("$(jq -n \
                --arg path "$path" \
                --arg url "$url" \
                --arg sse_content_type "$sse_ct" \
                '{path: $path, url: $url, streaming_content_type: $sse_content_type}')")
            is_llm="true"
            endpoint_type="streaming_sse_confirmed"
            notes_list+=("SSE streaming confirmed via Content-Type: $sse_ct")
        fi
    fi

    [[ "$is_llm" == "false" ]] && continue

    # Library hints from body
    echo "$body" | grep -qi "openai\|gpt" 2>/dev/null && llm_library_hint="${llm_library_hint:-OpenAI}"
    echo "$body" | grep -qi "anthropic\|claude" 2>/dev/null && llm_library_hint="${llm_library_hint:-Anthropic/Claude}"
    echo "$body" | grep -qi "langchain" 2>/dev/null && llm_library_hint="${llm_library_hint:-LangChain}"
    echo "$body" | grep -qi "ollama" 2>/dev/null && llm_library_hint="${llm_library_hint:-Ollama}"
    echo "$body" | grep -qi "cohere" 2>/dev/null && llm_library_hint="${llm_library_hint:-Cohere}"

    echo "[+] LLM endpoint: $url (HTTP $http_code, type: $endpoint_type)"

    NOTES_JSON=$(printf '%s\n' "${notes_list[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
    FOUND_ENDPOINTS+=("$(jq -n \
        --arg path "$path" \
        --arg url "$url" \
        --arg status "$http_code" \
        --arg content_type "$content_type" \
        --arg endpoint_type "$endpoint_type" \
        --arg library_hint "$llm_library_hint" \
        --argjson notes "$NOTES_JSON" \
        '{
            path: $path,
            url: $url,
            status: $status,
            content_type: $content_type,
            endpoint_type: $endpoint_type,
            library_hint: $library_hint,
            notes: $notes
        }')")
    sleep 0.3
done

# ── Step 2: Scan JS files for AI/LLM keywords ────────────────────────────────
echo "[*] Step 2: Scanning JS source files for AI/LLM keywords..."

JS_URLS=()
# Try to find JS file URLs from the homepage source
MAIN_TMP=$(mktemp)
curl -sk -o "$MAIN_TMP" --max-time 20 "${AUTH_ARGS[@]}" "$TARGET/" 2>/dev/null || true

while IFS= read -r js_path; do
    [[ -z "$js_path" ]] && continue
    if [[ "$js_path" =~ ^https?:// ]]; then
        JS_URLS+=("$js_path")
    else
        js_path="${js_path#/}"
        JS_URLS+=("${TARGET}/${js_path}")
    fi
done < <(grep -oP '(?<=src=")[^"]+\.js[^"]*' "$MAIN_TMP" 2>/dev/null | head -"$JS_SCAN_LIMIT" || true)
rm -f "$MAIN_TMP"

# Also try well-known JS bundle paths
STATIC_JS_PATHS=(
    "/_next/static/chunks/main.js"
    "/_next/static/chunks/pages/index.js"
    "/static/js/main.js"
    "/assets/index.js"
    "/js/app.js"
    "/js/main.js"
    "/bundle.js"
    "/app.js"
)
for p in "${STATIC_JS_PATHS[@]}"; do
    JS_URLS+=("${TARGET}${p}")
done

JS_SCAN_COUNT=0
for js_url in "${JS_URLS[@]:-}"; do
    [[ "$JS_SCAN_COUNT" -ge "$JS_SCAN_LIMIT" ]] && break
    [[ -z "$js_url" ]] && continue

    js_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        "${AUTH_ARGS[@]}" "$js_url" 2>/dev/null || echo "0")
    [[ "$js_code" == "404" || "$js_code" == "0" ]] && continue

    JS_TMP=$(mktemp)
    curl -sk -o "$JS_TMP" --max-time 20 "${AUTH_ARGS[@]}" "$js_url" 2>/dev/null || true
    js_size=$(wc -c < "$JS_TMP" || echo "0")

    FOUND_KEYWORDS=()
    for kw in "${AI_KEYWORDS[@]}"; do
        if grep -qi "$kw" "$JS_TMP" 2>/dev/null; then
            FOUND_KEYWORDS+=("$kw")
        fi
    done
    rm -f "$JS_TMP"

    if [[ ${#FOUND_KEYWORDS[@]} -gt 0 ]]; then
        KW_JSON=$(printf '%s\n' "${FOUND_KEYWORDS[@]}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
        JS_FINDINGS+=("$(jq -n \
            --arg url "$js_url" \
            --arg size "$js_size" \
            --argjson keywords "$KW_JSON" \
            '{url: $url, size: ($size | tonumber), ai_keywords_found: $keywords}')")
        echo "[+] JS AI keywords in: $js_url (${FOUND_KEYWORDS[*]})"
    fi

    JS_SCAN_COUNT=$(( JS_SCAN_COUNT + 1 ))
    sleep 0.2
done

# ── Assemble output ───────────────────────────────────────────────────────────
ENDPOINTS_JSON=$(printf '%s\n' "${FOUND_ENDPOINTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
STREAMING_JSON=$(printf '%s\n' "${STREAMING_ENDPOINTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
JS_JSON=$(printf '%s\n' "${JS_FINDINGS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')

OUTPUT_FILE="$OUTPUT_DIR/llm_endpoints.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson endpoints "$ENDPOINTS_JSON" \
    --argjson streaming "$STREAMING_JSON" \
    --argjson js_findings "$JS_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        summary: {
            paths_probed: '"${#LLM_PATHS[@]}"',
            llm_endpoints_found: ($endpoints | length),
            streaming_endpoints: ($streaming | length),
            js_files_with_ai_keywords: ($js_findings | length)
        },
        llm_endpoints: $endpoints,
        streaming_endpoints: $streaming,
        js_ai_keyword_findings: $js_findings
    }' > "$OUTPUT_FILE"

echo "[+] LLM endpoint detection results saved to $OUTPUT_FILE"
echo "[+] LLM endpoints found: ${#FOUND_ENDPOINTS[@]}"
exit 0
