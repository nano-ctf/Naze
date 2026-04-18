#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<EOF
Usage: $(basename "$0") <target> <output_dir>

Detect SAML SSO endpoints and analyze metadata for library/algorithm information.

Arguments:
  target      Base URL of the target (e.g., https://example.com)
  output_dir  Directory for output files

Environment variables:
  BB_TOKEN_USER   Bearer token for authenticated probing (optional)
  BB_EXTRA_SAML_PATHS  Colon-separated additional SAML paths to probe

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
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
AUTH_ARGS=()
[[ -n "$TOKEN_USER" ]] && AUTH_ARGS+=(-H "Authorization: Bearer $TOKEN_USER")

# ── SAML paths to probe ───────────────────────────────────────────────────────
SAML_PATHS=(
    "/saml/acs"
    "/saml/acs/"
    "/auth/saml/callback"
    "/auth/saml/callback/"
    "/sso/saml"
    "/sso/saml/"
    "/saml/login"
    "/saml/logout"
    "/saml/metadata"
    "/saml/metadata.xml"
    "/auth/saml"
    "/auth/saml/"
    "/api/auth/saml"
    "/api/auth/saml/callback"
    "/saml2/acs"
    "/saml2/login"
    "/saml2/metadata"
    "/adfs/ls"
    "/adfs/ls/"
    "/adfs/oauth2/authorize"
    "/simplesaml/"
    "/simplesaml/module.php/saml/sp/saml2-acs.php"
    "/simplesaml/module.php/saml/sp/metadata.php"
    "/FederationMetadata/2007-06/FederationMetadata.xml"
    "/.well-known/saml"
    "/.well-known/saml-configuration"
    "/shibboleth"
    "/Shibboleth.sso/Metadata"
    "/Shibboleth.sso/Login"
    "/Shibboleth.sso/SAML2/POST"
    "/saml/SSO"
    "/saml/SLO"
    "/saml/init"
    "/saml/consume"
    "/saml/sp/metadata"
    "/saml/idp/metadata"
    "/auth/sso/saml"
    "/sso/acs"
    "/sso/metadata"
    "/onelogin/saml/metadata"
    "/okta/saml/metadata"
    "/auth0/saml"
)

if [[ -n "${BB_EXTRA_SAML_PATHS:-}" ]]; then
    IFS=':' read -ra EXTRA <<< "$BB_EXTRA_SAML_PATHS"
    SAML_PATHS+=("${EXTRA[@]}")
fi

FOUND_ENDPOINTS=()
METADATA_ANALYSES=()

# ── helper: probe a path and classify ─────────────────────────────────────────
probe_path() {
    local path="$1"
    local url="${TARGET}${path}"
    local tmpbody tmphdr
    tmpbody=$(mktemp)
    tmphdr=$(mktemp)

    local http_code
    http_code=$(curl -sk -D "$tmphdr" -o "$tmpbody" -w "%{http_code}" \
        --max-time 15 \
        "${AUTH_ARGS[@]}" "$url" 2>/dev/null || echo "0")

    local content_type
    content_type=$(grep -i "^Content-Type:" "$tmphdr" | head -1 | cut -d: -f2- | xargs || true)
    local body
    body=$(cat "$tmpbody")
    local body_len
    body_len=$(wc -c < "$tmpbody" || echo "0")

    rm -f "$tmpbody" "$tmphdr"
    echo "$http_code|$content_type|$body_len|$body"
}

echo "[*] Probing ${#SAML_PATHS[@]} SAML paths against $TARGET..."

for path in "${SAML_PATHS[@]}"; do
    result=$(probe_path "$path")
    http_code="${result%%|*}"
    rest="${result#*|}"
    content_type="${rest%%|*}"
    rest="${rest#*|}"
    body_len="${rest%%|*}"
    body="${rest#*|}"

    # Skip obvious 404s with tiny body
    if [[ "$http_code" == "404" && "$body_len" -lt 100 ]]; then
        continue
    fi

    # Rate limit check
    if [[ "$http_code" == "429" ]]; then
        echo "[WARN] Rate limited — sleeping 5s..." >&2
        sleep 5
        continue
    fi

    # Classify: is this likely a SAML endpoint?
    is_saml="false"
    endpoint_type=""
    notes_list=()

    # Check content type / body for SAML indicators
    if echo "$content_type" | grep -qi "xml\|saml" 2>/dev/null; then
        is_saml="true"
        endpoint_type="metadata_or_xml_response"
    fi
    if echo "$body" | grep -qi "EntityDescriptor\|SPSSODescriptor\|IDPSSODescriptor\|AssertionConsumerService" 2>/dev/null; then
        is_saml="true"
        endpoint_type="saml_metadata_xml"
    fi
    if echo "$body" | grep -qi "SAMLRequest\|SAMLResponse\|RelayState" 2>/dev/null; then
        is_saml="true"
        endpoint_type="saml_flow_page"
    fi

    # HTTP 302 redirects from /saml paths are often valid SAML redirects
    if [[ "$http_code" == "302" || "$http_code" == "301" ]]; then
        is_saml="true"
        endpoint_type="${endpoint_type:-redirect_saml}"
    fi

    # Non-404 responses are worth noting
    if [[ "$http_code" =~ ^(200|301|302|400|401|403|405|500) ]]; then
        is_saml="true"
        endpoint_type="${endpoint_type:-potential_saml_endpoint}"
    fi

    [[ "$is_saml" == "false" ]] && continue

    url="${TARGET}${path}"
    echo "[+] Found: $url (HTTP $http_code, type: $endpoint_type)"

    FOUND_ENDPOINTS+=("$(jq -n \
        --arg path "$path" \
        --arg url "$url" \
        --arg status "$http_code" \
        --arg content_type "$content_type" \
        --arg body_len "$body_len" \
        --arg endpoint_type "$endpoint_type" \
        '{
            path: $path,
            url: $url,
            status: $status,
            content_type: $content_type,
            body_size: ($body_len | tonumber),
            endpoint_type: $endpoint_type
        }')")

    # ── Metadata Analysis ────────────────────────────────────────────────────
    if echo "$body" | grep -qi "EntityDescriptor" 2>/dev/null; then
        echo "[*] Analyzing SAML metadata at $path..."

        entity_id=$(echo "$body" | grep -oP '(?<=entityID=")[^"]+' | head -1 || true)

        # Signature algorithms
        sig_algos=()
        while IFS= read -r algo; do
            sig_algos+=("$algo")
        done < <(echo "$body" | grep -oP 'Algorithm="[^"]+(?=")' | grep -i "signature\|digest" | sort -u || true)

        # Encryption algorithms
        enc_algos=()
        while IFS= read -r algo; do
            enc_algos+=("$algo")
        done < <(echo "$body" | grep -oP 'Algorithm="[^"]+(?=")' | grep -i "encrypt" | sort -u || true)

        # ACS URLs
        acs_urls=()
        while IFS= read -r url_val; do
            acs_urls+=("$url_val")
        done < <(echo "$body" | grep -oP '(?<=Location=")[^"]+' | head -10 || true)

        # Library fingerprinting
        library_hint=""
        echo "$body" | grep -qi "onelogin" && library_hint="OneLogin SAML library"
        echo "$body" | grep -qi "lightsaml\|LightSaml" && library_hint="LightSAML (PHP)"
        echo "$body" | grep -qi "python-saml\|python3-saml" && library_hint="python3-saml"
        echo "$body" | grep -qi "adfs\|ADFS" && library_hint="Microsoft ADFS"
        echo "$body" | grep -qi "shibboleth" && library_hint="Shibboleth"
        echo "$body" | grep -qi "simpleSAMLphp\|simplesaml" && library_hint="SimpleSAMLphp"
        echo "$body" | grep -qi "Okta" && library_hint="Okta"
        echo "$body" | grep -qi "Auth0" && library_hint="Auth0"
        echo "$body" | grep -qi "azure\|microsoft" && library_hint="${library_hint:-Azure AD/Entra}"

        # Security flags
        sec_notes=()
        # SHA-1 is deprecated
        if echo "${sig_algos[*]:-}" | grep -qi "sha1\|SHA1\|sha-1" 2>/dev/null; then
            sec_notes+=("Weak signature algorithm (SHA-1) detected in metadata")
        fi
        if echo "${sig_algos[*]:-}" | grep -qi "rsa-sha256\|rsa-sha384\|rsa-sha512" 2>/dev/null; then
            sec_notes+=("Strong signature algorithm (RSA-SHA256+) present")
        fi

        SIG_JSON=$(printf '%s\n' "${sig_algos[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
        ENC_JSON=$(printf '%s\n' "${enc_algos[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
        ACS_JSON=$(printf '%s\n' "${acs_urls[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')
        SECNOTES_JSON=$(printf '%s\n' "${sec_notes[@]:-}" | jq -R . | jq -s '.' 2>/dev/null || echo '[]')

        METADATA_ANALYSES+=("$(jq -n \
            --arg path "$path" \
            --arg entity_id "$entity_id" \
            --arg library "$library_hint" \
            --argjson sig_algos "$SIG_JSON" \
            --argjson enc_algos "$ENC_JSON" \
            --argjson acs_urls "$ACS_JSON" \
            --argjson security_notes "$SECNOTES_JSON" \
            '{
                path: $path,
                entity_id: $entity_id,
                library_hint: $library,
                signature_algorithms: $sig_algos,
                encryption_algorithms: $enc_algos,
                acs_urls: $acs_urls,
                security_notes: $security_notes
            }')")
    fi

    sleep 0.5
done

ENDPOINTS_JSON=$(printf '%s\n' "${FOUND_ENDPOINTS[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')
METADATA_JSON=$(printf '%s\n' "${METADATA_ANALYSES[@]:-}" | jq -s '.' 2>/dev/null || echo '[]')

OUTPUT_FILE="$OUTPUT_DIR/saml_endpoints.json"
jq -n \
    --arg target "$TARGET" \
    --arg timestamp "$TIMESTAMP" \
    --argjson endpoints "$ENDPOINTS_JSON" \
    --argjson metadata "$METADATA_JSON" \
    '{
        target: $target,
        timestamp: $timestamp,
        summary: {
            paths_probed: '"${#SAML_PATHS[@]}"',
            endpoints_found: ($endpoints | length),
            metadata_analyzed: ($metadata | length)
        },
        endpoints: $endpoints,
        metadata_analysis: $metadata
    }' > "$OUTPUT_FILE"

echo "[+] SAML endpoint detection results saved to $OUTPUT_FILE"
echo "[+] Endpoints found: ${#FOUND_ENDPOINTS[@]}"
exit 0
