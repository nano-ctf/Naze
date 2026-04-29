#!/usr/bin/env bash
# infer_vuln_priors.sh — Map detected tech stack and recon inferences to
# per-vuln-type priors. Output is consumed by hypothesis-agent Stage 1/2 to
# elevate or suppress vuln categories before any expensive crawl/test.
#
# Inputs (under workspace/programs/<domain>/recon/):
#   - assets.json       (inferences[] from Step 9-10)
#   - tech_stack.json   (Wappalyzer-style framework/server/language/db/cdn)
#   - alive_hosts.json  (port info for protocol-level priors)
#
# Output:
#   workspace/programs/<domain>/recon/vuln_priors.json — list of {vuln_type,
#   score (0-1), rationale, contributing_signals[]}, sorted by score desc.
#
# Schema:
#   {
#     "domain": "...",
#     "generated_at": "...",
#     "priors": [
#       {"vuln_type":"prototype_pollution","score":0.75,"rationale":"...","contributing_signals":["express","nodejs"]},
#       ...
#     ],
#     "registry_aware": true     // priors only emitted for vuln_types present in vuln_registry.json
#   }
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

DOMAIN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    -h|--help) sed -n '1,22p' "$0"; exit 0 ;;
    *) DOMAIN="$1"; shift ;;
  esac
done

if [[ -z "$DOMAIN" ]]; then
  echo "Usage: $(basename "$0") <domain>" >&2
  exit 1
fi

RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
OUTPUT="$RECON_DIR/vuln_priors.json"
REGISTRY="$PROJECT_ROOT/references/vuln_registry.json"

if [[ ! -d "$RECON_DIR" ]]; then
  echo "[ERROR] recon dir not found: $RECON_DIR" >&2
  exit 1
fi

python3 - "$RECON_DIR" "$REGISTRY" "$OUTPUT" "$DOMAIN" <<'PYEOF'
import json
import os
import sys
from datetime import datetime, timezone

recon_dir, registry_path, output, domain = sys.argv[1:5]

def load(path):
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)

assets = load(os.path.join(recon_dir, "assets.json")) or {}
tech_stack = load(os.path.join(recon_dir, "tech_stack.json")) or {}
alive = load(os.path.join(recon_dir, "alive_hosts.json")) or {}
registry = load(registry_path) or {"vuln_types": {}}

# tech detections may be a flat list or nested per-host; normalize
def collect_tech_signals(ts):
    signals = set()
    if isinstance(ts, dict):
        for k, v in ts.items():
            if isinstance(v, list):
                signals.update(str(x).lower() for x in v)
            elif isinstance(v, dict):
                # per-host: {"host1": {"server":"nginx","framework":"Next.js"}}
                for inner_v in v.values():
                    if isinstance(inner_v, str):
                        signals.add(inner_v.lower())
                    elif isinstance(inner_v, list):
                        signals.update(str(x).lower() for x in inner_v)
            elif isinstance(v, str):
                signals.add(v.lower())
    elif isinstance(ts, list):
        for entry in ts:
            if isinstance(entry, dict):
                signals.update(str(v).lower() for v in entry.values() if isinstance(v, (str, int)))
            elif isinstance(entry, str):
                signals.add(entry.lower())
    return signals

tech = collect_tech_signals(tech_stack)

# Collect inferences emitted by Step 9-10
inferences = []
if isinstance(assets, dict):
    inferences = assets.get("inferences", []) or []
inference_signals = set()
for inf in inferences:
    if isinstance(inf, dict):
        cl = (inf.get("claim") or inf.get("value") or "").lower()
        if cl:
            inference_signals.add(cl)
        v = inf.get("verdict") or ""
        if v == "confirmed":
            inference_signals.add(((inf.get("inference_type") or "") + ":" + cl).strip(":"))

# Open ports inferred from nmap output
open_ports = set()
if isinstance(alive, dict):
    for host_data in (alive.get("hosts") or {}).values() if isinstance(alive.get("hosts"), dict) else []:
        for p in host_data.get("ports", []) if isinstance(host_data, dict) else []:
            open_ports.add(int(p))

all_signals = tech | inference_signals
# Static mapping: tech keyword -> [(vuln_type, base_score, rationale)]
# This is the source-of-truth for tech-driven vuln priors. Adding a new tech
# = adding entries here. Each rule contributes to priors via aggregation
# (max score per vuln_type).
RULES = {
    # Frontend frameworks
    "next.js":   [("prototype_pollution", 0.55, "Next.js + Node.js ecosystem"),
                  ("framework_specific", 0.70, "Next.js Server Actions / middleware"),
                  ("ssrf", 0.50, "Server-side rendering attack surface")],
    "nextjs":    [("framework_specific", 0.70, "Next.js"), ("ssrf", 0.50, "SSR")],
    "react":     [("xss", 0.40, "DOM-based XSS via dangerouslySetInnerHTML")],
    "vue":       [("xss", 0.40, "DOM-based XSS via v-html")],
    "angular":   [("xss", 0.30, "Template injection rare but possible")],

    # Backend frameworks
    "express":   [("prototype_pollution", 0.75, "Express + Node.js classic prototype pollution"),
                  ("framework_specific", 0.50, "Express middleware bypass")],
    "spring":    [("framework_specific", 0.75, "Spring Actuator / SpEL injection"),
                  ("ssrf", 0.50, "Spring Cloud SSRF historical CVEs"),
                  ("oauth_jwt", 0.40, "Spring Security JWT")],
    "spring boot": [("framework_specific", 0.80, "Spring Actuator endpoints")],
    "rails":     [("framework_specific", 0.65, "Rails Strong Parameters bypass / Marshal RCE"),
                  ("orm_leak", 0.55, "ActiveRecord ORM leak")],
    "django":    [("framework_specific", 0.55, "Django DEBUG=True / Pickle"),
                  ("orm_leak", 0.55, "Django ORM filter[]")],
    "laravel":   [("framework_specific", 0.65, "Laravel Debug mode / .env leak")],
    "fastapi":   [("oauth_jwt", 0.45, "FastAPI JWT auth common")],
    "flask":     [("ssti", 0.55, "Jinja2 SSTI risk")],

    # Languages
    "python":    [("ssti", 0.40, "Python templating engines (Jinja2)")],
    "ruby":      [("rce", 0.30, "Ruby Marshal / ERB")],
    "php":       [("lfi", 0.40, "PHP file inclusion legacy"), ("rce", 0.30, "PHP eval / unserialize")],
    "node.js":   [("prototype_pollution", 0.65, "Node.js prototype pollution")],
    "nodejs":    [("prototype_pollution", 0.65, "Node.js prototype pollution")],
    "java":      [("oauth_jwt", 0.40, "Java JWT auth common")],
    "go":        [("smuggling", 0.30, "Go HTTP/2 historical issues")],
    ".net":      [("soapwn_dotnet", 0.70, ".NET / SOAP attack patterns")],
    "asp.net":   [("soapwn_dotnet", 0.70, "ASP.NET")],

    # Databases
    "mongodb":   [("sqli", 0.40, "NoSQL injection risk"), ("orm_leak", 0.40, "MongoDB filter[$ne]")],
    "postgresql":[("sqli", 0.50, "Postgres SQLi standard")],
    "mysql":     [("sqli", 0.50, "MySQL SQLi standard")],
    "graphql":   [("graphql", 0.85, "GraphQL endpoint detected"),
                  ("orm_leak", 0.45, "GraphQL where/filter args")],

    # Reverse proxies / CDN / LB
    "cloudflare":[("smuggling", 0.45, "CDN parser differential"),
                  ("cache_poison", 0.55, "CDN cache layer")],
    "akamai":    [("smuggling", 0.45, "CDN"), ("cache_poison", 0.55, "CDN cache")],
    "fastly":    [("cache_poison", 0.60, "Fastly VCL cache")],
    "nginx":     [("smuggling", 0.40, "nginx + backend parser differential"),
                  ("cache_poison", 0.30, "nginx cache module")],
    "haproxy":   [("smuggling", 0.45, "HAProxy frontend")],
    "envoy":     [("smuggling", 0.40, "Envoy parser")],
    "varnish":   [("cache_poison", 0.65, "Varnish cache")],
    "tomcat":    [("parser_differential", 0.55, "Tomcat path traversal via ;")],
    "iis":       [("framework_specific", 0.45, "IIS specific")],
    "apache":    [("framework_specific", 0.30, "Apache historical CVEs")],

    # Auth providers / SSO
    "okta":      [("oauth_jwt", 0.55, "Okta SSO JWT"), ("saml", 0.55, "Okta SAML")],
    "auth0":     [("oauth_jwt", 0.60, "Auth0 OAuth/JWT")],
    "keycloak":  [("oauth_jwt", 0.55, "Keycloak"), ("saml", 0.55, "Keycloak SAML")],
    "azure ad":  [("oauth_jwt", 0.55, "Azure AD"), ("saml", 0.55, "Azure AD SAML")],
    "saml":      [("saml", 0.70, "SAML SSO detected")],

    # Cloud
    "aws":       [("cloud_misconfig", 0.55, "AWS infrastructure")],
    "amazon":    [("cloud_misconfig", 0.50, "Amazon services")],
    "gcp":       [("cloud_misconfig", 0.50, "GCP")],
    "azure":     [("cloud_misconfig", 0.50, "Azure")],
    "s3":        [("cloud_misconfig", 0.65, "S3 bucket likely")],
    "cloudfront":[("cache_poison", 0.50, "CloudFront cache"), ("cloud_misconfig", 0.40, "CloudFront")],

    # AI/LLM
    "openai":    [("prompt_injection", 0.60, "OpenAI integration"), ("insecure_output", 0.50, "LLM output handling")],
    "langchain": [("prompt_injection", 0.65, "LangChain"), ("tool_abuse", 0.55, "LangChain tools")],
    "llm":       [("prompt_injection", 0.55, "LLM mention")],

    # WebSocket
    "socket.io": [("websocket", 0.65, "Socket.io")],
    "websocket": [("websocket", 0.65, "WebSocket detected")],

    # Other
    "wordpress": [("framework_specific", 0.65, "WordPress"), ("xss", 0.50, "WP plugin XSS")],
    "drupal":    [("framework_specific", 0.55, "Drupal historical")],
    "jenkins":   [("rce", 0.65, "Jenkins script console / Groovy"), ("framework_specific", 0.55, "Jenkins")],
    "kubernetes":[("cloud_misconfig", 0.55, "K8s API surface")],
}

# Aggregate priors (max score per vuln_type, collect contributing signals)
agg = {}
for sig in all_signals:
    sig_l = sig.lower().strip()
    if not sig_l:
        continue
    # exact match
    matches = RULES.get(sig_l, [])
    # substring match: any rule key inside the signal
    for rk in RULES:
        if rk != sig_l and rk in sig_l:
            matches.extend(RULES[rk])
    for vuln, score, rationale in matches:
        slot = agg.setdefault(vuln, {"score": 0.0, "rationales": [], "contributing_signals": []})
        if score > slot["score"]:
            slot["score"] = score
        if rationale not in slot["rationales"]:
            slot["rationales"].append(rationale)
        if sig_l not in slot["contributing_signals"]:
            slot["contributing_signals"].append(sig_l)

# Port-based priors
PORT_RULES = {
    6443:  ("cloud_misconfig", 0.75, "K8s API server port"),
    10250: ("cloud_misconfig", 0.70, "kubelet port"),
    2379:  ("cloud_misconfig", 0.70, "etcd port"),
    2375:  ("cloud_misconfig", 0.75, "Docker API exposed"),
    9200:  ("framework_specific", 0.65, "Elasticsearch"),
    9300:  ("framework_specific", 0.65, "Elasticsearch transport"),
    27017: ("sqli", 0.50, "MongoDB exposed"),
    5984:  ("framework_specific", 0.55, "CouchDB exposed"),
    50070: ("framework_specific", 0.60, "Hadoop NameNode"),
    8089:  ("framework_specific", 0.55, "Splunk"),
}
for port in open_ports:
    rule = PORT_RULES.get(port)
    if rule:
        vuln, score, rationale = rule
        slot = agg.setdefault(vuln, {"score": 0.0, "rationales": [], "contributing_signals": []})
        if score > slot["score"]:
            slot["score"] = score
        slot["rationales"].append(rationale)
        slot["contributing_signals"].append(f"port:{port}")

# Filter to registry-known vuln_types only (don't emit priors for unknown types)
known_types = set(registry.get("vuln_types", {}).keys())
priors = []
for vuln, data in agg.items():
    if vuln not in known_types:
        continue
    priors.append({
        "vuln_type": vuln,
        "score": round(data["score"], 2),
        "rationale": "; ".join(data["rationales"]),
        "contributing_signals": data["contributing_signals"],
    })
priors.sort(key=lambda p: p["score"], reverse=True)

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
out = {
    "domain": domain,
    "generated_at": now,
    "priors": priors,
    "registry_aware": True,
    "input_signals_count": len(all_signals),
    "input_open_ports": sorted(open_ports),
}
os.makedirs(os.path.dirname(output), exist_ok=True)
with open(output, "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, ensure_ascii=False)
    fh.write("\n")

print(f"[infer_vuln_priors] domain={domain} emitted={len(priors)} priors", file=sys.stderr)
for p in priors[:10]:
    print(f"  {p['score']:.2f}  {p['vuln_type']:<22} ({len(p['contributing_signals'])} signals)", file=sys.stderr)
PYEOF
