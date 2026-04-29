# BB Hunter

> 🌏 **日本語版**: [README_JP.md](README_JP.md)

> ## ⚠️ AUTHORIZED USE ONLY
>
> bb-hunter is a penetration testing automation platform.
> **Using it against systems without explicit written authorization from the owner is illegal in most jurisdictions.**
>
> Unauthorized access is criminalized almost everywhere:
> - 🇺🇸 Computer Fraud and Abuse Act (CFAA) — 18 U.S.C. §1030
> - 🇯🇵 Unauthorized Computer Access Act (不正アクセス禁止法)
> - 🇬🇧 Computer Misuse Act 1990
> - 🇪🇺 Directive 2013/40/EU on attacks against information systems
> - 🇸🇬 Computer Misuse Act 1993
>
> **Acceptable use**:
> - ✅ Bug Bounty programs (always verify the target is in scope first)
> - ✅ Engagements backed by a signed contract and Rules of Engagement (RoE)
> - ✅ Systems you own or control (your own lab / staging environment)
> - ✅ Capture-The-Flag (CTF) challenges authorized by the organizer
>
> **Strictly prohibited**:
> - ❌ Use against any third-party system without authorization
> - ❌ Committing real target data, findings, or exploits to this repository
> - ❌ Submitting PRs that weaponize undisclosed vulnerabilities against specific vendors
>
> The authors and contributors accept no liability for misuse. By using this software
> you represent and warrant that you have all required authorizations and that your
> use complies with every applicable law. See [LICENSE](LICENSE) for full details.

---

**A hypothesis-driven pentest automation platform** that integrates 7 domains — Web, Active Directory, Cloud, Infrastructure, Post-exploitation, Compliance, LLM — and runs inside Claude Code.

Built on the methodology that Anthropic's **Claude Mythos** demonstrated: "**read code, form a hypothesis, run it to confirm, and output a working PoC**." BB Hunter applies this to penetration testing at large. The system is composed of 12 commands, 14 skills, and 12 specialist agents.

---

## Table of Contents

- [What It Does](#what-it-does)
- [Representative Use Cases](#representative-use-cases)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [The Three Accuracy Mechanisms](#the-three-accuracy-mechanisms)
- [Command Reference](#command-reference)
- [Tool Inventory](#tool-inventory)
- [Directory Layout](#directory-layout)
- [Metrics & Calibration](#metrics--calibration)
- [FAQ](#faq)
- [License & Disclaimer](#license--disclaimer)

---

## What It Does

### In one sentence

**Hand it a single target (domain / CIDR / cloud account) and get end-to-end automation** — recon → attack-surface mapping → hypothesis generation → verification → PoC-ready report. Works for Bug Bounty, internal pentests, cloud reviews, AD audits, and compliance assessments.

### Supported domains

| Domain | Capabilities | Primary agents / skills |
|--------|--------------|-------------------------|
| **Web pentest** | XSS, SQLi, IDOR, SSRF, SSTI, Race conditions, Auth bypass, LFI, RCE, CORS, Open Redirect | `injection-tester`, `idor-tester`, `auth-tester`, `advanced-tester` / `pt-scanner`, `pt-authtest` |
| **Active Directory** | Kerberos (Kerberoasting, AS-REP Roasting), ADCS attack paths, forced authentication (PetitPotam), password-policy audit, ACL abuse | `infra-tester-agent` / `pt-infra` + `scripts/ad/*`, `scripts/recon/ad/*` |
| **Infrastructure / Network** | SMB signing, LDAP signing, SSL/TLS audit, default credentials, DNS zone transfer, mail (SPF/DKIM/DMARC), patch-level checks | `infra-tester-agent` / `pt-infra` + `scripts/infra/*` |
| **Cloud (AWS / Azure / GCP)** | Bucket enumeration (S3 / Azure Blob / GCS), IAM review, public-asset detection, metadata-API probing | `infra-tester-agent` + `scripts/recon/cloud/*` (aws_enum, azure_enum, gcp_enum) |
| **Post-exploitation** | Privilege-escalation path discovery (LinPEAS / WinPEAS), internal enumeration, data classification, pivot mapping, token extraction | `post-exploit-agent` / `pt-post-exploit` + `scripts/post-exploit/*` |
| **Compliance** | Mapping findings to OWASP Top 10 2021, PCI-DSS v4.0, NIST 800-53, SOC 2 + gap analysis | `compliance-agent` / `pt-compliance` + `scripts/compliance/*` |
| **LLM / AI** | Prompt injection, tool abuse, system-prompt leak, indirect injection | `llm-tester` / `pt-scanner` + `references/ai_llm_patterns/` |

### Why it differs from conventional automation

- **No blind execution**: instead of firing every nuclei template, bb-hunter is **hypothesis-driven** — form a theory first, then verify.
- **No LLM subjectivity in verdicts**: every vulnerability judgement is made by **machine-decidable boolean criteria** (regex, timing delta, OOB callback, HTTP status). This is the "Address Sanitizer as crash oracle" principle that Mythos championed, ported to the web domain.
- **Accuracy improves over time**: every verdict is written to metrics and feeds back into confidence calibration for future runs.
- **PoCs are written for you**: every confirmed finding yields an immediately reproducible exploit script (you can paste it straight into a report).
- **Engagement-driven**: `engagement.json` encodes the Rules of Engagement (RoE) — every agent respects scope and prohibited actions.

---

## Representative Use Cases

### Use Case 1: Web Bug Bounty

```bash
/scope my-h1-program                  # engagement_type=external, scope=example.com
/engage example.com
```
Runs Recon → Discovery → Hypothesis → Test (Oracle-Refine-PoC) → Report and yields findings + working PoCs.

### Use Case 2: Internal AD Pentest

```bash
/scope internal-2026q2                 # engagement_type=internal, CIDR specified
/engage 192.168.10.0/24 --engagement-type internal
```
Runs nmap + SMB/LDAP/Kerberos enumeration → BloodHound graph ingestion → Kerberoasting, ADCS attack paths, forced authentication, password-policy audit → consolidated findings.json.

### Use Case 3: Cloud Configuration Review (AWS)

```bash
/scope aws-review-2026
/engage my-aws-account --engagement-type cloud
```
`scripts/recon/cloud/aws_enum.sh` enumerates IAM policies, S3 exposure, security groups, Lambda surface — the framework then generates and verifies hypotheses against vulnerable configurations.

### Use Case 4: Post-exploit (Impact Demonstration for a Confirmed Finding)

```bash
/post-exploit internal-2026q2 FIND-001
```
Against a confirmed RCE finding, **without destruction** enumerates the reachable internal network, inventories accessible DB servers, and estimates accessible PII volume. `scripts/post-exploit/pivot_mapper.sh` documents lateral paths (without executing them).

### Use Case 5: Compliance Audit (PCI-DSS)

```bash
/compliance internal-2026q2 --framework pci-dss
```
Maps existing findings to each PCI-DSS v4.0 Requirement and produces a gap-analysis report (covering Req 2 / 6 / 8 / 10 / 11). Use `--framework all` to cover OWASP + PCI + NIST + SOC 2 in one pass.

### Use Case 6: LLM Application Security Testing

```bash
/engage chatbot.example.com --engagement-type external
# discovery-agent identifies /chat, /complete, etc. as AI endpoints
# → llm-tester runs → verdict via prompt_injection_oracle
```
Tests system-prompt leak, indirect injection, and tool abuse. Because LLMs are probabilistic, a confirmed verdict requires ≥ 2 / 3 reproductions.

---

## Quick Start

### 0. Clone and set the project-root environment variable

```bash
git clone https://github.com/<user>/bb-hunter.git
cd bb-hunter
export BB_HUNTER_ROOT=$(pwd)

# Open this directory in Claude Code.
# To set this automatically in every shell, add the export to ~/.bashrc or ~/.zshrc.
```

**Critical**: `BB_HUNTER_ROOT` is the project-root environment variable referenced by every command, skill, and agent. Scripts will not work if it is unset.

### 1. Install tools

```bash
/install-tools
```
Installs 25+ tools in one go (Web / AD / Infra / Cloud / Post-exploit). See [Tool Inventory](#tool-inventory).

### 2. Configure scope and engagement

```bash
/scope <engagement_id>
```
Interactively records assets, `engagement_type` (external / internal / cloud / full_scope), RoE's `prohibited_actions`, rate limits, and test-account credentials. `hooks/scope-guard.sh` automatically blocks out-of-scope traffic.

### 3. Run the full pipeline

```bash
/engage <target>
```
- Web: `/engage example.com`
- AD: `/engage 192.168.10.0/24 --engagement-type internal`
- Cloud: `/engage my-aws-account --engagement-type cloud`

Results are written to `workspace/programs/<target>/` or `workspace/engagements/<engagement_id>/`.

### 4. Individual phases (debugging / resumption)

```bash
/recon <target>              # recon only
/hypothesis <target>         # hypothesis generation only (expects recon artefacts)
/test HYP-001                # test a single hypothesis (Oracle-Refine-PoC loop)
/report <target>             # generate report
/post-exploit <id> FIND-xxx  # post-exploit a confirmed finding
/compliance <id>             # compliance mapping
```

---

## Architecture

### End-to-end flow (`/engage`)

```
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 1: Parallel Reconnaissance (3-4 agents run concurrently,     │
│          dispatched by engagement_type)                             │
│                                                                      │
│   ┌─ recon-agent ────────────────────┐                              │
│   │   Web:    subdomain→alive→tech   │                              │
│   │   Infra:  port→service→SSL/TLS    │← inference (framework /    │
│   │   AD:     ad_enum→kerberos_check  │  archetype) + cheap verify │
│   │   Cloud:  aws/azure/gcp_enum      │  (pt-verify)                │
│   │   LDAP / SMB / SNMP enumeration   │                              │
│   └───────────────────────────────────┘                              │
│                                                                      │
│   ┌─ discovery-agent (Web stacks) ─┐                                │
│   │   katana → ffuf → JS analysis   │← endpoint_role + precondition│
│   │   → API spec → GraphQL          │  inference (pt-verify)        │
│   └─────────────────────────────────┘                                │
│                                                                      │
│   ┌─ OSINT (general-purpose) ─────┐                                  │
│   │   H1 reports + CVE + Git leak  │                                 │
│   └────────────────────────────────┘                                 │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 2: Hypothesis Construction (hypothesis-agent)                  │
│                                                                      │
│   Stage 1:   Global summary (app archetype / env detection)         │
│   Stage 2:   Hypothesis generation (a–l categories, cross-domain)   │
│   Stage 2.5: Preflight precondition verifier (pt-verify) ★          │
│   Stage 3:   Priority calculation (× precondition_confidence)        │
│   Stage 4:   Cross-host chain construction                          │
│   Stage 4.5: Chain precondition sanity (pt-verify) ★                │
│   Stage 5:   Test plan generation                                    │
│   Stage 6:   Feedback loop                                           │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 3: User Approval Gate                                          │
│   Show top-10 hypotheses + attack chains, wait for approval         │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 4: Mythos-style Test Execution ★★★                            │
│                                                                      │
│   For each hypothesis, dispatch a tester by type:                    │
│     ・Web: idor-tester / injection-tester / auth-tester /            │
│            advanced-tester / llm-tester                              │
│     ・Infra / AD / Cloud: infra-tester-agent                         │
│                                                                      │
│     1) Preflight gate (cheap HTTP to verify preconditions)           │
│     2) Tester agent runs → writes test_result.json (probes)          │
│     3) pt-oracle: machine-decidable boolean verdict                  │
│        ├─ confirmed   → pt-poc                                       │
│        ├─ refuted     → log defense analysis                         │
│        └─ inconclusive → pt-refine loop                              │
│            iter 1 (canonical) → iter 2 (encoding)                    │
│            → iter 3 (bypass) → iter 4 (context switch)              │
│     4) pt-poc generates poc.sh / poc.py / burp.xml / README.md       │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 4b: Post-exploitation (optional, via /post-exploit)            │
│                                                                      │
│   For each confirmed finding:                                        │
│     ・RCE / SSRF → internal_enum.sh (enumerate internal services)    │
│     ・IDOR / AuthBypass → data_classification.sh (estimate PII)      │
│     ・AD compromise → pivot_mapper.sh (map lateral paths, no exec)   │
│     ・Linux / Windows → linpeas / winpeas (privesc paths)            │
│   ※ No destruction, no data exfil — documentation only               │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 5: Report Generation (reporter-agent)                          │
│   findings.json + poc/ → draft report (H1 / Bugcrowd / internal)     │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 6: Compliance Mapping (optional, via /compliance)              │
│   findings → OWASP / PCI-DSS / NIST / SOC2 mapping                   │
│   → gap-analysis report (Pass / Partial / Fail / Not Tested)         │
└─────────────────────────────────────────────────────────────────────┘
```

★ = BB Hunter's accuracy-improvement mechanisms (detailed below).

### Components

| Category | Count | Role |
|----------|-------|------|
| **Commands** (`/xxx`) | 12 | User-facing entry points |
| **Skills** (`pt-xxx`) | 14 | Reusable modules for specific tasks (recon, scanner, infra, compliance, oracle, refine, poc, …) |
| **Agents** | 12 | Specialist agents (recon, discovery, hypothesis, 5 testers, post-exploit, compliance, reporter, infra-tester) |
| **References** | ~70 | Attack patterns, app archetypes, chain templates, oracle definitions, refinement strategies, PoC templates, compliance mappings |
| **Scripts** | ~60 | Implementation (recon / discovery / hypothesis / scanner / auth / ad / infra / cloud / post-exploit / compliance / oracles / refinement / poc / verify) |

---

## The Three Accuracy Mechanisms

Traditional automation is "fire every template → drown in false positives → triage by hand." BB Hunter takes a three-layer approach. **These mechanisms apply uniformly across Web / AD / Infra / Cloud / LLM testers.**

### Mechanism 1 — Per-stage Hypothesize-Verify Loop (pt-verify)

Every stage (recon / discovery / hypothesis / test) runs an `observe → infer → cheap-verify → verdict` sub-loop. By strictly separating observation from inference, bad inferences can't leak into downstream stages.

```
observation (alive_hosts.json, endpoints.json, ad_enum.json, …)
    ↓
inference   ("this is a multi-tenant SaaS", "this endpoint is an IDOR candidate",
             "this DC is Kerberoastable")
    ↓
cheap-verify (grep existing artefacts + at most a lightweight HEAD)
    ↓
verdict = confirmed / refuted / unknown
```

**Why it matters**: if you don't detect bad inferences early, downstream tests waste cycles on false positives. Cheap verify uses only regex over already-captured data plus at most 1–2 HEAD requests, so it costs close to zero but measurably improves accuracy.

### Mechanism 2 — Mythos-style Crash Oracle (pt-oracle)

**LLM subjectivity is eliminated**; every vulnerability verdict is decided by **machine-decidable boolean criteria**. This is the single biggest reason Mythos achieved Cybench 100% and autonomously rediscovered CVE-2026-4747 (a 17-year-old FreeBSD RCE) — "use Address Sanitizer as a perfect crash oracle." BB Hunter imports this principle into Web / Infra / AD / Cloud testing.

Each vulnerability type defines three signal groups:

```yaml
required_signals:     # all true → confirmed
  - evaluator: timing_delta
    criterion: (timing_probe - baseline) in [4000, 7000] ms
  - evaluator: body_grep
    criterion: matches /You have an error in your SQL syntax/

refutation_signals:   # any true → refuted
  - evaluator: http_status
    criterion: status in [403, 406] and body contains "WAF"

inconclusive_signals: # neither refuted nor confirmed → refine
  - evaluator: http_status
    criterion: status in [500] and body unclear
```

#### Shipped oracles

| Vuln Type | Oracle File | Core Machine Judgement |
|-----------|-------------|------------------------|
| IDOR | `oracles/idor_oracle.md` | Cross-access hash matches victim-only data |
| SQLi | `oracles/sqli_oracle.md` | 4–7s timing delta AND DB error signature |
| XSS | `oracles/xss_oracle.md` | Canary reflected in executable DOM context |
| SSRF | `oracles/ssrf_oracle.md` | OOB callback received within 60s |
| SSTI | `oracles/ssti_oracle.md` | `{{7*7}}` → 49, OR OOB, OR timing |
| Race | `oracles/race_oracle.md` | N+1 successes when sending N parallel requests |
| RCE | `oracles/rce_oracle.md` | OOB + command output in response |
| Auth Bypass | `oracles/auth_bypass_oracle.md` | Protected-resource status transition (401 → 200) |
| Open Redirect | `oracles/open_redirect_oracle.md` | Location header host differs from target |
| LFI | `oracles/lfi_oracle.md` | Known-file signatures (passwd, win.ini) |
| CORS | `oracles/cors_oracle.md` | Reflected ACAO + credentials=true |
| Prompt Injection | `oracles/prompt_injection_oracle.md` | System-prompt leak / canary exfil |

#### Infra / AD / Cloud oracles (shipped)

| Vuln Type | Oracle File | Core Machine Judgement |
|-----------|-------------|------------------------|
| SMB Signing (Infra) | `oracles/smb_signing_oracle.md` | `signing_status != required` AND relay attempt actually succeeded |
| Kerberoasting (AD) | `oracles/kerberoast_oracle.md` | `$krb5tgs$` TGS obtained AND offline crack yields plaintext |
| ADCS ESC1 (AD) | `oracles/adcs_esc1_oracle.md` | Vulnerable template + arbitrary-SAN cert issued + PKINIT yields TGT/NT hash |
| S3 Public Bucket (Cloud) | `oracles/s3_public_bucket_oracle.md` | `ListBucketResult` XML on anon GET, OR anon object read/write succeeds |
| AWS IAM Overprivilege (Cloud) | `oracles/aws_iam_overprivilege_oracle.md` | Permissive trust policy + live `sts:AssumeRole` + validated impactful action |

Each ships with a matching `references/refinement_strategies/<type>_refinement.md` and `references/poc_templates/<type>_poc.md`. The `infra-tester-agent` aggregates outputs from `scripts/infra/`, `scripts/ad/`, and `scripts/recon/cloud/` into a single `test_result.json` and dispatches it through `pt-oracle` like any Web hypothesis.

### Mechanism 3 — Iterative Refine Loop (pt-refine)

When the oracle returns `inconclusive`, BB Hunter **evolves the payload up to 4 times within a single hypothesis**. This is why Mythos reached an 83% first-attempt PoC success rate.

```
iter 1 (Tier 1: Canonical)
    <svg/onload=alert(bb7a)>
    → oracle: inconclusive (HTML-entity escape)
        ↓
iter 2 (Tier 2: Encoding)
    %3Csvg%2Fonload%3Dalert(bb7a)%3E
    → oracle: inconclusive (WAF block)
        ↓
iter 3 (Tier 3: Filter bypass / polyglot)
    jaVasCript:/*-/*`/*...(polyglot payload)
    → oracle: CONFIRMED ✓
        ↓
pt-poc auto-generates a PoC → finding recorded
```

Each tier's rules live in `references/refinement_strategies/<vuln_type>_refinement.md`. The previous iteration's refutation signal is used to **pick the next tier** — for example, a `waf_blocks_payload` verdict skips Tier 2 and jumps to Tier 3.

### Bonus Mechanism — PoC Auto-generation (pt-poc)

Every confirmed hypothesis produces **four files** in `findings/<FIND-ID>/poc/`:

| File | Purpose |
|------|---------|
| `poc.sh` | Minimal curl-based reproduction (CI-runnable) |
| `poc.py` | Python requests (conditional logic / timing / OOB waits) |
| `burp.xml` | Importable into Burp Suite Repeater |
| `README.md` | Reproduction steps + evidence + impact + remediation |

Victim-specific data is kept as **placeholders (`{VICTIM_USER_ID}`, etc.)** so the PoC is safe to share in a responsible-disclosure report.

---

## Command Reference

| Command | Description | Typical use case |
|---------|-------------|------------------|
| `/install-tools` | Install 25+ pentest tools in one command | First-time setup |
| `/scope <engagement_id>` | Register engagement info (type=external/internal/cloud/full_scope, RoE, rate limits) | Before any engagement |
| `/engage <target>` | Run the full pipeline (Recon → Discovery → Hypothesis → Test → Report) | Web BB, AD pentest, cloud review |
| `/recon <target>` | Recon phase only | Differential recon |
| `/hypothesis <target>` | Hypothesis generation only (expects recon artefacts) | Re-run hypothesis with new data |
| `/test <HYP-ID \| top5 \| chain:CHAIN-001>` | Test a hypothesis (Mythos-style Oracle-Refine-PoC) | Single / batch / chain testing |
| `/post-exploit <eng_id> <FIND-ID>` | Demonstrate impact of a confirmed finding | Internal enumeration post-RCE, PII sizing post-IDOR, lateral path mapping |
| `/compliance <eng_id> [--framework all\|owasp\|pci-dss\|nist\|soc2]` | Map findings to a framework + gap analysis | Audit reports, PCI assessments |
| `/report <target>` | Draft report (H1 / Bugcrowd / internal formats) | Bug Bounty submission, client deliverables |
| `/status [target]` | Progress / checkpoint state | Long-running verification |
| `/diff <target>` | Diff vs. previous run (new subdomains, etc.) | Continuous monitoring |
| `/retest <target>` | Retest previously found vulnerabilities | Fix verification |

### Main flags

Everything is **on by default**. These flags opt out:

| Flag | Effect |
|------|--------|
| `--engagement-type <external\|internal\|cloud\|full_scope>` | Force engagement type on `/engage` |
| `--no-verify` | Skip every verify sub-loop (legacy behaviour, A/B comparison) |
| `--no-refine` | Stop the refine loop after Tier 1 |
| `--no-poc` | Skip PoC auto-generation (manual verification only) |
| `--framework <name>` | Restrict `/compliance` to a single framework (default is all) |

### Usage examples

```bash
# Basic (Web)
/engage example.com

# Internal AD audit
/scope internal-2026q2
/engage 192.168.10.0/24 --engagement-type internal

# Cloud configuration review (AWS)
/scope aws-review
/engage my-aws-account --engagement-type cloud

# A/B comparison without verification
/engage example.com --no-verify

# Test a single hypothesis (no PoC)
/test HYP-042 --no-poc

# Batch-test top 5 hypotheses
/test top5

# Execute an attack chain
/test chain:CHAIN-001

# Demonstrate impact of a confirmed finding
/post-exploit internal-2026q2 FIND-001

# Compliance assessment (PCI-DSS only)
/compliance internal-2026q2 --framework pci-dss
```

---

## Tool Inventory

Installed by `/install-tools`:

| Category | Tools |
|----------|-------|
| **Web pentest** | subfinder, amass, assetfinder, httpx, katana, ffuf, feroxbuster, nuclei, dalfox, sqlmap, arjun, kiterunner, js-snitch, interactsh-client, gowitness |
| **Active Directory** | enum4linux-ng, impacket, netexec, bloodhound-python, certipy, kerbrute |
| **Infrastructure** | nmap, naabu, testssl.sh, onesixtyone, snmpwalk |
| **Cloud** | aws-cli, az-cli, gcloud |
| **Post-exploitation** | linpeas, winpeas |
| **Kubernetes** | kubectl, kubeaudit |
| **Secret detection** | gitleaks, trufflehog |

---

## Directory Layout

```
bb-hunter/
├── CLAUDE.md                         # Global Claude Code operating rules
├── README.md                         # This file
├── README_JP.md                      # Japanese version
├── bb-automation-design-v3.md        # Design doc v3 (3-stage chunking)
├── bb-automation-design-v4-delta.md  # v4 delta (+11 attack types + AI/LLM)
├── bb-implementation-blueprint.md    # Architecture blueprint
├── bb-agent-teams-guide.md           # Agent-teams guide
├── teams.json                        # Agent team configuration
│
├── commands/                         # /xxx command definitions (12)
│   ├── engage.md, recon.md, hypothesis.md, test.md, report.md
│   ├── post-exploit.md, compliance.md, retest.md
│   └── status.md, diff.md, scope.md, install-tools.md
│
├── skills/                           # pt-xxx skills (14)
│   ├── pt-recon.md                   # Recon (Web + AD + Infra + Cloud)
│   ├── pt-discovery.md               # Web content discovery
│   ├── pt-hypothesis.md              # Hypothesis construction
│   ├── pt-scanner.md                 # Web scan-class testing
│   ├── pt-authtest.md                # Authentication testing
│   ├── pt-infra.md                   # AD / Infra / Cloud
│   ├── pt-post-exploit.md            # Post-exploitation
│   ├── pt-compliance.md              # Compliance mapping
│   ├── pt-verify.md                  # ★ Per-stage hypothesize-verify
│   ├── pt-oracle.md                  # ★ Crash Oracle verdict
│   ├── pt-refine.md                  # ★ Iterative Refine Loop
│   ├── pt-poc.md                     # ★ PoC auto-generation
│   ├── pt-tracker.md                 # Metrics aggregation
│   └── pt-reporter.md                # Report generation
│
├── agents/                           # Specialist agents (12)
│   ├── recon-agent.md                # Recon orchestration
│   ├── discovery-agent.md            # Web content discovery
│   ├── hypothesis-agent.md           # 6 stages + 2.5 / 4.5 verify
│   ├── idor-tester.md                # ← pt-oracle/refine/poc integrated
│   ├── injection-tester.md           # ← same (XSS/SQLi/SSTI/…)
│   ├── auth-tester.md                # ← same (OAuth/JWT/SAML)
│   ├── advanced-tester.md            # ← same (race / cache poison / smuggling)
│   ├── llm-tester.md                 # ← same (prompt injection)
│   ├── infra-tester-agent.md         # AD / Infra / Cloud
│   ├── post-exploit-agent.md         # Impact demonstration
│   ├── compliance-agent.md           # OWASP / PCI / NIST / SOC2 mapping
│   └── reporter-agent.md             # Report generation
│
├── references/                       # Reference knowledge base
│   ├── attack_patterns/              # Attack patterns per vuln type
│   ├── app_archetypes/               # App archetypes (saas, ecommerce, fintech, …)
│   ├── chain_templates/              # Attack chains
│   ├── ai_llm_patterns/              # LLM attack patterns
│   ├── oracles/                      # ★ Crash Oracle definitions (Web, 12 types)
│   ├── refinement_strategies/        # ★ Payload evolution tiers
│   ├── poc_templates/                # ★ PoC generation templates
│   ├── verify/                       # ★ cheap_check dictionary
│   ├── infra_patterns/               # Infra test patterns
│   ├── compliance_mappings/          # OWASP / PCI-DSS / NIST / SOC2
│   └── report_templates/             # Report templates
│
├── scripts/                          # Implementation scripts (by domain)
│   ├── recon/                        # Recon (subdomain/dns/port/tech/cloud/ad/…)
│   │   ├── ad/                       # AD enumeration (ad_enum, ad_acl_check, kerberos_check)
│   │   └── cloud/                    # Cloud enumeration (aws_enum, azure_enum, gcp_enum)
│   ├── discovery/                    # Web content discovery
│   ├── hypothesis/                   # Hypothesis processing (priority_calculator, chain_analyzer)
│   ├── scanner/                      # Web scanners (WAF detection, OOB monitoring)
│   ├── auth/                         # 12 authentication testers (OAuth, JWT, SAML, WebSocket, gRPC, …)
│   ├── ad/                           # AD attacks (adcs_check, coerce_check, password_spray, policy_audit)
│   ├── infra/                        # Infra audits (smb_signing, ssl_audit, default_creds, patch_check, mail_security, dns_zone_transfer)
│   ├── post-exploit/                 # Privesc / lateral (linux/windows_privesc, internal_enum, data_classification, pivot_mapper, token_extraction)
│   ├── compliance/                   # Framework mapping (owasp, pci_dss, nist, soc2 mapper)
│   ├── oracles/                      # ★ apply_oracle.sh, oracle_runner.py
│   ├── refinement/                   # ★ refine_loop.sh
│   ├── poc/                          # ★ generate_poc.sh, placeholder_resolver.py
│   ├── verify/                       # ★ recon_verify, discovery_verify, preflight_request
│   ├── tracker/                      # Metrics (accuracy_report, bounty_analytics, finding_manager)
│   ├── reporter/                     # Report-generation helpers
│   ├── pt-common/                    # Shared utilities (evidence.sh, scope_guard commons)
│   └── install/                      # /install-tools implementation
│
├── hooks/                            # Claude Code hooks
│   ├── scope-guard.sh                # Blocks out-of-scope traffic
│   ├── rate-limiter.sh               # Enforces rate limiting
│   └── …
│
└── workspace/                        # Execution results (gitignored)
    ├── programs/<domain>/            # Web BB (Recon → Discovery → Hypothesis → Test → Report)
    ├── engagements/<engagement_id>/  # Contract engagements (Internal / Cloud / AD + Post-exploit + Compliance)
    └── metrics/
        └── hypothesis_accuracy.json  # Central metrics store (see below)
```

★ = Introduced as part of the Mythos-style pipeline.

---

## Metrics & Calibration

`workspace/metrics/hypothesis_accuracy.json` is the central metrics store. Sections:

### Baseline counters
- `total_hypotheses`, `total_confirmed`, `total_rejected`, `overall_accuracy`

### Per-vuln-type accuracy (`by_type`)
```json
"idor": {
  "total": 42, "confirmed": 12, "rejected": 25,
  "accuracy": 0.320,
  "avg_predicted_confidence": 0.65,
  "calibration_gap": -0.33,    // overconfidence (predicted 65%, actual 32%)
  "trend": "improving"
}
```

### Per-archetype accuracy (`by_app_type`)
SaaS / Ecommerce / Fintech / AI-Integrated, etc.

### Per-stage / per-inference-class (`by_stage`, `by_inference_class`)
Pinpoints whether accuracy loss is in recon inference, hypothesis generation, or test design:
```json
"by_inference_class": {
  "archetype":     {"accuracy": 0.85},  // archetype calls are mostly correct
  "framework":     {"accuracy": 0.70},  // framework detection is decent
  "endpoint_role": {"accuracy": 0.60},  // endpoint classification could improve
  "precondition":  {"accuracy": 0.45}   // precondition assumptions are weak
}
```

### Oracle metrics (`oracle_metrics`)
```json
"by_vuln_type": {
  "idor": {"oracle_applied": 12, "confirmed": 4, "refuted": 7, "inconclusive": 1}
}
```

### Refinement metrics — Mythos-equivalent KPI
```json
"xss": {
  "total_hypotheses_refined": 8,
  "confirmed_at_iter_1": 3,     // Tier 1 canonical confirm = "first-attempt"
  "confirmed_at_iter_2": 2,
  "confirmed_at_iter_3": 1,
  "refuted_after_all_tiers": 2,
  "avg_iterations_to_confirm": 1.67
}
```
`confirmed_at_iter_1 / total_hypotheses_refined` is BB Hunter's proxy for **Mythos' "first-attempt 83%" metric**.

### Preflight savings (`preflight_savings`)
```json
"preflight_savings": {
  "total_hypotheses": 45,
  "preflight_rejected": 18,    // 40% rejected by preflight → tester never started
  "full_tester_avoided_requests_estimate": 900
}
```

### PoC metrics (`poc_metrics`)
```json
"poc_metrics": {"total_generated": 12, "by_vuln_type": {"idor": 4, "xss": 3, "ssrf": 2}}
```

### Viewing the metrics

```bash
# Full report
bash scripts/verify/accuracy_tracker_granular.sh report

# Per-type detail
bash scripts/tracker/accuracy_report.sh
```

---

## FAQ

### Q1. Can I use it beyond Web? AD / Cloud / internal networks?

**Yes — all of them.**
- **AD pentest**: `/scope internal-xxx` with `engagement_type=internal` → `/engage <cidr>` runs nmap + BloodHound + Kerberoasting + ADCS attack-path verification automatically.
- **Cloud review**: `engagement_type=cloud` enumerates AWS / Azure / GCP + public buckets + IAM review.
- **Internal network audit**: `infra-tester-agent` covers SMB signing, LDAP signing, SSL/TLS, default credentials, and patch level.
- **LLM application testing**: the moment an AI endpoint is detected, `llm-tester` activates.

See [Representative Use Cases](#representative-use-cases).

### Q2. How do I pick `engagement_type`?

| Type | Intended use | Main skills engaged |
|------|--------------|---------------------|
| `external` | Web Bug Bounty, external-asset audit | pt-recon (Web), pt-discovery, pt-scanner, pt-authtest |
| `internal` | Corporate network audit, AD pentest | pt-infra (AD/SMB/LDAP), pt-recon (nmap), pt-post-exploit |
| `cloud` | AWS / Azure / GCP review | pt-infra (cloud_enum), pt-recon (cloud assets) |
| `full_scope` | All of the above combined | everything |

`/scope <id>` prompts interactively.

### Q3. Why "hypothesis-driven"?

Conventional scanners (nuclei, Burp Scanner, etc.) fire every template, so different hunters keep finding the same issues ("duplication risk"). A hypothesis-driven approach asks "given this app's context, what vulnerabilities are most likely hiding?" and then targets those — you're more likely to catch what other hunters missed. BB Hunter folds `duplication_risk` directly into `priority_score`.

### Q4. When to use `--no-verify` / `--no-refine` / `--no-poc`?

- **A/B comparison**: run old and new modes on the same target and measure the accuracy delta.
- **Fast debugging**: if you only want the hypothesis output, disabling refine / poc is faster.
- **Responsible testing**: to avoid auto-generating PoCs on a live target, use `--no-poc`.

### Q5. How close is this to Mythos?

| Mythos capability | BB Hunter status |
|-------------------|------------------|
| Machine-decidable crash oracle (ASan-equivalent) | ✅ 12 Web vuln types + 5 Infra/AD/Cloud (SMB Signing, Kerberoast, ADCS ESC1, S3 Public Bucket, AWS IAM Overprivilege) |
| Iterative refine loop (read → adjust → retry) | ✅ 4 tiers × max 4 iterations |
| PoC auto-generation | ✅ 4 formats simultaneously (sh/py/xml/md) |
| Deterministic verdicts | ✅ Same input → same output |
| False-positive suppression | ✅ `false_positive_guards` always gate confirmation |
| Metrics (first-attempt rate) | ✅ `confirmed_at_iter_1` tracked |
| **Source-code analysis** | ❌ Black-box only today (OSS-dep analysis planned) |
| **Docker-sandbox PoC execution** | ❌ HTTP-only today (evaluated for Phase C) |

Note: as of this release, Infra (SMB Signing), AD (Kerberoasting / ADCS ESC1), and Cloud (S3 Public Bucket / AWS IAM Overprivilege) oracles ship with full refinement strategies and PoC templates. Additional Infra oracles (LDAP signing, SSL/TLS, default credentials) and AD oracles (AS-REP roasting, ESC2-ESC11) remain on the roadmap; the corresponding `scripts/infra/*.sh` and `scripts/ad/*.sh` continue to provide their own boolean checks until they are migrated.

### Q6. Which oracle is the most mature?

1. **IDOR** (`oracles/idor_oracle.md`) — the two-account design generalises well
2. **SSRF** (`oracles/ssrf_oracle.md`) — Interactsh OOB has near-zero false positives
3. **SQLi** (`oracles/sqli_oracle.md`) — combined 4–7s timing delta + DB signature

Because LLMs are probabilistic, `prompt_injection_oracle.md` uses a 3/5 reproducibility threshold.

### Q7. How do I recover when a phase fails?

Every phase writes `checkpoint.log`, so `/engage <target> --resume` picks up from the failure point. For individual scripts, inspect `workspace/<engagements|programs>/<id>/<phase>/checkpoint.log` and rerun from the relevant step.

### Q8. How do I add a new vulnerability type?

Four files and you're done:
1. `references/oracles/<type>_oracle.md` — Crash Oracle definition
2. `references/refinement_strategies/<type>_refinement.md` — Tier 1–4 payloads
3. `references/poc_templates/<type>_poc.md` — 4-format template
4. Add `eval_<type>` to the `EVALUATORS` dict in `scripts/oracles/oracle_runner.py`

Model it after the existing `idor_oracle.md` — everything else wires itself in automatically.

### Q9. What about accidentally hitting out-of-scope hosts?

Every HTTP / SMB / LDAP request goes through `hooks/scope-guard.sh`. Out-of-scope traffic is blocked and logged. `engagement.json`'s `rules_of_engagement.prohibited_actions` (e.g. "no DoS", "no production data exfil") is also **strictly enforced by every agent**.

### Q10. What about rate limiting?

Default is 10 req/s with adaptive mode (auto-slow on 429). A 3–5s wait is inserted between hypotheses. Override per engagement in `engagement.json`.

---

## License & Disclaimer

- Use this tool **only within scopes you have explicit written authorisation to test**.
- Required authorisation per engagement type:
  - **Web Bug Bounty**: follow the program's rules and scope
  - **Internal / AD pentest**: **signed contract + written Rules of Engagement (RoE)**
  - **Cloud review**: written consent from the account owner plus compliance with the relevant AWS / Azure / GCP penetration-testing policy
- `engagement.json`'s `rules_of_engagement.prohibited_actions` (e.g. DoS, prod-data destruction, real exfil) are **strictly honoured by every agent**.
- Disclose any findings through **Coordinated Disclosure**.
- The authors assume no liability for harm caused by use of this software.

---

## References

- `CLAUDE.md` — Global Claude Code operating rules
- `bb-automation-design-v3.md` — 3-stage chunking architecture
- `bb-automation-design-v4-delta.md` — v4 delta (+11 attack types + AI/LLM)
- `bb-implementation-blueprint.md` — Subagent + Hook + Skill design
- `bb-agent-teams-guide.md` — Agent-teams patterns
- [Claude Mythos Preview (red.anthropic.com)](https://red.anthropic.com/2026/mythos-preview/) — origin of the accuracy-improvement mechanisms
- [Project Glasswing](https://www.anthropic.com/glasswing) — Mythos distribution
