# Naze

> **Pentest automation that thinks before it scans.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built on Claude Code](https://img.shields.io/badge/Built%20on-Claude%20Code-8A2BE2)](https://claude.ai/code)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Stars](https://img.shields.io/github/stars/nano-ctf/bb-hunter?style=social)](https://github.com/nano-ctf/bb-hunter/stargazers)

🌏 **English** · [日本語](README_JP.md)

---

Anthropic's **[Claude Mythos](https://red.anthropic.com/2026/mythos-preview/)** proved a model could autonomously rediscover a 17-year-old FreeBSD RCE (CVE-2026-4747) by replacing LLM judgement with **a machine-decidable crash oracle** (Address Sanitizer). Naze ports that principle to **pentesting at large**:

1. Form a hypothesis from recon evidence.
2. Fire the minimum-viable probe.
3. Let a **boolean oracle — not the LLM — decide** `confirmed / refuted / inconclusive`.
4. If `inconclusive`, refine the payload up to 4 times.
5. Every `confirmed` finding ships with a 4-format PoC.

> False positives become **structurally impossible** instead of statistically rare. Across Web, Active Directory, Cloud, Infra, and LLM targets.

### 30-second demo

```console
$ git clone https://github.com/nano-ctf/bb-hunter.git naze && cd naze
$ export NAZE_ROOT=$(pwd)
$ /install-tools                # 25+ tools (httpx, nuclei, certipy, …)
$ /scope demo                   # interactive scope + RoE setup
$ /engage example.com           # full pipeline (recon → hypothesis → test → PoC)
   …
   HYP-001  IDOR /api/v1/users/{id}                  [oracle] confirmed   (FIND-001)
   HYP-007  Reflected XSS /search?q=                 [oracle] refuted
   HYP-011  Open redirect /goto?url=                 [oracle] inconclusive → refining…
   HYP-011                                                [tier 2/4] confirmed   (FIND-002)
$ cat workspace/programs/example.com/findings/FIND-001/poc.sh
```

A reproducible terminal recording lives at [`docs/assets/hero.tape`](docs/assets/hero.tape) — render it locally with [`vhs`](https://github.com/charmbracelet/vhs).

### Why Naze

| | nuclei | bbot | Burp Scanner | **Naze** |
|---|---|---|---|---|
| Approach | template firehose | recon → fuzz | spider + scan | **hypothesis → oracle** |
| Verdict source | template match | tool output heuristics | scanner heuristics | **boolean crash oracle** |
| False-positive control | manual triage | manual triage | manual triage | **structurally impossible** |
| PoC generation | none | none | manual | **sh + py + Burp + md, auto** |
| Domains | Web | Web + OSINT | Web | **Web + AD + Cloud + Infra + LLM** |
| Runs inside | shell | shell | GUI | **Claude Code** (slash commands, agents, hooks) |

<details>
<summary>⚠️ <strong>Authorized use only — click to expand legal &amp; acceptable-use notice</strong></summary>

Naze is a penetration testing automation platform. **Using it against systems without explicit written authorization from the owner is illegal in most jurisdictions.**

Unauthorized access is criminalized almost everywhere:
- 🇺🇸 Computer Fraud and Abuse Act (CFAA) — 18 U.S.C. §1030
- 🇯🇵 Unauthorized Computer Access Act (不正アクセス禁止法)
- 🇬🇧 Computer Misuse Act 1990
- 🇪🇺 Directive 2013/40/EU on attacks against information systems
- 🇸🇬 Computer Misuse Act 1993

**Acceptable use**:
- ✅ Bug Bounty programs (always verify the target is in scope first)
- ✅ Engagements backed by a signed contract and Rules of Engagement (RoE)
- ✅ Systems you own or control (your own lab / staging environment)
- ✅ Capture-The-Flag (CTF) challenges authorized by the organizer

**Strictly prohibited**:
- ❌ Use against any third-party system without authorization
- ❌ Committing real target data, findings, or exploits to this repository
- ❌ Submitting PRs that weaponize undisclosed vulnerabilities against specific vendors

The authors and contributors accept no liability for misuse. By using this software you represent and warrant that you have all required authorizations and that your use complies with every applicable law. See [LICENSE](LICENSE) for full details.

</details>

---

## Table of Contents

- [Architecture](#architecture)
- [Showcase: one real-style finding](#showcase-one-real-style-finding)
- [Three Accuracy Mechanisms](#three-accuracy-mechanisms)
- [Use Cases](#use-cases)
- [Quick Start](#quick-start)
- [Command Reference](#command-reference)
- [Tool Inventory](#tool-inventory)
- [Directory Layout](#directory-layout)
- [Metrics & Calibration](#metrics--calibration)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Featured / Inspired by](#featured--inspired-by)
- [FAQ](#faq)

---

## Architecture

```mermaid
flowchart TD
    A["/engage &lt;target&gt;"] --> B[Phase 1: Parallel Recon<br/>recon-agent · discovery-agent · OSINT]
    B --> B1["pt-verify (cheap-check)<br/>framework / archetype / endpoint role"]
    B1 --> C[Phase 2: Hypothesis<br/>hypothesis-agent · 6 stages]
    C --> C1["Stage 2.5 / 4.5 preflight<br/>precondition verifier"]
    C1 --> D[Phase 3: User approval gate]
    D --> E[Phase 4: Mythos-style Test]
    E --> F[Tester dispatch<br/>idor / injection / auth / advanced / llm / infra]
    F --> G{pt-oracle<br/>boolean verdict}
    G -- confirmed --> H[pt-poc<br/>sh + py + Burp + README]
    G -- refuted --> I[Defense analysis]
    G -- inconclusive --> J{pt-refine}
    J -- "tier 1→4" --> F
    J -- "all tiers exhausted" --> K[refuted_with_all_tiers]
    H --> L[Phase 5: Report<br/>H1 · Bugcrowd · internal]
    L --> M[Phase 6: Compliance mapping<br/>OWASP · PCI-DSS · NIST · SOC2]

    classDef oracle fill:#7c3aed,color:#fff,stroke:#5b21b6;
    classDef confirmed fill:#16a34a,color:#fff,stroke:#15803d;
    classDef refuted fill:#dc2626,color:#fff,stroke:#991b1b;
    class G,H oracle
    class H confirmed
    class I,K refuted
```

★ = Naze's accuracy-improvement mechanisms (`pt-verify`, `pt-oracle`, `pt-refine`, `pt-poc`). See [Three Accuracy Mechanisms](#three-accuracy-mechanisms).

### Components

| Category | Count | Role |
|----------|-------|------|
| **Commands** (`/xxx`) | 12 | User-facing entry points |
| **Skills** (`pt-xxx`) | 14 | Reusable modules per task (recon, scanner, infra, compliance, oracle, refine, poc, …) |
| **Agents** | 12 | Specialist agents (recon, discovery, hypothesis, 5 testers, post-exploit, compliance, reporter, infra-tester) |
| **References** | ~70 | Attack patterns, archetypes, chain templates, oracle definitions, refinement strategies, PoC templates, compliance mappings |
| **Scripts** | ~60 | Implementation (recon / discovery / hypothesis / scanner / auth / ad / infra / cloud / post-exploit / compliance / oracles / refinement / poc / verify) |

---

## Showcase: one real-style finding

The repo ships a **sanitised sample finding** at [`examples/sample_program/findings/FIND-001_sample_idor.json`](examples/sample_program/findings/FIND-001_sample_idor.json). It demonstrates the full pipeline — the oracle's machine-decidable verdict, the PoC bundle, and the metric record:

```json
{
  "id": "FIND-001",
  "title": "IDOR in /api/v1/users/{id} — Arbitrary User Profile Access",
  "severity": "high",
  "hypothesis_id": "HYP-001",
  "oracle_result": {
    "verdict": "confirmed",
    "vuln_type": "idor",
    "matched_signals": [
      { "id": "signal-a", "evidence": "hash(attacker_cross_access.body) == hash(victim_baseline.body)" },
      { "id": "signal-c", "evidence": "cross_status: 200 | unauth_control: 401" }
    ],
    "false_positive_guards_passed": true
  }
}
```

The full record (`examples/sample_program/findings/FIND-001_sample_idor.json`) includes the 4-step reproduction, signal evidence, and `poc.sh / poc.py / burp.xml / README.md` paths. The whole `examples/sample_program/` tree is realistic fixture data — drop it in `workspace/` to exercise the pipeline end-to-end against synthetic targets.

---

## Three Accuracy Mechanisms

Traditional automation is "fire every template → drown in false positives → triage by hand." Naze takes a three-layer approach. **These mechanisms apply uniformly across Web / AD / Infra / Cloud / LLM testers.**

### Mechanism 1 — Per-stage Hypothesize-Verify Loop (`pt-verify`)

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

If you don't detect bad inferences early, downstream tests waste cycles on false positives. Cheap verify uses only regex over already-captured data plus at most 1–2 HEAD requests, so it costs close to zero but measurably improves accuracy.

### Mechanism 2 — Mythos-style Crash Oracle (`pt-oracle`)

**LLM subjectivity is eliminated**; every vulnerability verdict is decided by **machine-decidable boolean criteria**. This is the single biggest reason Mythos achieved Cybench 100% and autonomously rediscovered CVE-2026-4747 (a 17-year-old FreeBSD RCE) — "use Address Sanitizer as a perfect crash oracle." Naze imports this principle into Web / Infra / AD / Cloud testing.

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

#### Shipped oracles — Web

| Vuln Type | Oracle File | Core Machine Judgement |
|-----------|-------------|------------------------|
| IDOR | `oracles/idor_oracle.md` | Cross-access hash matches victim-only data |
| SQLi | `oracles/sqli_oracle.md` | 4–7 s timing delta AND DB error signature |
| XSS | `oracles/xss_oracle.md` | Canary reflected in executable DOM context |
| SSRF | `oracles/ssrf_oracle.md` | OOB callback received within 60 s |
| SSTI | `oracles/ssti_oracle.md` | `{{7*7}}` → 49, OR OOB, OR timing |
| Race | `oracles/race_oracle.md` | N+1 successes when sending N parallel requests |
| RCE | `oracles/rce_oracle.md` | OOB + command output in response |
| Auth Bypass | `oracles/auth_bypass_oracle.md` | Protected-resource status transition (401 → 200) |
| Open Redirect | `oracles/open_redirect_oracle.md` | Location header host differs from target |
| LFI | `oracles/lfi_oracle.md` | Known-file signatures (`passwd`, `win.ini`) |
| CORS | `oracles/cors_oracle.md` | Reflected ACAO + `credentials=true` |
| Cache Poisoning | `oracles/cache_poison_oracle.md` | Unkeyed header / param taints third-party response |
| HTTP Smuggling | `oracles/http_smuggling_oracle.md` | CL.TE / TE.CL / H2.* desync confirmed via socket diff |
| Prompt Injection | `oracles/prompt_injection_oracle.md` | System-prompt leak / canary exfil |

#### Shipped oracles — Infra / AD / Cloud

| Vuln Type | Oracle File | Core Machine Judgement |
|-----------|-------------|------------------------|
| SMB Signing (Infra) | `oracles/smb_signing_oracle.md` | `signing_status != required` AND relay attempt actually succeeded |
| Kerberoasting (AD) | `oracles/kerberoast_oracle.md` | `$krb5tgs$` TGS obtained AND offline crack yields plaintext |
| ADCS ESC1 (AD) | `oracles/adcs_esc1_oracle.md` | Vulnerable template + arbitrary-SAN cert issued + PKINIT yields TGT/NT hash |
| S3 Public Bucket (Cloud) | `oracles/s3_public_bucket_oracle.md` | `ListBucketResult` XML on anon GET, OR anon object read/write succeeds |
| AWS IAM Overprivilege (Cloud) | `oracles/aws_iam_overprivilege_oracle.md` | Permissive trust policy + live `sts:AssumeRole` + validated impactful action |

Each ships with a matching `references/refinement_strategies/<type>_refinement.md` and `references/poc_templates/<type>_poc.md`. The `infra-tester-agent` aggregates outputs from `scripts/infra/`, `scripts/ad/`, and `scripts/recon/cloud/` into a single `test_result.json` and dispatches it through `pt-oracle` like any Web hypothesis.

### Mechanism 3 — Iterative Refine Loop (`pt-refine`)

When the oracle returns `inconclusive`, Naze **evolves the payload up to 4 times within a single hypothesis**. This is why Mythos reached an 83% first-attempt PoC success rate.

```
iter 1 (Tier 1: Canonical)
    <svg/onload=alert(nz7a)>
    → oracle: inconclusive (HTML-entity escape)
        ↓
iter 2 (Tier 2: Encoding)
    %3Csvg%2Fonload%3Dalert(nz7a)%3E
    → oracle: inconclusive (WAF block)
        ↓
iter 3 (Tier 3: Filter bypass / polyglot)
    jaVasCript:/*-/*`/*...(polyglot payload)
    → oracle: CONFIRMED ✓
        ↓
pt-poc auto-generates a PoC → finding recorded
```

Each tier's rules live in `references/refinement_strategies/<vuln_type>_refinement.md`. The previous iteration's refutation signal is used to **pick the next tier** — for example, a `waf_blocks_payload` verdict skips Tier 2 and jumps to Tier 3.

### Bonus — PoC Auto-generation (`pt-poc`)

Every confirmed hypothesis produces **four files** in `findings/<FIND-ID>/poc/`:

| File | Purpose |
|------|---------|
| `poc.sh` | Minimal curl-based reproduction (CI-runnable) |
| `poc.py` | Python requests (conditional logic / timing / OOB waits) |
| `burp.xml` | Importable into Burp Suite Repeater |
| `README.md` | Reproduction steps + evidence + impact + remediation |

Victim-specific data is kept as **placeholders (`{VICTIM_USER_ID}`, etc.)** so the PoC is safe to share in a responsible-disclosure report.

---

## Use Cases

### 1. Web Bug Bounty

```bash
/scope my-h1-program          # engagement_type=external, scope=example.com
/engage example.com
```
Recon → Discovery → Hypothesis → Test (Oracle-Refine-PoC) → Report.

### 2. Internal AD Pentest

```bash
/scope internal-2026q2        # engagement_type=internal, CIDR specified
/engage 192.168.10.0/24 --engagement-type internal
```
nmap + SMB/LDAP/Kerberos enumeration → BloodHound graph ingestion → Kerberoasting, ADCS attack paths, forced authentication, password-policy audit → consolidated `findings.json`.

### 3. Cloud Configuration Review (AWS)

```bash
/scope aws-review-2026
/engage my-aws-account --engagement-type cloud
```
`scripts/recon/cloud/aws_enum.sh` enumerates IAM policies, S3 exposure, security groups, Lambda surface — then generates and verifies hypotheses against vulnerable configurations.

### 4. Post-exploit (impact demonstration)

```bash
/post-exploit internal-2026q2 FIND-001
```
Against a confirmed RCE finding, **without destruction**, enumerates the reachable internal network, inventories accessible DB servers, and estimates accessible PII volume. `scripts/post-exploit/pivot_mapper.sh` documents lateral paths (without executing them).

### 5. Compliance Audit (PCI-DSS)

```bash
/compliance internal-2026q2 --framework pci-dss
```
Maps existing findings to each PCI-DSS v4.0 Requirement and produces a gap-analysis report. Use `--framework all` to cover OWASP + PCI + NIST + SOC 2 in one pass.

### 6. LLM Application Security Testing

```bash
/engage chatbot.example.com --engagement-type external
# discovery-agent identifies /chat, /complete as AI endpoints
# → llm-tester runs → verdict via prompt_injection_oracle
```
System-prompt leak, indirect injection, tool abuse. Because LLMs are probabilistic, a confirmed verdict requires ≥ 2 / 3 reproductions.

---

## Quick Start

### 0. Clone and set the project-root environment variable

```bash
git clone https://github.com/nano-ctf/bb-hunter.git naze
cd naze
export NAZE_ROOT=$(pwd)
# Open this directory in Claude Code.
# Persist the export in ~/.bashrc or ~/.zshrc.
```

**Critical**: `NAZE_ROOT` is referenced by every command, skill, and agent. Scripts will not work if it is unset.

### 1. Install tools

```bash
/install-tools
```
Installs 25+ tools in one go (Web / AD / Infra / Cloud / Post-exploit). See [Tool Inventory](#tool-inventory).

### 2. Configure scope and engagement

```bash
/scope <engagement_id>
```
Interactively records assets, `engagement_type`, `rules_of_engagement.prohibited_actions`, rate limits, and test-account credentials. `hooks/scope-guard.sh` blocks out-of-scope traffic automatically.

### 3. Run the full pipeline

```bash
/engage <target>
```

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

## Command Reference

| Command | Description | Typical use case |
|---------|-------------|------------------|
| `/install-tools` | Install 25+ pentest tools in one command | First-time setup |
| `/scope <engagement_id>` | Register engagement info (type, RoE, rate limits) | Before any engagement |
| `/engage <target>` | Full pipeline (Recon → Discovery → Hypothesis → Test → Report) | Web BB, AD pentest, cloud review |
| `/recon <target>` | Recon only | Differential recon |
| `/hypothesis <target>` | Hypothesis generation only (expects recon artefacts) | Re-run with new data |
| `/test <HYP-ID \| top5 \| chain:CHAIN-001>` | Test a hypothesis (Oracle-Refine-PoC) | Single / batch / chain |
| `/post-exploit <eng_id> <FIND-ID>` | Demonstrate impact of a confirmed finding | Internal enum post-RCE, PII sizing post-IDOR |
| `/compliance <eng_id> [--framework …]` | Map findings to a framework + gap analysis | PCI assessments, audits |
| `/report <target>` | Draft report (H1 / Bugcrowd / internal formats) | Submissions, deliverables |
| `/status [target]` | Progress / checkpoint state | Long-running verification |
| `/diff <target>` | Diff vs. previous run | Continuous monitoring |
| `/retest <target>` | Retest previously found vulnerabilities | Fix verification |

### Main flags

Everything is **on by default**. These flags opt out:

| Flag | Effect |
|------|--------|
| `--engagement-type <external\|internal\|cloud\|full_scope>` | Force engagement type |
| `--no-verify` | Skip every verify sub-loop (legacy / A-B) |
| `--no-refine` | Stop after Tier 1 |
| `--no-poc` | Skip PoC auto-generation |
| `--framework <name>` | Restrict `/compliance` to a single framework |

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
naze/
├── CLAUDE.md                    # Global Claude Code operating rules
├── README.md / README_JP.md
├── commands/                    # /xxx command definitions (12)
├── skills/                      # pt-xxx skills (14)
├── agents/                      # specialist agents (12)
├── references/
│   ├── attack_patterns/
│   ├── app_archetypes/
│   ├── chain_templates/
│   ├── ai_llm_patterns/
│   ├── oracles/                 # ★ crash-oracle definitions (Web 14, Infra/AD/Cloud 5)
│   ├── refinement_strategies/   # ★ payload-evolution tiers
│   ├── poc_templates/           # ★ PoC generation templates
│   ├── verify/                  # ★ cheap_check dictionary
│   ├── infra_patterns/
│   ├── compliance_mappings/
│   └── report_templates/
├── scripts/
│   ├── recon/ ad/ infra/ cloud/ scanner/ auth/
│   ├── post-exploit/ compliance/
│   ├── oracles/                 # apply_oracle.sh, oracle_runner.py
│   ├── refinement/              # refine_loop.sh
│   ├── poc/                     # generate_poc.sh
│   ├── verify/                  # recon_verify, discovery_verify, preflight_request
│   ├── tracker/                 # accuracy_report, bounty_analytics
│   └── pt-common/
├── hooks/                       # scope-guard, rate-limiter, checkpoint, …
├── examples/                    # sample_program/, sample_engagement/ — runnable fixtures
└── workspace/                   # execution results (gitignored)
```

★ = Mythos-style pipeline.

---

## Metrics & Calibration

`workspace/metrics/hypothesis_accuracy.json` is the central metrics store.

- **Baseline counters** — `total_hypotheses`, `total_confirmed`, `total_rejected`, `overall_accuracy`.
- **Per-vuln-type accuracy** (`by_type`) — predicted vs. observed confidence per type; `calibration_gap` exposes overconfidence.
- **Per-archetype accuracy** (`by_app_type`) — SaaS / Ecommerce / Fintech / AI-Integrated, etc.
- **Per-stage / per-inference-class** (`by_stage`, `by_inference_class`) — pinpoints whether the loss is in recon inference, hypothesis generation, or test design.
- **Oracle metrics** (`oracle_metrics`) — verdict distribution per vuln type.
- **Refinement metrics** — Mythos-equivalent KPI: `confirmed_at_iter_1 / total_hypotheses_refined` is Naze's proxy for the "first-attempt 83%" metric.
- **Preflight savings** — hypotheses pruned before tester start + estimated request budget saved.

```bash
# Full report
bash scripts/verify/accuracy_tracker_granular.sh report

# Per-type detail
bash scripts/tracker/accuracy_report.sh
```

---

## Roadmap

Concrete next steps tracked in the codebase (see `naze-automation-design-v4-delta.md` §Phase 6 and FAQ Q5):

- [ ] **Source-code analysis** — currently black-box only. Plan: integrate OSS dep analysis (Q3 2026).
- [ ] **Docker-sandbox PoC execution** — currently HTTP-only verification. Plan: containerised exploit replay (Q4 2026).
- [ ] **LDAP signing / SSL / default-creds Infra oracles** — migrate ad-hoc checks in `scripts/infra/` into `references/oracles/`.
- [ ] **AS-REP roasting / ESC2-ESC11 AD oracles** — extend the Kerberoast/ADCS family.
- [ ] **PortSwigger Top 10 annual import job** — turn each year's top techniques into oracles + refinement tiers automatically.
- [ ] **OWASP LLM Top 10 continuous tracking** — watch upstream and emit gap reports for new categories.
- [ ] **GraphQL / gRPC tester agents** — surface-specific testers leveraging existing oracles.

PRs that take any of these on are highly welcome — see [Contributing](#contributing).

---

## Contributing

Naze is MIT-licensed and built on Anthropic's Claude Code. The fastest way to contribute is **adding a new vulnerability type**, which is a 4-file recipe:

1. `references/oracles/<type>_oracle.md` — Crash Oracle definition
2. `references/refinement_strategies/<type>_refinement.md` — Tier 1–4 payloads
3. `references/poc_templates/<type>_poc.md` — 4-format PoC template
4. Add `eval_<type>` to the `EVALUATORS` dict in `scripts/oracles/oracle_runner.py`

Model your additions on `oracles/idor_oracle.md` and `oracles/smb_signing_oracle.md` — everything else wires in automatically. Full guide: [CONTRIBUTING.md](CONTRIBUTING.md). Issues and PRs alike are reviewed by a human; security-sensitive contributions follow [SECURITY.md](SECURITY.md).

### Star history

[![Star History Chart](https://api.star-history.com/svg?repos=nano-ctf/bb-hunter&type=Date)](https://star-history.com/#nano-ctf/bb-hunter&Date)

---

## Featured / Inspired by

- **[Anthropic Claude Mythos preview](https://red.anthropic.com/2026/mythos-preview/)** — the crash-oracle principle Naze is built on.
- **[Project Glasswing](https://www.anthropic.com/glasswing)** — Mythos distribution context.
- **["Address Sanitizer as a perfect crash oracle"](https://github.com/google/sanitizers)** — the original ASan project that inspired Mythos.

---

## FAQ

### Q1. Can I use it beyond Web? AD / Cloud / internal networks?

**Yes — all of them.**
- **AD pentest**: `/scope internal-xxx` with `engagement_type=internal` → `/engage <cidr>` runs nmap + BloodHound + Kerberoasting + ADCS attack-path verification automatically.
- **Cloud review**: `engagement_type=cloud` enumerates AWS / Azure / GCP + public buckets + IAM review.
- **Internal network audit**: `infra-tester-agent` covers SMB signing, LDAP signing, SSL/TLS, default credentials, and patch level.
- **LLM application testing**: the moment an AI endpoint is detected, `llm-tester` activates.

See [Use Cases](#use-cases).

### Q2. How do I pick `engagement_type`?

| Type | Intended use | Main skills engaged |
|------|--------------|---------------------|
| `external` | Web Bug Bounty, external-asset audit | pt-recon (Web), pt-discovery, pt-scanner, pt-authtest |
| `internal` | Corporate network audit, AD pentest | pt-infra (AD/SMB/LDAP), pt-recon (nmap), pt-post-exploit |
| `cloud` | AWS / Azure / GCP review | pt-infra (cloud_enum), pt-recon (cloud assets) |
| `full_scope` | All of the above combined | everything |

`/scope <id>` prompts interactively.

### Q3. Why "hypothesis-driven"?

Conventional scanners (nuclei, Burp Scanner, etc.) fire every template, so different hunters keep finding the same issues ("duplication risk"). A hypothesis-driven approach asks "given this app's context, what vulnerabilities are most likely hiding?" and then targets those — you're more likely to catch what other hunters missed. Naze folds `duplication_risk` directly into `priority_score`.

### Q4. When to use `--no-verify` / `--no-refine` / `--no-poc`?

- **A/B comparison**: run old and new modes on the same target and measure the accuracy delta.
- **Fast debugging**: if you only want the hypothesis output, disabling refine / poc is faster.
- **Responsible testing**: to avoid auto-generating PoCs on a live target, use `--no-poc`.

### Q5. How close is this to Mythos?

| Mythos capability | Naze status |
|-------------------|------------------|
| Machine-decidable crash oracle (ASan-equivalent) | ✅ 14 Web vuln types + 5 Infra/AD/Cloud (SMB Signing, Kerberoast, ADCS ESC1, S3 Public Bucket, AWS IAM Overprivilege) |
| Iterative refine loop (read → adjust → retry) | ✅ 4 tiers × max 4 iterations |
| PoC auto-generation | ✅ 4 formats simultaneously (sh/py/xml/md) |
| Deterministic verdicts | ✅ Same input → same output |
| False-positive suppression | ✅ `false_positive_guards` always gate confirmation |
| Metrics (first-attempt rate) | ✅ `confirmed_at_iter_1` tracked |
| **Source-code analysis** | ❌ Black-box only today (OSS-dep analysis planned — see [Roadmap](#roadmap)) |
| **Docker-sandbox PoC execution** | ❌ HTTP-only today (planned — see [Roadmap](#roadmap)) |

Additional Infra oracles (LDAP signing, SSL/TLS, default credentials) and AD oracles (AS-REP roasting, ESC2-ESC11) remain on the roadmap; the corresponding `scripts/infra/*.sh` and `scripts/ad/*.sh` continue to provide their own boolean checks until they are migrated.

### Q6. Which oracle is the most mature?

1. **IDOR** (`oracles/idor_oracle.md`) — the two-account design generalises well
2. **SSRF** (`oracles/ssrf_oracle.md`) — Interactsh OOB has near-zero false positives
3. **SQLi** (`oracles/sqli_oracle.md`) — combined 4–7 s timing delta + DB signature

Because LLMs are probabilistic, `prompt_injection_oracle.md` uses a 3/5 reproducibility threshold.

### Q7. How do I recover when a phase fails?

Every phase writes `checkpoint.log`, so `/engage <target> --resume` picks up from the failure point. For individual scripts, inspect `workspace/<engagements|programs>/<id>/<phase>/checkpoint.log` and rerun from the relevant step.

### Q8. How do I add a new vulnerability type?

Four files and you're done — see [Contributing](#contributing).

### Q9. What about accidentally hitting out-of-scope hosts?

Every HTTP / SMB / LDAP request goes through `hooks/scope-guard.sh`. Out-of-scope traffic is blocked and logged. `engagement.json`'s `rules_of_engagement.prohibited_actions` (e.g. "no DoS", "no production data exfil") is also **strictly enforced by every agent**.

### Q10. What about rate limiting?

Default is 10 req/s with adaptive mode (auto-slow on 429). A 3–5 s wait is inserted between hypotheses. Override per engagement in `engagement.json`.

---

## License & Disclaimer

- Use this tool **only within scopes you have explicit written authorisation to test**.
- Required authorisation per engagement type:
  - **Web Bug Bounty**: follow the program's rules and scope
  - **Internal / AD pentest**: signed contract + written Rules of Engagement (RoE)
  - **Cloud review**: written consent from the account owner plus compliance with the relevant AWS / Azure / GCP penetration-testing policy
- `engagement.json`'s `rules_of_engagement.prohibited_actions` (e.g. DoS, prod-data destruction, real exfil) are **strictly honoured by every agent**.
- Disclose any findings through **Coordinated Disclosure**.
- MIT-licensed. The authors assume no liability for harm caused by use of this software.

---

## References

- `CLAUDE.md` — Global Claude Code operating rules
- `naze-automation-design-v3.md` — 3-stage chunking architecture
- `naze-automation-design-v4-delta.md` — v4 delta (+11 attack types + AI/LLM)
- `naze-implementation-blueprint.md` — Subagent + Hook + Skill design
- `naze-agent-teams-guide.md` — Agent-teams patterns
