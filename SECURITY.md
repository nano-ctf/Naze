# Security Policy

## Scope

This policy covers **security vulnerabilities in the bb-hunter codebase itself**
(scripts, agents, skills, oracles, refinement strategies, PoC templates).

### In scope

- Code injection / command injection in scripts that execute user-controlled input
- Path traversal that allows reading/writing outside `workspace/`
- Secrets exposure (e.g. logging credentials, leaking tokens in checkpoints)
- Scope-guard bypass (`hooks/scope-guard.sh` allowing out-of-scope targets)
- Rate-limit bypass (`hooks/rate-limiter.sh` allowing DoS-like behavior)
- Prompt injection against bb-hunter's own LLM-calling components that could
  cause it to scan outside scope or exfiltrate data
- Dependency vulnerabilities that require immediate upstream action
- Misleading or dangerous defaults (e.g. defaults that violate typical RoE)

### Out of scope

- Vulnerabilities in **target systems** found *using* bb-hunter — those should be
  reported through the target's own responsible-disclosure channel (HackerOne,
  Intigriti, Bugcrowd, private contact, etc.)
- Vulnerabilities in external tools bundled by `/install-tools` (subfinder,
  nuclei, ffuf, nmap, etc.) — report those upstream
- "Dual-use" concerns about the tool itself (it's a pentest framework; please
  see [LICENSE](LICENSE) for the authorized-use policy)
- Typos / UX issues in documentation (use regular GitHub issues)

## Supported Versions

Only the `main` branch receives security updates. Tagged releases will be
supported for 6 months after their successor is released.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

### Preferred: GitHub Security Advisories (private)

Use the "Report a vulnerability" button on the repo's Security tab. This
creates a private advisory where we can discuss and coordinate disclosure.

### Fallback: encrypted email

If GitHub Security Advisories aren't available, email `security@<maintainer>`
(see the project's GitHub profile for the current address). Encrypt with the
public key linked from the same profile if the vulnerability is sensitive.

### What to include

- A short description of the issue
- Steps to reproduce (ideally a minimal PoC)
- Your assessment of severity and impact
- Any suggested fix or mitigation

## Response SLA

- **Acknowledge**: within 72 hours
- **Initial triage**: within 7 days
- **Patch (or mitigation plan)**: within 30 days for high/critical, 90 days for others
- **Public disclosure**: coordinated with the reporter, typically 90 days after
  patch is available, or earlier with reporter consent

## Safe Harbor

We commit to:

- Not pursuing legal action against good-faith security research on this repo
- Crediting reporters (unless anonymity is requested)
- Not requiring a signed CLA before we can ship a fix

Please test only against your own fork / local installation — do not attempt
to exploit hypothetical issues against any infrastructure operated by the
maintainers or contributors.
