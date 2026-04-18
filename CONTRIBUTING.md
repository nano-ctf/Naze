# Contributing to bb-hunter

Thanks for your interest! bb-hunter is a community-driven pentest automation
framework. This doc walks you through how to contribute effectively.

## Before You Start

1. Read [LICENSE](LICENSE) — by contributing you agree to release your work under MIT
2. Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
3. Read [SECURITY.md](SECURITY.md) if you're reporting a vulnerability (do **not** use issues for security)
4. Make sure your contribution is legally/ethically sound — see the "Responsible Contribution" section below

## Dev Setup

### Requirements

- WSL2 (Ubuntu 22.04+) or native Linux
- bash 5+, `jq`, `python3` (3.10+)
- [Claude Code](https://claude.ai/code) — the CLI environment bb-hunter is built for
- `git`, `curl`
- Go 1.22+ (for installing Go-based tools via `/install-tools`)

### First-time setup

```bash
git clone <your-fork>
cd bb-hunter
export BB_HUNTER_ROOT=$(pwd)

# Install external tools (optional, depends on what you're contributing to)
# Inside a Claude Code session:
/install-tools
```

### Directory map for contributors

| I want to add a... | I should edit... |
|--------------------|------------------|
| New vulnerability type | `references/oracles/<type>_oracle.md` + `references/refinement_strategies/<type>_refinement.md` + `references/poc_templates/<type>_poc.md` + `scripts/oracles/oracle_runner.py` (add `eval_<type>`) |
| New app archetype | `references/app_archetypes/<archetype>.md` |
| New attack chain | `references/chain_templates/<name>.md` |
| New recon / discovery script | `scripts/recon/` or `scripts/discovery/`, then reference it in the corresponding skill/agent |
| New command | `commands/<name>.md` + matching skill in `skills/pt-<name>.md` |
| New tester agent | `agents/<name>-tester.md` + enumerate in `commands/test.md` dispatch table |

## Pull Request Checklist

- [ ] Personal paths genericized (use `${BB_HUNTER_ROOT}`, not local paths)
- [ ] No real engagement data committed (`workspace/` is in `.gitignore`, verify with `git check-ignore`)
- [ ] No secrets (API keys, tokens, cookies) in diffs — run `gitleaks detect --no-git` locally
- [ ] If adding a tester / scanner: includes an oracle definition (boolean judgement criteria, NOT LLM prose)
- [ ] If adding an oracle: includes `false_positive_guards`
- [ ] If adding a PoC template: uses placeholders (`{VICTIM_USER_ID}`, etc.) — never real IDs
- [ ] Commit message describes the *why*, not just the *what*
- [ ] Updates metrics schema if new counters are introduced
- [ ] `bash -n <script>` passes for any new shell scripts
- [ ] `python3 -c 'import ast; ast.parse(open("...", encoding="utf-8").read())'` passes for new Python
- [ ] README / CLAUDE.md updated if user-facing behavior changes

## Testing Locally

### Oracle unit test

```bash
# Use the sample JSON pattern from the oracle file's "前提データ" section
python3 scripts/oracles/oracle_runner.py \
  --oracle references/oracles/<type>_oracle.md \
  --test-result /tmp/sample.json \
  --hypothesis-id HYP-TEST \
  --vuln-type <type>
```

Expected: one of `confirmed` / `refuted` / `inconclusive` verdict.

### PoC generator test

```bash
bash scripts/poc/generate_poc.sh \
  --hypothesis-id HYP-TEST \
  --vuln-type <type> \
  --domain example.internal \
  --oracle-result /tmp/oracle_result.json \
  --finding-id FIND-TEST
```

Expected: `workspace/programs/example.internal/findings/FIND-TEST/poc/` contains
`poc.sh`, `poc.py`, `burp.xml`, `README.md`.

### End-to-end smoke (optional, requires `/install-tools`)

Use a target you own (e.g. local juice-shop docker) — **never a third party**.

## Responsible Contribution

We will **decline** PRs that:

1. **Weaponize undisclosed vulnerabilities** — if the vuln isn't publicly patched,
   don't submit an automated detector/exploit here until it is
2. **Target specific vendors by name** with hard-coded exploits — keep attack
   patterns general
3. **Remove or weaken safety controls** — `hooks/scope-guard.sh`, rate limits,
   `prohibited_actions` respect, etc.
4. **Exfiltrate data by default** — PoC templates should use canary tokens and
   redacted samples, not "dump everything"
5. **Include real target data** as test fixtures — use RFC2606/RFC5735 reserved
   names (`example.com`, `192.168.99.0/24`, etc.)

When in doubt, open a draft PR or discussion first — we'd rather talk through
tricky contributions than reject them at merge time.

## Style

- **Shell**: bash, `set -euo pipefail`, POSIX-ish where possible, avoid
  bashisms that break on macOS `/bin/sh`
- **Python**: 3.10+, prefer stdlib; if external deps are essential, document why
- **Markdown**: 120-col lines, code fences language-tagged
- **Japanese/English**: both are fine; existing docs are Japanese — feel free to
  add English translations via separate PR (`README.en.md`, etc.)

## Release Process

Currently `main` is the release channel. Tagged releases will begin once the
project stabilizes. Bumps follow semver: `vMAJOR.MINOR.PATCH`.

## Questions?

Open a GitHub Discussion (or an issue tagged `question`).
