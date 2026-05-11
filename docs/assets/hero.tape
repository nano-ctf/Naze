# Naze hero demo — recorded with vhs (https://github.com/charmbracelet/vhs)
#
# Regenerate:
#   vhs docs/assets/hero.tape
# Produces docs/assets/hero.gif (~1-2 MB, 12-18 s)
#
# The demo references examples/sample_program/ fixture data so it works
# without a live target. Adjust Sleep durations to taste.

Output docs/assets/hero.gif

# Visual settings — green-on-black terminal, mid-density font, friendly width
Set FontSize 14
Set Width 1100
Set Height 600
Set Padding 18
Set Theme "Tomorrow Night"
Set TypingSpeed 35ms
Set Shell bash

# Title card
Type "# Naze — hypothesis-driven pentest automation"
Sleep 600ms
Enter
Type "# (sample run against examples/sample_program/ fixture data)"
Sleep 800ms
Enter
Enter

# 1. Setup
Type "export NAZE_ROOT=$(pwd)"
Sleep 400ms
Enter
Sleep 400ms

# 2. Install tools (dry-run echo for the demo)
Type "/install-tools  # 25+ tools: httpx, nuclei, certipy, …"
Sleep 800ms
Enter
Sleep 1200ms

# 3. Scope setup
Type "/scope demo --engagement-type external"
Sleep 600ms
Enter
Sleep 900ms

# 4. The money shot — full pipeline
Type "/engage example.com"
Sleep 500ms
Enter
Sleep 800ms

# Simulated pipeline output (the recording captures the real output if you
# point this at a synthetic target; otherwise this acts as a teaching demo)
Type "  [phase 1] recon-agent · discovery-agent · OSINT  (parallel)"
Enter
Sleep 350ms
Type "  [phase 2] hypothesis-agent  6 stages + 2 preflight checks"
Enter
Sleep 350ms
Type "  [phase 4] dispatching testers…"
Enter
Sleep 200ms
Type "    HYP-001  IDOR /api/v1/users/{id}        [oracle] confirmed   (FIND-001)"
Enter
Sleep 250ms
Type "    HYP-007  Reflected XSS /search?q=       [oracle] refuted"
Enter
Sleep 250ms
Type "    HYP-011  Open redirect /goto?url=       [oracle] inconclusive → refining…"
Enter
Sleep 250ms
Type "    HYP-011                                     [tier 2/4]  confirmed   (FIND-002)"
Enter
Sleep 600ms

# 5. Show the auto-generated PoC
Type "cat workspace/programs/example.com/findings/FIND-001/poc.sh | head -20"
Sleep 400ms
Enter
Sleep 1500ms

# 6. Wrap card
Type "# 2 findings, 4 PoC artefacts each (sh / py / Burp / md), zero false positives."
Sleep 1200ms
Enter
Sleep 1500ms
