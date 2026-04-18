#!/usr/bin/env python3
"""
placeholder_resolver.py — Resolve PoC template placeholders and emit files.

Parses the <vuln_type>_poc.md template, extracts per-file code blocks
(poc.sh, poc.py, burp.xml, README.md), resolves {PLACEHOLDER} tokens,
and writes the resulting files to --out-dir.
"""
import argparse
import json
import re
import urllib.parse
from datetime import datetime
from pathlib import Path


def extract_code_blocks(template_text: str) -> dict[str, str]:
    """Extract fenced code blocks tagged per-file from the template markdown.

    Template convention:
      ## poc.sh
      ```bash
      ...
      ```
      ## poc.py
      ```python
      ...
      ```
      ## README.md
      ```markdown
      ...
      ```
      ## burp.xml
      ```xml
      ...
      ```
    """
    files = {}
    sections = re.split(r"^## (poc\.sh|poc\.py|burp\.xml|README\.md)\s*$", template_text, flags=re.MULTILINE)
    # sections = [before-first, name1, body1, name2, body2, ...]
    for i in range(1, len(sections), 2):
        name = sections[i].strip()
        body = sections[i + 1]
        cb = re.search(r"```[a-z]*\n(.+?)```", body, re.DOTALL)
        if cb:
            files[name] = cb.group(1)
    return files


def truncate_evidence(oracle_result: dict) -> str:
    """Produce a 3-5 line summary of matched signals for README."""
    signals = oracle_result.get("matched_signals", [])
    positive = [s for s in signals if s.get("value")]
    lines = []
    for s in positive[:5]:
        evidence = s.get("evidence", "")
        if len(evidence) > 120:
            evidence = evidence[:117] + "..."
        lines.append(f"- **{s.get('id')}** ({s.get('category')}): {evidence}")
    if not lines:
        lines.append("- (no positive signals captured)")
    return "\n".join(lines)


def build_placeholders(hyp: dict, oracle: dict, timestamp: str) -> dict[str, str]:
    target = hyp.get("target", {}) or {}
    # Prefer latest refinement iteration's payload if available
    payload = ""
    refinement = hyp.get("refinement_history", [])
    for r in reversed(refinement):
        if r.get("oracle_verdict") == "confirmed":
            payload = r.get("payload_used", "")
            break
    if not payload:
        # Fallback to test_plan
        test_plan = hyp.get("test_plan", {})
        for step in test_plan.get("requests", []) or []:
            url = step.get("url", "")
            if "?" in url:
                payload = url.split("?", 1)[1]
                break

    url_encoded = urllib.parse.quote(payload, safe="")
    canary = hyp.get("canary_token") or oracle.get("canary_token") or f"bb{datetime.utcnow().strftime('%H%M%S')}"
    oob_session = (
        oracle.get("oob_session")
        or hyp.get("oob_session")
        or "{OOB_SESSION_REPLACE_WITH_FRESH}"
    )

    severity = oracle.get("severity_estimate") or hyp.get("severity_estimate") or hyp.get("severity") or "medium"

    return {
        "TITLE": hyp.get("title") or f"{hyp.get('type','vuln')} on {target.get('endpoint','')}",
        "VULN_TYPE": hyp.get("type") or "unknown",
        "TARGET_HOST": target.get("host", ""),
        "ENDPOINT": target.get("endpoint", target.get("url", "")),
        "METHOD": target.get("method", "GET"),
        "SEVERITY": severity,
        "PAYLOAD": payload,
        "URL_ENCODED_PAYLOAD": url_encoded,
        "CANARY": canary,
        "OOB_SESSION": oob_session,
        "EVIDENCE_EXCERPT": truncate_evidence(oracle),
        "TIMESTAMP": timestamp,
        # Responsible-disclosure placeholders — left literal for reporter
        "VICTIM_USER_ID": "{VICTIM_USER_ID}",
        "ATTACKER_USER_ID": "{ATTACKER_USER_ID}",
        "VICTIM_TOKEN": "{VICTIM_TOKEN}",
        "ATTACKER_TOKEN": "{ATTACKER_TOKEN}",
        "LEAKED_FIELDS": "{LEAKED_FIELDS}",
    }


def resolve(text: str, placeholders: dict[str, str]) -> str:
    # Two-pass: first pass replaces known placeholders; unknown ones remain literal.
    for key, value in placeholders.items():
        text = text.replace("{" + key + "}", str(value))
    return text


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", required=True)
    ap.add_argument("--hypothesis-json", required=True,
                    help="Path or process substitution containing hypothesis JSON object")
    ap.add_argument("--oracle-result", default="/dev/null")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--timestamp", default=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    args = ap.parse_args()

    template_text = Path(args.template).read_text(encoding="utf-8")
    files = extract_code_blocks(template_text)

    hyp_text = Path(args.hypothesis_json).read_text(encoding="utf-8") if Path(args.hypothesis_json).exists() else ""
    try:
        hyp = json.loads(hyp_text) if hyp_text else {}
    except json.JSONDecodeError:
        # Might be a JSON array — take first
        try:
            parsed = json.loads(hyp_text)
            hyp = parsed[0] if isinstance(parsed, list) and parsed else {}
        except Exception:
            hyp = {}

    oracle = {}
    if args.oracle_result and args.oracle_result != "/dev/null":
        try:
            oracle = json.loads(Path(args.oracle_result).read_text(encoding="utf-8"))
        except Exception:
            oracle = {}

    placeholders = build_placeholders(hyp, oracle, args.timestamp)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    for filename, body in files.items():
        resolved = resolve(body, placeholders)
        (out_dir / filename).write_text(resolved, encoding="utf-8")
        print(f"[placeholder_resolver] wrote {out_dir / filename} ({len(resolved)} chars)")

    if not files:
        print("[placeholder_resolver] WARNING: no code blocks extracted; check template format")


if __name__ == "__main__":
    main()
