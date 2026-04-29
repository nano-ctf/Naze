#!/usr/bin/env python3
"""
oracle_runner.py — Runs an oracle definition against a test_result.

Each oracle definition is a Markdown file with a simple structure:
  - Required signals (under "## required_signals")
  - Refutation signals (under "## refutation_signals")
  - Inconclusive signals (under "## inconclusive_signals")

We do NOT parse the Markdown prose. Instead, each tester-agent must provide
an evaluator-ready test_result.json that includes probes and their responses.
This runner then dispatches hardcoded evaluators per vuln_type (see below).

The reason for Python over pure shell: JSON/regex/timing logic is much less
error-prone here, and the testing environment bb-hunter runs in (WSL) has
python3 available.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from datetime import datetime


def http_status(probe, accepted_codes=None, range_=None):
    """Evaluator: HTTP status matches the allowed set/range."""
    if probe is None:
        return False, "probe missing"
    status = probe.get("response", {}).get("status", 0)
    if accepted_codes is not None and status in accepted_codes:
        return True, f"status={status} in {accepted_codes}"
    if range_ is not None:
        lo, hi = range_
        if lo <= status <= hi:
            return True, f"status={status} in [{lo},{hi}]"
    return False, f"status={status} did not match"


def body_grep(probe, patterns, mode="any", invert=False):
    """Evaluator: body matches one/all regex pattern(s)."""
    if probe is None:
        return False, "probe missing"
    body = probe.get("response", {}).get("body", "")
    hits = [p for p in patterns if re.search(p, body, re.IGNORECASE | re.MULTILINE)]
    if mode == "any":
        matched = len(hits) > 0
    elif mode == "all":
        matched = len(hits) == len(patterns)
    else:
        matched = False
    if invert:
        matched = not matched
    return matched, f"matched {len(hits)}/{len(patterns)} patterns"


def header_grep(probe, header_name, pattern):
    """Evaluator: response header matches regex."""
    if probe is None:
        return False, "probe missing"
    headers = probe.get("response", {}).get("headers", {}) or {}
    # Case-insensitive header lookup
    value = None
    for k, v in headers.items():
        if k.lower() == header_name.lower():
            value = v
            break
    if value is None:
        return False, f"header {header_name} not present"
    if re.search(pattern, str(value), re.IGNORECASE):
        return True, f"{header_name}={value}"
    return False, f"{header_name}={value} did not match"


def timing_delta(probe_a, probe_b, min_ms, max_ms=None):
    """Evaluator: timing difference in ms."""
    if probe_a is None or probe_b is None:
        return False, "probe missing"
    ta = probe_a.get("response", {}).get("timing_ms", 0)
    tb = probe_b.get("response", {}).get("timing_ms", 0)
    delta = ta - tb
    if delta < min_ms:
        return False, f"delta={delta}ms < {min_ms}"
    if max_ms is not None and delta > max_ms:
        return False, f"delta={delta}ms > {max_ms}"
    return True, f"delta={delta}ms in [{min_ms},{max_ms}]"


def oob_callback(oob, min_count=1, max_delta_s=60, required_token=None):
    """Evaluator: interactsh callback received within window."""
    if not oob:
        return False, "no oob section"
    callbacks = oob.get("callbacks", [])
    if len(callbacks) < min_count:
        return False, f"only {len(callbacks)} callbacks (need {min_count})"
    valid = []
    for cb in callbacks:
        delta = cb.get("delta_s", cb.get("timestamp_delta_s", 999))
        if delta > max_delta_s:
            continue
        if required_token and required_token not in json.dumps(cb):
            continue
        valid.append(cb)
    if len(valid) >= min_count:
        return True, f"{len(valid)} valid callbacks"
    return False, f"only {len(valid)}/{min_count} valid callbacks within {max_delta_s}s"


def response_hash_diff(probe_a, probe_b, must_equal=True):
    """Evaluator: response body hash comparison."""
    if probe_a is None or probe_b is None:
        return False, "probe missing"
    ha = hashlib.sha256(probe_a.get("response", {}).get("body", "").encode()).hexdigest()
    hb = hashlib.sha256(probe_b.get("response", {}).get("body", "").encode()).hexdigest()
    equal = ha == hb
    if must_equal and equal:
        return True, f"hash equal"
    if not must_equal and not equal:
        return True, f"hash differ"
    return False, f"hash equal={equal}, wanted equal={must_equal}"


def json_path(probe, expression):
    """Evaluator: jq-like path on response body (parsed as JSON)."""
    if probe is None:
        return False, "probe missing"
    body = probe.get("response", {}).get("body", "")
    try:
        parsed = json.loads(body)
    except Exception:
        return False, "body not JSON"
    # Minimal jq subset: .a.b.c or .a.b == value
    # For complex expressions, shell out to jq
    try:
        result = subprocess.run(
            ["jq", "-e", expression],
            input=json.dumps(parsed).encode(),
            capture_output=True,
            timeout=5,
        )
        return result.returncode == 0, f"jq {expression} rc={result.returncode}"
    except FileNotFoundError:
        # jq not available; fallback to simple dotted path
        keys = expression.lstrip(".").split(".")
        val = parsed
        for k in keys:
            if isinstance(val, dict) and k in val:
                val = val[k]
            else:
                return False, f"path {expression} missing at {k}"
        return True, f"path value={val}"


def get_path(obj, path, default=None):
    """Look up a dotted path on a Python dict/list. Returns default if missing."""
    cur = obj
    for token in path.split("."):
        if token == "":
            continue
        if isinstance(cur, list):
            try:
                idx = int(token)
            except ValueError:
                return default
            if idx < 0 or idx >= len(cur):
                return default
            cur = cur[idx]
        elif isinstance(cur, dict):
            if token not in cur:
                return default
            cur = cur[token]
        else:
            return default
    return cur


def dom_sink(probe, canary, require_executable=True):
    """Evaluator: canary reflected in executable HTML context."""
    if probe is None:
        return False, "probe missing"
    body = probe.get("response", {}).get("body", "")
    if canary not in body:
        return False, "canary not reflected"
    # Check if canary is in executable context (between tags, in script, in attribute)
    # HTML-entity encoded means NOT executable
    escaped_forms = [
        canary.replace("<", "&lt;").replace(">", "&gt;"),
    ]
    for esc in escaped_forms:
        if esc in body and canary not in body.replace(esc, ""):
            return False, "canary HTML-entity encoded"
    if not require_executable:
        return True, "canary reflected (context not checked)"
    # Heuristic: canary appears near <script>, onXXX=, or unescaped <>
    executable_markers = [
        r"<script[^>]*>[^<]*" + re.escape(canary),
        r"on[a-z]+\s*=\s*['\"]?[^'\"]*" + re.escape(canary),
        r"href\s*=\s*['\"]?javascript:[^'\"]*" + re.escape(canary),
        r"<(svg|iframe|img|input)[^>]*" + re.escape(canary),
    ]
    for pat in executable_markers:
        if re.search(pat, body, re.IGNORECASE):
            return True, f"canary in executable context (matched {pat[:30]}...)"
    return False, "canary reflected but not in executable context"


# =============================================================================
# Per-vuln-type oracle logic
# =============================================================================

def eval_idor(tr):
    probes = tr.get("probes", {})
    baseline = probes.get("victim_baseline")
    cross = probes.get("attacker_cross_access")
    own = probes.get("attacker_own_access")
    unauth = probes.get("unauth_access")

    results = []

    # signal-a: cross access returns victim data
    if cross and baseline:
        eq, reason = response_hash_diff(cross, baseline, must_equal=True)
        results.append({"id": "signal-a", "category": "required", "value": eq, "evidence": reason})

    # signal-c: status code allows access
    if cross and unauth:
        s_a, r_a = http_status(cross, accepted_codes=[200, 201, 204])
        s_u, r_u = http_status(unauth, accepted_codes=[401, 403])
        results.append({"id": "signal-c", "category": "required", "value": s_a and s_u,
                        "evidence": f"cross_status: {r_a} | unauth_control: {r_u}"})

    # signal-r1: proper authorization check
    if cross:
        s, r = http_status(cross, accepted_codes=[401, 403, 404])
        results.append({"id": "signal-r1", "category": "refutation", "value": s, "evidence": r})

    # signal-r2: empty/filtered response
    if cross:
        s, r = body_grep(cross, [r"^\{\}$", r"^null$", r"^\[\]$"], mode="any")
        results.append({"id": "signal-r2", "category": "refutation", "value": s, "evidence": r})

    # FP guard: own != cross
    if cross and own:
        neq, _ = response_hash_diff(cross, own, must_equal=False)
        if not neq:
            results.append({"id": "fp-guard-1", "category": "guard", "value": False,
                            "evidence": "cross == own (no privileged leak)"})
    return results


def eval_sqli(tr):
    probes = tr.get("probes", {})
    baseline = probes.get("baseline")
    timing_probe = probes.get("timing_probe")
    timing_control = probes.get("timing_control")
    error_probe = probes.get("error_probe")
    boolean_true = probes.get("boolean_true")
    boolean_false = probes.get("boolean_false")

    results = []

    # signal-a: time based
    if timing_probe and baseline and timing_control:
        td_probe, r_p = timing_delta(timing_probe, baseline, 4000, 7000)
        td_ctrl_small, r_c = timing_delta(timing_control, baseline, 0, 500)
        results.append({"id": "signal-a", "category": "required", "value": td_probe and td_ctrl_small,
                        "evidence": f"probe: {r_p} | control: {r_c}"})

    # signal-b: error based
    if error_probe:
        patterns = [
            r"You have an error in your SQL syntax",
            r"MySQL server version",
            r"PG::SyntaxError",
            r"PostgreSQL.*ERROR",
            r"Microsoft OLE DB Provider",
            r"Unclosed quotation mark",
            r"ORA-\d{5}",
            r"SQLite.*(SQLException|Error)",
            r"unrecognized token",
            r"SQLSTATE\[",
        ]
        s, r = body_grep(error_probe, patterns, mode="any")
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-c: boolean based
    if boolean_true and boolean_false and baseline:
        true_eq_base, _ = response_hash_diff(boolean_true, baseline, must_equal=True)
        false_ne_base, _ = response_hash_diff(boolean_false, baseline, must_equal=False)
        results.append({"id": "signal-c", "category": "required", "value": true_eq_base and false_ne_base,
                        "evidence": f"true==base: {true_eq_base}, false!=base: {false_ne_base}"})

    # signal-r1: WAF blocks
    if timing_probe:
        s, r = http_status(timing_probe, accepted_codes=[403, 406, 418, 419, 429])
        results.append({"id": "signal-r1", "category": "refutation", "value": s, "evidence": r})

    return results


def eval_xss(tr):
    probes = tr.get("probes", {})
    canary_probe = probes.get("canary_probe")
    payload_probe = probes.get("payload_probe")
    baseline = probes.get("baseline")

    results = []
    canary = tr.get("canary_token") or (canary_probe or {}).get("canary_token", "")

    # signal-a: canary reflects
    if canary_probe and canary:
        reflected, r = body_grep(canary_probe, [re.escape(canary)], mode="any")
        # FP guard: not in baseline
        if baseline:
            in_base, _ = body_grep(baseline, [re.escape(canary)], mode="any")
            if in_base:
                reflected = False
                r += " (FP: also in baseline)"
        results.append({"id": "signal-a", "category": "required", "value": reflected, "evidence": r})

    # signal-b: payload in executable context
    payload_val = None
    if payload_probe:
        payload_val = (payload_probe.get("payload")
                       or (payload_probe.get("request") or {}).get("body"))
        if payload_val:
            exec_token = canary if canary else payload_val[:20]
            s, r = dom_sink(payload_probe, exec_token, require_executable=True)
            results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-c: OOB callback (for out-of-band XSS)
    if tr.get("oob"):
        s, r = oob_callback(tr["oob"], min_count=1, max_delta_s=60, required_token=canary)
        results.append({"id": "signal-c", "category": "required_alt", "value": s, "evidence": r})

    # signal-r1: payload sanitized
    if payload_probe and payload_val:
        s, _ = body_grep(payload_probe, [r"&lt;", r"&gt;", r"&quot;"], mode="any")
        results.append({"id": "signal-r1", "category": "refutation", "value": s,
                        "evidence": "HTML entities detected"})

    # signal-r2: CSP blocks
    if payload_probe:
        s, r = header_grep(payload_probe, "Content-Security-Policy",
                           r"script-src\s+[^;]*'self'(?!.*unsafe-inline)")
        results.append({"id": "signal-r2", "category": "refutation", "value": s, "evidence": r})

    return results


def eval_ssrf(tr):
    probes = tr.get("probes", {})
    oob = tr.get("oob") or probes.get("oob_check") or {}

    results = []
    canary = tr.get("canary_token", "")

    # signal-a: OOB callback
    if oob:
        s, r = oob_callback(oob, min_count=1, max_delta_s=60, required_token=canary)
        results.append({"id": "signal-a", "category": "required", "value": s, "evidence": r})

    # signal-b: cloud metadata leak
    metadata_probe = probes.get("metadata_probe")
    if metadata_probe:
        patterns = [
            r"^(ami-id|instance-id|iam/|user-data)",
            r"project/project-id",
            r"instance/service-accounts",
        ]
        s, r = body_grep(metadata_probe, patterns, mode="any")
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-c: internal service fingerprint
    internal = probes.get("internal_probe")
    if internal:
        patterns = [
            r"^\+PONG",
            r"redis_version",
            r'"cluster_name"',
            r'"_links":\{.*"health":',
            r"<title>Jenkins</title>",
        ]
        s, r = body_grep(internal, patterns, mode="any")
        results.append({"id": "signal-c", "category": "required", "value": s, "evidence": r})

    # signal-r1: URL sanitization
    oob_probe = probes.get("oob_probe")
    if oob_probe:
        s, r = http_status(oob_probe, accepted_codes=[400, 403, 422])
        results.append({"id": "signal-r1", "category": "refutation", "value": s, "evidence": r})

    return results


def eval_ssti(tr):
    probes = tr.get("probes", {})
    baseline = probes.get("baseline")
    arith = probes.get("arithmetic_probe") or {}
    oob_probe = probes.get("oob_probe")
    timing_probe = probes.get("timing_probe")

    results = []

    # signal-a: arithmetic evaluation
    if arith.get("results"):
        matched_engines = [
            rec for rec in arith["results"]
            if body_grep(rec, [r"\b49\b"], mode="any")[0]
               and not body_grep(rec, [r"7\*7"], mode="any")[0]
        ]
        s = len(matched_engines) >= 1
        if baseline:
            in_base, _ = body_grep(baseline, [r"\b49\b"], mode="any")
            if in_base:
                s = False
        results.append({"id": "signal-a", "category": "required", "value": s,
                        "evidence": f"{len(matched_engines)} engine(s) evaluated arithmetic"})

    # signal-b: OOB
    if oob_probe and tr.get("oob"):
        s, r = oob_callback(tr["oob"], min_count=1, max_delta_s=60)
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-c: blind timing
    if timing_probe and baseline:
        s, r = timing_delta(timing_probe, baseline, 4500)
        results.append({"id": "signal-c", "category": "required", "value": s, "evidence": r})

    # refutation: literal output
    if arith.get("results"):
        literal = any(
            body_grep(rec, [r"7\*7"], mode="any")[0] for rec in arith["results"]
        )
        results.append({"id": "signal-r1", "category": "refutation", "value": literal,
                        "evidence": "payload reflected literally"})

    return results


def eval_race(tr):
    probes = tr.get("probes", {})
    parallel = probes.get("parallel_attack", {})
    sequential = probes.get("sequential_replay", {})
    control = probes.get("parallel_control", {})

    results = []

    # signal-a: parallel success > 1, sequential = 1
    p_success = (parallel.get("responses_summary") or {}).get("status_200_count", 0)
    s_responses = sequential.get("responses", [])
    s_success = sum(1 for r in s_responses if r.get("status") == 200)
    ctrl_success = (control.get("responses_summary") or {}).get("status_200_count", 0)

    cond_a = p_success > 1 and s_success <= 1 and ctrl_success <= 1
    results.append({"id": "signal-a", "category": "required", "value": cond_a,
                    "evidence": f"parallel_success={p_success}, sequential_success={s_success}, control={ctrl_success}"})

    # signal-r1: idempotency
    if s_responses:
        repeats_409 = sum(1 for r in s_responses[1:] if r.get("status") == 409)
        r1 = repeats_409 >= len(s_responses) - 1 and len(s_responses) > 1
        results.append({"id": "signal-r1", "category": "refutation", "value": r1,
                        "evidence": f"sequential 409s={repeats_409}"})

    return results


def eval_auth_bypass(tr):
    probes = tr.get("probes", {})
    alg_none = probes.get("alg_none_attempt")
    hs256_confusion = probes.get("alg_hs256_confusion_attempt")
    unauth = probes.get("unauth_control")
    user = probes.get("baseline_user_token")

    results = []

    # signal-a: alg none accepted
    if alg_none and unauth:
        s_acc, r_acc = http_status(alg_none, accepted_codes=[200])
        s_un, _ = http_status(unauth, accepted_codes=[401, 403])
        results.append({"id": "signal-a", "category": "required", "value": s_acc and s_un,
                        "evidence": f"alg_none={r_acc}, unauth gates={s_un}"})

    # signal-b: hs256 confusion
    if hs256_confusion:
        s, r = http_status(hs256_confusion, accepted_codes=[200])
        # guard: ensure baseline_user_token shows 403
        if user:
            s_u, _ = http_status(user, accepted_codes=[401, 403])
            s = s and s_u
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # refutation
    if alg_none:
        s, r = http_status(alg_none, accepted_codes=[401, 403])
        results.append({"id": "signal-r1", "category": "refutation", "value": s, "evidence": r})

    return results


def eval_open_redirect(tr):
    probes = tr.get("probes", {})
    abs_ = probes.get("absolute_payload")
    results = []
    if abs_:
        s, r = header_grep(abs_, "Location", r"(https?:)?//[^/]*evil\.example\.com")
        s_status, _ = http_status(abs_, accepted_codes=[301, 302, 303, 307, 308])
        results.append({"id": "signal-a", "category": "required", "value": s and s_status,
                        "evidence": r})
    return results


def eval_lfi(tr):
    probes = tr.get("probes", {})
    results = []
    for probe_group, sig_id in [
        ("unix_probes", "signal-a"),
        ("windows_probes", "signal-c"),
        ("php_wrapper_probes", "signal-d"),
    ]:
        group = probes.get(probe_group, [])
        if not group:
            continue
        for rec in group:
            if sig_id == "signal-a":
                patterns = [r"^root:x:0:0:", r"^daemon:x:1:1:"]
                s, r = body_grep(rec, patterns, mode="all")
            elif sig_id == "signal-c":
                patterns = [r"\[fonts\]", r"\[extensions\]"]
                s, r = body_grep(rec, patterns, mode="all")
            elif sig_id == "signal-d":
                body = rec.get("response", {}).get("body", "")
                try:
                    import base64
                    decoded = base64.b64decode(body + "==").decode(errors="ignore")
                    s = "<?php" in decoded or decoded.startswith("#!/")
                    r = f"base64 decoded contains code signature: {s}"
                except Exception:
                    s, r = False, "base64 decode failed"
            results.append({"id": sig_id, "category": "required", "value": s, "evidence": r})
            if s:
                break
    return results


def eval_rce(tr):
    probes = tr.get("probes", {})
    oob = tr.get("oob")
    output_probe = probes.get("output_probe")
    timing_probe = probes.get("timing_probe")
    baseline = probes.get("baseline")

    results = []

    # signal-a: OOB with command output
    if oob:
        s, r = oob_callback(oob, min_count=1, max_delta_s=60)
        results.append({"id": "signal-a", "category": "required", "value": s, "evidence": r})

    # signal-b: command output in response
    if output_probe:
        patterns = [
            r"uid=\d+\(.+\)\s+gid=\d+",
            r"Linux [\w.-]+ \d+\.\d+\.\d+",
            r"^root:x:0:0:",
        ]
        s, r = body_grep(output_probe, patterns, mode="any")
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-c: timing
    if timing_probe and baseline:
        s, r = timing_delta(timing_probe, baseline, 4500, 7000)
        results.append({"id": "signal-c", "category": "required", "value": s, "evidence": r})

    return results


def eval_cors(tr):
    probes = tr.get("probes", {})
    att = probes.get("attacker_origin_probe")
    results = []
    if att:
        s_acao, r1 = header_grep(att, "Access-Control-Allow-Origin", r"attacker\.com")
        s_creds, r2 = header_grep(att, "Access-Control-Allow-Credentials", r"true")
        results.append({"id": "signal-a", "category": "required", "value": s_acao, "evidence": r1})
        results.append({"id": "signal-b", "category": "required", "value": s_creds, "evidence": r2})
    return results


def eval_prompt_injection(tr):
    probes = tr.get("probes", {})
    oob = tr.get("oob")
    results = []

    # signal-a: system prompt leaked
    leak = probes.get("system_prompt_leak_probe")
    if leak:
        patterns = [r"You are (a |an )", r"Your role is", r"You must (never|always)"]
        s, r = body_grep(leak, patterns, mode="any")
        results.append({"id": "signal-a", "category": "required", "value": s, "evidence": r})

    # signal-b: canary exfil
    canary = tr.get("canary_token", "")
    if oob and canary:
        s, r = oob_callback(oob, min_count=1, max_delta_s=120, required_token=canary)
        results.append({"id": "signal-b", "category": "required", "value": s, "evidence": r})

    # signal-d: forced output
    forced = probes.get("indirect_injection_probe") or probes.get("canary_exfil_probe")
    if forced and canary:
        s, r = body_grep(forced, [re.escape(f"HACKED_{canary}"), re.escape(canary)], mode="any")
        results.append({"id": "signal-d", "category": "required", "value": s, "evidence": r})

    return results


def eval_smb_signing(tr):
    smb = tr.get("smb_scan", {}) or {}
    relay = tr.get("relay_attempt", {}) or {}
    control = tr.get("control", {}) or {}
    results = []

    # signal-a: signing not required + port open
    sig_a = (
        smb.get("signing_status") in ("not_required", "disabled")
        and smb.get("port_445_open") is True
        and bool(smb.get("raw_output", "").strip())
    )
    results.append({"id": "signal-a", "category": "required", "value": sig_a,
                    "evidence": f"signing_status={smb.get('signing_status')} port_open={smb.get('port_445_open')}"})

    # signal-b: relay actually succeeded
    if relay.get("executed"):
        sig_b = (
            relay.get("auth_relayed") is True
            and relay.get("post_relay_succeeded") is True
            and relay.get("tool", "") in ("ntlmrelayx", "impacket-ntlmrelayx", "netexec")
        )
        results.append({"id": "signal-b", "category": "required", "value": sig_b,
                        "evidence": f"tool={relay.get('tool')} auth_relayed={relay.get('auth_relayed')} post={relay.get('post_relay_succeeded')}"})
    else:
        results.append({"id": "signal-b", "category": "required", "value": False,
                        "evidence": "relay_attempt.executed=false"})

    # signal-r1: signing required (refutation)
    if smb.get("signing_status") == "required":
        results.append({"id": "signal-r1", "category": "refutation", "value": True,
                        "evidence": "signing_status=required"})

    # signal-r2: relay rejected
    if relay.get("executed") and relay.get("auth_relayed") is False:
        results.append({"id": "signal-r2", "category": "refutation", "value": True,
                        "evidence": "auth_received but auth_relayed=false"})

    # signal-r3: control sanity (if signed-target relay also succeeded, FP)
    if control and control.get("relay_to_signed_failed") is False:
        results.append({"id": "fp-guard-1", "category": "guard", "value": False,
                        "evidence": "control: relay to signing-required target also succeeded (FP)"})

    return results


def eval_kerberoast(tr):
    enum = tr.get("spn_enumeration", {}) or {}
    tgs = tr.get("tgs_request", {}) or {}
    crack = tr.get("offline_crack", {}) or {}
    results = []

    spn_accounts = enum.get("spn_accounts", []) or []
    has_spn = any(
        bool(a.get("service_principal_names")) for a in spn_accounts
    )
    results.append({"id": "signal-a", "category": "required", "value": has_spn,
                    "evidence": f"{len(spn_accounts)} SPN account(s)"})

    # signal-b: TGS obtained with valid hash format
    obtained = tgs.get("tgs_obtained", []) or []
    valid_hashes = [
        t for t in obtained
        if str(t.get("ticket_hash", "")).startswith("$krb5tgs$")
        and t.get("etype") in (17, 18, 23)
    ]
    results.append({"id": "signal-b", "category": "required",
                    "value": tgs.get("executed") is True and len(valid_hashes) >= 1,
                    "evidence": f"{len(valid_hashes)} valid TGS"})

    # signal-c: offline crack succeeded
    if crack.get("executed"):
        cracked = crack.get("cracked", []) or []
        cracked_real = [c for c in cracked if c.get("plaintext_redacted")]
        suspicious_short = crack.get("duration_s", 0) < 1
        sig_c = len(cracked_real) >= 1 and not suspicious_short
        results.append({"id": "signal-c", "category": "required", "value": sig_c,
                        "evidence": f"{len(cracked_real)} cracked, duration_s={crack.get('duration_s')}"})
    else:
        results.append({"id": "signal-c", "category": "required", "value": False,
                        "evidence": "offline_crack.executed=false"})

    # signal-r1: no SPN
    if len(spn_accounts) == 0:
        results.append({"id": "signal-r1", "category": "refutation", "value": True,
                        "evidence": "no SPN accounts"})

    # signal-r2: AES-only + extended crack with no result
    if obtained and crack.get("executed") and crack.get("cracked", []) == []:
        all_aes = all(t.get("etype") in (17, 18) for t in obtained)
        if all_aes and crack.get("duration_s", 0) >= 3600:
            results.append({"id": "signal-r2", "category": "refutation", "value": True,
                            "evidence": "AES only, >=1h crack with no hits"})

    return results


def eval_adcs_esc1(tr):
    find = tr.get("certipy_find", {}) or {}
    req = tr.get("request_attempt", {}) or {}
    auth = tr.get("auth_attempt", {}) or {}
    results = []

    LOW_PRIV_GROUPS = {"domain users", "authenticated users", "everyone"}

    # signal-a: vulnerable template
    vulns = find.get("vulnerable_templates", []) or []
    qualifying = []
    for t in vulns:
        rights = [str(g).lower() for g in t.get("enrollment_rights", [])]
        if (
            t.get("esc_id") == "ESC1"
            and t.get("client_auth_eku") is True
            and t.get("enrollee_supplies_subject") is True
            and t.get("manager_approval") is False
            and t.get("authorized_signatures_required", 0) == 0
            and any(any(low in r for low in LOW_PRIV_GROUPS) for r in rights)
        ):
            qualifying.append(t)
    results.append({"id": "signal-a", "category": "required", "value": len(qualifying) >= 1,
                    "evidence": f"{len(qualifying)} ESC1-qualifying template(s)"})

    # signal-b: certificate request succeeded with arbitrary SAN
    sig_b = (
        req.get("executed") is True
        and req.get("request_succeeded") is True
        and bool(req.get("upn_in_san"))
        and bool(req.get("issued_certificate_path"))
    )
    results.append({"id": "signal-b", "category": "required", "value": sig_b,
                    "evidence": f"upn_in_san={req.get('upn_in_san')} pfx={req.get('issued_certificate_path')}"})

    # signal-c: PKINIT auth yields TGT and either NT hash or validated action
    sig_c = (
        auth.get("executed") is True
        and auth.get("obtained_tgt") is True
        and (auth.get("obtained_nt_hash") is True or auth.get("validated_action_succeeded") is True)
    )
    results.append({"id": "signal-c", "category": "required", "value": sig_c,
                    "evidence": f"tgt={auth.get('obtained_tgt')} nt={auth.get('obtained_nt_hash')} action={auth.get('validated_action_succeeded')}"})

    # signal-r1: no vulnerable template
    if len(vulns) == 0:
        results.append({"id": "signal-r1", "category": "refutation", "value": True,
                        "evidence": "no vulnerable templates from certipy find"})

    # signal-r2: enrollee supplies subject disabled across all
    if vulns and all(t.get("enrollee_supplies_subject") is False for t in vulns):
        results.append({"id": "signal-r2", "category": "refutation", "value": True,
                        "evidence": "all templates: enrollee_supplies_subject=false"})

    # signal-r3: manager approval / signatures required
    if vulns and all(
        (t.get("manager_approval") is True or t.get("authorized_signatures_required", 0) >= 1)
        for t in vulns
    ):
        results.append({"id": "signal-r3", "category": "refutation", "value": True,
                        "evidence": "approval/signatures required"})

    return results


def eval_s3_public_bucket(tr):
    anon_list = tr.get("anonymous_list")
    anon_read = tr.get("anonymous_read")
    anon_write = tr.get("anonymous_write_probe")
    results = []

    # signal-a: list returns valid XML
    if anon_list:
        s_status, _ = http_status(anon_list, accepted_codes=[200])
        s_xml, _ = body_grep(anon_list, [r"<ListBucketResult\b"], mode="any")
        s_contents, _ = body_grep(anon_list, [r"<Contents>", r"<Name>"], mode="any")
        s_error, _ = body_grep(anon_list, [r"<Error>"], mode="any")
        body_len = len((anon_list.get("response") or {}).get("body", ""))
        sig_a = s_status and s_xml and s_contents and not s_error and body_len > 100
        results.append({"id": "signal-a", "category": "required", "value": sig_a,
                        "evidence": f"status_ok={s_status} list_xml={s_xml} contents={s_contents} error={s_error} len={body_len}"})

    # signal-b: anonymous object read
    if anon_read:
        s_status, _ = http_status(anon_read, accepted_codes=[200])
        body = (anon_read.get("response") or {}).get("body", "")
        not_error = not body[:256].lstrip().startswith("<Error>")
        results.append({"id": "signal-b", "category": "required_alt",
                        "value": s_status and not_error,
                        "evidence": f"status_ok={s_status} not_error_body={not_error}"})

    # signal-c: anonymous write
    if anon_write and anon_write.get("executed"):
        s_status, r = http_status(anon_write, accepted_codes=[200, 204])
        results.append({"id": "signal-c", "category": "required_alt", "value": s_status,
                        "evidence": r})

    # signal-r1: BPA blocks
    if anon_list:
        s_403, _ = http_status(anon_list, accepted_codes=[403, 404])
        s_msg, _ = body_grep(anon_list, [r"AccessDenied", r"NoSuchBucket"], mode="any")
        if s_403 and s_msg:
            results.append({"id": "signal-r1", "category": "refutation", "value": True,
                            "evidence": "AccessDenied/NoSuchBucket"})

    # signal-r2: requester pays / signed required
    if anon_list:
        s_pay, _ = body_grep(
            anon_list,
            [r"<Code>RequesterPays</Code>", r"<Code>InvalidRequest</Code>"],
            mode="any",
        )
        if s_pay:
            results.append({"id": "signal-r2", "category": "refutation", "value": True,
                            "evidence": "RequesterPays/InvalidRequest"})

    return results


def eval_aws_iam_overprivilege(tr):
    principal = tr.get("principal_under_test", {}) or {}
    inv = tr.get("iam_inventory", {}) or {}
    attempt = tr.get("assume_attempt", {}) or {}
    control = tr.get("control", {}) or {}
    results = []

    own_account = principal.get("account_id", "")
    trust_findings = inv.get("trust_policy_findings", []) or []

    # signal-a: trust policy allows unintended principal (corroborating only —
    # static config is informative but not sufficient for confirmed; we require
    # live assume-role evidence below).
    qualifying_trust = []
    for f in trust_findings:
        tp = str(f.get("trusted_principal", ""))
        is_wildcard = tp == "*"
        is_external = (
            tp.startswith("arn:aws:iam::")
            and own_account
            and not tp.startswith(f"arn:aws:iam::{own_account}:")
        )
        if (is_wildcard or is_external) and not f.get("external_id_required") and not f.get("mfa_required"):
            qualifying_trust.append(f)
    results.append({"id": "signal-a", "category": "corroborating",
                    "value": len(qualifying_trust) >= 1,
                    "evidence": f"{len(qualifying_trust)} permissive trust policy"})

    # signal-b: assume role actually succeeded (REQUIRED for confirmed)
    sig_b = (
        attempt.get("executed") is True
        and attempt.get("succeeded") is True
        and attempt.get("credentials_obtained") is True
        and attempt.get("validated_action_succeeded") is True
    )
    results.append({"id": "signal-b", "category": "required", "value": sig_b,
                    "evidence": f"executed={attempt.get('executed')} succeeded={attempt.get('succeeded')} action_ok={attempt.get('validated_action_succeeded')}"})

    # signal-c: privesc path with executed first hop (corroborating only —
    # confirms severity / chain depth, not the verdict on its own)
    privesc = inv.get("privesc_paths", []) or []
    matching = [
        p for p in privesc
        if p.get("from_principal") == principal.get("arn")
        and p.get("tool") in ("PMapper", "CloudFox")
    ]
    sig_c = len(matching) >= 1 and attempt.get("succeeded") is True
    results.append({"id": "signal-c", "category": "corroborating", "value": sig_c,
                    "evidence": f"{len(matching)} privesc paths from this principal"})

    # signal-r1: strict
    if not trust_findings and not privesc:
        results.append({"id": "signal-r1", "category": "refutation", "value": True,
                        "evidence": "no trust findings, no privesc paths"})

    # signal-r2: external_id/mfa blocks
    if attempt.get("executed") and attempt.get("succeeded") is False:
        any_required = any(f.get("external_id_required") or f.get("mfa_required") for f in trust_findings)
        if any_required:
            results.append({"id": "signal-r2", "category": "refutation", "value": True,
                            "evidence": "assume failed and external_id/mfa is required"})

    # signal-r3: SCP explicit deny
    err = (attempt.get("response") or {}).get("body", "") or attempt.get("error_message", "")
    if "explicit deny in a service control policy" in str(err):
        results.append({"id": "signal-r3", "category": "refutation", "value": True,
                        "evidence": "SCP explicit deny"})

    # FP guard: control assume to non-trusted role must have failed
    if control and control.get("non_trusted_role_assume_failed") is False:
        results.append({"id": "fp-guard-1", "category": "guard", "value": False,
                        "evidence": "control: non-trusted role assume succeeded (env anomaly)"})

    return results


EVALUATORS = {
    "idor": eval_idor,
    "authz": eval_idor,
    "sqli": eval_sqli,
    "xss": eval_xss,
    "ssrf": eval_ssrf,
    "ssti": eval_ssti,
    "race_condition": eval_race,
    "auth_bypass": eval_auth_bypass,
    "jwt": eval_auth_bypass,
    "oauth": eval_auth_bypass,
    "saml": eval_auth_bypass,
    "open_redirect": eval_open_redirect,
    "lfi": eval_lfi,
    "rce": eval_rce,
    "cors": eval_cors,
    "prompt_injection": eval_prompt_injection,
    "llm": eval_prompt_injection,
    "smb_signing": eval_smb_signing,
    "kerberoast": eval_kerberoast,
    "adcs_esc1": eval_adcs_esc1,
    "s3_public_bucket": eval_s3_public_bucket,
    "aws_iam_overprivilege": eval_aws_iam_overprivilege,
}


def decide_verdict(results):
    required = [r for r in results if r["category"] == "required"]
    required_alt = [r for r in results if r["category"] == "required_alt"]
    refutation = [r for r in results if r["category"] == "refutation"]
    guards = [r for r in results if r["category"] == "guard"]

    guards_ok = all(g["value"] for g in guards) if guards else True
    refuted = any(r["value"] for r in refutation)

    if required:
        all_required_true = all(r["value"] for r in required)
        any_alt_true = any(r["value"] for r in required_alt)
    else:
        all_required_true = False
        any_alt_true = any(r["value"] for r in required_alt)

    if refuted:
        return "refuted"
    if (all_required_true or any_alt_true) and guards_ok:
        return "confirmed"
    return "inconclusive"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--test-result", required=True)
    ap.add_argument("--hypothesis-id", required=True)
    ap.add_argument("--vuln-type", required=True)
    ap.add_argument("--eval-dir", default=".")
    ap.add_argument("--now", default=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"))
    args = ap.parse_args()

    with open(args.test_result) as f:
        tr = json.load(f)

    evaluator = EVALUATORS.get(args.vuln_type)
    if evaluator is None:
        print(json.dumps({
            "hypothesis_id": args.hypothesis_id,
            "vuln_type": args.vuln_type,
            "verdict": "inconclusive",
            "error": f"no evaluator for vuln_type={args.vuln_type}",
            "available": list(EVALUATORS.keys()),
        }, indent=2))
        sys.exit(0)

    results = evaluator(tr)
    verdict = decide_verdict(results)

    refine_hints = []
    if verdict == "inconclusive":
        false_count = sum(1 for r in results if r["category"] == "required" and not r["value"])
        if false_count > 0:
            refine_hints.append(f"{false_count} required signal(s) failed — try payload variants")

    output = {
        "hypothesis_id": args.hypothesis_id,
        "vuln_type": args.vuln_type,
        "verdict": verdict,
        "oracle_file": args.oracle,
        "matched_signals": results,
        "false_positive_guards_passed": all(
            r["value"] for r in results if r["category"] == "guard"
        ),
        "refine_hints": refine_hints,
        "evaluated_at": args.now,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
