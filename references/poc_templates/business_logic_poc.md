---
type: business_logic
---

# Business Logic PoC Template

## poc.sh

```bash
#!/usr/bin/env bash
# {TITLE}
# Generated: {TIMESTAMP}
# Vulnerability: Business Logic Flaw on {ENDPOINT}
set -euo pipefail

TARGET="https://{TARGET_HOST}"
USER_TOKEN="{USER_TOKEN}"
SNAPSHOT_ENDPOINT="{SNAPSHOT_ENDPOINT}"   # e.g. /api/me/wallet
EXPLOIT_ENDPOINT="{EXPLOIT_ENDPOINT}"     # e.g. /api/orders or /api/redeem
EXPLOIT_BODY='{EXPLOIT_BODY}'             # e.g. {"qty":-5,"price":0}

snap() {
  curl -sS -H "Authorization: Bearer ${USER_TOKEN}" "${TARGET}${SNAPSHOT_ENDPOINT}" | jq -S .
}

echo "=== Step 1: Pre-state snapshot ==="
snap | tee /tmp/state_before.json
echo ""

echo "=== Step 2: Trigger exploit ==="
curl -sS -X {METHOD} -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${EXPLOIT_BODY}" \
  "${TARGET}${EXPLOIT_ENDPOINT}" | tee /tmp/exploit_response.json
echo ""

# Wait for any eventual consistency
sleep 5

echo "=== Step 3: Post-state snapshot ==="
snap | tee /tmp/state_after.json
echo ""

echo "=== Verification (state diff) ==="
DIFF=$(diff /tmp/state_before.json /tmp/state_after.json || true)
if [[ -z "$DIFF" ]]; then
  echo "[NOT_VULNERABLE] State unchanged — server may have rolled back."
  exit 1
fi
echo "$DIFF"

# Invariant check (customize per finding)
INVARIANT_BROKEN=$(jq -r '
  if (.balance // 0) < 0 then "balance_negative"
  elif (.orders_count // 0) > 1 then "orders_count_exceeded"
  elif (.discount_total // 0) > (.cart_total // 0) then "discount_exceeds_total"
  else "none"
  end
' /tmp/state_after.json)

if [[ "$INVARIANT_BROKEN" != "none" ]]; then
  echo "[VULNERABLE] Invariant violated: $INVARIANT_BROKEN"
  exit 0
else
  echo "[NEEDS_REVIEW] State changed but invariant check passed; manual review required"
  exit 2
fi
```

## poc.py

```python
#!/usr/bin/env python3
"""
{TITLE}
Generated: {TIMESTAMP}

Business Logic Flaw on {ENDPOINT}

Verifies invariant violation by snapshotting state before/after the exploit
request and asserting that an "impossible" state transition occurred.
"""
import json
import sys
import time

import requests

TARGET = "https://{TARGET_HOST}"
USER_TOKEN = "{USER_TOKEN}"
SNAPSHOT_ENDPOINT = "{SNAPSHOT_ENDPOINT}"
EXPLOIT_ENDPOINT = "{EXPLOIT_ENDPOINT}"
EXPLOIT_METHOD = "{METHOD}"
EXPLOIT_BODY = {EXPLOIT_BODY_JSON}   # parsed as Python dict


HEADERS = {"Authorization": f"Bearer {USER_TOKEN}"}


def snapshot() -> dict:
    r = requests.get(TARGET + SNAPSHOT_ENDPOINT, headers=HEADERS, timeout=10)
    r.raise_for_status()
    return r.json()


# Define which fields are invariants (customize per finding)
def violations(state: dict) -> list[str]:
    v = []
    if state.get("balance", 0) < 0:
        v.append(f"balance is negative: {state['balance']}")
    if state.get("orders_count", 0) > 1:
        v.append(f"orders_count exceeded expected: {state['orders_count']}")
    if state.get("discount_total", 0) > state.get("cart_total", 0):
        v.append(f"discount_total {state['discount_total']} > cart_total {state['cart_total']}")
    if state.get("role") not in (None, "user"):
        v.append(f"role unexpectedly: {state['role']}")
    return v


def main() -> int:
    before = snapshot()
    print("[before]", json.dumps(before, indent=2, sort_keys=True))

    r = requests.request(
        EXPLOIT_METHOD,
        TARGET + EXPLOIT_ENDPOINT,
        headers={**HEADERS, "Content-Type": "application/json"},
        json=EXPLOIT_BODY,
        timeout=10,
    )
    print(f"[exploit] status={r.status_code} body={r.text[:300]}")

    time.sleep(5)
    after = snapshot()
    print("[after]", json.dumps(after, indent=2, sort_keys=True))

    diff = {k: (before.get(k), after.get(k)) for k in set(before) | set(after) if before.get(k) != after.get(k)}
    print("[diff]", json.dumps(diff, indent=2, sort_keys=True))

    breaks = violations(after)
    if breaks:
        print("\n[VULNERABLE] Invariants broken:")
        for b in breaks:
            print("  -", b)
        return 0

    if not diff:
        print("\n[NOT_VULNERABLE] State unchanged.")
        return 1

    print("\n[NEEDS_REVIEW] State changed but no defined invariant broken.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
```

## README.md

```markdown
# {TITLE}

**Type**: Business Logic Flaw
**Severity**: {SEVERITY}
**Endpoint**: `{METHOD} {ENDPOINT}`
**Host**: `{TARGET_HOST}`
**Reported**: {TIMESTAMP}

## Summary

The application accepts {INVALID_INPUT_DESCRIPTION} on `{ENDPOINT}`, which results in
a state transition that violates the documented business rules. Specifically,
`{INVARIANT}` is broken after the request, leading to {IMPACT_CONCRETE}.

## Reproduction

### Prerequisites
1. One test account with sufficient permissions to access `{EXPLOIT_ENDPOINT}`.
2. `curl` + `jq` (for poc.sh) or `python3 + requests` (for poc.py).
3. State snapshot endpoint `{SNAPSHOT_ENDPOINT}` available (e.g. /api/me/wallet).

### Steps
1. Obtain auth token (`{USER_TOKEN}`) via UI login.
2. Fill placeholders in `poc.sh` / `poc.py`:
   - `{TARGET_HOST}`, `{USER_TOKEN}`
   - `{EXPLOIT_BODY}` = `{INVALID_INPUT_EXAMPLE}`
3. Run: `bash poc.sh` (or `python3 poc.py`).

### Expected output
```
[VULNERABLE] Invariant violated: balance_negative
```

## Evidence

Oracle verdict: **confirmed**
Matched signals:
{EVIDENCE_EXCERPT}

State diff (before → after):
{STATE_DIFF_EXCERPT}

## Impact

- **Direct financial**: estimated **${ESTIMATED_LOSS}** per exploitation cycle (e.g. negative balance withdraw, price-zero purchases, double-redemption of single-use coupons)
- **Cumulative**: attack is repeatable until invariant is enforced; full marketplace shutdown possible
- **Reputation**: integrity loss; refunds across affected accounts required
- **Regulatory**: financial recordkeeping requirements (SOX / PCI-DSS) violated by inconsistent state

## Suggested Fix

Implement server-side validation **and** a state machine guard:

```pseudo
# Input validation (defense layer 1)
if not (qty > 0 and price > 0 and currency in ALLOWED):
    return 422 ValidationError

# Transactional invariant check (defense layer 2)
with transaction():
    new_state = apply_change(current_state, request)
    if not invariants_hold(new_state):
        raise IntegrityError("invariant broken: " + diff(current_state, new_state))
    commit(new_state)
```

Additionally:
- Use **idempotency keys** for all mutating endpoints
- For workflows (cart → payment → checkout), enforce step ordering via a server-side state machine, not client-trusted sequence
- Log all state transitions for audit
```

## burp.xml

```xml
<?xml version="1.0"?>
<!DOCTYPE items [<!ELEMENT items (item)*> <!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment)>]>
<items>
  <item>
    <time>{TIMESTAMP}</time>
    <url>https://{TARGET_HOST}{EXPLOIT_ENDPOINT}</url>
    <host>{TARGET_HOST}</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>{METHOD}</method>
    <path>{EXPLOIT_ENDPOINT}</path>
    <request base64="false"><![CDATA[{METHOD} {EXPLOIT_ENDPOINT} HTTP/1.1
Host: {TARGET_HOST}
Authorization: Bearer {USER_TOKEN}
Content-Type: application/json
Accept: application/json

{EXPLOIT_BODY}
]]></request>
    <comment>Business Logic — invalid value/sequence accepted by server. Snapshot {SNAPSHOT_ENDPOINT} before/after to confirm invariant violation.</comment>
  </item>
</items>
```
