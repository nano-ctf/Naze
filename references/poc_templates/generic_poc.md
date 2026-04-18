---
type: generic
---

# Generic PoC Template

vuln type 固有のテンプレートがない場合のフォールバック。

## poc.sh

```bash
#!/usr/bin/env bash
# {TITLE}
# Generated: {TIMESTAMP}
# Type: {VULN_TYPE}
set -euo pipefail

TARGET="https://{TARGET_HOST}"

echo "=== Step 1: Baseline ==="
curl -sS -X {METHOD} "${TARGET}{ENDPOINT}" -H "Accept: application/json"
echo ""

echo "=== Step 2: Exploit payload ==="
# Payload: {PAYLOAD}
curl -sS -X {METHOD} "${TARGET}{ENDPOINT}" \
  -H "Accept: application/json" \
  -d '{PAYLOAD}'
echo ""

echo "Review response manually; oracle confirmed {VULN_TYPE}."
```

## poc.py

```python
#!/usr/bin/env python3
"""{TITLE}
Generated: {TIMESTAMP}
Type: {VULN_TYPE}
"""
import sys
import requests

TARGET = "https://{TARGET_HOST}"
ENDPOINT = "{ENDPOINT}"
PAYLOAD = """{PAYLOAD}"""


def main() -> int:
    r = requests.request("{METHOD}", f"{TARGET}{ENDPOINT}", data=PAYLOAD, timeout=10)
    print(f"status={r.status_code}")
    print(f"body[:500]={r.text[:500]}")
    return 0 if r.status_code < 500 else 1


if __name__ == "__main__":
    sys.exit(main())
```

## README.md

```markdown
# {TITLE}

**Type**: {VULN_TYPE}
**Severity**: {SEVERITY}
**Endpoint**: `{METHOD} {ENDPOINT}`
**Host**: `{TARGET_HOST}`
**Reported**: {TIMESTAMP}

## Summary

Oracle confirmed {VULN_TYPE} on this endpoint. See evidence below for machine-verified signals.

## Reproduction

1. Run `bash poc.sh`
2. Manually verify the response indicates {VULN_TYPE}

## Evidence

{EVIDENCE_EXCERPT}

## Suggested Fix

Consult the relevant OWASP / CWE guidance for {VULN_TYPE} remediation.
```

## burp.xml

```xml
<?xml version="1.0"?>
<items>
  <item>
    <time>{TIMESTAMP}</time>
    <url>https://{TARGET_HOST}{ENDPOINT}</url>
    <host>{TARGET_HOST}</host>
    <port>443</port>
    <protocol>https</protocol>
    <method>{METHOD}</method>
    <path>{ENDPOINT}</path>
    <request base64="false"><![CDATA[{METHOD} {ENDPOINT} HTTP/1.1
Host: {TARGET_HOST}

{PAYLOAD}
]]></request>
    <comment>{VULN_TYPE} PoC</comment>
  </item>
</items>
```
