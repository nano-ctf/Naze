# Compliance Mapping Report Template

---

## Cover Page

```
[CONFIDENTIAL]

COMPLIANCE MAPPING REPORT

Client:          {{client_name}}
Engagement ID:   {{engagement_id}}
Framework:       {{framework_name}}
Report Date:     {{report_date}}
```

---

## 1. Overview

This report maps the findings from penetration test engagement {{engagement_id}} to the {{framework_name}} compliance framework. The mapping assesses whether identified vulnerabilities indicate control failures.

### Assessment Summary

| Metric | Count |
|--------|-------|
| Controls Assessed | {{controls_assessed}} |
| Controls Failed | {{controls_failed}} |
| Controls Partial | {{controls_partial}} |
| Controls Passed | {{controls_passed}} |
| Controls Not Tested | {{controls_not_tested}} |

---

## 2. Control Mapping Detail

### Status Legend

- **FAIL**: Finding directly demonstrates control failure
- **PARTIAL**: Finding relates to control but does not fully demonstrate failure
- **PASS**: No findings contradict this control within test scope
- **NOT TESTED**: Control not assessable through penetration testing

### Control Assessments

| Control ID | Control Name | Status | Related Findings | Notes |
|-----------|-------------|--------|-----------------|-------|
{{control_mapping_table}}

---

## 3. Gap Analysis

### Critical Gaps (Immediate Attention Required)

{{critical_gaps}}

### Significant Gaps (30-day Remediation)

{{significant_gaps}}

### Minor Gaps (90-day Remediation)

{{minor_gaps}}

---

## 4. Recommendations

### Priority Actions

1. {{priority_action_1}}
2. {{priority_action_2}}
3. {{priority_action_3}}

### Limitations of This Assessment

- Penetration testing evaluates technical controls only; administrative and physical controls are not assessed
- "PASS" status indicates no violations found within test scope, not a guarantee of full compliance
- This assessment is a point-in-time evaluation

---

## Framework-Specific Sections

### OWASP Top 10 2021

| Category | Status | Findings |
|----------|--------|----------|
| A01: Broken Access Control | {{a01_status}} | {{a01_findings}} |
| A02: Cryptographic Failures | {{a02_status}} | {{a02_findings}} |
| A03: Injection | {{a03_status}} | {{a03_findings}} |
| A04: Insecure Design | {{a04_status}} | {{a04_findings}} |
| A05: Security Misconfiguration | {{a05_status}} | {{a05_findings}} |
| A06: Vulnerable Components | {{a06_status}} | {{a06_findings}} |
| A07: Auth Failures | {{a07_status}} | {{a07_findings}} |
| A08: Data Integrity Failures | {{a08_status}} | {{a08_findings}} |
| A09: Logging Failures | {{a09_status}} | {{a09_findings}} |
| A10: SSRF | {{a10_status}} | {{a10_findings}} |

### PCI-DSS v4.0 (Key Requirements)

| Requirement | Status | Findings |
|------------|--------|----------|
| 2.2 Change Vendor Defaults | {{pci_2_2}} | |
| 4.1 Strong Cryptography | {{pci_4_1}} | |
| 6.2 Secure Development | {{pci_6_2}} | |
| 6.3 Vulnerability Management | {{pci_6_3}} | |
| 8.2 Strong Authentication | {{pci_8_2}} | |
| 8.3 Multi-Factor Auth | {{pci_8_3}} | |
| 10.2 Audit Logging | {{pci_10_2}} | |
| 11.3 Penetration Testing | {{pci_11_3}} | |

---

*This compliance mapping is based on penetration test findings and does not constitute a full compliance audit.*
