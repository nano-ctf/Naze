# Technical Penetration Test Report Template

---

## 1. Cover Page

```
[CONFIDENTIAL]

PENETRATION TEST REPORT — TECHNICAL

Client:          {{client_name}}
Engagement ID:   {{engagement_id}}
Engagement Type: {{engagement_type}}
Date Range:      {{start_date}} - {{end_date}}
Report Date:     {{report_date}}
Classification:  CONFIDENTIAL
```

---

## 2. Table of Contents

- Executive Summary
- Methodology
- Scope & Limitations
- Findings Summary
- Detailed Findings
- Remediation Roadmap
- Compliance Mapping
- Appendices

---

## 3. Executive Summary

[See executive_template.md for this section]

---

## 4. Methodology

The penetration test was conducted following industry-standard methodologies:

- **PTES** (Penetration Testing Execution Standard)
- **OWASP Testing Guide v4.2**
- **NIST SP 800-115** (Technical Guide to Information Security Testing)

### Testing Phases

1. **Reconnaissance**: Subdomain enumeration, port scanning, service detection, technology fingerprinting
2. **Hypothesis Generation**: AI-driven analysis of reconnaissance data to prioritize attack vectors
3. **Vulnerability Testing**: Targeted testing based on prioritized hypotheses
4. **Post-Exploitation**: Impact demonstration of confirmed vulnerabilities
5. **Reporting**: Documentation of findings with evidence and remediation guidance

### Tools Used

{{tools_list}}

---

## 5. Scope & Limitations

### In-Scope Assets

| Asset | Type | Notes |
|-------|------|-------|
{{in_scope_table}}

### Out-of-Scope

{{out_of_scope_list}}

### Limitations & Constraints

- {{limitation_1}}
- {{limitation_2}}

---

## 6. Findings Summary Table

| ID | Title | CVSS | Severity | Status | Priority |
|----|-------|------|----------|--------|----------|
{{findings_summary_table}}

---

## 7. Detailed Findings

### {{finding_id}}: {{finding_title}}

**CVSS Score:** {{cvss_score}} ({{cvss_vector}})
**Severity:** {{severity}}
**CWE:** {{cwe_id}} — {{cwe_name}}
**Affected Assets:** {{affected_assets}}

#### Description

{{description}}

#### Evidence

**Request:**
```http
{{evidence_request}}
```

**Response:**
```http
{{evidence_response}}
```

*Timestamp: {{evidence_timestamp}}*

#### Business Impact

{{business_impact}}

#### Remediation

**Immediate Fix:**
{{remediation_immediate}}

**Long-term Recommendation:**
{{remediation_longterm}}

#### References

- {{reference_1}}
- {{reference_2}}

---

## 8. Remediation Roadmap

### Immediate (0-7 days)
Critical and High severity findings requiring urgent attention.

| Finding | Action Required | Owner |
|---------|----------------|-------|
{{immediate_table}}

### Short-term (30 days)
Medium severity findings.

| Finding | Action Required | Owner |
|---------|----------------|-------|
{{shortterm_table}}

### Long-term (90 days)
Low severity findings and hardening recommendations.

| Finding | Action Required | Owner |
|---------|----------------|-------|
{{longterm_table}}

---

## 9. Compliance Mapping

{{compliance_mapping_section}}

---

## 10. Appendices

### Appendix A: Tool Output & Raw Scan Data
[Attached separately]

### Appendix B: Testing Timeline & Activity Log
{{activity_log}}

### Appendix C: Credentials Used & Access Granted

| Account | Role | Access Level | Purpose |
|---------|------|-------------|---------|
{{credentials_table}}

---

*End of Report*
