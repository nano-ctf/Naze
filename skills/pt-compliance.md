---
description: >
  コンプライアンスフレームワークマッピングスキル。OWASP Top 10 2021、
  PCI-DSS v4.0、NIST 800-53、SOC 2マッピング、コントロール有効性評価、
  ギャップ分析、レポート出力を含む。
---

# Compliance Framework Mapping Skill

This skill maps penetration test findings to compliance frameworks, assesses control effectiveness, performs gap analysis, and generates compliance-focused report sections. The goal is not just "finding X maps to control Y" but to evaluate whether the control is actually implemented and effective.

---

## Trigger Conditions

Activate this skill when the user mentions any of the following:

- "compliance" "compliance mapping" "framework mapping"
- "OWASP" "OWASP Top 10" "A01" through "A10"
- "PCI-DSS" "PCI" "payment card" "cardholder data"
- "NIST" "NIST 800-53" "800-53" "FedRAMP"
- "SOC 2" "SOC2" "Trust Services" "TSC"
- "CWE" "CWE mapping" "weakness enumeration"
- "gap analysis" "control assessment" "control effectiveness"
- `/compliance` command execution

---

## Pre-Checks

1. Confirm which frameworks are relevant to the engagement:
   ```
   FRAMEWORKS="owasp,pci-dss,nist-800-53,soc2"  # comma-separated list
   ```
2. Confirm engagement findings are available:
   ```
   PROJECT_ROOT="${BB_HUNTER_ROOT}"
   ENGAGEMENT_DIR="$PROJECT_ROOT/workspace/engagements/$ENGAGEMENT_ID"
   OUTPUT_DIR="$ENGAGEMENT_DIR/compliance"
   SCRIPTS="$PROJECT_ROOT/scripts/compliance"
   FINDINGS_DIR="$ENGAGEMENT_DIR"  # Parent dir with all phase outputs
   ```
3. Load existing findings from all phases (recon, scanner, post-exploit, infra)

```bash
mkdir -p "$OUTPUT_DIR"
echo "Compliance mapping started: $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > "$OUTPUT_DIR/compliance.log"
```

---

## Framework 1: OWASP Top 10 2021

### OWASP Category Reference

Map each finding to the appropriate OWASP category. Multiple mappings are acceptable when a finding spans categories.

| OWASP ID | Category | Key CWEs | What to Look For in Findings |
|----------|----------|----------|------------------------------|
| A01:2021 | Broken Access Control | CWE-200, CWE-201, CWE-352, CWE-566, CWE-639, CWE-862, CWE-863 | IDOR, missing function-level access control, CORS misconfig, directory traversal, privilege escalation, CSRF |
| A02:2021 | Cryptographic Failures | CWE-259, CWE-327, CWE-328, CWE-330, CWE-331, CWE-916 | Weak TLS, plaintext transmission, weak hashing, hardcoded secrets, missing encryption at rest |
| A03:2021 | Injection | CWE-20, CWE-74, CWE-75, CWE-77, CWE-78, CWE-79, CWE-89, CWE-94, CWE-917 | SQLi, XSS, SSTI, command injection, LDAP injection, ORM injection, header injection |
| A04:2021 | Insecure Design | CWE-209, CWE-256, CWE-501, CWE-522, CWE-522 | Missing rate limiting, no account lockout, predictable resource IDs, business logic flaws, missing threat modeling |
| A05:2021 | Security Misconfiguration | CWE-2, CWE-11, CWE-13, CWE-15, CWE-16, CWE-388 | Default credentials, unnecessary features enabled, verbose errors, missing security headers, directory listing, stack traces |
| A06:2021 | Vulnerable and Outdated Components | CWE-1035, CWE-1104 | Known CVEs in libraries/frameworks, end-of-life software, unpatched systems, outdated TLS versions |
| A07:2021 | Identification and Authentication Failures | CWE-255, CWE-259, CWE-287, CWE-288, CWE-290, CWE-294, CWE-295, CWE-297, CWE-300, CWE-306, CWE-307, CWE-384, CWE-522, CWE-613, CWE-620, CWE-640, CWE-798 | Weak passwords permitted, missing MFA, credential stuffing possible, session fixation, default credentials, broken authentication |
| A08:2021 | Software and Data Integrity Failures | CWE-345, CWE-353, CWE-426, CWE-494, CWE-502, CWE-565, CWE-784, CWE-829, CWE-830, CWE-915 | Insecure deserialization, unsigned updates, CI/CD pipeline compromise, missing integrity checks on data/code |
| A09:2021 | Security Logging and Monitoring Failures | CWE-117, CWE-223, CWE-532, CWE-778 | Missing audit logs, no alerting on suspicious activity, insufficient log detail, log injection, sensitive data in logs |
| A10:2021 | Server-Side Request Forgery (SSRF) | CWE-918 | SSRF to internal services, cloud metadata access, port scanning via SSRF, protocol smuggling |

### OWASP Mapping Process

For each finding, determine the OWASP category by answering these questions:

```bash
python3 - <<'PYEOF'
import json

def map_to_owasp(finding):
    """
    Map a finding to OWASP Top 10 2021 categories.
    A finding may map to multiple categories.
    """
    owasp_mapping = []
    vuln_type = finding.get("type", "").lower()
    description = finding.get("description", "").lower()

    # A01: Broken Access Control
    if any(kw in vuln_type for kw in ["idor", "access control", "privilege escalation",
           "authorization", "cors", "directory traversal", "path traversal", "csrf"]):
        owasp_mapping.append({
            "id": "A01:2021",
            "category": "Broken Access Control",
            "confidence": "high",
            "rationale": "Finding demonstrates broken access control mechanism"
        })

    # A02: Cryptographic Failures
    if any(kw in vuln_type for kw in ["tls", "ssl", "crypto", "encryption",
           "plaintext", "weak hash", "hardcoded"]):
        owasp_mapping.append({
            "id": "A02:2021",
            "category": "Cryptographic Failures",
            "confidence": "high",
            "rationale": "Finding involves cryptographic weakness or missing encryption"
        })

    # A03: Injection
    if any(kw in vuln_type for kw in ["sqli", "xss", "injection", "ssti",
           "command injection", "ldap injection", "rce"]):
        owasp_mapping.append({
            "id": "A03:2021",
            "category": "Injection",
            "confidence": "high",
            "rationale": "Finding demonstrates injection vulnerability"
        })

    # A04: Insecure Design
    if any(kw in vuln_type for kw in ["business logic", "rate limit", "account lockout",
           "predictable", "race condition", "design flaw"]):
        owasp_mapping.append({
            "id": "A04:2021",
            "category": "Insecure Design",
            "confidence": "medium",
            "rationale": "Finding indicates design-level security gap"
        })

    # A05: Security Misconfiguration
    if any(kw in vuln_type for kw in ["misconfig", "default credential", "directory listing",
           "verbose error", "stack trace", "debug", "security header"]):
        owasp_mapping.append({
            "id": "A05:2021",
            "category": "Security Misconfiguration",
            "confidence": "high",
            "rationale": "Finding is a security misconfiguration"
        })

    # A06: Vulnerable Components
    if any(kw in vuln_type for kw in ["cve", "outdated", "vulnerable component",
           "end of life", "unpatched", "known vulnerability"]):
        owasp_mapping.append({
            "id": "A06:2021",
            "category": "Vulnerable and Outdated Components",
            "confidence": "high",
            "rationale": "Finding involves known vulnerable software"
        })

    # A07: Identification and Authentication Failures
    if any(kw in vuln_type for kw in ["authentication", "session", "credential",
           "password", "mfa", "brute force", "token"]):
        owasp_mapping.append({
            "id": "A07:2021",
            "category": "Identification and Authentication Failures",
            "confidence": "high",
            "rationale": "Finding affects authentication or session management"
        })

    # A08: Software and Data Integrity Failures
    if any(kw in vuln_type for kw in ["deserialization", "integrity", "unsigned",
           "cicd", "pipeline", "supply chain"]):
        owasp_mapping.append({
            "id": "A08:2021",
            "category": "Software and Data Integrity Failures",
            "confidence": "medium",
            "rationale": "Finding affects software or data integrity"
        })

    # A09: Logging and Monitoring
    if any(kw in vuln_type for kw in ["logging", "monitoring", "audit",
           "log injection", "no alerts"]):
        owasp_mapping.append({
            "id": "A09:2021",
            "category": "Security Logging and Monitoring Failures",
            "confidence": "medium",
            "rationale": "Finding indicates logging/monitoring gap"
        })

    # A10: SSRF
    if any(kw in vuln_type for kw in ["ssrf", "server-side request"]):
        owasp_mapping.append({
            "id": "A10:2021",
            "category": "Server-Side Request Forgery",
            "confidence": "high",
            "rationale": "Finding is an SSRF vulnerability"
        })

    return owasp_mapping

# Example usage with engagement findings
example_finding = {
    "type": "SQL Injection",
    "description": "Unauthenticated SQL injection in login form"
}
mapping = map_to_owasp(example_finding)
print(json.dumps(mapping, indent=2))
PYEOF
```

---

## Framework 2: PCI-DSS v4.0

### PCI-DSS Requirements Reference

PCI-DSS applies to any organization that stores, processes, or transmits cardholder data. Map findings to specific requirements AND sub-requirements.

| Requirement | Title | Key Controls | Finding Types That Map Here |
|-------------|-------|-------------|---------------------------|
| Req 1 | Install and Maintain Network Security Controls | Firewall rules, network segmentation, DMZ | Open ports, missing segmentation, flat networks, firewall misconfig |
| Req 2 | Apply Secure Configurations to All System Components | Hardening, remove defaults, change default passwords | Default credentials, unnecessary services, vendor defaults |
| Req 3 | Protect Stored Account Data | Encryption at rest, key management, data retention | Unencrypted PAN, weak encryption, excessive data retention |
| Req 4 | Protect Cardholder Data with Strong Cryptography During Transmission | TLS, certificate management | Weak TLS, missing HTTPS, plaintext transmission, weak ciphers |
| Req 5 | Protect All Systems and Networks from Malicious Software | Anti-malware, file integrity monitoring | Missing AV, disabled FIM, malware detected |
| Req 6 | Develop and Maintain Secure Systems and Software | Secure SDLC, patch management, WAF | Known CVEs, missing patches, no WAF, injection vulns |
| Req 7 | Restrict Access to System Components and Cardholder Data by Business Need to Know | RBAC, least privilege, access reviews | Excessive privileges, missing access controls, IDOR |
| Req 8 | Identify Users and Authenticate Access to System Components | MFA, password policy, session management | Weak passwords, missing MFA, session issues, shared accounts |
| Req 9 | Restrict Physical Access to Cardholder Data | Physical security controls | Physical access findings (if in scope) |
| Req 10 | Log and Monitor All Access to System Components and Cardholder Data | Logging, SIEM, audit trails | Missing logs, insufficient monitoring, no alerting |
| Req 11 | Test Security of Systems and Networks Regularly | Vulnerability scanning, penetration testing, IDS/IPS | This pentest itself satisfies parts of Req 11 |
| Req 12 | Support Information Security with Organizational Policies and Procedures | Policies, risk assessment, incident response | Policy gaps, missing procedures, no risk assessment |

### PCI-DSS Mapping Process

```bash
python3 - <<'PYEOF'
import json

def map_to_pci(finding):
    """
    Map a finding to PCI-DSS v4.0 requirements.
    Returns specific requirement and sub-requirement references.
    """
    mappings = []
    vuln_type = finding.get("type", "").lower()
    context = finding.get("context", "").lower()

    # Network security findings
    if any(kw in vuln_type for kw in ["firewall", "segmentation", "open port", "network"]):
        mappings.append({
            "requirement": "1",
            "sub_requirement": "1.2.1",
            "title": "Network Security Controls",
            "control_text": "Configuration standards for network security controls are defined, implemented, and maintained",
            "finding_impact": "Network security control is missing or misconfigured"
        })

    # Default credentials
    if any(kw in vuln_type for kw in ["default credential", "default password", "vendor default"]):
        mappings.append({
            "requirement": "2",
            "sub_requirement": "2.2.2",
            "title": "Secure Configuration",
            "control_text": "Vendor default accounts are managed - removed or disabled, default passwords changed",
            "finding_impact": "Vendor default credentials remain active"
        })

    # Encryption at rest
    if any(kw in vuln_type for kw in ["unencrypted data", "plaintext storage", "weak encryption"]):
        mappings.append({
            "requirement": "3",
            "sub_requirement": "3.5.1",
            "title": "Protect Stored Account Data",
            "control_text": "PAN is secured with strong cryptography wherever it is stored",
            "finding_impact": "Cardholder data stored without adequate encryption"
        })

    # Encryption in transit
    if any(kw in vuln_type for kw in ["tls", "ssl", "plaintext transmission", "weak cipher"]):
        mappings.append({
            "requirement": "4",
            "sub_requirement": "4.2.1",
            "title": "Strong Cryptography During Transmission",
            "control_text": "Strong cryptography is used during transmission of PAN over open, public networks",
            "finding_impact": "Cardholder data transmitted without strong cryptography"
        })

    # Vulnerability management
    if any(kw in vuln_type for kw in ["cve", "unpatched", "outdated", "missing patch"]):
        mappings.append({
            "requirement": "6",
            "sub_requirement": "6.3.3",
            "title": "Develop and Maintain Secure Systems",
            "control_text": "All system components are protected from known vulnerabilities by installing applicable patches",
            "finding_impact": "System running with known unpatched vulnerabilities"
        })

    # Injection vulnerabilities
    if any(kw in vuln_type for kw in ["sqli", "xss", "injection", "ssti", "rce"]):
        mappings.append({
            "requirement": "6",
            "sub_requirement": "6.2.4",
            "title": "Develop and Maintain Secure Systems",
            "control_text": "Software engineering techniques prevent or mitigate common software attacks",
            "finding_impact": "Application vulnerable to injection attacks"
        })

    # Access control
    if any(kw in vuln_type for kw in ["idor", "access control", "privilege", "authorization"]):
        mappings.append({
            "requirement": "7",
            "sub_requirement": "7.2.2",
            "title": "Restrict Access by Business Need to Know",
            "control_text": "Access is assigned based on individual personnel job classification and function",
            "finding_impact": "Access control mechanism is bypassed or missing"
        })

    # Authentication
    if any(kw in vuln_type for kw in ["authentication", "password", "mfa", "session", "brute force"]):
        mappings.append({
            "requirement": "8",
            "sub_requirement": "8.3.6",
            "title": "Identify and Authenticate Access",
            "control_text": "Authentication factors meet minimum complexity requirements",
            "finding_impact": "Authentication mechanism is weak or bypassable"
        })

    # Logging
    if any(kw in vuln_type for kw in ["logging", "monitoring", "audit trail"]):
        mappings.append({
            "requirement": "10",
            "sub_requirement": "10.2.1",
            "title": "Log and Monitor All Access",
            "control_text": "Audit logs capture all required events",
            "finding_impact": "Insufficient logging of security-relevant events"
        })

    return mappings

example = {"type": "SQL Injection", "context": "payment processing endpoint"}
print(json.dumps(map_to_pci(example), indent=2))
PYEOF
```

---

## Framework 3: NIST 800-53 Rev. 5

### NIST Control Family Reference

NIST 800-53 is organized into control families. Map findings to specific controls, not just families.

| Family | Code | Title | Relevant Finding Types |
|--------|------|-------|----------------------|
| Access Control | AC | Access control policies and enforcement | IDOR, privilege escalation, missing RBAC, unauthorized access |
| Audit and Accountability | AU | Audit logging, review, and retention | Missing logs, no monitoring, log tampering |
| Configuration Management | CM | Baseline configs, change control, least functionality | Misconfigurations, unnecessary services, default settings |
| Identification and Authentication | IA | User identification, authenticator management, MFA | Weak auth, missing MFA, credential issues |
| System and Communications Protection | SC | Boundary protection, crypto, network segmentation | TLS issues, missing encryption, SSRF, network segmentation |
| System and Information Integrity | SI | Flaw remediation, malware protection, monitoring | Unpatched vulns, injection flaws, missing integrity checks |

### Key NIST Controls for Pentest Mapping

```bash
python3 - <<'PYEOF'
import json

# Detailed control mapping for pentest findings
nist_controls = {
    "AC-3": {
        "title": "Access Enforcement",
        "description": "The system enforces approved authorizations for logical access to information and system resources",
        "maps_from": ["IDOR", "broken access control", "privilege escalation", "authorization bypass"],
        "assessment": "Test whether the system properly enforces authorization decisions at every access point"
    },
    "AC-4": {
        "title": "Information Flow Enforcement",
        "description": "The system enforces approved authorizations for controlling the flow of information",
        "maps_from": ["SSRF", "data leakage", "cross-tenant access", "information disclosure"],
        "assessment": "Verify that information flow controls prevent unauthorized data movement between security domains"
    },
    "AC-6": {
        "title": "Least Privilege",
        "description": "The system enforces the most restrictive set of rights/privileges needed",
        "maps_from": ["excessive privileges", "privilege escalation", "overly permissive IAM"],
        "assessment": "Verify that users and services operate with minimum necessary privileges"
    },
    "AU-2": {
        "title": "Event Logging",
        "description": "The organization identifies events that need to be logged",
        "maps_from": ["missing audit logs", "insufficient logging", "blind spots"],
        "assessment": "Verify that security-relevant events are captured in audit logs"
    },
    "AU-6": {
        "title": "Audit Record Review, Analysis, and Reporting",
        "description": "The organization reviews and analyzes audit records for indications of inappropriate or unusual activity",
        "maps_from": ["no monitoring", "no alerting", "undetected attacks"],
        "assessment": "Verify that audit logs are actively reviewed and anomalies trigger alerts"
    },
    "CM-6": {
        "title": "Configuration Settings",
        "description": "The organization establishes and documents mandatory configuration settings",
        "maps_from": ["misconfiguration", "default settings", "insecure defaults", "debug enabled"],
        "assessment": "Verify that systems are configured according to security baselines"
    },
    "CM-7": {
        "title": "Least Functionality",
        "description": "The system is configured to provide only essential capabilities",
        "maps_from": ["unnecessary services", "unused features enabled", "excessive attack surface"],
        "assessment": "Verify that unnecessary functions, ports, protocols, and services are disabled"
    },
    "IA-2": {
        "title": "Identification and Authentication (Organizational Users)",
        "description": "The system uniquely identifies and authenticates organizational users",
        "maps_from": ["authentication bypass", "weak passwords", "missing MFA", "credential stuffing"],
        "assessment": "Verify that authentication mechanisms are robust and include MFA for privileged access"
    },
    "IA-5": {
        "title": "Authenticator Management",
        "description": "The organization manages system authenticators",
        "maps_from": ["default credentials", "weak password policy", "credential exposure", "hardcoded secrets"],
        "assessment": "Verify that authenticators meet complexity requirements and are properly protected"
    },
    "SC-8": {
        "title": "Transmission Confidentiality and Integrity",
        "description": "The system protects the confidentiality and integrity of transmitted information",
        "maps_from": ["weak TLS", "missing HTTPS", "plaintext transmission", "certificate issues"],
        "assessment": "Verify that data in transit is protected with strong cryptography"
    },
    "SC-13": {
        "title": "Cryptographic Protection",
        "description": "The system implements required cryptographic protections",
        "maps_from": ["weak encryption", "broken crypto", "weak hashing", "missing encryption at rest"],
        "assessment": "Verify that cryptographic mechanisms meet minimum strength requirements"
    },
    "SC-7": {
        "title": "Boundary Protection",
        "description": "The system monitors and controls communications at external and key internal boundaries",
        "maps_from": ["missing segmentation", "flat network", "SSRF to internal", "firewall bypass"],
        "assessment": "Verify that network boundaries are properly defined and enforced"
    },
    "SI-2": {
        "title": "Flaw Remediation",
        "description": "The organization identifies, reports, and corrects system flaws",
        "maps_from": ["unpatched CVEs", "missing patches", "outdated software", "known vulnerabilities"],
        "assessment": "Verify that known vulnerabilities are remediated within defined timeframes"
    },
    "SI-3": {
        "title": "Malicious Code Protection",
        "description": "The system implements malicious code protection mechanisms",
        "maps_from": ["missing AV", "disabled endpoint protection", "malware execution"],
        "assessment": "Verify that malicious code protection is deployed and current"
    },
    "SI-10": {
        "title": "Information Input Validation",
        "description": "The system checks the validity of information inputs",
        "maps_from": ["injection", "XSS", "SQLi", "command injection", "SSTI", "input validation"],
        "assessment": "Verify that all user inputs are validated before processing"
    }
}

print(json.dumps(nist_controls, indent=2))
PYEOF
```

---

## Framework 4: SOC 2 Trust Services Criteria

### SOC 2 TSC Reference

SOC 2 is organized around five Trust Services Criteria. Map findings to specific criteria points.

| Category | Code Prefix | Title | Relevant Finding Types |
|----------|-------------|-------|----------------------|
| Security | CC | Common Criteria | Most pentest findings map here |
| Availability | A | Availability | DoS vulnerabilities, single points of failure |
| Processing Integrity | PI | Processing Integrity | Data manipulation, business logic flaws |
| Confidentiality | C | Confidentiality | Data exposure, encryption issues |
| Privacy | P | Privacy | PII exposure, consent violations |

### Key SOC 2 Criteria for Pentest Mapping

```bash
python3 - <<'PYEOF'
import json

soc2_criteria = {
    "CC6.1": {
        "title": "Logical and Physical Access Controls",
        "description": "The entity implements logical access security software, infrastructure, and architectures over protected information assets",
        "maps_from": ["authentication bypass", "broken access control", "IDOR",
                      "privilege escalation", "missing MFA", "weak passwords"],
        "assessment_questions": [
            "Are all access points protected by authentication?",
            "Is MFA enforced for privileged and remote access?",
            "Are access controls enforced at the application layer?",
            "Are default credentials changed or disabled?"
        ]
    },
    "CC6.2": {
        "title": "User Registration and Authorization",
        "description": "Prior to issuing system credentials and granting access, the entity registers and authorizes new users",
        "maps_from": ["account enumeration", "self-registration abuse", "unauthorized account creation"],
        "assessment_questions": [
            "Is the user registration process secure?",
            "Are authorization decisions based on verified identity?",
            "Can users self-provision access beyond intended scope?"
        ]
    },
    "CC6.3": {
        "title": "Role-Based Access and Least Privilege",
        "description": "The entity authorizes, modifies, or removes access based on roles and responsibilities",
        "maps_from": ["excessive privileges", "missing RBAC", "privilege escalation",
                      "horizontal privilege escalation"],
        "assessment_questions": [
            "Is access granted based on job function?",
            "Are privileges limited to the minimum necessary?",
            "Are access reviews performed periodically?"
        ]
    },
    "CC6.6": {
        "title": "System Boundaries and Threat Management",
        "description": "The entity implements controls to prevent or detect and act upon unauthorized access",
        "maps_from": ["firewall misconfiguration", "missing WAF", "SSRF", "network segmentation",
                      "IDS/IPS bypass"],
        "assessment_questions": [
            "Are system boundaries clearly defined and protected?",
            "Are boundary protection devices (firewalls, WAF) properly configured?",
            "Is network segmentation implemented for sensitive systems?"
        ]
    },
    "CC6.7": {
        "title": "Data-in-Transit Encryption",
        "description": "The entity restricts the transmission, movement, and removal of information to authorized users and processes",
        "maps_from": ["weak TLS", "missing HTTPS", "plaintext transmission", "certificate issues"],
        "assessment_questions": [
            "Is all sensitive data encrypted in transit?",
            "Are only strong TLS versions and cipher suites supported?",
            "Are certificates valid, trusted, and properly managed?"
        ]
    },
    "CC6.8": {
        "title": "Malicious Software Prevention",
        "description": "The entity implements controls to prevent or detect and act upon the introduction of unauthorized or malicious software",
        "maps_from": ["missing AV/EDR", "file upload vulnerabilities", "RCE", "malware execution"],
        "assessment_questions": [
            "Is anti-malware deployed and current?",
            "Are file uploads validated and sandboxed?",
            "Can unauthorized code be executed on the system?"
        ]
    },
    "CC7.1": {
        "title": "Vulnerability and Change Monitoring",
        "description": "To meet its objectives, the entity uses detection and monitoring procedures",
        "maps_from": ["undetected scan", "missing monitoring", "no alerting",
                      "unpatched vulnerabilities"],
        "assessment_questions": [
            "Are vulnerability scans performed regularly?",
            "Were pentest activities detected and alerted?",
            "Are changes monitored for unauthorized modifications?"
        ]
    },
    "CC7.2": {
        "title": "Anomaly Detection",
        "description": "The entity monitors system components for anomalies indicative of security events",
        "maps_from": ["no detection of attacks", "missing SIEM", "insufficient logging",
                      "brute force undetected"],
        "assessment_questions": [
            "Were attack attempts detected during testing?",
            "Is there a SIEM or centralized log analysis?",
            "Are anomalous behaviors flagged automatically?"
        ]
    },
    "CC8.1": {
        "title": "Change Management",
        "description": "The entity authorizes, designs, develops, configures, documents, tests, approves, and implements changes",
        "maps_from": ["misconfiguration", "unreviewed changes", "CI/CD vulnerabilities"],
        "assessment_questions": [
            "Are changes to production tested before deployment?",
            "Is the CI/CD pipeline secured against tampering?",
            "Are configurations managed through version control?"
        ]
    },
    "C1.1": {
        "title": "Confidential Information Identification",
        "description": "The entity identifies and maintains confidential information",
        "maps_from": ["data exposure", "information disclosure", "sensitive data in logs",
                      "unclassified data"],
        "assessment_questions": [
            "Is confidential information identified and classified?",
            "Are classification labels applied consistently?",
            "Is data inventory maintained?"
        ]
    },
    "C1.2": {
        "title": "Confidential Information Disposal",
        "description": "The entity disposes of confidential information",
        "maps_from": ["data retention", "backup exposure", "old data accessible"],
        "assessment_questions": [
            "Is confidential data disposed of when no longer needed?",
            "Are disposal methods appropriate for the data sensitivity?",
            "Are backups included in retention/disposal policies?"
        ]
    }
}

print(json.dumps(soc2_criteria, indent=2))
PYEOF
```

---

## Control Effectiveness Assessment

### Beyond Mapping: Evaluating Whether Controls Actually Work

Simply mapping a finding to a control is insufficient. You must assess whether the control is:
1. **Designed** properly (does the control address the risk?)
2. **Implemented** correctly (is the control actually in place?)
3. **Operating effectively** (does the control work as intended under real conditions?)

```bash
python3 - <<'PYEOF'
import json

def assess_control_effectiveness(control_id, finding, test_results):
    """
    Assess whether a control is designed, implemented, and operating effectively.
    This goes beyond simple mapping to provide actionable compliance insight.
    """
    assessment = {
        "control_id": control_id,
        "finding_id": finding.get("id"),
        "design_adequate": None,
        "implemented": None,
        "operating_effectively": None,
        "overall_status": None,
        "evidence": [],
        "notes": ""
    }

    # Design Assessment: Does the control design address the risk?
    # Example: A WAF exists (designed) but only blocks known signatures (design gap)
    if test_results.get("control_exists"):
        assessment["design_adequate"] = test_results.get("design_addresses_risk", False)
        assessment["evidence"].append(f"Control exists: {test_results.get('control_description')}")
    else:
        assessment["design_adequate"] = False
        assessment["implemented"] = False
        assessment["operating_effectively"] = False
        assessment["overall_status"] = "NOT_IMPLEMENTED"
        assessment["notes"] = "Control is not implemented. No compensating control identified."
        return assessment

    # Implementation Assessment: Is the control actually deployed?
    if test_results.get("control_deployed"):
        assessment["implemented"] = True
        assessment["evidence"].append(f"Deployed: {test_results.get('deployment_evidence')}")
    else:
        assessment["implemented"] = False
        assessment["operating_effectively"] = False
        assessment["overall_status"] = "DESIGNED_NOT_IMPLEMENTED"
        assessment["notes"] = "Control is designed but not fully deployed."
        return assessment

    # Operating Effectiveness: Does the control stop the attack?
    if test_results.get("attack_blocked"):
        assessment["operating_effectively"] = True
        assessment["overall_status"] = "EFFECTIVE"
        assessment["notes"] = "Control successfully prevented the attack scenario."
    else:
        assessment["operating_effectively"] = False
        assessment["overall_status"] = "INEFFECTIVE"
        assessment["notes"] = (
            f"Control exists and is deployed but failed to prevent: "
            f"{finding.get('description')}. "
            f"Bypass method: {test_results.get('bypass_method', 'N/A')}"
        )

    return assessment

# Example
finding = {"id": "WEB-003", "type": "SQLi", "description": "SQL injection in search parameter"}
test_results = {
    "control_exists": True,
    "control_description": "WAF (Cloudflare) deployed in front of application",
    "design_addresses_risk": True,
    "control_deployed": True,
    "deployment_evidence": "WAF rules active, SQL injection ruleset enabled",
    "attack_blocked": False,
    "bypass_method": "Double URL encoding bypassed WAF signature detection"
}

result = assess_control_effectiveness("PCI-DSS 6.2.4", finding, test_results)
print(json.dumps(result, indent=2))
PYEOF
```

### Control Effectiveness Ratings

| Rating | Meaning | Report Language |
|--------|---------|----------------|
| EFFECTIVE | Control works as designed | "The control is properly designed, implemented, and operating effectively" |
| INEFFECTIVE | Control exists but fails | "The control is implemented but does not effectively mitigate the identified risk" |
| DESIGNED_NOT_IMPLEMENTED | Policy exists, no enforcement | "The control is defined in policy but has not been fully implemented" |
| NOT_IMPLEMENTED | No control exists | "No control has been implemented to address this risk" |
| COMPENSATING | Alternative control in place | "A compensating control partially addresses the risk but gaps remain" |

---

## Gap Analysis Methodology

### Step-by-Step Gap Analysis Process

```bash
mkdir -p "$OUTPUT_DIR/gap_analysis"

python3 - <<'PYEOF'
import json

def perform_gap_analysis(framework, findings, controls_tested):
    """
    Identify gaps between required controls and actual security posture.
    A gap exists when:
    1. A required control is not implemented
    2. A control is implemented but ineffective
    3. A control is missing entirely and no compensating control exists
    """
    gaps = []
    covered_controls = set()

    # Map findings to controls
    for finding in findings:
        for control in finding.get("mapped_controls", []):
            covered_controls.add(control["control_id"])
            if control.get("effectiveness") != "EFFECTIVE":
                gaps.append({
                    "control_id": control["control_id"],
                    "control_title": control.get("title", ""),
                    "gap_type": control.get("effectiveness", "NOT_ASSESSED"),
                    "finding_reference": finding["id"],
                    "finding_severity": finding.get("severity", "medium"),
                    "business_impact": finding.get("business_impact", ""),
                    "remediation_effort": control.get("remediation_effort", "medium"),
                    "remediation_recommendation": control.get("remediation", "")
                })

    # Identify controls that were not tested at all
    # (these need to be flagged as "not assessed" rather than "passed")
    for required_control in framework.get("required_controls", []):
        if required_control not in covered_controls and required_control not in controls_tested:
            gaps.append({
                "control_id": required_control,
                "gap_type": "NOT_ASSESSED",
                "finding_reference": None,
                "note": "Control was not in scope for this penetration test"
            })

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    gaps.sort(key=lambda g: severity_order.get(g.get("finding_severity", "info"), 5))

    return {
        "framework": framework.get("name"),
        "total_controls_assessed": len(covered_controls),
        "total_gaps_found": len(gaps),
        "critical_gaps": len([g for g in gaps if g.get("finding_severity") == "critical"]),
        "high_gaps": len([g for g in gaps if g.get("finding_severity") == "high"]),
        "gaps": gaps
    }

# This function is used after all findings have been mapped to frameworks
print("[*] Gap analysis template loaded. Run after framework mapping is complete.")
PYEOF
```

### Gap Prioritization Matrix

When presenting gaps, prioritize using this matrix:

| Severity | Exploitability | Priority | Remediation Timeline |
|----------|---------------|----------|---------------------|
| Critical | Easy (public exploit) | P1 - Immediate | 24-72 hours |
| Critical | Moderate | P1 - Immediate | 1-2 weeks |
| High | Easy | P2 - Urgent | 1-2 weeks |
| High | Moderate | P2 - Urgent | 30 days |
| Medium | Any | P3 - Important | 60 days |
| Low | Any | P4 - Planned | 90 days |
| Info | N/A | P5 - Advisory | Next review cycle |

---

## Report Output Format

### Compliance Section Template

Generate compliance sections in JSON format for integration with the pt-reporter skill.

```bash
python3 - <<'PYEOF'
import json

compliance_report_template = {
    "compliance_summary": {
        "engagement_id": "$ENGAGEMENT_ID",
        "assessment_date": "2026-04-18",
        "frameworks_assessed": [],
        "overall_compliance_posture": "",  # "strong", "adequate", "weak", "critical gaps"
        "executive_summary": ""
    },
    "framework_results": [
        {
            "framework": "OWASP Top 10 2021",
            "categories_with_findings": [],
            "categories_without_findings": [],
            "critical_findings_count": 0,
            "summary": ""
        },
        {
            "framework": "PCI-DSS v4.0",
            "requirements_tested": [],
            "requirements_failed": [],
            "requirements_passed": [],
            "requirements_not_in_scope": [],
            "summary": ""
        },
        {
            "framework": "NIST 800-53 Rev. 5",
            "controls_assessed": [],
            "controls_effective": [],
            "controls_ineffective": [],
            "controls_missing": [],
            "summary": ""
        },
        {
            "framework": "SOC 2 TSC",
            "criteria_assessed": [],
            "criteria_met": [],
            "criteria_not_met": [],
            "criteria_partially_met": [],
            "summary": ""
        }
    ],
    "gap_analysis": {
        "total_gaps": 0,
        "gaps_by_priority": {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "P5": 0},
        "gaps": []
    },
    "control_effectiveness_summary": {
        "effective": 0,
        "ineffective": 0,
        "not_implemented": 0,
        "designed_not_implemented": 0,
        "not_assessed": 0
    },
    "recommendations": [
        {
            "priority": "P1",
            "title": "",
            "description": "",
            "affected_frameworks": [],
            "effort": "",
            "timeline": ""
        }
    ]
}

# Write template
with open("$OUTPUT_DIR/compliance_report.json", "w") as f:
    json.dump(compliance_report_template, f, indent=2)

print("[*] Compliance report template written to $OUTPUT_DIR/compliance_report.json")
print("[*] Populate each section after mapping findings to frameworks")
PYEOF
```

### Per-Finding Compliance Annotation

Each finding in the final report should include a compliance annotation block:

```json
{
  "finding_id": "WEB-003",
  "title": "SQL Injection in Search Parameter",
  "severity": "critical",
  "compliance_mapping": {
    "owasp": [{"id": "A03:2021", "category": "Injection"}],
    "pci_dss": [
      {"requirement": "6", "sub": "6.2.4", "title": "Secure Software Development"},
      {"requirement": "6", "sub": "6.3.3", "title": "Vulnerability Patching"}
    ],
    "nist_800_53": [
      {"control": "SI-10", "title": "Information Input Validation"},
      {"control": "SC-7", "title": "Boundary Protection"}
    ],
    "soc2": [
      {"criteria": "CC6.6", "title": "System Boundaries and Threat Management"}
    ],
    "cwe": ["CWE-89"]
  },
  "control_effectiveness": {
    "control": "WAF SQL injection rules",
    "status": "INEFFECTIVE",
    "bypass_method": "Double URL encoding"
  }
}
```

---

## Error Recovery

| Error | Resolution |
|-------|-----------|
| No findings to map | Verify engagement phases completed, check findings directory |
| Unknown vulnerability type | Map manually using CWE as the bridge between finding and framework |
| Framework not applicable | Document why and exclude from report, note in compliance summary |
| Conflicting mappings | A finding can map to multiple controls; include all relevant mappings |
| Missing context for assessment | Request additional information from engagement lead |

---

## Completion Checklist

- [ ] All engagement findings loaded and parsed
- [ ] OWASP Top 10 2021 mapping completed for all findings
- [ ] PCI-DSS v4.0 mapping completed (if applicable)
- [ ] NIST 800-53 mapping completed (if applicable)
- [ ] SOC 2 TSC mapping completed (if applicable)
- [ ] Control effectiveness assessed for each mapped control
- [ ] Gap analysis performed across all frameworks
- [ ] Gaps prioritized using severity/exploitability matrix
- [ ] Compliance report JSON generated
- [ ] Per-finding compliance annotations added
- [ ] Executive summary written for compliance posture
- [ ] Remediation recommendations prioritized and timeline assigned
- [ ] Report ready for integration with pt-reporter output
