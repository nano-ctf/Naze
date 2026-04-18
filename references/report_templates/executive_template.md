# Executive Penetration Test Report Template

---

## Cover Page

```
[CONFIDENTIAL]

PENETRATION TEST REPORT

Client:          {{client_name}}
Engagement ID:   {{engagement_id}}
Date Range:      {{start_date}} - {{end_date}}
Report Date:     {{report_date}}
Classification:  CONFIDENTIAL

Prepared by:     {{tester_name}}
Version:         1.0
```

---

## Executive Summary

### Overall Risk Rating

{{overall_risk_rating}} — Critical / High / Medium / Low

### Risk Assessment Overview

During the period of {{start_date}} to {{end_date}}, a {{engagement_type}} penetration test was conducted against {{target}}. The assessment identified **{{total_findings}} vulnerabilities**: {{critical_count}} Critical, {{high_count}} High, {{medium_count}} Medium, and {{low_count}} Low severity findings.

### Risk Heatmap

```
              │ Low Impact │ Med Impact │ High Impact │ Critical Impact
──────────────┼────────────┼────────────┼─────────────┼────────────────
High Likelihood│            │            │             │
Med Likelihood │            │            │             │
Low Likelihood │            │            │             │
```

### Key Statistics

| Metric | Value |
|--------|-------|
| Total findings | {{total_findings}} |
| Critical severity | {{critical_count}} |
| High severity | {{high_count}} |
| Medium severity | {{medium_count}} |
| Low severity | {{low_count}} |

### Top 3 Critical Risks

1. **{{risk_1_title}}** (CVSS {{risk_1_cvss}}) — {{risk_1_summary}}
2. **{{risk_2_title}}** (CVSS {{risk_2_cvss}}) — {{risk_2_summary}}
3. **{{risk_3_title}}** (CVSS {{risk_3_cvss}}) — {{risk_3_summary}}

### Strategic Recommendations

1. {{recommendation_1}}
2. {{recommendation_2}}
3. {{recommendation_3}}

---

*This report is intended for authorized personnel only. Distribution should be limited to those with a need to know.*
