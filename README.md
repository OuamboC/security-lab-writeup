# Security Assessment: OWASP Juice Shop

Full findings report: [findings-report.md](./findings-report.md)

Automated security assessment covering SCA (Snyk), SAST (SonarCloud), DAST (OWASP ZAP), and configuration review (Checkov), with custom Python tooling built to parse and prioritize findings across all four scan types.

## Tooling

Each scan tool's raw output is parsed by a dedicated Python module (`group_snyk_findings.py`, `group_sonarcloud_findings.py`, `group_zap_findings.py`, `group_checkov_findings.py`), all sharing a common output shape so `report.py` can format results from any of them without modification.