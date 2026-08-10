# imports group_findings.py and findings.py, actually runs things
from group_findings import group_findings
from report import print_report, save_report

snyk_results, vulnerability_occurence, top_4_vulnerabilities, critical_findings = group_findings("snyk-raw-output.txt", "Severity")
print("----------------------------------------------------------Snyk Results----------------------------------------------------------")
print_report(snyk_results)
print("----------------------------------------------------------Vulnerability Occurence----------------------------------------------------------")
print(vulnerability_occurence)
print("----------------------------------------------------------Top 4 Vulnerabilities----------------------------------------------------------")
print(top_4_vulnerabilities)
print("----------------------------------------------------------Critical Findings----------------------------------------------------------")
print(critical_findings)
save_report(snyk_results, "snyk-top-findings.txt")