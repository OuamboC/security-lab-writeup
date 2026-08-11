# imports group_findings.py and findings.py, actually runs things
from group_findings import group_findings
from report import print_report, save_report, print_vulnerability_occurrence, print_top_vulnerabilities, print_critical_findings

snyk_results, vulnerability_occurence, top_4_vulnerabilities, critical_findings = group_findings("snyk-raw-output.txt", "Severity")
print("----------------------------------------------------------Highest Volume Packages | Snyk Results----------------------------------------------------------")
print_report(snyk_results)
print("----------------------------------------------------------Pattern-level Observation | Vulnerability Occurence----------------------------------------------------------")
print_vulnerability_occurrence(vulnerability_occurence)
print("----------------------------------------------------------Pattern-level Observation | Top 4 Vulnerabilities----------------------------------------------------------")
print_top_vulnerabilities(top_4_vulnerabilities)
print("----------------------------------------------------------Critical Severity----------------------------------------------------------")
print_critical_findings(critical_findings)
save_report(snyk_results, "snyk-top-findings.txt")