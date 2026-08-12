# imports group_findings.py, group_sonarcloud_findings, group_zap_findings, group_checkov_findings actually runs things
from group_snyk_findings import group_snyk_findings
from report import print_report, save_report, print_vulnerability_occurrence, print_top_vulnerabilities, print_critical_findings
from group_sonarcloud_findings import group_sonarcloud_findings
from group_zap_findings import group_zap_findings
from group_checkov_findings import group_checkov_findings

snyk_results, snyk_vulnerability_occurence, snyk_top_4_vulnerabilities, snyk_critical_findings = group_snyk_findings("snyk-raw-output.txt", "Severity")
print("----------------------------------------------------------Highest Volume Packages | Snyk Results----------------------------------------------------------")
print_report(snyk_results)
print("----------------------------------------------------------Pattern-level Observation | Vulnerability Occurence----------------------------------------------------------")
print_vulnerability_occurrence(snyk_vulnerability_occurence)
print("----------------------------------------------------------Pattern-level Observation | Top 4 Vulnerabilities----------------------------------------------------------")
print_top_vulnerabilities(snyk_top_4_vulnerabilities)
print("----------------------------------------------------------Critical Severity----------------------------------------------------------")
print_critical_findings(snyk_critical_findings)
save_report(snyk_results, "snyk-top-findings.txt")

print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")
print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")

sonarcloud_results, sonarcloud_vulnerability_occurence, sonarcloud_top_4_vulnerabilities, sonarcloud_critical_findings = group_sonarcloud_findings("sonarcloud-raw-output.json")
print("----------------------------------------------------------Highest Volume Files | SonarCloud Results----------------------------------------------------------")
print_report(sonarcloud_results)
print("----------------------------------------------------------Pattern-level Observation | Vulnerability Occurence----------------------------------------------------------")
print_vulnerability_occurrence(sonarcloud_vulnerability_occurence)
print("----------------------------------------------------------Pattern-level Observation | Top 4 Vulnerabilities----------------------------------------------------------")
print_top_vulnerabilities(sonarcloud_top_4_vulnerabilities)
print("----------------------------------------------------------Critical Severity----------------------------------------------------------")
print_critical_findings(sonarcloud_critical_findings)

print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")
print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")

zap_results, zap_vulnerability_occurence, zap_top_4_vulnerabilities, zap_critical_findings = group_zap_findings("zap-raw-output.txt")
print("----------------------------------------------------------Highest Volume Files | OWASP ZAP Results----------------------------------------------------------")
print_report(zap_results)
print("----------------------------------------------------------Pattern-level Observation | Vulnerability Occurence----------------------------------------------------------")
print_vulnerability_occurrence(zap_vulnerability_occurence)
print("----------------------------------------------------------Pattern-level Observation | Top 4 Vulnerabilities----------------------------------------------------------")
print_top_vulnerabilities(zap_top_4_vulnerabilities)
print("----------------------------------------------------------Critical Severity----------------------------------------------------------")
print_critical_findings(zap_critical_findings)

print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")
print("------------------------------------------------------------------------------------------------------------------------------------------------------------------------")

checkov_results, checkov_vulnerability_occurence, checkov_top_4_vulnerabilities, checkov_critical_findings = group_checkov_findings("checkov-raw-output.txt")
print("----------------------------------------------------------Highest Volume Files | Checkov Results----------------------------------------------------------")
print_report(checkov_results)
print("----------------------------------------------------------Pattern-level Observation | Vulnerability Occurence----------------------------------------------------------")
print_vulnerability_occurrence(checkov_vulnerability_occurence)
print("----------------------------------------------------------Pattern-level Observation | Top 4 Vulnerabilities----------------------------------------------------------")
print_top_vulnerabilities(checkov_top_4_vulnerabilities)
print("----------------------------------------------------------Critical Severity----------------------------------------------------------")
print_critical_findings(checkov_critical_findings)