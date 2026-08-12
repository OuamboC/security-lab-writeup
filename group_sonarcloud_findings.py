import json

def group_sonarcloud_findings(filename):
    # Open SonarCloud's raw JSON output and load it into a Python dictionary,
    # unlike Snyk's plain text, this file is structured, so I read it with json.load()
    # instead of readlines()
    with open(filename, "r", encoding="utf-8") as file:
        data = json.load(file)

    # Same three tracking structures as the Snyk parser, kept consistent on purpose
    findings = {}
    vulnerability_occurence = {}
    critical_findings = []

    # data["issues"] is the list of every finding SonarCloud returned
    for issue in data["issues"]:
        # component looks like "OuamboC_juice-shop:lib/xml.ts"
        # I only want the file path, so I split on ":" and take the last piece
        component = issue["component"].split(":")[-1]
        # message is the human-readable description of the issue
        message = issue["message"]

        # Each issue can have multiple impacts (e.g. SECURITY, MAINTAINABILITY, RELIABILITY)
        # I only care about security findings for this report, so I skip anything else
        for impact in issue["impacts"]:
            if impact["softwareQuality"] != "SECURITY":
                continue
            severity = impact["severity"]

            # Same grouping logic as Snyk: component plays the role package did
            if component not in findings:
                findings[component] = {}
            findings[component][severity] = findings[component].get(severity, 0) + 1

            # SonarCloud's highest severity is "BLOCKER", equivalent to Snyk's "Critical"
            if severity == "BLOCKER":
                critical_findings.append((component, message))

            # Group by the actual vulnerability message, same as I did by vulnerability_name in Snyk
            if message not in vulnerability_occurence:
                vulnerability_occurence[message] = {"count": 0, "packages": set()}
            vulnerability_occurence[message]["count"] += 1
            vulnerability_occurence[message]["packages"].add(component)

    # Sort vulnerability messages by how often they occur, highest first
    sorted_vulnerabilities = sorted(vulnerability_occurence.items(), key=lambda x: x[1]["count"], reverse=True)
    top_4_vulnerabilities = sorted_vulnerabilities[:4]

    # Sort files by their total number of security findings, highest first
    sorted_findings = sorted(findings.items(), key=lambda x: sum(x[1].values()), reverse=True)

    return sorted_findings, vulnerability_occurence, top_4_vulnerabilities, critical_findings