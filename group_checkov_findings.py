def group_checkov_findings(filename):
    with open(filename, "r", encoding="utf-16") as file:
        lines = file.readlines()

    findings = {}
    vulnerability_occurence = {}
    critical_findings = []

    current_section = None
    current_check_name = None
    pending_status = None

    for line in lines:
        stripped = line.strip()

        # Track which framework section we're in (dockerfile, secrets, github_actions, openapi)
        if stripped.endswith("scan results:"):
            current_section = stripped.replace("scan results:", "").strip()

        # A new check block starts with "Check:", reset pending_status here too,
        # so a leftover status from a previous check can never leak into this one
        elif stripped.startswith("Check:"):
            current_check_name = stripped.split('"')[1] if '"' in stripped else stripped
            pending_status = None

        # The result line tells us PASSED or FAILED for the current check
        elif stripped.startswith("PASSED for resource:") or stripped.startswith("FAILED for resource:"):
            pending_status = "PASSED" if stripped.startswith("PASSED") else "FAILED"

        # The File: line gives us the location. Only act if the most recent result was FAILED
        elif stripped.startswith("File:") and current_check_name is not None:
            file_path = stripped.replace("File:", "").strip()

            if pending_status == "FAILED":
                if file_path not in findings:
                    findings[file_path] = {}
                findings[file_path]["FAILED"] = findings[file_path].get("FAILED", 0) + 1

                if current_section == "secrets":
                    critical_findings.append((file_path, current_check_name))

                if current_check_name not in vulnerability_occurence:
                    vulnerability_occurence[current_check_name] = {"count": 0, "packages": set()}
                vulnerability_occurence[current_check_name]["count"] += 1
                vulnerability_occurence[current_check_name]["packages"].add(file_path)

            # Reset after handling this File: line, whether it was FAILED or PASSED,
            # so nothing carries over into the next check by accident
            pending_status = None

    sorted_vulnerabilities = sorted(vulnerability_occurence.items(), key=lambda x: x[1]["count"], reverse=True)
    top_4_vulnerabilities = sorted_vulnerabilities[:4]

    sorted_findings = sorted(findings.items(), key=lambda x: sum(x[1].values()), reverse=True)

    return sorted_findings, vulnerability_occurence, top_4_vulnerabilities, critical_findings



