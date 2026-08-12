def group_zap_findings(filename):
    with open(filename, "r", encoding="utf-16") as file:
        lines = file.readlines()

    findings = {}
    vulnerability_occurence = {}
    critical_findings = []

    current_status = None
    current_name = None

    for line in lines:
        stripped = line.strip()

        # A header line starts with WARN-NEW or FAIL-NEW
        if (stripped.startswith("WARN-NEW:") or stripped.startswith("FAIL-NEW:")) and " x " in stripped:
            current_status = stripped.split(":")[0].strip()
            # Everything between "WARN-NEW:" and the "[" is the finding name
            after_colon = stripped.split(":", 1)[1]
            current_name = after_colon.split("[")[0].strip()

            # The count sits after "x " at the end of the line
            count = int(stripped.split("x")[-1].strip())

            if current_name not in vulnerability_occurence:
                vulnerability_occurence[current_name] = {"count": 0, "packages": set()}
            vulnerability_occurence[current_name]["count"] = count

            if current_status == "FAIL-NEW":
                critical_findings.append((current_name, current_status))

        # A URL line starts with "http"
        elif stripped.startswith("http") and current_name is not None:
            url = stripped.split(" ")[0]
            vulnerability_occurence[current_name]["packages"].add(url)

            if url not in findings:
                findings[url] = {}
            findings[url][current_status] = findings[url].get(current_status, 0) + 1

    sorted_vulnerabilities = sorted(vulnerability_occurence.items(), key=lambda x: x[1]["count"], reverse=True)
    top_4_vulnerabilities = sorted_vulnerabilities[:4]

    sorted_findings = sorted(findings.items(), key=lambda x: sum(x[1].values()), reverse=True)

    return sorted_findings, vulnerability_occurence, top_4_vulnerabilities, critical_findings