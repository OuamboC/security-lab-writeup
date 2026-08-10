# print_report() and save_report() live here, only formatting/output logic
# Nothing in this file reads or parses raw scan files, that's group_findings.py's job

def print_report(findings, top_n=5):
    # findings: the sorted list of (package, {severity: count}) pairs from group_findings()
    # top_n: how many results to show, defaults to top 5

    # Loop through only the first top_n entries, since the list is already sorted highest-first
    for package, severities in findings[:top_n]:
        # severities is a dictionary like {"High": 6, "Critical": 1}
        # sum(severities.values()) adds up all the counts to get one total number
        total = sum(severities.values())
        # Build a readable string like "6 High, 1 Critical" from the severity dictionary
        # f"{count} {sev}" formats each pair, join(...) glues them together with ", " between
        breakdown = ", ".join(f"{count} {sev}" for sev, count in severities.items())
        # Print one clean line per package
        print(f"{package} — {total} total ({breakdown})")


def save_report(findings, filename, top_n=5):
    # Same logic as print_report(), but writes to a file instead of the screen
    # "w" mode: creates the file if it doesn't exist, overwrites it if it does

    with open(filename, "w") as out:
        for package, severities in findings[:top_n]:
            total = sum(severities.values())
            breakdown = ", ".join(f"{count} {sev}" for sev, count in severities.items())
            # \n adds a newline so each package lands on its own line in the file
            out.write(f"{package} — {total} total ({breakdown})\n")