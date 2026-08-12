 # group_findings() lives here, only extraction/counting logic
# This defines a function named group_findings that expects two inputs when called: 
# filename (which file to open) and pattern (what word to search for inside it)
def group_snyk_findings(filename, pattern):
    # Opens whatever file was passed in, read-only. 
    # readlines() reads the entire file and returns it as a list, where each item in the list is one line of text from the file. 
    # So if the file has 500 lines, lines becomes a list with 500 string entries.
    with open(filename, "r", encoding="utf-16") as file:
        lines = file.readlines()
        #print(len(lines))
        #print(lines[0])
    # Creates an empty dictionary, this will hold my grouped results: keys = package names, values = counts or lists.
    findings = {}
    # Creates an empty dictionary, this will hold my grouped results: keys = vulnerabilty names, values = counts.
    vulnerability_occurence = {}
    critical_findings = []
    # Loops through that list one line at a time. On each pass through the loop, line holds one single line of text from the file.
    for line in lines:
        # For each line, checks whether the word I searched for ("Severity") appears anywhere inside that line's text. If yes, everything indented underneath runs. 
        # If no, Python skips straight to the next line.
        if pattern in line: # Does this specific line contain the word I am searching for?
            # For lines that passed the check above, this splits that line's text wherever it sees the letters "in", 
            # and prints the resulting pieces to your screen. This is your experiment, meant to show you what the split actually produces.
            parts = line.split(" in ")
            package = parts[-1].strip() # Get the packame 
            severity = parts[0].strip() # Get the severity string
            severity_type = severity.split(pattern) # extraction of the severity in the pattern
            words = severity_type[0].split()
            #print(words[:-1])
            vulnerability_name = " ".join(words [1:-1])
            #print(vulnerability_name)
            severity_word = words[-1].strip("[") # Getting just the words
            # Check if this is the first time seeing this package
            if package not in findings:
                # # If new, create an empty inner dictionnary for it
                findings[package] = {} # Add package in findings
            findings[package][severity_word] = findings[package].get(severity_word, 0) + 1 # Count this severity for this package, starting at 0 if new

            # Highest Severity in Snyk
            if severity_word == "Critical":
                critical_findings.append((package, vulnerability_name))


            # Read right to left:

                #   findings[package] → get package's inner dictionary
                #   .get(severity_word, 0) → look up "High" inside that inner dictionary; if not there yet, use 0
                #   + 1 → add one
                #   findings[package][severity_word] = ... → save that new number back, under "High", inside multer's dictionary
            # print(findings)
          
            if vulnerability_name not in vulnerability_occurence:
                vulnerability_occurence[vulnerability_name] = {"count": 0, "packages": set()}
            vulnerability_occurence[vulnerability_name]["count"] += 1
            vulnerability_occurence[vulnerability_name]["packages"].add(package)
    sorted_vulnerabilities = sorted(vulnerability_occurence.items(), key=lambda x: x[1]["count"], reverse=True)
    top_4_vulnerabilities = sorted_vulnerabilities[:4]

    sorted_findings = sorted(
        findings.items(),                  # Turn the dictionary into a list of (package, {severity: count}) pairs
        key=lambda x: sum(x[1].values()),  # For each pair, x[1] is the severity dict; sum its values to get total occurrences
        reverse=True                        # Highest total first
    )

    return sorted_findings, vulnerability_occurence, top_4_vulnerabilities, critical_findings 
