
import os
import re
from collections import defaultdict, Counter

INCIDENT_FILE = "venom_incidents.txt"

SEVERITY_SCORE = {
    "INFO": 0,
    "LOW": 10,
    "MEDIUM": 40,
    "HIGH": 75,
    "CRITICAL": 100
}


def analyze_incidents():

    if not os.path.exists(INCIDENT_FILE):
        return "No incident history found."

    with open(INCIDENT_FILE, "r") as file:
        data = file.read()

    if not data.strip():
        return "No incidents recorded."

    incidents = data.split("VENOM SECURITY INCIDENT")

    ip_data = defaultdict(lambda: {
        "count": 0,
        "usernames": set(),
        "severities": Counter(),
        "highest_score": 0
    })

    total = 0
    severity_counts = Counter()

    for incident in incidents:

        if "Source IP:" not in incident:
            continue

        ip_match = re.search(
            r"Source IP:\s*([0-9.]+)", incident
        )

        user_match = re.search(
            r"Username:\s*(\S+)", incident
        )

        severity_match = re.search(
            r"Severity:\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)",
            incident
        )

        if not ip_match:
            continue

        ip = ip_match.group(1)
        username = user_match.group(1) if user_match else "unknown"
        severity = severity_match.group(1) if severity_match else "INFO"

        total += 1
        severity_counts[severity] += 1

        record = ip_data[ip]

        record["count"] += 1
        record["usernames"].add(username)
        record["severities"][severity] += 1
        record["highest_score"] = max(
            record["highest_score"],
            SEVERITY_SCORE[severity]
        )

    output = [
        "========== VENOM INCIDENT CORRELATION ==========",
        f"Total incidents analyzed: {total}",
        "",
        "SEVERITY DISTRIBUTION:"
    ]

    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        output.append(
            f"{severity}: {severity_counts[severity]}"
        )

    output.extend([
        "",
        "SOURCE IP CORRELATION:"
    ])

    if not ip_data:
        output.append("No valid incidents found.")

    for ip, record in sorted(
        ip_data.items(),
        key=lambda item: item[1]["highest_score"],
        reverse=True
    ):

        output.extend([
            "",
            f"Source IP: {ip}",
            f"Incident count: {record['count']}",
            f"Targeted usernames: {', '.join(sorted(record['usernames']))}",
            f"Highest severity: {max(record['severities'], key=lambda s: SEVERITY_SCORE[s])}",
            f"Risk score: {record['highest_score']}/100"
        ])

    output.extend([
        "",
        "ANALYST NOTES:",
        "1. Investigate CRITICAL incidents first.",
        "2. Review IPs associated with repeated incidents.",
        "3. Verify targeted accounts and login activity.",
        "4. Correlation results require analyst validation.",
        "",
        "Risk score is a simple severity-based indicator,",
        "not a validated probability of compromise.",
        "==============================================="
    ])

    return "\n".join(output)


if __name__ == "__main__":
    print(analyze_incidents())
