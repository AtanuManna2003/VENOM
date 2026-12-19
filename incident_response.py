
import os
import re
from datetime import datetime

INCIDENT_FILE = "venom_incidents.txt"


def generate_response_plan():

    if not os.path.exists(INCIDENT_FILE):
        return "No incident history found."

    with open(INCIDENT_FILE, "r") as file:
        data = file.read()

    if not data.strip():
        return "No incidents recorded."

    incidents = data.split("VENOM SECURITY INCIDENT")

    output = [
        "========== VENOM INCIDENT RESPONSE ==========",
        f"Generated: {datetime.now().astimezone().isoformat()}",
        ""
    ]

    found = 0

    for incident in incidents:

        if "Source IP:" not in incident:
            continue

        ip_match = re.search(
            r"Source IP:\s*([0-9.]+)", incident
        )

        severity_match = re.search(
            r"Severity:\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)",
            incident
        )

        user_match = re.search(
            r"Username:\s*(\S+)", incident
        )

        if not ip_match:
            continue

        ip = ip_match.group(1)
        severity = (
            severity_match.group(1)
            if severity_match else "INFO"
        )
        username = (
            user_match.group(1)
            if user_match else "unknown"
        )

        if severity not in ("CRITICAL", "HIGH"):
            continue

        found += 1

        output.extend([
            "--------------------------------------------",
            f"Incident number: {found}",
            f"Source IP: {ip}",
            f"Username: {username}",
            f"Severity: {severity}",
            "",
            "RESPONSE ACTIONS:",
            "1. Preserve relevant authentication logs.",
            "2. Verify whether the activity is authorized.",
            "3. Review affected user accounts.",
            "4. Check for suspicious successful logins.",
            "5. Escalate according to the incident policy.",
            "6. Document investigation findings and evidence."
        ])

        if severity == "CRITICAL":
            output.append(
                "7. Escalate immediately to the security team."
            )
    if found == 0:
        output.append(
            "No HIGH or CRITICAL incidents require this response plan."
        )

    output.extend([
        "",
        "ANALYST CHECKLIST:",
        "[ ] Evidence preserved",
        "[ ] Account activity reviewed",
        "[ ] Source IP investigated",
        "[ ] Incident documented",
        "[ ] Response reviewed by authorized analyst",
        "",
        "Note: Recommendations only. No automatic blocking or account changes.",
        "============================================="
    ])

    return "\n".join(output)


if __name__ == "__main__":
    print(generate_response_plan())
