import os
import re
from collections import Counter

INCIDENT_FILE = "venom_incidents.txt"

def generate_summary():

    if not os.path.exists(INCIDENT_FILE):
        return "No incident history found."

    with open(INCIDENT_FILE, "r") as file:
        data = file.read()

    if not data.strip():
        return "No incidents recorded."

    total = data.count("VENOM SECURITY INCIDENT")

    severities = Counter(
        re.findall(
            r"Severity:\s*(CRITICAL|HIGH|MEDIUM|LOW)",
            data,
            re.IGNORECASE
        )
    )

    # Normalize severity names
    severities = Counter({
        key.upper(): value
        for key, value in severities.items()
    })

    ips = Counter(
        re.findall(r"Source IP:\s*([0-9.]+)", data)
    )

    output = [
        "========== VENOM SOC SUMMARY ==========",
        f"Total incidents: {total}",
        f"CRITICAL severity: {severities['CRITICAL']}",
        f"HIGH severity: {severities['HIGH']}",
        f"MEDIUM severity: {severities['MEDIUM']}",
        f"LOW severity: {severities['LOW']}",
        "",
        "TOP SOURCE IP ADDRESSES:"
    ]

    if ips:
        for ip, count in ips.most_common(5):
            output.append(f"{ip}: {count} incident(s)")
    else:
        output.append("No IP addresses found.")

    output.extend([
        "",
        "RECOMMENDATION:",
        "1. Review CRITICAL incidents immediately.",
        "2. Investigate HIGH severity incidents next.",
        "3. Review MEDIUM and LOW alerts.",
        "4. Verify source IPs and authentication logs.",
        "========================================"
    ])

    return "\n".join(output)


if __name__ == "__main__":
    print(generate_summary())
