
import re
import ipaddress
from collections import defaultdict
from datetime import datetime
from mitre_mapper import map_detection
from severity_engine import classify_severity

LOG_FILE = "sample_auth.log"
REPORT_FILE = "venom_soc_report.txt"


def extract_ip(line):
    match = re.search(
        r"(?:from\s+|rhost=)(\d{1,3}(?:\.\d{1,3}){3})",
        line
    )

    if not match:
        return None

    ip = match.group(1)

    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        return None


def generate_report():
    activity = defaultdict(lambda: {
        "failed": 0,
        "users": set(),
        "success_after_failure": False,
        "failures_by_user": defaultdict(int)
    })

    try:
        with open(LOG_FILE, "r") as file:
            for line in file:
                failed = (
                    "Failed password" in line
                    or "authentication failure" in line
                )

                success = (
                    "Accepted password" in line
                    or "Accepted publickey" in line
                )

                if not failed and not success:
                    continue

                ip = extract_ip(line)
                if not ip:
                    continue

                record = activity[ip]

                user_match = re.search(
                    r"(?:Failed password for|Accepted (?:password|publickey) for)"
                    r"\s+(?:invalid user\s+)?(\S+)",
                    line
                )

                if not user_match:
                    user_match = re.search(r"\buser=(\S+)", line)

                username = user_match.group(1) if user_match else None

                if failed:
                    record["failed"] += 1

                    if username:
                        record["users"].add(username)
                        record["failures_by_user"][username] += 1

                elif success and username:
                    if record["failures_by_user"][username] >= 3:
                        record["success_after_failure"] = True

    except FileNotFoundError:
        print("ERROR: Authentication log file not found.")
        return

    report = [
        "=" * 55,
        "VENOM ADVANCED SOC INCIDENT REPORT",
        "=" * 55,
        f"Generated: {datetime.now().astimezone().isoformat(timespec='seconds')}",
        "Detection: SSH authentication analysis",
        "Framework: MITRE ATT&CK",
        "Data source: Authentication log",
        "",
        "INCIDENT SUMMARY",
        "-" * 55,
        f"Unique source IPs: {len(activity)}",
        f"IPs with failed attempts: {sum(1 for x in activity.values() if x['failed'] > 0)}",
        f"IPs with successful login after failure: {sum(1 for x in activity.values() if x['success_after_failure'])}",
        ""
    ]

    if not activity:
        report.append("No relevant authentication activity detected.")

    for ip, data in activity.items():
        count = data["failed"]
        user_count = len(data["users"])
        suspicious_success = data["success_after_failure"]

        severity_result = classify_severity(
            count,
            user_count,
            suspicious_success
        )
        severity = severity_result["severity"]

        report.extend([
            "=" * 55,
            f"SOURCE IP: {ip}",
            f"Failed attempts: {count}",
            f"Different usernames targeted: {user_count}",
            f"Successful login after failure: {suspicious_success}",
            f"Severity: {severity}",
            ""
        ])

        if data["users"]:
            report.append(
                "Targeted usernames: " +
                ", ".join(sorted(data["users"]))
            )

        report.extend(["", "MITRE ATT&CK ANALYSIS:"])

        if suspicious_success and count >= 5:
            report.append(
                map_detection("successful login after repeated failures")
                .replace(
                    "Verify whether the account activity was authorized.",
                    "Verify authorization."
                )
            )
        elif count >= 5:
            report.append(map_detection("failed login"))
        else:
            report.append(
                "No direct MITRE ATT&CK mapping assigned. "
                "Insufficient evidence for brute-force classification."
            )

        if suspicious_success:
            report.extend([
                "",
                "RECOMMENDED ACTIONS:",
                "- Investigate the successful authentication.",
                "- Verify whether the login was authorized.",
                "- Review account and session activity.",
                "- Preserve relevant authentication logs."
            ])
        elif count >= 5:
            report.extend([
                "",
                "RECOMMENDED ACTIONS:",
                "- Investigate repeated authentication failures.",
                "- Review affected accounts.",
                "- Check MFA and approved firewall controls."
            ])
        elif count >= 3:
            report.extend([
                "",
                "RECOMMENDED ACTIONS:",
                "- Monitor the source IP.",
                "- Review targeted usernames.",
                "- Investigate possible password spraying."
            ])
        else:
            report.extend([
                "",
                "RECOMMENDED ACTIONS:",
                "- Continue monitoring authentication logs.",
                "- Investigate if activity increases."
            ])

        report.append("")

    report.extend([
        "=" * 55,
        "END OF VENOM SOC INCIDENT REPORT",
        "=" * 55
    ])

    with open(REPORT_FILE, "w") as file:
        file.write("\n".join(report) + "\n")

    print("SOC incident report generated successfully!")
    print(f"Saved to: {REPORT_FILE}")


if __name__ == "__main__":
    generate_report()
