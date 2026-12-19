import re
import ipaddress
from collections import defaultdict
import severity_engine

LOG_FILE = "sample_auth.log"


def generate_dashboard():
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

                match = re.search(
                    r"from (\d{1,3}(?:\.\d{1,3}){3})",
                    line
                )

                if not match:
                    continue

                ip = match.group(1)

                try:
                    ipaddress.ip_address(ip)
                except ValueError:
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
        return "ERROR: sample_auth.log not found."

    severities = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    total_failed = 0
    suspicious_success = 0
    multiple_users = 0

    for data in activity.values():
        count = data["failed"]
        users = len(data["users"])
        success = data["success_after_failure"]

        total_failed += count

        if success:
            suspicious_success += 1

        if users >= 3:
            multiple_users += 1

        if count == 0:
            continue

        result = severity_engine.classify_severity(
            failed_attempts=count,
            unique_usernames=users,
            success_after_failure=success
        )

        severity = result["severity"]

        if severity in severities:
            severities[severity] += 1

    dashboard = [
        "=" * 45,
        "          VENOM SOC DASHBOARD",
        "=" * 45,
        "",
        "AUTHENTICATION SECURITY",
        f"Total failed attempts: {total_failed}",
        f"Unique source IPs: {len(activity)}",
        f"CRITICAL severity alerts: {severities['CRITICAL']}",
        f"HIGH severity alerts: {severities['HIGH']}",
        f"Medium severity alerts: {severities['MEDIUM']}",
        f"Low severity alerts: {severities['LOW']}",
        "",
        "SUSPICIOUS ACTIVITY",
        f"Successful login after failures: {suspicious_success}",
        f"IPs targeting multiple usernames: {multiple_users}",
        "",
        "MODULE STATUS",
        "Failed-login detection: READY",
        "MITRE mapping: READY",
        "Incident reporting: READY",
        "ThreatFox lookup: CONFIGURED",
        "",
        "DATA SOURCE",
        f"Authentication log: {LOG_FILE}",
        "",
        "=" * 45,
        "VENOM SOC DASHBOARD COMPLETE",
        "=" * 45
    ]

    return "\n".join(dashboard)


if __name__ == "__main__":
    print(generate_dashboard())
