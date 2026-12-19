
import time
import os
import re
import ipaddress
from collections import defaultdict, deque
from datetime import datetime

import severity_engine

LOG_FILE = "sample_auth.log"
INCIDENT_FILE = "venom_incidents.txt"
WINDOW_SECONDS = 300


def save_incident(ip, username, count, unique_users,
                  incident_type, severity):

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    if incident_type == "SUCCESS_AFTER_FAILURE":
        recommendation = (
            "Review the account, verify the login, "
            "and investigate the source IP."
        )
    else:
        recommendation = (
            "Review authentication logs, verify the source, "
            "and consider approved defensive controls."
        )

    report = (
        "\n" + "=" * 50 + "\n"
        "VENOM SECURITY INCIDENT\n"
        f"Timestamp: {timestamp}\n"
        f"Incident: {incident_type}\n"
        f"Source IP: {ip}\n"
        f"Username: {username}\n"
        f"Failed attempts: {count}\n"
        f"Unique usernames: {unique_users}\n"
        f"Severity: {severity}\n"
        f"Recommendation: {recommendation}\n"
        + "=" * 50 + "\n"
    )

    with open(INCIDENT_FILE, "a") as file:
        file.write(report)

    print(f"[SAVED] Incident recorded in {INCIDENT_FILE}")


def monitor_log():

    print("\nVENOM LIVE SOC MONITOR")
    print("Monitoring:", LOG_FILE)
    print("Incident logging:", INCIDENT_FILE)
    print("Detection: Repeated failures + multiple usernames")
    print("Press CTRL+C to stop.\n")

    if not os.path.exists(LOG_FILE):
        print("Log file not found.")
        return

    attempts = defaultdict(deque)
    usernames = defaultdict(set)
    failed_ips = set()
    high_alerted_ips = set()
    success_alerted_ips = set()

    with open(LOG_FILE, "r") as log:
        log.seek(0, os.SEEK_END)

        try:
            while True:

                line = log.readline()

                if not line:
                    time.sleep(1)
                    continue

                failed = "Failed password" in line
                accepted = "Accepted password" in line

                if not failed and not accepted:
                    continue

                ip_match = re.search(
                    r"from (\d{1,3}(?:\.\d{1,3}){3})",
                    line
                )

                if not ip_match:
                    continue

                ip = ip_match.group(1)

                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    continue

                username_match = re.search(
                    r"(?:Failed password for|Accepted password for)"
                    r"\s+(?:invalid user\s+)?(\S+)",
                    line
                )

                username = (
                    username_match.group(1)
                    if username_match else "unknown"
                )

                now = time.time()

                if failed:

                    print(
                        f"\n[ALERT] Failed login | "
                        f"IP: {ip} | User: {username}"
                    )

                    attempts[ip].append(now)
                    usernames[ip].add(username)
                    failed_ips.add(ip)

                    while (
                        attempts[ip]
                        and now - attempts[ip][0] > WINDOW_SECONDS
                    ):
                        attempts[ip].popleft()

                    count = len(attempts[ip])
                    unique_users = len(usernames[ip])

                    severity_result = severity_engine.classify_severity(
                        failed_attempts=count,
                        unique_usernames=unique_users,
                        success_after_failure=False
                    )

                    severity = severity_result["severity"]

                    print(f"Failed attempts: {count}")
                    print(f"Unique usernames: {unique_users}")
                    print(f"SEVERITY: {severity}")

                    if severity in ("HIGH", "CRITICAL"):

                        print(
                            "[SOC ALERT] Repeated login failures detected!"
                        )

                        if ip not in high_alerted_ips:

                            save_incident(
                                ip,
                                username,
                                count,
                                unique_users,
                                "REPEATED_FAILED_LOGINS",
                                severity
                            )

                            high_alerted_ips.add(ip)

                    elif severity == "MEDIUM":

                        print(
                            "[SOC ALERT] Suspicious authentication activity!"
                        )

                elif accepted:

                    print(
                        f"\n[NOTICE] Successful login | "
                        f"IP: {ip} | User: {username}"
                    )

                    if ip in failed_ips:

                        print(
                            "[SOC ALERT] Successful login "
                            "after earlier failures!"
                        )

                        severity_result = severity_engine.classify_severity(
                            failed_attempts=len(attempts[ip]),
                            unique_usernames=len(usernames[ip]),
                            success_after_failure=True
                        )

                        severity = severity_result["severity"]

                        print(f"SEVERITY: {severity}")

                        if ip not in success_alerted_ips:

                            save_incident(
                                ip,
                                username,
                                len(attempts[ip]),
                                len(usernames[ip]),
                                "SUCCESS_AFTER_FAILURE",
                                severity
                            )

                            success_alerted_ips.add(ip)

                    else:

                        print("SEVERITY: INFORMATIONAL")

        except KeyboardInterrupt:

            print("\nVENOM monitoring stopped.")


if __name__ == "__main__":
    monitor_log()
