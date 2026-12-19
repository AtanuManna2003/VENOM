
import re
import ipaddress
from datetime import datetime
from collections import defaultdict

import mitre_mapper
import severity_engine


def hunt_log_file(file_path="sample_auth.log"):

    events = []

    try:
        with open(file_path, "r") as file:
            lines = file.readlines()
    except FileNotFoundError:
        return f"Log file not found: {file_path}"

    # Parse and order authentication events
    for line_number, line in enumerate(lines):

        failed = (
            "Failed password" in line
            or "authentication failure" in line
        )
        accepted = (
            "Accepted password" in line
            or "Accepted publickey" in line
        )

        if not failed and not accepted:
            continue

        timestamp_match = re.match(
            r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})",
            line
        )

        ip_match = re.search(
            r"(?:from\s*|rhost=)([0-9a-fA-F:.]+)",
            line
        )

        user_match = re.search(
            r"(?:Failed password for|Accepted (?:password|publickey) for)"
            r"\s+(?:invalid user\s+)?(\S+)",
            line
        )

        if not user_match:
            user_match = re.search(r"\buser=(\S+)", line)

        if not ip_match:
            continue

        try:
            ip = str(ipaddress.ip_address(ip_match.group(1)))
        except ValueError:
            continue

        timestamp = None
        if timestamp_match:
            try:
                timestamp = datetime.strptime(
                    timestamp_match.group(1) + " 2000",
                    "%b %d %H:%M:%S %Y"
                )
            except ValueError:
                pass

        username = user_match.group(1) if user_match else "unknown"

        events.append({
            "time": timestamp,
            "line": line_number,
            "ip": ip,
            "username": username,
            "failed": failed,
            "accepted": accepted
        })

    # Sort by timestamp only when every event has a valid timestamp.
    # Otherwise preserve the original log-file order.
    if events and all(event["time"] is not None for event in events):
        events.sort(key=lambda event: (event["time"], event["line"]))

    ip_data = defaultdict(lambda: {
        "failed": 0,
        "accepted": 0,
        "users": set(),
        "failures_by_user": defaultdict(int),
        "max_failures_before_success": 0,
        "successful_after_failure": False
    })

    # Analyze events chronologically
    for event in events:

        record = ip_data[event["ip"]]
        username = event["username"]

        if event["failed"]:
            record["failed"] += 1
            record["users"].add(username)
            record["failures_by_user"][username] += 1

        elif event["accepted"]:
            record["accepted"] += 1

            previous_failures = record["failures_by_user"][username]

            if previous_failures >= 3:
                record["successful_after_failure"] = True
                record["max_failures_before_success"] = max(
                    record["max_failures_before_success"],
                    previous_failures
                )

    output = [
        "========== VENOM THREAT HUNTING ==========",
        f"Log entries analyzed: {len(lines)}",
        f"Authentication events parsed: {len(events)}",
        f"Suspicious source IPs: {len(ip_data)}",
        ""
    ]

    if not ip_data:
        output.append("No authentication activity detected.")

    for ip, record in ip_data.items():

        failed = record["failed"]
        accepted = record["accepted"]
        users = record["users"]

        # Use total IP-level failed attempts for consistent severity.
        result = severity_engine.classify_severity(
            failed_attempts=failed,
            unique_usernames=len(users),
            success_after_failure=record["successful_after_failure"]
        )

        if record["successful_after_failure"]:
            detection = "valid account after failed login"
        elif len(users) >= 3:
            detection = "password guessing across multiple accounts"
        elif failed >= 5:
            detection = "failed login"
        else:
            detection = "isolated failed login"

        mitre = mitre_mapper.map_detection(detection)

        output.extend([
            "----------------------------------------",
            f"Source IP: {ip}",
            f"Failed attempts: {failed}",
            f"Successful logins: {accepted}",
            f"Targeted usernames: {', '.join(sorted(users)) or 'None'}",
            f"Severity: {result['severity']}",
            f"Reason: {result['reason']}",
            f"Successful login after prior failures: "
            f"{record['successful_after_failure']}",
            "",
            "MITRE ATT&CK:",
            mitre,
            "",
            "ANALYST RECOMMENDATION:",
            "Review authentication logs and verify account activity."
        ])

        if record["successful_after_failure"]:
            output.append(
                "Investigate the matching account's successful login."
            )

    output.extend([
        "",
        "Note: Offline chronological analysis of the supplied log.",
        "Events are matched by source IP and username.",
        "Severity thresholds are educational heuristics.",
        "A detection is an investigation lead, not proof of compromise.",
        "=========================================="
    ])

    return "\n".join(output)


if __name__ == "__main__":
    print(hunt_log_file())
