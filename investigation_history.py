import os
import json
from datetime import datetime

HISTORY_FILE = "venom_investigation_history.json"


def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []

    try:
        with open(HISTORY_FILE, "r") as file:
            history = json.load(file)
        return history if isinstance(history, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_investigation(ip, failed, successful, usernames, severity, mitre):
    record = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "ip": ip,
        "failed_attempts": failed,
        "successful_logins": successful,
        "usernames": usernames,
        "severity": severity,
        "mitre_mapping": mitre
    }

    try:
        history = load_history()
        history.append(record)

        with open(HISTORY_FILE, "w") as file:
            json.dump(history, file, indent=4)

        return "Investigation saved successfully."
    except Exception as e:
        return f"History save error: {e}"


def format_records(records):
    if not records:
        return "No matching investigations found."

    output = [
        "========== VENOM INVESTIGATION RESULTS ==========",
        f"Matching investigations: {len(records)}",
        ""
    ]

    for index, record in enumerate(records, 1):
        output.extend([
            f"Investigation: {index}",
            f"Timestamp: {record.get('timestamp', 'Unknown')}",
            f"IP: {record.get('ip', 'Unknown')}",
            f"Failed attempts: {record.get('failed_attempts', 0)}",
            f"Successful logins: {record.get('successful_logins', 0)}",
            f"Severity: {record.get('severity', 'UNKNOWN')}",
            f"MITRE: {record.get('mitre_mapping', 'Not mapped')}",
            "-" * 40
        ])

    output.append("========== END OF RESULTS ==========")
    return "\n".join(output)


def show_history():
    return format_records(load_history())


def search_by_ip(ip):
    matches = [
        record for record in load_history()
        if str(record.get("ip", "")).strip() == ip.strip()
    ]
    return format_records(matches)


def filter_by_severity(severity):
    severity = severity.strip().upper()
    allowed = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    if severity not in allowed:
        return "Invalid severity. Use CRITICAL, HIGH, MEDIUM, LOW, or INFO."

    matches = [
        record for record in load_history()
        if str(record.get("severity", "")).upper() == severity
    ]
    return format_records(matches)


if __name__ == "__main__":
    print(show_history())
