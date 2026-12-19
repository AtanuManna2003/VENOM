import os
from datetime import datetime

REPORT_DIR = "soc_reports"

def export_report(title, content):
    try:
        os.makedirs(REPORT_DIR, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"soc_report_{timestamp}.txt"
        filepath = os.path.join(REPORT_DIR, filename)

        with open(filepath, "w") as file:
            file.write("========== VENOM SOC REPORT ==========\n")
            file.write(f"Title: {title}\n")
            file.write(f"Generated: {datetime.now().astimezone().isoformat()}\n")
            file.write("=" * 40 + "\n\n")
            file.write(content)
            file.write("\n\n========== END OF REPORT ==========\n")

        return f"Report saved successfully: {filepath}"

    except Exception as e:
        return f"Export error: {e}"


def export_investigation(ip):
    try:
        import investigation_history

        records = [
            record for record in investigation_history.load_history()
            if str(record.get("ip", "")).strip() == ip.strip()
        ]

        if not records:
            return f"No investigation found for IP: {ip}"

        os.makedirs(REPORT_DIR, exist_ok=True)

        latest = records[-1]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"investigation_{ip.replace(':', '_')}_{timestamp}.txt"
        filepath = os.path.join(REPORT_DIR, filename)

        content = [
            "========== VENOM INDIVIDUAL INVESTIGATION ==========",
            f"IP Address: {latest.get('ip', 'Unknown')}",
            f"Investigation Time: {latest.get('timestamp', 'Unknown')}",
            f"Failed Attempts: {latest.get('failed_attempts', 0)}",
            f"Successful Logins: {latest.get('successful_logins', 0)}",
            f"Usernames: {', '.join(latest.get('usernames', []))}",
            f"Severity: {latest.get('severity', 'UNKNOWN')}",
            f"MITRE Mapping: {latest.get('mitre_mapping', 'Not mapped')}",
            f"Total saved investigations for this IP: {len(records)}",
            "",
            "Note: This report is based on locally saved investigation data.",
            "Verify findings before taking security action.",
            "========== END OF INVESTIGATION =========="
        ]

        return export_report(
            f"Investigation - {ip}",
            "\n".join(content)
        )

    except Exception as e:
        return f"Investigation export error: {e}"
