
import re
import ipaddress
from collections import defaultdict
from severity_engine import classify_severity

LOG_FILE = "sample_auth.log"

def detect_failed_logins(file_path):
    activity = defaultdict(lambda: {
        "failed": 0,
        "users": set(),
        "success_after_failure": False,
        "failures_by_user": defaultdict(int)
    })

    try:
        with open(file_path, "r") as file:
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

                ip_match = re.search(
                    r"(?:from\s*|rhost=)([0-9a-fA-F:.]+)",
                    line
                )

                if not ip_match:
                    continue

                ip = ip_match.group(1)

                try:
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    continue

                user_match = re.search(
                    r"(?:Failed password for|Accepted (?:password|publickey) for)"
                    r"\s+(?:invalid user\s+)?(\S+)",
                    line
                )

                if not user_match:
                    user_match = re.search(r"\buser=(\S+)", line)

                username = user_match.group(1) if user_match else "unknown"
                record = activity[ip]

                if failed:
                    record["failed"] += 1
                    record["users"].add(username)
                    record["failures_by_user"][username] += 1

                elif success:
                    if record["failures_by_user"][username] >= 3:
                        record["success_after_failure"] = True

    except FileNotFoundError:
        print("ERROR: Authentication log file not found.")
        return

    print("\n" + "=" * 50)
    print("       VENOM SOC - ADVANCED LOGIN DETECTOR")
    print("=" * 50)

    if not activity:
        print("\nNo relevant authentication activity found.")
        return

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

        print(f"\n[ALERT] {severity} SEVERITY")
        print(f"Source IP: {ip}")
        print(f"Failed Attempts: {count}")
        print(f"Different Usernames Targeted: {user_count}")
        print(f"Successful Login After Failure: {suspicious_success}")

        if data["users"]:
            print("Targeted Usernames:", ", ".join(sorted(data["users"])))

        print("Recommended Actions:")

        if suspicious_success:
            print("- Investigate the successful login immediately.")
            print("- Review the account and session activity.")

        if count >= 5:
            print("- Investigate repeated authentication failures.")
            print("- Review approved firewall and MFA controls.")
        elif count >= 3:
            print("- Monitor this source IP.")
            print("- Review affected usernames.")

        if user_count >= 3:
            print("- Investigate possible username enumeration or password spraying.")

        if severity == "LOW":
            print("- Continue monitoring authentication logs.")

    print("\n" + "=" * 50)
    print("VENOM ADVANCED SOC ANALYSIS COMPLETE")
    print("=" * 50)


if __name__ == "__main__":
    detect_failed_logins(LOG_FILE)
