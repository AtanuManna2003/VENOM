import ipaddress
import re

LOG_FILE = "sample_auth.log"


def investigate(ip, detection="suspicious activity"):
    severity_name = "UNKNOWN"
    mitre_text = "Not mapped"

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "Invalid IP address."

    if address.is_private:
        ip_type = "Private network IP"
    elif address.is_global:
        ip_type = "Public IP"
    else:
        ip_type = "Special-purpose or non-global IP"

    failed_attempts = 0
    successful_logins = 0
    usernames = set()
    failed_users = set()
    success_after_failure = False

    try:
        with open(LOG_FILE, "r") as file:
            for line in file:

                match = re.search(
                    r"(?:from\s*|rhost=)([0-9a-fA-F:.]+)",
                    line
                )

                if not match:
                    continue

                try:
                    source_ip = ipaddress.ip_address(match.group(1))
                except ValueError:
                    continue

                if source_ip != address:
                    continue

                failed = (
                    "Failed password" in line
                    or "authentication failure" in line
                )

                success = (
                    "Accepted password" in line
                    or "Accepted publickey" in line
                )

                user_match = re.search(
                    r"Failed password for (?:invalid user )?(\S+)",
                    line
                )

                if not user_match:
                    user_match = re.search(r"\buser=(\S+)", line)

                if not user_match and success:
                    user_match = re.search(
                        r"Accepted (?:password|publickey) for (\S+)",
                        line
                    )

                username = user_match.group(1) if user_match else None

                if failed:
                    failed_attempts += 1

                    if username:
                        usernames.add(username)
                        failed_users.add(username)

                elif success:
                    successful_logins += 1

                    if username and username in failed_users:
                        success_after_failure = True

    except FileNotFoundError:
        return f"ERROR: {LOG_FILE} not found."

    except Exception as e:
        return f"Log analysis error: {e}"

    results = [
        "========== VENOM INVESTIGATION ==========",
        f"Target IP: {address}",
        f"IP classification: {ip_type}",
        f"Detection: {detection}",
        "",
        "AUTHENTICATION EVIDENCE:",
        f"Failed attempts: {failed_attempts}",
        f"Successful logins: {successful_logins}",
        f"Targeted usernames: {len(usernames)}",
        f"Username list: {', '.join(sorted(usernames)) if usernames else 'Not identified'}",
        f"Successful login after prior failure: {success_after_failure}",
        ""
    ]

    try:
        import severity_engine

        severity = severity_engine.classify_severity(
            failed_attempts=failed_attempts,
            unique_usernames=len(usernames),
            success_after_failure=success_after_failure
        )

        severity_name = severity["severity"]

        results.extend([
            "AUTOMATED SEVERITY:",
            f"Severity: {severity['severity']}",
            f"Reason: {severity['reason']}",
            ""
        ])

    except Exception as e:
        results.append(f"Severity engine unavailable: {e}")

    try:
        import threat_intel

        results.append("THREAT INTELLIGENCE:")
        results.append(str(threat_intel.investigate_ip(str(address))))

    except Exception as e:
        results.append(f"Threat intelligence unavailable: {e}")

    mitre_text = "Not mapped"

    try:
        import mitre_mapper

        results.append("")
        results.append("MITRE ATT&CK MAPPING:")
        mitre_text = str(mitre_mapper.map_detection(detection))
        results.append(mitre_text)

    except Exception as e:
        results.append(f"MITRE mapping unavailable: {e}")

    try:
        import investigation_history

        save_message = investigation_history.save_investigation(
            ip=str(address),
            failed=failed_attempts,
            successful=successful_logins,
            usernames=sorted(usernames),
            severity=severity_name,
            mitre=mitre_text
        )

        results.append("")
        results.append(save_message)

    except Exception as e:
        results.append(f"History save error: {e}")

    results.extend([
        "",
        "DEFENSIVE RECOMMENDATIONS:",
        "1. Review the matching authentication log entries.",
        "2. Verify whether the login activity is authorized.",
        "3. Check relevant threat intelligence results.",
        "4. Apply approved security controls if necessary.",
        "",
        "Note: Severity is based on the available local log evidence.",
        "This detection is an investigation lead, not proof of compromise.",
        "========================================"
    ])

    return "\n".join(results)


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python soc_investigate.py <IP> [detection]")
    else:
        target = sys.argv[1]
        detection = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else "suspicious activity"
        print(investigate(target, detection))
