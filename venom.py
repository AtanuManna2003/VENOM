
import json
import urllib.request
import urllib.error
import subprocess
import hashlib
import datetime
import os
import sys
import socket
from pathlib import Path

# ==========================================
# VENOM - PERSONAL SOC AI ASSISTANT
# ==========================================

BASE_DIR = Path.home() / "VENOM"
CONFIG_FILE = BASE_DIR / "config.json"
NOTES_FILE = BASE_DIR / "notes.txt"

BASE_DIR.mkdir(exist_ok=True)

ASSISTANT_NAME = "VENOM"
history = []

SYSTEM_PROMPT = """
You are VENOM, a multilingual personal AI and defensive SOC assistant.

Support Bengali, Hindi, English and Japanese.
Reply in the language used by the user.

Help with:
- SOC analyst and security operations
- Defensive cybersecurity and incident response
- Linux, networking and Python
- Log analysis and failed login detection
- Threat intelligence and MITRE ATT&CK
- OWASP, VAPT learning and GRC
- Interview preparation and general questions

Only support ethical and authorized cybersecurity.
Never help with credential theft, malware deployment,
unauthorized access or attacks against third parties.
Explain technical topics simply and step by step.
"""

# ==========================================
# LOAD CONFIGURATION
# ==========================================

def load_config():
    if not CONFIG_FILE.exists():
        print("ERROR: config.json not found.")
        sys.exit(1)

    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            config = json.load(f)

        api_key = config.get("api_key", "").strip()
        model = config.get("model", "gemini-3.8-flash").strip()
        max_history = int(config.get("max_history", 6))

        if not api_key or api_key == "PASTE_YOUR_GEMINI_API_KEY_HERE":
            print("Please configure your Gemini API key in config.json.")
            sys.exit(1)

        return api_key, model, max_history

    except Exception as e:
        print("Config error:", e)
        sys.exit(1)


API_KEY, MODEL, MAX_HISTORY = load_config()


# ==========================================
# COMMAND HELPER
# ==========================================

def run_command(command, timeout=15):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        output = result.stdout.strip()
        error = result.stderr.strip()

        if output:
            return output

        if error:
            return error

        return "No output available."

    except FileNotFoundError:
        return f"Command not installed: {command[0]}"

    except subprocess.TimeoutExpired:
        return "Command timed out."

    except Exception as e:
        return str(e)


# ==========================================
# VOICE
# ==========================================

def speak(message):
    try:
        subprocess.run(
            ["termux-tts-speak", message],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30
        )
    except Exception:
        pass


def listen():
    print("Listening... Speak now.")

    result = run_command(
        ["termux-speech-to-text"],
        timeout=60
    )

    if result.startswith("Command not installed"):
        print(result)
        return ""

    print("You said:", result)
    return result.strip()


# ==========================================
# BATTERY
# ==========================================

def battery():
    result = run_command(["termux-battery-status"])

    try:
        data = json.loads(result)

        return (
            f"Battery: {data.get('percentage', 'Unknown')}%\n"
            f"Status: {data.get('status', 'Unknown')}\n"
            f"Health: {data.get('health', 'Unknown')}\n"
            f"Temperature: {data.get('temperature', 'Unknown')} C"
        )

    except Exception:
        return result


# ==========================================
# NETWORK INFORMATION
# ==========================================

def network_info():
    results = []

    try:
        hostname = socket.gethostname()
        results.append(f"Hostname: {hostname}")
    except Exception:
        pass

    commands = [
        ("Wi-Fi IP", ["getprop", "dhcp.wlan0.ipaddress"]),
        ("Primary DNS", ["getprop", "net.dns1"]),
        ("Secondary DNS", ["getprop", "net.dns2"])
    ]

    for label, command in commands:
        value = run_command(command)

        if value and "No output" not in value:
            results.append(f"{label}: {value}")
        else:
            results.append(f"{label}: Not available")

    try:
        ip = socket.gethostbyname("google.com")
        results.append(f"Internet DNS test: Working ({ip})")
    except Exception:
        results.append("Internet DNS test: Failed")

    return "\n".join(results)


# ==========================================
# FILE SHA-256 HASH
# ==========================================

def file_hash():
    path = input("Enter the file path: ").strip()
    path = os.path.expanduser(path)

    if not os.path.isfile(path):
        return "File not found."

    try:
        sha256 = hashlib.sha256()

        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)

        return (
            f"File: {path}\n"
            f"SHA-256: {sha256.hexdigest()}"
        )

    except Exception as e:
        return f"Hash error: {e}"


# ==========================================
# LOCALHOST SECURITY SCAN
# ==========================================

def local_scan():
    print("VENOM can scan localhost only.")
    confirm = input("Type YES to continue: ").strip()

    if confirm != "YES":
        return "Scan cancelled."

    if not shutil_which("nmap"):
        return "Nmap is not installed. Install it using: pkg install nmap"

    print("Scanning 127.0.0.1 ...")

    return run_command(
        ["nmap", "-sT", "-F", "127.0.0.1"],
        timeout=60
    )


def shutil_which(command):
    from shutil import which
    return which(command)


# ==========================================
# NOTES
# ==========================================

def save_note():
    note = input("Enter your note: ").strip()

    if not note:
        return "Empty note not saved."

    try:
        timestamp = datetime.datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        with open(NOTES_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {note}\n")

        return "Note saved successfully."

    except Exception as e:
        return f"Note error: {e}"


def read_notes():
    if not NOTES_FILE.exists():
        return "No notes found."

    try:
        return NOTES_FILE.read_text(encoding="utf-8")
    except Exception as e:
        return f"Notes error: {e}"


# ==========================================
# GEMINI AI
# ==========================================

def ask_ai(question):
    global history

    if not isinstance(question, str) or not question.strip():
        return "Please enter a valid question."

    contents = history[-MAX_HISTORY:]
    contents.append({
        "role": "user",
        "parts": [{"text": question.strip()}]
    })

    body = {
        "systemInstruction": {
            "parts": [{"text": SYSTEM_PROMPT.strip()}]
        },
        "contents": contents,
        "generationConfig": {
            "maxOutputTokens": 512,
            "temperature": 0.7
        }
    }

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        + MODEL + ":generateContent"
    )

    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": API_KEY
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            data = json.loads(response.read().decode("utf-8"))

        candidates = data.get("candidates", [])

        if not candidates:
            return "Gemini returned no answer. Try a shorter question."

        parts = candidates[0].get("content", {}).get("parts", [])
        answer = "\n".join(
            part["text"] for part in parts if "text" in part
        ).strip()

        if not answer:
            return "Gemini returned an empty response."

        history.append({
            "role": "user",
            "parts": [{"text": question}]
        })

        history.append({
            "role": "model",
            "parts": [{"text": answer}]
        })

        history = history[-MAX_HISTORY:]

        return answer

    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return "Gemini authentication failed. Check your API key and permissions."
        elif e.code == 400:
            return "Gemini rejected the request. Check the question or model settings."
        elif e.code == 429:
            return "Gemini rate limit reached. Please wait and try again."
        elif e.code >= 500:
            return "Gemini server is temporarily unavailable. Try again later."
        return f"Gemini API request failed (HTTP {e.code})."

    except urllib.error.URLError:
        return "Internet connection error. Check your network and try again."

    except (TimeoutError, socket.timeout):
        return "Gemini request timed out. Please try again."

    except json.JSONDecodeError:
        return "Gemini returned an invalid response. Please try again."

    except Exception:
        return "Unexpected AI error. Check VENOM logs for troubleshooting."


# ==========================================
# HELP
# ==========================================

def show_help():
    return """
========== VENOM COMMANDS ==========

help       - Show commands
time       - Current date and time
battery    - Phone battery information
network    - Network information
hash       - Calculate file SHA-256
scan       - Scan localhost only
note       - Save a note
notes      - Read saved notes
voice      - Speak a question
clear      - Clear terminal
exit       - Close VENOM

Other messages are sent to Gemini AI.

====================================
"""


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():
    print("=" * 42)
    print("          VENOM SOC ASSISTANT")
    print("=" * 42)
    print("Defensive cybersecurity | Voice | AI")
    print("Type help to see commands.")
    print("Type exit to close.\n")

    speak("VENOM is online. Your assistant is ready.")

    while True:
        try:
            user_input = input("\nYou: ").strip()

            if not user_input:
                continue

            command = user_input.lower()

            if command in ["exit", "quit", "shutdown"]:
                print("VENOM: VENOM shutting down. Goodbye.")
                speak("VENOM shutting down. Goodbye.")
                break

            elif command == "help":
                answer = show_help()

            elif command.startswith("soc"):
                answer = soc_command(command)

            elif command == "time":
                answer = datetime.datetime.now().strftime(
                    "%d-%m-%Y %I:%M:%S %p"
                )

            elif command == "battery":
                answer = battery()

            elif command == "network":
                answer = network_info()

            elif command == "hash":
                answer = file_hash()

            elif command == "scan":
                answer = local_scan()

            elif command == "note":
                answer = save_note()

            elif command == "notes":
                answer = read_notes()

            elif command == "voice":
                user_input = listen()

                if not user_input:
                    continue

                print("VENOM is thinking...")
                answer = ask_ai(user_input)

            elif command == "clear":
                os.system("clear")
                continue

            else:
                print("VENOM is thinking...")
                answer = ask_ai(user_input)

            print("\nVENOM:", answer)

        except KeyboardInterrupt:
            print("\nVENOM: Use exit to close VENOM.")
            continue

        except Exception as e:
            print("VENOM error:", e)


def soc_command(command):
    if command == "soc help":
        return (
            "VENOM SOC COMMANDS:\n"
            "soc scan - Analyze failed login attempts\n"
            "soc report - Generate incident report\n"
            "soc status - Check SOC modules\n"
            "soc response - Generate incident response plans\n"
            "soc overview - Generate unified SOC overview\n"
            "soc dashboard - Show authentication log dashboard\n"
            "soc history - View saved security incidents\n"
            "soc investigations - View saved IP investigation history\n"
            "soc investigate <IP> <detection> - Full IP investigation\n"
            "soc search <IP> - Search investigation history\n"
            "soc filter <severity> - Filter investigation history\n"
            "soc export - Export SOC summary to a text file\n"
            "soc export investigation <IP> - Export an IP investigation\n"
            "soc hunt - Perform chronological threat hunting\n"
            "soc correlate - Correlate incidents by source IP\n"
            "soc ip <IP> - Investigate an IP address\n"
            "soc mitre <detection> - MITRE ATT&CK mapping"
        )
    elif command.startswith("soc export investigation"):
        parts = command.split(maxsplit=3)

        if len(parts) != 4:
            return "Usage: soc export investigation <IP>"

        try:
            import ipaddress
            ipaddress.ip_address(parts[3])

            import soc_export
            return soc_export.export_investigation(parts[3])

        except ValueError:
            return "Invalid IP address."

        except Exception as e:
            return f"Investigation export error: {e}"

    elif command == "soc export":
        try:
            import soc_summary
            import soc_export

            content = soc_summary.generate_summary()

            return soc_export.export_report(
                "VENOM SOC Incident Summary",
                content
            )

        except Exception as e:
            return f"SOC export error: {e}"

    elif command.startswith("soc investigate"):
        parts = command.split(maxsplit=3)

        if len(parts) < 3:
            return "Usage: soc investigate <IP> <detection>"

        try:
            import soc_investigate

            ip = parts[2]
            detection = parts[3] if len(parts) == 4 else "suspicious activity"

            return soc_investigate.investigate(ip, detection)

        except Exception as e:
            return f"SOC investigation error: {e}"
    elif command == "soc hunt":
        try:
            import threat_hunter
            return threat_hunter.hunt_log_file()
        except Exception as e:
            return f"Threat hunting error: {e}"
    elif command == "soc correlate":
        try:
            import incident_correlation
            return incident_correlation.analyze_incidents()
        except Exception as e:
            return f"SOC correlation error: {e}"
    elif command == "soc response":
        try:
            import incident_response
            return incident_response.generate_response_plan()
        except Exception as e:
            return f"Incident response error: {e}"
    elif command == "soc investigations":
        try:
            import investigation_history
            return investigation_history.show_history()
        except Exception as e:
            return f"Investigation history error: {e}"
    elif command.startswith("soc search"):
        parts = command.split(maxsplit=2)

        if len(parts) != 3:
            return "Usage: soc search <IP>"

        try:
            import ipaddress
            ipaddress.ip_address(parts[2])

            import investigation_history
            return investigation_history.search_by_ip(parts[2])

        except ValueError:
            return "Invalid IP address."

        except Exception as e:
            return f"Search error: {e}"

    elif command.startswith("soc filter"):
        parts = command.split(maxsplit=2)

        if len(parts) != 3:
            return "Usage: soc filter <severity>"

        try:
            import investigation_history
            return investigation_history.filter_by_severity(parts[2])

        except Exception as e:
            return f"Filter error: {e}"
    elif command == "soc overview":
        try:
            import soc_dashboard
            import soc_summary
            import threat_hunter
            import incident_correlation
            import incident_response

            sections = [
                "========== VENOM UNIFIED SOC OVERVIEW ==========",
                "",
                "1. AUTHENTICATION DASHBOARD",
                soc_dashboard.generate_dashboard(),
                "",
                "2. INCIDENT SUMMARY",
                soc_summary.generate_summary(),
                "",
                "3. THREAT HUNTING",
                threat_hunter.hunt_log_file(),
                "",
                "4. INCIDENT CORRELATION",
                incident_correlation.analyze_incidents(),
                "",
                "5. INCIDENT RESPONSE",
                incident_response.generate_response_plan(),
                "",
                "========== END OF SOC OVERVIEW =========="
            ]

            return "\n".join(sections)

        except Exception as e:
            return f"SOC overview error: {e}"

    elif command == "soc summary":
        try:
            import soc_summary
            return soc_summary.generate_summary()
        except Exception as e:
            return f"SOC summary error: {e}"
    elif command == "soc history":
        try:
            import os

            incident_file = "venom_incidents.txt"

            if not os.path.exists(incident_file):
                return "No saved SOC incidents found."

            with open(incident_file, "r") as file:
                history = file.read().strip()

            if not history:
                return "No saved SOC incidents found."

            return "VENOM INCIDENT HISTORY\n" + history

        except Exception as e:
            return f"SOC history error: {e}"

    elif command == "soc dashboard":
        try:
            import soc_dashboard
            return soc_dashboard.generate_dashboard()
        except Exception as e:
            return f"SOC dashboard error: {e}"
    elif command == "soc live":
        try:
            import live_monitor
            live_monitor.monitor_log()
            return "Live monitoring stopped."
        except Exception as e:
            return f"Live monitoring error: {e}"

    elif command == "soc scan":
        try:
            import failed_login
            failed_login.detect_failed_logins("sample_auth.log")
            return "SOC scan completed."
        except Exception as e:
            return f"SOC scan error: {e}"

    elif command == "soc report":
        try:
            import soc_report
            soc_report.generate_report()
            return "SOC incident report generated."
        except Exception as e:
            return f"SOC report error: {e}"

    elif command == "soc status":
        return (
            "VENOM SOC STATUS\n"
            "Failed-login detection: READY\n"
            "Brute-force detection: READY\n"
            "Incident reporting: READY\n"
            "ThreatFox intelligence: READY"
        )

    elif command.startswith("soc ip"):
        parts = command.split()

        if len(parts) != 3:
            return "Usage: soc ip <IP_ADDRESS>"

        try:
            import threat_intel
            return threat_intel.investigate_ip(parts[2])
        except Exception as e:
            return f"IP investigation error: {e}"

    elif command.startswith("soc mitre"):
        parts = command.split(maxsplit=2)

        if len(parts) != 3:
            return "Usage: soc mitre <detection>"

        try:
            import mitre_mapper
            return mitre_mapper.map_detection(parts[2])
        except Exception as e:
            return f"MITRE mapping error: {e}"

    return "Unknown SOC command. Type soc help."

if __name__ == "__main__":
    main()
