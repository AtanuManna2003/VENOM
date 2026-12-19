import json
import ipaddress
import requests

API_URL = "https://threatfox-api.abuse.ch/api/v1/"

def investigate_ip(ip):
    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            return (
                f"IP: {ip}\n"
                "Type: Private or non-public IP\n"
                "ThreatFox: Not checked\n"
                "Action: Investigate within your network."
            )

        with open("config.json") as f:
            config = json.load(f)

        api_key = config.get("threatfox_api_key")

        if not api_key:
            return "ThreatFox API key missing from config.json."

        response = requests.post(
            API_URL,
            headers={"Auth-Key": api_key},
            json={
                "query": "search_ioc",
                "search_term": ip,
                "exact_match": True
            },
            timeout=20
        )

        response.raise_for_status()
        result = response.json()

        status = result.get("query_status")

        if status == "no_result":
            return (
                f"IP: {ip}\n"
                "ThreatFox: NO MATCH FOUND\n"
                "Meaning: No matching IOC in this database.\n"
                "Warning: This does not prove the IP is safe."
            )

        if status != "ok":
            return f"ThreatFox query error: {status}"

        matches = result.get("data", [])

        if not isinstance(matches, list):
            matches = [matches]

        output = [
            f"IP: {ip}",
            "ThreatFox: MATCH FOUND",
            "Warning: Listed IOC; investigate before taking action."
        ]

        for item in matches[:5]:
            ioc_ip = item.get("ioc", "").split(":")[0]

            if ioc_ip != ip:
                continue

            output.extend([
                f"Threat type: {item.get('threat_type', 'Unknown')}",
                f"Malware: {item.get('malware_printable', 'Unknown')}",
                f"Confidence: {item.get('confidence_level', 'Unknown')}%",
                f"First seen: {item.get('first_seen', 'Unknown')}"
            ])

        return "\n".join(output)

    except ValueError:
        return "Invalid IP address."
    except requests.RequestException as e:
        return f"ThreatFox network error: {e}"
    except Exception as e:
        return f"Investigation error: {e}"
