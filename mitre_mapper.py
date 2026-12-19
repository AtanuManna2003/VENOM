def map_detection(detection):
    detection = detection.lower()

    # A single failed login is not enough evidence for brute force.
    if "isolated failed login" in detection:
        return "No direct MITRE ATT&CK mapping found. Manual review required."

    # Repeated failures followed by a successful login.
    if (
        "valid account" in detection
        or "successful login after" in detection
        or "success after failure" in detection
    ):
        return (
            "MITRE ATT&CK IDs: T1110 + T1078\n"
            "Techniques: Brute Force + Valid Accounts\n"
            "Context: Repeated authentication failures followed by "
            "a successful login. Verify whether the account activity "
            "was authorized."
        )

    mappings = {
        "password guessing": (
            "T1110",
            "Brute Force",
            "Possible password guessing activity"
        ),
        "failed login": (
            "T1110",
            "Brute Force",
            "Repeated failed authentication attempts"
        ),
        "remote login": (
            "T1021",
            "Remote Services",
            "Suspicious remote service authentication"
        )
    }

    for keyword, details in mappings.items():
        if keyword in detection:
            return (
                f"MITRE ATT&CK ID: {details[0]}\n"
                f"Technique: {details[1]}\n"
                f"Context: {details[2]}"
            )

    return "No direct MITRE ATT&CK mapping found. Manual review required."


if __name__ == "__main__":
    print(map_detection("isolated failed login"))
