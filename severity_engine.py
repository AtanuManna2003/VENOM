def classify_severity(failed_attempts, unique_usernames=1,
                      success_after_failure=False):

    if success_after_failure and failed_attempts >= 5:
        return {
            "severity": "CRITICAL",
            "reason": "Successful login after repeated failures"
        }

    if failed_attempts >= 10 and unique_usernames >= 5:
        return {
            "severity": "CRITICAL",
            "reason": "High-volume login attempts across multiple accounts"
        }

    if failed_attempts >= 5:
        return {
            "severity": "HIGH",
            "reason": "Repeated failed login attempts"
        }

    if failed_attempts >= 3 or unique_usernames >= 3:
        return {
            "severity": "MEDIUM",
            "reason": "Suspicious authentication activity"
        }

    if failed_attempts >= 1:
        return {
            "severity": "LOW",
            "reason": "Isolated failed login attempt"
        }

    return {
        "severity": "INFO",
        "reason": "No suspicious authentication activity detected"
    }


if __name__ == "__main__":
    print(classify_severity(5, 2, False))
