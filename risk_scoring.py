
def calculate_risk(features, ai_score):

    correlation_score = 0
    evidence = []

    def add_score(points, reason):
        nonlocal correlation_score
        correlation_score += points
        evidence.append({
            "reason": reason,
            "score": points
        })

    # Authentication correlation
    failures = features["max_failures_same_user"]

    if failures >= 10:
        add_score(35, "Repeated login failures (10+)")

    elif failures >= 5:
        add_score(20, "Repeated login failures (5+)")

    if features["failed_then_success"]:
        add_score(25, "Login failures followed by success")

    if features["failed_then_lockout"]:
        add_score(25, "Login failures followed by account lockout")

    if features["login_then_privilege"]:
        add_score(5, "Login followed by privilege assignment")

    # Process and file activity
    if features["powershell_then_share_access"]:
        add_score(15, "PowerShell followed by share access")

    if features["encoded_command"] > 0:
        add_score(15, "Encoded command detected")

    if features["lsass_access"] > 0:
        add_score(25, "LSASS process access")

    # Persistence and account activity
    if features["scheduled_task"] > 0:
        add_score(10, "Scheduled task activity")

    if features["service_installation"] > 0:
        add_score(10, "Service installation")

    if features["account_changes"] > 0:
        add_score(10, "Account or group changes")

    # Defense evasion
    if features["log_clearing"] > 0:
        add_score(35, "Security log clearing")


    # Remote file collection correlation
    if features.get("remote_copy_count", 0) > 0:
        add_score(10, "Remote file copy command")

        if features.get("copy_to_temp_count", 0) > 0:
            add_score(10, "Remote copy to temporary directory")

        if features.get("credentials_then_copy", 0):
            add_score(20, "Explicit credentials followed by remote copy")

        if features.get("remote_copy_count", 0) >= 2:
            add_score(5, "Repeated remote file copy commands")

    correlation_score = min(100, correlation_score)

    # Combine AI and correlation scores
    final_score = min(
        100,
        max(
            ai_score,
            (ai_score * 0.7) + correlation_score
        )
    )
    return {
        "ai_score": round(ai_score, 2),
        "correlation_score": correlation_score,
        "final_score": round(final_score, 2),
        "evidence": evidence,
        "ticket_required": final_score >= 70
    }
