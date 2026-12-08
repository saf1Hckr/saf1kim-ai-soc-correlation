
import pandas as pd
import re


def extract_features(group):

    group = group.sort_values("event_time").copy()

    ids = pd.to_numeric(
        group["event_id"], errors="coerce"
    ).fillna(-1).astype(int)

    channel = group["channel"].fillna("").str.lower()
    provider = group["provider"].fillna("").str.lower()
    security = channel.eq("security")
    sysmon = provider.str.contains("sysmon")

    process = group["process_image"].fillna("").str.lower()
    parent = group["parent_image"].fillna("").str.lower()
    command = group["command_line"].fillna("").str.lower()
    message = group["event_message"].fillna("").str.lower()

    users = group["username"].fillna("").str.lower()
    targets = group["target_user"].fillna("").str.lower()
    ips = group["source_ip"].fillna("")

    def count_security(event_ids):
        return int((security & ids.isin(event_ids)).sum())

    process_creation = (
        (security & ids.eq(4688)) |
        (sysmon & ids.eq(1))
    )

    features = {

        # General activity
        "total_events": len(group),
        "unique_event_types": group[
            ["provider", "event_id"]
        ].drop_duplicates().shape[0],
        "unique_users": users[users != ""].nunique(),
        "unique_source_ips": ips[
            ~ips.isin(["", "-", "unknown"])
        ].nunique(),

        # Authentication
        "login_success": count_security([4624]),
        "login_failure": count_security([4625]),
        "explicit_credentials": count_security([4648]),
        "account_lockout": count_security([4740]),
        "privilege_assignment": count_security([4672]),

        # Process activity
        "process_creation": int(process_creation.sum()),
        "powershell_events": int(
            (
                provider.str.contains("powershell") &
                ids.isin([4103, 4104])
            ).sum()
        ),

        # Persistence
        "scheduled_task": count_security([4698, 4702]),
        "service_installation": int(
            (
                (security & ids.eq(4697)) |
                (channel.eq("system") & ids.eq(7045))
            ).sum()
        ),

        # Account manipulation
        "account_changes": count_security([
            4720, 4722, 4724, 4726,
            4728, 4732, 4738, 4756
        ]),

        # File access
        "object_access": count_security([4663]),
        "share_access": count_security([5140, 5145]),

        # Credential access
        "credential_read": count_security([5379]),
        "lsass_access": int(
            (
                sysmon & ids.eq(10) &
                message.str.contains(
                    r"targetimage:.*lsass\.exe",
                    regex=True
                )
            ).sum()
        ),

        # Defense evasion
        "log_clearing": count_security([1102]),

        # Command-line characteristics
        "encoded_command": int(
            command.str.contains(
                r"-encodedcommand\b|-enc\b",
                regex=True
            ).sum()
        ),

        "discovery_commands": int(
            command.str.contains(
                r"\bwhoami\b|\bnet1?(?:\.exe)?\s+user\b"
                r"|\bipconfig\b|\bnetstat\b",
                regex=True
            ).sum()
        ),

        "wazuh_child_process": int(
            (
                process_creation &
                parent.str.contains(
                    r"wazuh-agent\.exe|ossec-agent\.exe",
                    regex=True
                )
            ).sum()
        ),

        # Correlation features
        "failed_then_success": 0,
        "failed_then_lockout": 0,
        "max_failures_same_user": 0,
        "login_then_privilege": 0,
        "powershell_then_share_access": 0
    }

    # Authentication sequence correlation
    failures = {}
    sessions = set()
    powershell_seen = False

    for pos, (_, row) in enumerate(group.iterrows()):

        event_id = ids.iloc[pos]
        user = targets.iloc[pos]
        text = message.iloc[pos]

        if security.iloc[pos]:

            if event_id == 4625 and user:
                failures[user] = failures.get(user, 0) + 1

            elif event_id == 4624:
                if user and failures.get(user, 0) > 0:
                    features["failed_then_success"] = 1

                # Extract New Logon session ID
                section = text.split("new logon:", 1)

                if len(section) == 2:
                    match = re.search(
                        r"logon\s*id:\s*(0x[0-9a-f]+)",
                        section[1]
                    )
                    if match:
                        sessions.add(match.group(1))

            elif event_id == 4740:
                if user and failures.get(user, 0) > 0:
                    features["failed_then_lockout"] = 1

            elif event_id == 4672:
                match = re.search(
                    r"logon\s*id:\s*(0x[0-9a-f]+)",
                    text
                )

                if match and match.group(1) in sessions:
                    features["login_then_privilege"] = 1

            elif event_id in [5140, 5145]:
                if powershell_seen:
                    features[
                        "powershell_then_share_access"
                    ] = 1

        if (
            "powershell" in provider.iloc[pos]
            and event_id in [4103, 4104]
        ):
            powershell_seen = True

    features["max_failures_same_user"] = max(
        failures.values(), default=0
    )


    # File collection analysis
    script = group["script_block_text"].fillna("").str.lower()

    activity = (
        command + " " + script + " " + message
    )

    copy_command = activity.str.contains(
        r"\bcopy-item\b|\brobocopy\b|\bxcopy\b",
        regex=True
    )

    unc_path = activity.str.contains(
        r"\\{2,}[^\\\s]+\\",
        regex=True
    )

    remote_copy = copy_command & unc_path

    temp_path = activity.str.contains(
        r"\$env:temp|%temp%|\\temp\\",
        regex=True
    )

    force_option = activity.str.contains(
        r"-force\b",
        regex=True
    )

    share_events = security & ids.isin([5140, 5145])

    target_files = (
        group["target_file"]
        .fillna("")
        .str.lower()
    )

    features.update({
        "powershell_copy_count": int(
            copy_command.sum()
        ),

        "unc_path_count": int(
            unc_path.sum()
        ),

        "remote_copy_count": int(
            remote_copy.sum()
        ),

        "copy_to_temp_count": int(
            (remote_copy & temp_path).sum()
        ),

        "forced_copy_count": int(
            (remote_copy & force_option).sum()
        ),

        "unique_target_files": int(
            target_files[
                share_events &
                ~target_files.isin(["", "-", "unknown"])
            ].nunique()
        ),

        "share_read_count": int(
            (
                security &
                ids.eq(5145) &
                message.str.contains(
                    r"readdata",
                    regex=True
                )
            ).sum()
        ),

        "credentials_then_copy": 0
    })

    credentials_seen = False

    for pos in range(len(group)):

        if security.iloc[pos] and ids.iloc[pos] == 4648:
            credentials_seen = True

        if credentials_seen and remote_copy.iloc[pos]:
            features["credentials_then_copy"] = 1

    return features
