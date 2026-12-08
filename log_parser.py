
import pandas as pd


def parse_windows_event(alert):

    agent = alert.get("agent", {})
    win = alert.get("data", {}).get("win", {})

    if not win:
        return None

    system = win.get("system", {})
    event = win.get("eventdata", {})

    if not agent.get("id") or not system.get("eventID"):
        return None

    timestamp = pd.to_datetime(
        alert.get("timestamp"),
        utc=True,
        errors="coerce"
    )

    if pd.isna(timestamp):
        return None

    return {
        "event_time": timestamp,

        "agent_id": str(agent["id"]),
        "agent_name": agent.get("name", ""),
        "agent_ip": agent.get("ip", ""),
        "computer": system.get("computer", ""),

        "record_id": system.get("eventRecordID", ""),
        "alert_id": alert.get("id", ""),

        "channel": system.get("channel", ""),
        "provider": system.get("providerName", ""),
        "event_id": system.get("eventID", ""),

        "username": (
            event.get("user")
            or event.get("subjectUserName")
            or ""
        ),

        "target_user": event.get("targetUserName", ""),

        "source_ip": (
            event.get("ipAddress")
            or event.get("sourceIp")
            or event.get("workstation")
            or ""
        ),

        "logon_type": event.get("logonType", ""),

        "process_image": (
            event.get("image")
            or event.get("newProcessName")
            or event.get("processName")
            or ""
        ),

        "parent_image": (
            event.get("parentImage")
            or event.get("parentProcessName")
            or ""
        ),

        "command_line": event.get("commandLine", ""),

        "script_block_text": event.get("scriptBlockText", ""),

        "share_name": event.get("shareName", ""),

        "target_file": (
            event.get("relativeTargetName")
            or event.get("objectName")
            or ""
        ),

        "access_mask": event.get("accessMask", ""),
        "access_list": event.get("accessList", ""),
        "event_message": system.get("message", "")
    }
