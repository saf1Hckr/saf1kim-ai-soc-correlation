
import os
import requests


def create_jira_ticket(result):

    url = os.environ["JIRA_URL"].rstrip("/")
    email = os.environ["JIRA_EMAIL"]
    token = os.environ["JIRA_TOKEN"]
    project = os.environ["JIRA_PROJECT"]

    host = result["agent_name"]
    score = result["final_score"]

    evidence = [
        f"+{item['score']} : {item['reason']}"
        for item in result["evidence"]
    ]

    lines = [
        "AI SOC - Security Incident",
        "",
        f"Host: {host}",
        f"Agent ID: {result['agent_id']}",
        f"Analysis Time: {result['analysis_time']}",
        f"Window Start: {result['window_start']}",
        f"Window End: {result['window_end']}",
        f"Total Events: {result['total_events']}",
        "",
        f"AI Score: {result['ai_score']}",
        f"Correlation Score: {result['correlation_score']}",
        f"Final Risk Score: {score}/100",
        "",
        "Detection Evidence:",
        *evidence,
        "",
        "Recommendation:",
        "Investigate the correlated Windows events."
    ]

    description = {
        "type": "doc",
        "version": 1,
        "content": [
            {
                "type": "paragraph",
                "content": [
                    {"type": "text", "text": line}
                ] if line else []
            }
            for line in lines
        ]
    }

    payload = {
        "fields": {
            "project": {"key": project},
            "summary": (
                f"[AI SOC] High Risk Activity - "
                f"{host} - Score {score}"
            ),
            "description": description,
            "issuetype": {"name": "Task"},
            "labels": ["wazuh", "ai-soc", "security-alert"]
        }
    }

    response = requests.post(
        url + "/rest/api/3/issue",
        auth=(email, token),
        json=payload,
        timeout=15
    )

    if response.status_code == 201:
        key = response.json()["key"]
        print("[JIRA SUCCESS]", key, flush=True)
        print(url + "/browse/" + key, flush=True)
        return key

    print("[JIRA ERROR]", response.status_code)
    print(response.text)

    return None


def attach_raw_logs(issue_key, raw_logs):

    url = os.environ["JIRA_URL"].rstrip("/")
    email = os.environ["JIRA_EMAIL"]
    token = os.environ["JIRA_TOKEN"]

    content = "\n".join(raw_logs)

    response = requests.post(
        url + f"/rest/api/3/issue/{issue_key}/attachments",
        auth=(email, token),
        headers={
            "X-Atlassian-Token": "no-check"
        },
        files={
            "file": (
                "raw_events.jsonl",
                content.encode("utf-8"),
                "application/octet-stream"
            )
        },
        timeout=30
    )

    if response.status_code == 200:
        print("[JIRA] Raw logs attached successfully")
        return True

    print("[JIRA ATTACHMENT ERROR]", response.status_code)
    print(response.text)

    return False
