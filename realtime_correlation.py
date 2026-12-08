
import sys
import json
import time
import queue
import threading
import joblib
import pandas as pd

from collections import defaultdict
from pathlib import Path

from log_parser import parse_windows_event
from feature_engineering import extract_features
from risk_scoring import calculate_risk
from jira_integration import create_jira_ticket, attach_raw_logs


BASE = Path(__file__).resolve().parent

WINDOW_SECONDS = 300
ANALYSIS_INTERVAL = 30
TICKET_COOLDOWN = 300

MODEL_PATH = BASE / "wazuh_correlation_model.pkl"
RESULT_PATH = BASE / "realtime_results.jsonl"

model = joblib.load(MODEL_PATH)

feature_columns = list(model.feature_names_in_)
attack_index = list(model.classes_).index(1)

host_buffers = defaultdict(dict)
last_ticket = {}

incoming = queue.Queue(maxsize=20000)


def read_logs():

    for line in sys.stdin:
        incoming.put(line)

    incoming.put(None)


def collect_event(line):

    alert = json.loads(line)
    event_id = alert.get("data", {}).get(
        "win", {}
    ).get("system", {}).get("eventID")

    if str(event_id) in ["4625", "4740"]:
        print(
            "[DEBUG RECEIVED]",
            alert.get("timestamp"),
            alert.get("agent", {}).get("name"),
            event_id,
            flush=True
        )
    event = parse_windows_event(alert)

    if event is None:
        return

    if not any(
        name in event["provider"].lower()
        for name in ["windows", "service control manager"]
    ):
        return

    now = pd.Timestamp.now(tz="UTC")

    age = (
        now - event["event_time"]
    ).total_seconds()

    if age >= WINDOW_SECONDS or age < 0:
        if str(event["event_id"]) in ["4625", "4740"]:
            print(
                "[DEBUG DROPPED]",
                event["agent_name"],
                event["event_id"],
                "Age:", age,
                flush=True
            )
        return

    if str(event["event_id"]) in ["4625", "4740"]:
        print(
            "[DEBUG ACCEPTED]",
            event["agent_name"],
            event["event_id"],
            "Age:", age,
            flush=True
        )
    host = event["agent_id"]

    event_key = (
        event["channel"],
        event["computer"],
        event["record_id"],
        str(event["event_time"])
    )

    event["raw_log"] = line.strip()
    host_buffers[host][event_key] = event

def analyze_hosts():

    now = pd.Timestamp.now(tz="UTC")

    cutoff = now - pd.Timedelta(
        seconds=WINDOW_SECONDS
    )

    print("\n" + "=" * 65)
    print("ANALYSIS TIME:", now)
    print("Active Hosts:", len(host_buffers))

    for host in list(host_buffers):

        buffer = host_buffers[host]

        # Remove events older than five minutes
        expired = [
            key for key, event in buffer.items()
            if event["event_time"] <= cutoff
        ]

        for key in expired:
            del buffer[key]

        if not buffer:
            del host_buffers[host]
            continue

        group = pd.DataFrame(list(buffer.values()))

        group = group.sort_values("event_time")

        host_name = group.iloc[-1]["agent_name"]

        # Extract the same features used during training
        features = extract_features(group)

        sample = pd.DataFrame([features])

        sample = sample[feature_columns].fillna(0)

        # AI analysis
        ai_score = float(
            model.predict_proba(sample)[0][attack_index]
        ) * 100

        # Hybrid correlation scoring
        risk = calculate_risk(features, ai_score)

        result = {
            "analysis_time": str(now),
            "window_start": str(cutoff),
            "window_end": str(now),
            "agent_id": host,
            "agent_name": host_name,
            "total_events": len(group),
            "unique_event_types": features[
                "unique_event_types"
            ],
            "ai_score": risk["ai_score"],
            "correlation_score": risk[
                "correlation_score"
            ],
            "final_score": risk["final_score"],
            "ticket_required": risk[
                "ticket_required"
            ],
            "evidence": risk["evidence"],
            "features": features
        }

        print("\nHost:", host_name)
        print("Agent ID:", host)
        print("Events in last 5 min:", len(group))
        print("AI Score:", risk["ai_score"])
        print("Correlation Score:", risk["correlation_score"])
        print("Final Risk Score:", risk["final_score"])

        for item in risk["evidence"]:
            print(
                f"  +{item['score']} : "
                f"{item['reason']}"
            )

        with open(
            RESULT_PATH, "a", encoding="utf-8"
        ) as f:
            f.write(
                json.dumps(result, default=str) + "\n"
            )


        # Live Jira ticket generation
        if risk["ticket_required"]:

            current = time.monotonic()

            previous = last_ticket.get(
                host, float("-inf")
            )

            if current - previous >= TICKET_COOLDOWN:

                print("[ALERT] HIGH RISK DETECTED")

                try:
                    issue_key = create_jira_ticket(result)

                    if issue_key:

                        last_ticket[host] = time.monotonic()

                        raw_logs = group["raw_log"].tolist()

                        print(
                            "[JIRA] Attaching",
                            len(raw_logs),
                            "raw events"
                        )

                        attached = attach_raw_logs(
                            issue_key,
                            raw_logs
                        )

                        if attached:
                            print("[JIRA] Incident submitted successfully")
                        else:
                            print("[JIRA] Ticket created but attachment failed")

                    else:
                        print("[JIRA] Ticket creation failed")

                except Exception as error:
                    print("[JIRA ERROR]", error, flush=True)

            else:
                print("[SKIP] Ticket cooldown active")

        else:
            print("[MONITORING] Below threshold")


    print("=" * 65, flush=True)


print("===== AI SOC CORRELATION ENGINE =====")
print("Model:", MODEL_PATH.name)
print("AI Features:", len(feature_columns))
print("Window: 300 seconds")
print("Analysis Interval: 30 seconds")
print("Risk Threshold: 70")
print("Mode: LIVE JIRA INTEGRATION")
print("Waiting for Windows events...", flush=True)

reader = threading.Thread(
    target=read_logs,
    daemon=True
)

reader.start()

next_analysis = time.monotonic() + ANALYSIS_INTERVAL

try:

    while True:

        timeout = max(
            0, next_analysis - time.monotonic()
        )

        try:

            line = incoming.get(timeout=timeout)

            if line is None:
                analyze_hosts()
                break

            try:
                collect_event(line)

            except Exception as error:
                print("[PARSE ERROR]", error, flush=True)

        except queue.Empty:
            pass

        if time.monotonic() >= next_analysis:

            analyze_hosts()

            next_analysis = (
                time.monotonic() + ANALYSIS_INTERVAL
            )

except KeyboardInterrupt:

    print("\nAI SOC stopped.", flush=True)
