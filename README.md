# Saf1Kim AI SOC Correlation Engine (`saf1kim-ai-soc-correlation`)

An end-to-end Blue Team detection, correlation, and automated incident response system built for the **Saf1Kim Technologies** (`safkim.local`) enterprise environment. Instead of scoring isolated alerts in a vacuum, this pipeline streams live Windows Security, System, PowerShell, and Sysmon telemetry from **Wazuh SIEM**, aggregates events per host over a **5-minute sliding window**, extracts **35 behavioral and temporal sequence features**, and combines a trained **Random Forest classifier (`wazuh_correlation_model.pkl`)** with deterministic correlation rules to automatically triage threats and create enriched **Jira** incident tickets with raw `.jsonl` forensic attachments[cite: 1, 2, 3, 4, 5, 6, 7, 8].

---

## System Architecture

```text
[Windows Endpoints & Domain Controller (safkim.local)]
       │  (Security, Sysmon, PowerShell, Service Control Manager)
       ▼
[Wazuh SIEM Manager (WAZUH01)] ──► alerts.json (stdin stream)
       │
       ▼
[realtime_correlation.py] (300s Sliding Window per Host | 30s Analysis Loop)
       ├──► log_parser.py               ──► Normalizes raw Wazuh JSON alerts
       ├──► feature_engineering.py      ──► Extracts 35 behavioral & sequence features
       ├──► wazuh_correlation_model.pkl ──► Random Forest attack probability (0–100)
       ├──► risk_scoring.py             ──► Hybrid AI + Deterministic Correlation Score
       │
       ├──► [Final Score < 70]  ──► Appended to realtime_results.jsonl (Monitoring)
       └──► [Final Score >= 70] ──► jira_integration.py ──► Creates Jira Task + Attaches raw_events.jsonl
