
import pandas as pd
from feature_engineering import extract_features

df = pd.read_csv(
    "combined_wazuh_supervised_labeled.csv",
    low_memory=False
)

# Select Windows events
df = df[
    df["provider"].fillna("").str.contains(
        "Windows|Service Control Manager",
        case=False,
        regex=True
    )
].copy()

# Normalize timestamps
df["event_time"] = pd.to_datetime(
    df["event_time"],
    format="mixed",
    utc=True,
    errors="coerce"
)

df = df.dropna(
    subset=["event_time", "agent_name", "event_id"]
)

df = df.sort_values("event_time")

# Create five-minute windows
df["window_start"] = df["event_time"].dt.floor("5min")

groups = df.groupby([
    "source_type",
    "agent_name",
    "window_start"
])

records = []

for (source, host, window), group in groups:

    features = extract_features(group)

    quality = group["label_quality"].fillna("")

    verified = quality.eq(
        "verified_lab_simulation"
    ).any()

    weak_attack = quality.eq(
        "weak_rule_description"
    ).any()

    weak_benign = quality.eq(
        "weak_routine_description"
    ).any()

    if verified:
        label = 1
        label_type = "verified_attack"

    elif weak_attack and weak_benign:
        label = -1
        label_type = "mixed"

    elif weak_attack:
        label = 1
        label_type = "weak_attack"

    elif weak_benign:
        label = 0
        label_type = "weak_benign"

    else:
        label = -1
        label_type = "unknown"

    features.update({
        "source_type": source,
        "agent_name": host,
        "window_start": window,
        "label": label,
        "label_type": label_type
    })

    records.append(features)

result = pd.DataFrame(records)

result.to_csv(
    "correlation_training_data.csv",
    index=False
)

print("\n=== Total Windows ===")
print(len(result))

print("\n=== Label Distribution ===")
print(result["label"].value_counts())

print("\n=== Label Quality ===")
print(result["label_type"].value_counts())

metadata = [
    "source_type",
    "agent_name",
    "window_start",
    "label",
    "label_type"
]

feature_columns = [
    c for c in result.columns
    if c not in metadata
]

print("\n=== Total AI Features ===")
print(len(feature_columns))

print("\n=== AI Features ===")
for col in feature_columns:
    print(col)

print("\n=== Verified Attack Features ===")
print(
    result[
        result["label_type"] == "verified_attack"
    ].T.to_string()
)

print("\nSaved: correlation_training_data.csv")
