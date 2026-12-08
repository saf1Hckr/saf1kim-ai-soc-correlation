
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score
)

# Load correlation-based dataset
df = pd.read_csv("correlation_training_data.csv")

# Separate weakly labeled training data
train_data = df[
    df["label_type"].isin([
        "weak_attack",
        "weak_benign"
    ])
].copy()

# Keep verified attack windows separate
verified = df[
    df["label_type"] == "verified_attack"
].copy()

metadata = [
    "source_type",
    "agent_name",
    "window_start",
    "label",
    "label_type"
]

features = [
    c for c in df.columns
    if c not in metadata
]

X = train_data[features].fillna(0)
y = train_data["label"].astype(int)

# Group by source, host and date
dates = pd.to_datetime(
    train_data["window_start"], utc=True
).dt.strftime("%Y-%m-%d")

groups = (
    train_data["source_type"].astype(str)
    + "|" +
    train_data["agent_name"].astype(str)
    + "|" + dates
)

# Prevent same host-day groups
# from appearing in both train and test
splitter = GroupShuffleSplit(
    n_splits=30,
    test_size=0.2,
    random_state=42
)

for train_idx, test_idx in splitter.split(
    X, y, groups
):
    if (
        y.iloc[train_idx].nunique() == 2
        and y.iloc[test_idx].nunique() == 2
    ):
        break
else:
    raise ValueError(
        "Could not create a valid grouped split"
    )

X_train = X.iloc[train_idx]
X_test = X.iloc[test_idx]

y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

print("\n=== Training Dataset ===")
print("Training Windows:", len(X_train))
print("Testing Windows:", len(X_test))
print("Features:", len(features))

# Train new Random Forest model
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=12,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

print("\nTraining correlation model...")

model.fit(X_train, y_train)

# Evaluate model
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

print("\n=== Classification Report ===")

print(classification_report(
    y_test,
    predictions,
    target_names=["Benign", "Attack"],
    zero_division=0
))

tn, fp, fn, tp = confusion_matrix(
    y_test,
    predictions,
    labels=[0, 1]
).ravel()

print("\n=== Confusion Matrix ===")
print("TN:", tn)
print("FP:", fp)
print("FN:", fn)
print("TP:", tp)

fpr = fp / (fp + tn) if fp + tn else 0

print("False Positive Rate:", round(fpr, 4))
print("ROC AUC:", round(
    roc_auc_score(y_test, probabilities), 4
))

# Feature importance
importance = pd.Series(
    model.feature_importances_,
    index=features
).sort_values(ascending=False)

print("\n=== Feature Importance ===")
print(importance.to_string())

importance.to_csv("feature_importance.csv")

# Test verified attack windows
print("\n=== Verified Attack Test ===")

for _, row in verified.iterrows():

    sample = pd.DataFrame(
        [row[features].to_dict()]
    ).fillna(0)

    probability = model.predict_proba(
        sample
    )[0][1]

    print(
        row["agent_name"],
        row["window_start"],
        "AI Score:",
        round(probability * 100, 2),
        "/ 100"
    )

# Save trained model
joblib.dump(
    model,
    "wazuh_correlation_model.pkl"
)

print("\nSaved: wazuh_correlation_model.pkl")

