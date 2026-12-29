
import pandas as pd
from sklearn.ensemble import IsolationForest

def detect_anomalies(logs):

    logs = logs.copy()

    failed_logins = logs[
        (logs["event_type"] == "login") &
        (logs["status"] == "failed")
    ]

    ip_activity = (
        failed_logins
        .groupby("ip_address")
        .size()
        .reset_index(name="failed_attempts")
    )

    if len(ip_activity) < 3:
        ip_activity["anomaly"] = "Insufficient Data"
        return ip_activity

    features = ip_activity[["failed_attempts"]]

    model = IsolationForest(
        contamination=0.2,
        random_state=42
    )

    predictions = model.fit_predict(features)

    ip_activity["anomaly"] = [
        "Anomaly" if prediction == -1 else "Normal"
        for prediction in predictions
    ]

    return ip_activity

if __name__ == "__main__":

    sample_logs = pd.read_csv("data/raw/security_logs.csv")

    results = detect_anomalies(sample_logs)

    print("\nMachine Learning Anomaly Detection")
    print("----------------------------------")
    print(results.to_string(index=False))