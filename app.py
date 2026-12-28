
from flask import Flask, render_template
import pandas as pd

app = Flask(__name__)

@app.route("/")
def home():
    logs = pd.read_csv("data/raw/security_logs.csv")

    total_events = len(logs)

    failed_logins = logs[
        (logs["event_type"] == "login") &
        (logs["status"] == "failed")
    ]

    failed_ip_counts = failed_logins.groupby("ip_address").size()

    suspicious_ips = failed_ip_counts[failed_ip_counts >= 3]

    threats_detected = len(suspicious_ips)

    high_risk_events = int(
        failed_ip_counts[failed_ip_counts >= 3].sum()
    )

    return render_template(
        "index.html",
        total_events=total_events,
        threats_detected=threats_detected,
        high_risk_events=high_risk_events
    )


if __name__ == "__main__":
    app.run(debug=True)
