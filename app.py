
import os
import pandas as pd

from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

from config import UPLOAD_FOLDER, MAX_CONTENT_LENGTH, ALLOWED_EXTENSIONS

app = Flask(__name__)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def analyze_logs(logs):

    total_events = len(logs)

    failed_logins = logs[
        (logs["event_type"] == "login") &
        (logs["status"] == "failed")
    ]

    failed_ip_counts = failed_logins.groupby("ip_address").size()

    suspicious_ips = failed_ip_counts[failed_ip_counts >= 3]

    threats_detected = len(suspicious_ips)

    high_risk_events = int(suspicious_ips.sum())

    risk_details = []

    for ip, count in failed_ip_counts.items():

        if count >= 3:
            risk = "HIGH"
        elif count == 2:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        risk_details.append({
            "ip_address": ip,
            "failed_attempts": int(count),
            "risk_level": risk
        })

    return (
        total_events,
        threats_detected,
        high_risk_events,
        risk_details
    )


@app.route("/")
def home():

    logs = pd.read_csv("data/raw/security_logs.csv")

    total_events, threats_detected, high_risk_events, risk_details = analyze_logs(logs)

    return render_template(
        "index.html",
        total_events=total_events,
        threats_detected=threats_detected,
        high_risk_events=high_risk_events,
        risk_details=risk_details
    )


@app.route("/upload", methods=["POST"])
def upload_file():

    if "file" not in request.files:
        return "No file selected", 400

    file = request.files["file"]

    if file.filename == "":
        return "No file selected", 400

    if not allowed_file(file.filename):
        return "Only CSV files are allowed", 400

    filename = secure_filename(file.filename)

    if not filename:
        return "Invalid filename", 400

    try:

        logs = pd.read_csv(file)

        required_columns = {
            "timestamp",
            "ip_address",
            "event_type",
            "status"
        }

        if not required_columns.issubset(logs.columns):
            return "Invalid CSV: Required columns are missing", 400

        if logs.empty:
            return "CSV file is empty", 400

        total_events, threats_detected, high_risk_events, risk_details = analyze_logs(logs)

        return render_template(
            "index.html",
            total_events=total_events,
            threats_detected=threats_detected,
            high_risk_events=high_risk_events,
            risk_details=risk_details,
            message="Security logs analyzed successfully!"
        )

    except (pd.errors.ParserError, UnicodeDecodeError):
        return "Invalid CSV file format", 400


if __name__ == "__main__":
    app.run(debug=True)
