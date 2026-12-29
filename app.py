
import os
import io
import pandas as pd

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

from config import UPLOAD_FOLDER, MAX_CONTENT_LENGTH, ALLOWED_EXTENSIONS
from src.analyzer.ml_detector import detect_anomalies

app = Flask(__name__)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

latest_report = None


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def generate_explanation(ip, count, risk):

    if risk == "HIGH":
        return (
            f"IP address {ip} generated {count} failed login attempts. "
            "This activity meets the HIGH risk threshold. "
            "Further investigation is recommended."
        )

    elif risk == "MEDIUM":
        return (
            f"IP address {ip} generated {count} failed login attempts. "
            "This activity is classified as MEDIUM risk. "
            "Continue monitoring this IP address."
        )

    return (
        f"IP address {ip} generated {count} failed login attempt(s). "
        "This activity is currently classified as LOW risk."
    )


def analyze_logs(logs):

    logs = logs.copy()

    total_events = len(logs)

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    valid_dates = logs.dropna(subset=["timestamp"])

    monthly_events = (
        valid_dates.groupby(
            valid_dates["timestamp"].dt.to_period("M")
        )
        .size()
        .sort_index()
    )

    monthly_labels = monthly_events.index.astype(str).tolist()
    monthly_counts = monthly_events.astype(int).tolist()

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

        explanation = generate_explanation(
            ip,
            int(count),
            risk
        )

        risk_details.append({
            "ip_address": str(ip),
            "failed_attempts": int(count),
            "risk_level": risk,
            "explanation": explanation
        })

    # Machine learning anomaly detection
    ml_results = detect_anomalies(logs)

    ml_details = ml_results.to_dict(orient="records")

    return (
        total_events,
        threats_detected,
        high_risk_events,
        risk_details,
        monthly_labels,
        monthly_counts,
        ml_details
    )


@app.route("/")
def home():

    global latest_report

    logs = pd.read_csv("data/raw/security_logs.csv")

    results = analyze_logs(logs)

    (
        total_events,
        threats_detected,
        high_risk_events,
        risk_details,
        monthly_labels,
        monthly_counts,
        ml_details
    ) = results

    latest_report = pd.DataFrame(risk_details)

    return render_template(
        "index.html",
        total_events=total_events,
        threats_detected=threats_detected,
        high_risk_events=high_risk_events,
        risk_details=risk_details,
        monthly_labels=monthly_labels,
        monthly_counts=monthly_counts,
        ml_details=ml_details
    )


@app.route("/upload", methods=["POST"])
def upload_file():

    global latest_report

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

        results = analyze_logs(logs)

        (
            total_events,
            threats_detected,
            high_risk_events,
            risk_details,
            monthly_labels,
            monthly_counts,
            ml_details
        ) = results

        latest_report = pd.DataFrame(risk_details)

        return render_template(
            "index.html",
            total_events=total_events,
            threats_detected=threats_detected,
            high_risk_events=high_risk_events,
            risk_details=risk_details,
            monthly_labels=monthly_labels,
            monthly_counts=monthly_counts,
            ml_details=ml_details,
            message="Security logs analyzed successfully!"
        )

    except (
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
        UnicodeDecodeError
    ):
        return "Invalid CSV file format", 400


@app.route("/download-report")
def download_report():

    if latest_report is None:
        return "Please analyze security logs first.", 400

    output = io.StringIO()

    latest_report.to_csv(output, index=False)

    memory_file = io.BytesIO(
        output.getvalue().encode("utf-8")
    )

    memory_file.seek(0)

    return send_file(
        memory_file,
        mimetype="text/csv",
        as_attachment=True,
        download_name="cybershield_security_report.csv"
    )


if __name__ == "__main__":
    app.run(debug=True)
