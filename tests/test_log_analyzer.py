
import pandas as pd

from app import analyze_logs


def create_logs(failed_attempts):

    data = []

    for i in range(failed_attempts):
        data.append({
            "timestamp": f"2026-12-28 09:{i:02d}:00",
            "ip_address": "192.168.1.15",
            "event_type": "login",
            "status": "failed"
        })

    return pd.DataFrame(data)


def test_high_risk():

    logs = create_logs(3)

    result = analyze_logs(logs)

    risk_details = result[3]

    assert risk_details[0]["risk_level"] == "HIGH"
    assert risk_details[0]["failed_attempts"] == 3


def test_medium_risk():

    logs = create_logs(2)

    result = analyze_logs(logs)

    risk_details = result[3]

    assert risk_details[0]["risk_level"] == "MEDIUM"


def test_low_risk():

    logs = create_logs(1)

    result = analyze_logs(logs)

    risk_details = result[3]

    assert risk_details[0]["risk_level"] == "LOW"


def test_no_failed_logins():

    logs = pd.DataFrame([{
        "timestamp": "2026-12-28 09:00:00",
        "ip_address": "192.168.1.10",
        "event_type": "login",
        "status": "success"
    }])

    result = analyze_logs(logs)

    assert result[0] == 1
    assert result[1] == 0
    assert result[2] == 0
    assert result[3] == []


def test_monthly_event_count():

    logs = create_logs(3)

    result = analyze_logs(logs)

    monthly_labels = result[4]
    monthly_counts = result[5]

    assert monthly_labels == ["2026-12"]
    assert monthly_counts == [3]


def test_security_explanation():

    logs = create_logs(3)

    result = analyze_logs(logs)

    explanation = result[3][0]["explanation"]

    assert "HIGH risk" in explanation
    assert "192.168.1.15" in explanation
