
# CyberShield AI – Security Log Analyzer

A Python-based security log analysis dashboard that identifies suspicious login activity, classifies security risks, and performs experimental machine learning anomaly detection.

## Project Overview

CyberShield AI analyzes security log data in CSV format to identify repeated failed login attempts from IP addresses.

It combines rule-based risk classification with an experimental Isolation Forest model to help visualize potentially suspicious activity.
## Dashboard Preview

![CyberShield AI Dashboard](screenshots/dashboard.png)

### Risk Distribution Analysis
![Risk Distribution Chart](screenshots/risk-distribution.png)

### Monthly Security Events
![Monthly Security Events Chart](screenshots/monthly-security-events.png)
## Features

- Upload and analyze CSV security logs.
- Identify repeated failed login attempts by IP address.
- Classify activity into HIGH, MEDIUM, and LOW risk levels.
- Generate automated security explanations.
- Perform experimental anomaly detection using Isolation Forest.
- Display security KPIs and interactive charts.
- Download security analysis reports in CSV format.
- Run automated tests using Pytest.

## Technologies Used

- Python 3.10
- Flask
- Pandas
- NumPy
- Scikit-learn
- Isolation Forest
- HTML and CSS
- JavaScript
- Chart.js
- Pytest
- Git and GitHub

## Project Structure

```text
CyberShield_AI/
│
├── data/
│   └── raw/
│       └── security_logs.csv
│
├── src/
│   └── analyzer/
│       ├── log_analyzer.py
│       └── ml_detector.py
│
├── templates/
│   └── index.html
│
├── static/
│   ├── css/
│   └── js/
│
├── tests/
│   └── test_log_analyzer.py
│
├── uploads/
├── reports/
├── app.py
├── config.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Risk Classification

The current rule-based detection uses the following thresholds:

| Failed Login Attempts | Risk Level |
|---|---|
| 1 | LOW |
| 2 | MEDIUM |
| 3 or more | HIGH |

## Machine Learning

The project uses the Isolation Forest algorithm from Scikit-learn to demonstrate anomaly detection on failed login activity.

**Note:** The current sample dataset is very small. ML predictions are experimental and should not be treated as reliable production security decisions.

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/karan090303/CyberShield-AI.git
```

### 2. Open the project folder

```bash
cd CyberShield-AI
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the environment (Windows PowerShell)

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
python app.py
```

### 7. Open the dashboard

Visit:

http://127.0.0.1:5000

## Run Automated Tests

```bash
python -m pytest tests/test_log_analyzer.py -v
```

## Sample Input Format

The CSV file should contain these columns:

| Column | Description |
|---|---|
| timestamp | Date and time of the event |
| ip_address | Source IP address |
| event_type | Type of event |
| status | Success or failed |

## Future Improvements

- Add database integration.
- Improve anomaly detection with larger datasets.
- Add user authentication.
- Introduce more advanced security analytics.
- Improve input validation and deployment security.

## Author

**Karan Vikas Dere**

Electronics and Telecommunication Engineering

GitHub: https://github.com/karan090303

LinkedIn: https://linkedin.com/in/karan-dere-b1a6232a3
