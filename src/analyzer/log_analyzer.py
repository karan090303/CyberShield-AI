
import pandas as pd

# Load security log data
file_path = "data/raw/security_logs.csv"
logs = pd.read_csv(file_path)

# Calculate total events
total_events = len(logs)

# Find failed login attempts
failed_logins = logs[
    (logs["event_type"] == "login") &
    (logs["status"] == "failed")
]

# Count failed attempts by IP address
failed_ip_counts = failed_logins.groupby("ip_address").size()

# Detect suspicious IP addresses
suspicious_ips = failed_ip_counts[failed_ip_counts >= 3]

# Display results
print("===== CYBERSHIELD AI LOG ANALYSIS =====")
print("Total Security Events:", total_events)
print("Failed Login Attempts:", len(failed_logins))

print("\nSuspicious IP Addresses:")
if suspicious_ips.empty:
    print("No suspicious IP addresses found.")
else:
    print(suspicious_ips)

print("\n===== SECURITY RISK CLASSIFICATION =====")

for ip, count in failed_ip_counts.items():

    if count >= 3:
        risk = "HIGH"
    elif count == 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    print(f"IP Address: {ip} | Failed Attempts: {count} | Risk: {risk}")

# Create risk classification report
risk_report = []

for ip, count in failed_ip_counts.items():

    if count >= 3:
        risk = "HIGH"
    elif count == 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    risk_report.append({
        "IP_Address": ip,
        "Failed_Attempts": count,
        "Risk_Level": risk
    })

# Save report
report_df = pd.DataFrame(risk_report)

report_df.to_csv(
    "reports/security_risk_report.csv",
    index=False
)

print("\nSecurity risk report saved successfully!")
print("Location: reports/security_risk_report.csv")
