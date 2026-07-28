import smtplib
from email.mime.text import MIMEText
from src.utils.logger import get_logger

logger = get_logger("EmailAlerts")

# Configuration for SMPT settings
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "your_email@gmail.com"
SMPT_PASS = "your_password_or_app_specific_token"

def send_email_alert(to_address, subject, body):
    """
    Send an email alert using SMTP.
    """
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = SMTP_USER
        msg["To"] = to_address

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls() #Secure connection
            server.login(SMTP_USER, SMPT_PASS)
            server.send_message(msg)

        logger.info(f"Email alert sent to {to_address}")
    except Exception as e:
        logger.error(f"Failed to send email alert: {e}")

if __name__ == "__main__":
    # Example usage
    sample_alert = {
        "rule": "Brute Force Login",
        "user": "jdoe",
        "host": "server01",
        "severity": "High",
        "details": "5 failed login attempts detected"
    }

    subject = f"[SIEM ALERT] {sample_alert['rule']} on {sample_alert['host']}"
    body = (
        f"Rule: {sample_alert['rule']}\n"
        f"User: {sample_alert['user']}\n"
        f"Host: {sample_alert['host']}\n"
        f"Severity: {sample_alert['severity']}\n"
        f"Details: {sample_alert['details']}\n"
    )

    send_email_alert("security_team@example.com", subject, body)