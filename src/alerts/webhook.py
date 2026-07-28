import requests
from src.utils.logger import get_logger

logger = get_logger("WebhookAlerts")

def send_webhook_alert(url, alert_data):
    """
    Send an alert to a webhook endpoint.
    """
    try:
        response = requests.post(url, json=alert_data, timeout=5)
        if response.status_code == 200:
            logger.info(f"Webhook alert sent successfully to {url}")
        else:
            logger.error(f"Webhook alert failed: {response.status_code} {response.text}")
    except Exception as e:
        logger.error(f"Error sending webhook alert: {e}")


if __name__ == "__main__":
    #Example Usage
    sample_alert = {
        "rule": "Privilege Escalation Attempt",
        "user": "root",
        "host": "linux01",
        "severity": "High",
        "details": "User attempted sudo without authorization"
    }

    webhook_url = "https://example.com/webhook-endpoint"
    send_webhook_alert(webhook_url, sample_alert)