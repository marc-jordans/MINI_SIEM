from src.utils.logger import get_logger
from src.detection import brute_force, powershell, usb_detection, privilege_escalation

logger = get_logger("CorrelationEngine")

# Registry of detection rules
RULES = {
    "Brute Force": brute_force.detect_brute_force,
    "Powershell": powershell.detect_suspicious_powershell,
    "USB": usb_detection.detect_usb_insertions,
    "Privilege Escalation": privilege_escalation.detect_privilege_escalation,
}

def run_correlation():
    """
    Run all registered detection rules and return alerts.
    """
    alerts = []
    for rule_name, rule_func in RULES.items():
        try:
            rule_alerts = rule_func()
            alerts.extend(rule_alerts)
            logger.info(f"Rule {rule_name} produced {len(rule_alerts)} alerts")
        except Exception as e:
            logger.error(f"Rule {rule_name} failed {e}")
        return alerts

if __name__ == "__main__":
    alerts = run_correlation()
    for a in alerts:
        print("ALERT:", a)