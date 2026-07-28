from fpdf import FPDF
from datetime import datetime
from src.utils.logger import get_logger

logger = get_logger("PDFReport")

class PDFReport(FPDF):
    def header(self):
        #Title at the top of each page
        self.set_font("Arial", "B", 12)
        self.cell(0, 10, "Mini SIEM Alert Report", ln=True, align="C")
        self.ln(5)

    def footer(self):
        # Page number at the bottom
        self.set_y(-15)
        self.set_font("Arial", "I", 8)
        self.cell(0, 10, f"Page {self.page_no()}", align="C")

def generate_pdf_report(alerts, filename="siem_report.pdf"):
    """
    Generate a PDF report from a list of alerts.
    """
    try:
        pdf = PDFReport()
        pdf.add_page()
        pdf.set_font("Arial", "", 12)

        # Report metadata
        pdf.cell(0, 10, f"Generated: {datetime.utcnow()}", ln=True)
        pdf.ln(5)

        # Alerts section
        pdf.set_font("Arial", "B", 12)
        pdf.cell(0, 10, "Alerts Summary", ln=True)
        pdf.set_font("Arial", "", 11)

        if not alerts:
            pdf.cell(0, 10, "No alerts generated.", ln=True)
        else:
            for alert in alerts:
                pdf.multi_cell(0, 10,
                               f"Rule: {alert.get('rule')}\n"
                               f"Host: {alert.get('host')}\n"
                               f"User: {alert.get('user', 'N/A')}\n"
                               f"Severity: {alert.get('severity')}\n"
                               f"Details: {alert.get('details')}\n"
                               f"Timestamp: {alert.get('timestamp')}\n"
                               )
                pdf.ln(5)

        pdf.output(filename)
        logger.info(f"PDF report generated: {filename}")
    except Exception as e:
        logger.error(f"Failed to generate PDF report: {e}")


if __name__ == "__main__":
    # Example usage
    sample_alerts = [
        {
            "rule": "Brute Force Login",
            "user": "jdoe",
            "host": "server01",
            "severity": "High",
            "details": "5 failed login attempts detected",
            "timestamp": datetime.utcnow()
        },
        {
            "rule": "Suspicious PowerShell Activity",
            "user": "N/A",
            "host": "server02",
            "severity": "High",
            "details": "Multiple PowerShell executions detected",
            "timestamp": datetime.utcnow()
        }
    ]

    generate_pdf_report(sample_alerts, "sample_report.pdf")