import sys
import csv
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QWidget,
    QVBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QHBoxLayout, QLabel, QComboBox, QDateTimeEdit, QFileDialog
)
from PySide6.QtCore import Qt, QDateTime
from src.database.sqlite_manager import engine, events, alerts
from sqlalchemy import select, and_

class Dashboard(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Mini SIEM Dashboard")
        self.setGeometry(200, 200, 1000, 600)

        # Tabs
        tabs = QTabWidget()
        tabs.addTab(self.create_events_tab(), "Events")
        tabs.addTab(self.create_alerts_tab(), "Alerts")
        tabs.addTab(self.create_reports_tab(), "Reports")

        self.setCentralWidget(tabs)

    def create_events_tab(self):
        widget = QWidget()
        layout = QVBoxLayout()

        # Filters
        filter_layout = QHBoxLayout()
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All", "Low", "Medium", "High"])
        self.severity_filter.currentIndexChanged.connect(self.load_events)

        self.source_filter = QComboBox()
        self.source_filter.addItems(["All", "Windows", "Linux", "Firewall", "Syslog"])
        self.source_filter.currentIndexChanged.connect(self.load_events)

        self.time_filter = QDateTimeEdit(QDateTime.currentDateTime())
        self.time_filter.setCalendarPopup(True)
        self.time_filter.dateTimeChanged.connect(self.load_events)

        filter_layout.addWidget(QLabel("Severity:"))
        filter_layout.addWidget(self.severity_filter)
        filter_layout.addWidget(QLabel("Source:"))
        filter_layout.addWidget(self.source_filter)
        filter_layout.addWidget(QLabel("Since:"))
        filter_layout.addWidget(self.time_filter)

        # Table
        self.events_table = QTableWidget()
        self.events_table.setColumnCount(6)
        self.events_table.setHorizontalHeaderLabels(
            ["Timestamp", "Source", "Event Type", "User", "Host", "Severity"]
        )

        # Export buttons
        export_layout = QHBoxLayout()
        export_csv = QPushButton("Export CSV")
        export_pdf = QPushButton("Export PDF")
        export_layout.addWidget(export_csv)
        export_layout.addWidget(export_pdf)

        layout.addLayout(filter_layout)
        layout.addWidget(self.events_table)
        layout.addLayout(export_layout)
        widget.setLayout(layout)

        self.load_events()
        return widget

    def create_alerts_tab(self):
        widget = QWidget()
        layout = QVBoxLayout()

        # Filters
        filter_layout = QHBoxLayout()
        self.alert_severity_filter = QComboBox()
        self.alert_severity_filter.addItems(["All", "Low", "Medium", "High"])
        self.alert_severity_filter.currentIndexChanged.connect(self.load_alerts)

        self.alert_rule_filter = QComboBox()
        self.alert_rule_filter.addItems(["All", "Brute Force", "PowerShell", "USB", "Privilege Escalation"])
        self.alert_rule_filter.currentIndexChanged.connect(self.load_alerts)

        filter_layout.addWidget(QLabel("Severity:"))
        filter_layout.addWidget(self.alert_severity_filter)
        filter_layout.addWidget(QLabel("Rule:"))
        filter_layout.addWidget(self.alert_rule_filter)

        # Table
        self.alerts_table = QTableWidget()
        self.alerts_table.setColumnCount(4)
        self.alerts_table.setHorizontalHeaderLabels(
            ["Timestamp", "Rule", "Severity", "Description"]
        )

        # Export buttons
        export_layout = QHBoxLayout()
        export_csv = QPushButton("Export CSV")
        export_pdf = QPushButton("Export PDF")
        export_csv.clicked.connect(self.export_alerts_csv)
        export_pdf.clicked.connect(self.export_alerts_pdf)
        export_layout.addWidget(export_csv)
        export_layout.addWidget(export_pdf)

        layout.addLayout(filter_layout)
        layout.addWidget(self.alerts_table)
        layout.addLayout(export_layout)
        widget.setLayout(layout)

        self.load_alerts()
        return widget

    def create_reports_tab(self):
        widget = QWidget()
        layout = QVBoxLayout()

        generate_report_btn = QPushButton("Generate PDF Report")
        layout.addWidget(generate_report_btn)

        widget.setLayout(layout)
        return widget

    def load_events(self):
        severity = self.severity_filter.currentText()
        source = self.source_filter.currentText()
        since = self.time_filter.dateTime().toPython()  # QDateTime → Python datetime

        conditions = []
        if severity != "All":
            conditions.append(events.c.severity == severity)
        if source != "All":
            conditions.append(events.c.source == source)
        if since:
            conditions.append(events.c.timestamp >= since)

        stmt = select(events)
        if conditions:
            stmt = stmt.where(and_(*conditions))

        with engine.connect() as conn:
            rows = conn.execute(select(events)).fetchall()
            self.events_table.setRowCount(len(rows))
            for i, r in enumerate(rows):
                self.events_table.setItem(i, 0, QTableWidgetItem(str(r.timestamp)))
                self.events_table.setItem(i, 1, QTableWidgetItem(r.source))
                self.events_table.setItem(i, 2, QTableWidgetItem(r.event_type))
                self.events_table.setItem(i, 3, QTableWidgetItem(r.user))
                self.events_table.setItem(i, 4, QTableWidgetItem(r.host))
                self.events_table.setItem(i, 5, QTableWidgetItem(r.severity))

    def load_alerts(self):
        severity = self.alert_severity_filter.currentText()
        rule = self.alert_rule_filter.currentText()

        conditions = []
        if severity != "All":
            conditions.append(alerts.c.severity == severity)
        if rule != "All":
            conditions.append(alerts.c.rule_name == rule)

        stmt = select(alerts)
        if conditions:
            stmt = stmt.where(and_(*conditions))

        with engine.connect() as conn:
            rows = conn.execute(select(alerts)).fetchall()
            self.alerts_table.setRowCount(len(rows))
            for i, r in enumerate(rows):
                self.alerts_table.setItem(i, 0, QTableWidgetItem(str(r.timestamp)))
                self.alerts_table.setItem(i, 1, QTableWidgetItem(r.rule_name))
                self.alerts_table.setItem(i, 2, QTableWidgetItem(r.severity))
                self.alerts_table.setItem(i, 3, QTableWidgetItem(r.description))

        # --- Export Functions ---

    def export_events_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save CSV", "events.csv", "CSV Files (*.csv)")
        if path:
            with open(path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Source", "Event Type", "User", "Host", "Severity"])
                for row in range(self.events_table.rowCount()):
                    writer.writerow([
                        self.events_table.item(row, col).text() if self.events_table.item(row, col) else ""
                        for col in range(self.events_table.columnCount())
                    ])

    def export_events_pdf(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save PDF", "events.pdf", "PDF Files (*.pdf)")
        if path:
            pdf = FPDF()
            pdf.add_page()
            pdf.set_font("Arial", "B", 12)
            pdf.cell(0, 10, "Events Report", ln=True, align="C")
            pdf.set_font("Arial", "", 10)

            for row in range(self.events_table.rowCount()):
                line = " | ".join([
                    self.events_table.item(row, col).text() if self.events_table.item(row, col) else ""
                    for col in range(self.events_table.columnCount()
                                     )])
                pdf.multi_cell(0, 10, line)

            pdf.output(path)

    def export_alerts_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save CSV", "alerts.csv", "CSV Files (*.csv)")
        if path:
            with open(path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Rule", "Severity", "Description"])
                for row in range(self.alerts_table.rowCount()):
                    writer.writerow([
                        self.alerts_table.item(row, col).text() if self.alerts_table.item(row, col) else ""
                        for col in range(self.alerts_table.columnCount())
                    ])

    def export_alerts_pdf(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save PDF", "alerts.pdf", "PDF Files (*.pdf)")
        if path:
            pdf = FPDF()
            pdf.add_page()
            pdf.set_font("Arial", "B", 12)
            pdf.cell(0, 10, "Alerts Report", ln=True, align="C")
            pdf.set_font("Arial", "", 10)

            for row in range(self.alerts_table.rowCount()):
                line = " | ".join([
                    self.alerts_table.item(row, col).text() if self.alerts_table.item(row, col) else ""
                    for col in range(self.alerts_table.columnCount()
                                     )])
                pdf.multi_cell(0, 10, line)

            pdf.output(path)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = Dashboard()
    window.show()
    sys.exit(app.exec())