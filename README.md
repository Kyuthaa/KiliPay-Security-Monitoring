
# KiliPay Cloud - Security Monitoring & Incident Response Pipeline

## 1. Project Overview

KiliPay Cloud is a simulated defensive security monitoring and incident response project developed for a fictional B2B payment and settlement SaaS platform.

The project demonstrates how security events can be ingested, validated, analysed against detection rules, converted into alerts, correlated into potential incidents, and processed into incident response recommendations and reports.

The system uses Python and synthetic security event data.

## 2. Project Objectives

- Build a structured security event ingestion pipeline.
- Validate event quality and identify malformed telemetry.
- Detect suspicious authentication and administrative activity.
- Identify unauthorized payment configuration and ledger changes.
- Manage and validate generated security alerts.
- Correlate potentially related alerts into incidents.
- Generate incident response recommendations.
- Produce structured incident investigation reports.
- Test detection accuracy and system behaviour using synthetic scenarios.

## 3. System Architecture

The project follows this processing workflow:

1. Event Ingestion and Validation
2. Security Detection Engine
3. Alert Management
4. Incident Correlation
5. Incident Response
6. Incident Reporting
7. Output Generation

### Data Flow

Security Events
    |
    v
Ingestion and Validation
    |
    v
Detection Engine
    |
    v
Alert Manager
    |
    v
Incident Correlation Engine
    |
    v
Incident Response
    |
    v
Incident Reporting
    |
    v
JSON Outputs

## 4. Detection Capabilities

The monitoring pipeline implements six detection categories:

| Detection ID | Detection |
|---|---|
| DET-001 | Repeated Authentication Failures |
| DET-002 | Suspicious Privileged Activity |
| DET-003 | Unauthorized Payment Configuration Changes |
| DET-004 | Suspicious Ledger Modifications |
| DET-005 | Suspicious Employee Endpoint Activity |
| DET-006 | Telemetry Integrity and Visibility Gaps |

The detection logic uses configurable thresholds, event context, asset criticality and authorization information.

## 5. Technology Stack

- Programming Language: Python
- Data Format: JSON and CSV
- Development Environment: Visual Studio Code
- Terminal: Windows PowerShell
- Dependencies: Python standard library

No third-party Python packages are required by the current implementation.

## 6. Project Structure

KiliPay-Security-Monitoring/
|
|-- config/
|
|-- data/
|   |-- raw/
|   |-- processed/
|   |-- test/
|
|-- documentation/
|
|-- evidence/
|
|-- output/
|
|-- src/
|   |-- ingestion.py
|   |-- detection.py
|   |-- alert_manager.py
|   |-- correlation_engine.py
|   |-- remediation.py
|   |-- incident_report.py
|   |-- main.py
|   |
|   |-- ingestion_test.py
|   |-- test_runner.py
|   |-- alert_manager_test.py
|   |-- correlation_test.py
|   |-- incident_response_test.py
|   |-- incident_report_test.py
|   |-- incident_pipeline_test.py
|   |-- boundary_test.py
|   |-- quality_check.py
|   |-- telemetry_test.py
|
|-- README.md
|-- requirements.txt

## 7. Installation and Setup

### Prerequisites

- Python 3.14 or a compatible Python version.
- Visual Studio Code or another Python editor.
- Windows PowerShell or a compatible terminal.

### Clone or obtain the project

Place the project folder on your computer and open it in the terminal.

### Create a virtual environment

    python -m venv .venv

### Activate the environment

Windows PowerShell:

    .\.venv\Scripts\Activate.ps1

### Install dependencies

The project currently uses only the Python standard library. No external package installation is required.

## 8. Running the Application

From the project root, execute:

    python src/main.py

The application performs event ingestion, detection, alert management, incident correlation, incident response and incident reporting.

## 9. Testing

The project includes dedicated test scripts.

Run the tests from the project root:

    python src/ingestion_test.py
    python src/test_runner.py
    python src/alert_manager_test.py
    python src/correlation_test.py
    python src/incident_response_test.py
    python src/incident_report_test.py
    python src/incident_pipeline_test.py
    python src/boundary_test.py
    python src/quality_check.py
    python src/telemetry_test.py

Check Python syntax using:

    python -m compileall -q src

## 10. Test Results

The final verification recorded the following results:

- Alert Manager: 6/6 tests passed.
- Correlation Engine: 5/5 tests passed.
- Incident Response: 10/10 tests passed.
- Incident Reporting: 8/8 tests passed.
- Incident Management End-to-End: 8/8 tests passed.
- Detection Boundary Tests: 5/5 tests passed.

The detection quality evaluation used five labelled scenarios:

- True Positives: 3
- False Positives: 0
- True Negatives: 2
- False Negatives: 0

Reported precision, recall, accuracy and F1 score were each 100%.

These metrics describe the small synthetic test dataset only and should not be interpreted as production detection performance.

## 11. Generated Outputs

The application generates the following JSON files:

| File | Description |
|---|---|
| generated_alerts.json | Original detection alerts |
| alerts.json | Managed alerts |
| rejected_alerts.json | Rejected alerts |
| incidents.json | Correlated incident records |
| uncorrelated_alerts.json | Alerts not grouped into incidents |
| response_plans.json | Incident response recommendations |
| rejected_incidents.json | Rejected incident records |
| incident_reports.json | Structured incident reports |
| rejected_incident_reports.json | Rejected incident reports |

Additional test scripts generate their own reports and test outputs.

## 12. Limitations

This is a simulated security monitoring project and is not a production SIEM or automated incident response platform.

Known limitations include:

- The system uses synthetic event data rather than live security telemetry.
- Detection rules use predefined conditions and thresholds.
- Correlation uses limited event-reference, username, IP and time-window criteria.
- Alert and incident identifiers are generated within individual runs and are not globally persistent.
- Alert and incident status updates are in-memory operations unless separately saved.
- Response recommendations require human review.
- Quality metrics are based on a small labelled test dataset.
- The application does not provide a live dashboard, centralized database or production alert delivery.

## 13. Security and Authorization

All project testing is conducted using fictional assets, synthetic accounts and simulated security events.

No real payment infrastructure, customer information, credentials or production systems are involved.

The project is intended for defensive security learning and demonstration.

## 14. Future Improvements

Potential future enhancements include:

- Persistent storage for alerts and incidents.
- Analyst assignment and investigation audit trails.
- Expanded detection coverage.
- More comprehensive correlation testing.
- Integration with centralized logging platforms.
- A security analyst dashboard.
- Additional evaluation datasets and false-positive analysis.

## 15. Project Conclusion

KiliPay Cloud demonstrates a modular Python-based defensive security monitoring and incident response workflow.

The project combines event validation, security detection, alert management, incident correlation, response recommendations and structured incident reporting.

It demonstrates practical implementation of Python programming, defensive monitoring concepts, data validation, modular software design and testing.

---

Project: KiliPay Cloud - Security Monitoring & Incident Response Pipeline

Environment: Simulated security monitoring lab

Purpose: Internship project and technical portfolio demonstration
