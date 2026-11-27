
from alert_manager import manage_alerts
from correlation_engine import correlate_alerts
from remediation import prepare_response_plans
from incident_report import generate_incident_reports


# --------------------------------------------------
# 1. CREATE SYNTHETIC SECURITY EVENTS
# --------------------------------------------------

events = [
    {
        "event_id": "SYN-EVT-001",
        "timestamp": "2026-11-26T10:00:00+00:00"
    },
    {
        "event_id": "SYN-EVT-002",
        "timestamp": "2026-11-26T10:05:00+00:00"
    }
]


# --------------------------------------------------
# 2. CREATE SYNTHETIC ALERTS
# --------------------------------------------------

alerts = [
    {
        "detection_id": "DET-003",
        "risk_id": "R-003",
        "severity": "High",
        "title": "Unauthorized Payment Configuration Change",
        "username": "test.admin",
        "asset_id": "PAY-CORE-01",
        "source_ip": "198.51.100.77",
        "event_ids": ["SYN-EVT-001"],
        "description": "Synthetic configuration change requiring investigation.",
        "mitre_attack": [],
        "status": "Requires Investigation",
        "alert_id": "ALERT-DET-003-TEST-0001"
    },
    {
        "detection_id": "DET-004",
        "risk_id": "R-004",
        "severity": "High",
        "title": "Suspicious Ledger Modification",
        "username": "test.admin",
        "asset_id": "PAY-CORE-02",
        "source_ip": "198.51.100.77",
        "event_ids": ["SYN-EVT-002"],
        "description": "Synthetic ledger modification requiring investigation.",
        "mitre_attack": ["T1565.001"],
        "status": "Requires Investigation",
        "alert_id": "ALERT-DET-004-TEST-0001"
    }
]


# --------------------------------------------------
# 3. TEST REPORTING
# --------------------------------------------------

passed = 0
failed = 0


def report_test(name, condition):
    global passed, failed

    if condition:
        print(f"PASS | {name}")
        passed += 1
    else:
        print(f"FAIL | {name}")
        failed += 1


print("=" * 55)
print("KILIPAY COMPLETE INCIDENT MANAGEMENT TEST")
print("=" * 55)


# --------------------------------------------------
# 4. ALERT MANAGEMENT
# --------------------------------------------------

managed_alerts, rejected_alerts = manage_alerts(alerts)

report_test(
    "Alert management accepts both alerts",
    len(managed_alerts) == 2 and len(rejected_alerts) == 0
)


# --------------------------------------------------
# 5. INCIDENT CORRELATION
# --------------------------------------------------

incidents, uncorrelated_alerts = correlate_alerts(
    managed_alerts,
    events
)

report_test(
    "Correlation creates one incident",
    len(incidents) == 1
    and len(uncorrelated_alerts) == 0
)


# --------------------------------------------------
# 6. INCIDENT RESPONSE
# --------------------------------------------------

response_plans, rejected_incidents = prepare_response_plans(
    incidents
)

report_test(
    "Incident response plan is generated",
    len(response_plans) == 1
    and len(rejected_incidents) == 0
)


if response_plans:
    plan = response_plans[0]

    report_test(
        "High incident receives Urgent priority",
        plan["priority"] == "Urgent"
        and plan["escalation_required"] is True
    )


# --------------------------------------------------
# 7. INCIDENT REPORTING
# --------------------------------------------------

reports, rejected_reports = generate_incident_reports(
    incidents,
    response_plans,
    managed_alerts
)

report_test(
    "Incident report is generated",
    len(reports) == 1
    and len(rejected_reports) == 0
)


if reports:
    report = reports[0]

    report_test(
        "Both alert references are preserved",
        len(report["related_alerts"]) == 2
    )

    report_test(
        "Both event evidence references are preserved",
        len(report["evidence_event_ids"]) == 2
    )

    report_test(
        "Report preserves escalation decision",
        report["priority"] == "Urgent"
        and report["escalation_required"] is True
    )


# --------------------------------------------------
# 8. FINAL SUMMARY
# --------------------------------------------------

print("\nCOMPLETE INCIDENT MANAGEMENT SUMMARY")
print("-" * 40)

print(f"Managed alerts: {len(managed_alerts)}")
print(f"Incidents created: {len(incidents)}")
print(f"Response plans: {len(response_plans)}")
print(f"Incident reports: {len(reports)}")

print(f"\nTests passed: {passed}")
print(f"Tests failed: {failed}")

if failed == 0:
    print("\nALL END-TO-END TESTS PASSED")
else:
    print("\nSOME END-TO-END TESTS FAILED")
