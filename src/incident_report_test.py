
from incident_report import generate_incident_reports


# --------------------------------------------------
# 1. CREATE SYNTHETIC ALERTS
# --------------------------------------------------

alerts = [
    {
        "alert_id": "ALERT-SYN-001",
        "detection_id": "DET-003",
        "title": "Unauthorized Payment Configuration Change",
        "severity": "High",
        "asset_id": "PAY-CORE-01",
        "username": "test.admin",
        "source_ip": "198.51.100.77",
        "event_ids": ["SYN-EVT-001"]
    },
    {
        "alert_id": "ALERT-SYN-002",
        "detection_id": "DET-004",
        "title": "Suspicious Ledger Modification",
        "severity": "High",
        "asset_id": "PAY-CORE-02",
        "username": "test.admin",
        "source_ip": "198.51.100.77",
        "event_ids": ["SYN-EVT-002"]
    }
]


# --------------------------------------------------
# 2. CREATE SYNTHETIC INCIDENT
# --------------------------------------------------

incidents = [
    {
        "incident_id": "INC-0001",
        "alert_ids": [
            "ALERT-SYN-001",
            "ALERT-SYN-002"
        ],
        "detection_ids": [
            "DET-003",
            "DET-004"
        ],
        "severity": "High",
        "status": "Requires Investigation",
        "correlation_reasons": [
            "Same username and source IP within 10 minutes"
        ]
    }
]


# --------------------------------------------------
# 3. CREATE RESPONSE PLAN
# --------------------------------------------------

response_plans = [
    {
        "incident_id": "INC-0001",
        "alert_ids": [
            "ALERT-SYN-001",
            "ALERT-SYN-002"
        ],
        "severity": "High",
        "priority": "Urgent",
        "escalation_required": True,
        "assigned_team": "Security Operations Team",
        "response_status": "Pending Analyst Review",
        "recommended_actions": [
            "Verify payment configuration authorization.",
            "Review ledger modification evidence.",
            "Preserve relevant audit records."
        ]
    }
]


# --------------------------------------------------
# 4. TEST REPORT GENERATION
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


print("=" * 50)
print("KILIPAY INCIDENT REPORT TESTS")
print("=" * 50)


# Test 1: Generate an incident report.
reports, rejected = generate_incident_reports(
    incidents,
    response_plans,
    alerts
)

report_test(
    "Valid incident report generated",
    len(reports) == 1 and len(rejected) == 0
)


# Test 2: Verify incident identification.
if reports:
    report_test(
        "Incident and report IDs are correct",
        reports[0]["report_id"] == "REPORT-INC-0001"
        and reports[0]["incident_id"] == "INC-0001"
    )

    # Test 3: Verify evidence references.
    report_test(
        "All underlying event references are preserved",
        reports[0]["evidence_event_ids"] == [
            "SYN-EVT-001",
            "SYN-EVT-002"
        ]
    )

    # Test 4: Verify related alerts.
    report_test(
        "Both related alerts appear in the report",
        len(reports[0]["related_alerts"]) == 2
    )

    # Test 5: Verify response information.
    report_test(
        "Response priority and escalation are preserved",
        reports[0]["priority"] == "Urgent"
        and reports[0]["escalation_required"] is True
    )
else:
    report_test("Incident and report IDs are correct", False)
    report_test("Evidence references are preserved", False)
    report_test("Both related alerts appear in report", False)
    report_test("Response information is preserved", False)


# --------------------------------------------------
# 5. TEST MISSING RESPONSE PLAN
# --------------------------------------------------

reports, rejected = generate_incident_reports(
    incidents,
    [],
    alerts
)

report_test(
    "Incident without a response plan is rejected",
    len(reports) == 0 and len(rejected) == 1
)


# --------------------------------------------------
# 6. TEST MISSING ALERT EVIDENCE
# --------------------------------------------------

missing_alert_incident = [
    {
        "incident_id": "INC-0002",
        "alert_ids": ["ALERT-MISSING"],
        "detection_ids": ["DET-003"],
        "severity": "High",
        "status": "Requires Investigation"
    }
]

missing_alert_plan = [
    {
        "incident_id": "INC-0002",
        "priority": "Urgent",
        "escalation_required": True,
        "assigned_team": "Security Operations Team",
        "response_status": "Pending Analyst Review",
        "recommended_actions": ["Review available evidence."]
    }
]

reports, rejected = generate_incident_reports(
    missing_alert_incident,
    missing_alert_plan,
    alerts
)

report_test(
    "Missing alert evidence is rejected",
    len(reports) == 0 and len(rejected) == 1
)


# --------------------------------------------------
# 7. TEST DUPLICATE INCIDENT IDs
# --------------------------------------------------

duplicate_incidents = incidents + [incidents[0].copy()]

reports, rejected = generate_incident_reports(
    duplicate_incidents,
    response_plans,
    alerts
)

report_test(
    "Duplicate incident IDs are rejected",
    len(reports) == 1 and len(rejected) == 1
)


# --------------------------------------------------
# 8. FINAL SUMMARY
# --------------------------------------------------

print("\nINCIDENT REPORT TEST SUMMARY")
print("-" * 40)
print(f"Tests passed: {passed}")
print(f"Tests failed: {failed}")

if failed == 0:
    print("ALL INCIDENT REPORT TESTS PASSED")
else:
    print("SOME INCIDENT REPORT TESTS FAILED")
