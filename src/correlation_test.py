
from correlation_engine import correlate_alerts


# --------------------------------------------------
# 1. TEST DATA GENERATORS
# --------------------------------------------------

def make_alert(
    alert_id,
    username,
    source_ip,
    event_ids,
    severity="Medium"
):
    """Create a synthetic security alert."""

    return {
        "alert_id": alert_id,
        "detection_id": "DET-001",
        "username": username,
        "source_ip": source_ip,
        "event_ids": event_ids,
        "severity": severity
    }


def make_event(event_id, timestamp):
    """Create a synthetic security event."""

    return {
        "event_id": event_id,
        "timestamp": timestamp
    }


# --------------------------------------------------
# 2. TEST REPORTING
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
print("KILIPAY INCIDENT CORRELATION TESTS")
print("=" * 50)


# --------------------------------------------------
# 3. TEST SAME USER AND IP WITHIN 10 MINUTES
# --------------------------------------------------

alerts = [
    make_alert(
        "ALERT-001",
        "admin",
        "198.51.100.10",
        ["EVT-001"],
        "Medium"
    ),
    make_alert(
        "ALERT-002",
        "admin",
        "198.51.100.10",
        ["EVT-002"],
        "High"
    )
]

events = [
    make_event("EVT-001", "2026-11-25T10:00:00+00:00"),
    make_event("EVT-002", "2026-11-25T10:07:00+00:00")
]

incidents, uncorrelated = correlate_alerts(alerts, events)

report_test(
    "Same username and IP within 10 minutes are correlated",
    len(incidents) == 1
    and len(incidents[0]["alert_ids"]) == 2
    and incidents[0]["severity"] == "High"
    and len(uncorrelated) == 0
)


# --------------------------------------------------
# 4. TEST DIFFERENT SOURCE IP ADDRESSES
# --------------------------------------------------

alerts = [
    make_alert(
        "ALERT-003",
        "admin",
        "198.51.100.10",
        ["EVT-003"]
    ),
    make_alert(
        "ALERT-004",
        "admin",
        "203.0.113.10",
        ["EVT-004"]
    )
]

events = [
    make_event("EVT-003", "2026-11-25T10:00:00+00:00"),
    make_event("EVT-004", "2026-11-25T10:03:00+00:00")
]

incidents, uncorrelated = correlate_alerts(alerts, events)

report_test(
    "Different source IPs are not correlated by username alone",
    len(incidents) == 0 and len(uncorrelated) == 2
)


# --------------------------------------------------
# 5. TEST ACTIVITY OUTSIDE THE CORRELATION WINDOW
# --------------------------------------------------

alerts = [
    make_alert(
        "ALERT-005",
        "admin",
        "198.51.100.20",
        ["EVT-005"]
    ),
    make_alert(
        "ALERT-006",
        "admin",
        "198.51.100.20",
        ["EVT-006"]
    )
]

events = [
    make_event("EVT-005", "2026-11-25T10:00:00+00:00"),
    make_event("EVT-006", "2026-11-25T10:12:00+00:00")
]

incidents, uncorrelated = correlate_alerts(alerts, events)

report_test(
    "Alerts outside the 10-minute window are not correlated",
    len(incidents) == 0 and len(uncorrelated) == 2
)


# --------------------------------------------------
# 6. TEST SHARED EVENT EVIDENCE
# --------------------------------------------------

alerts = [
    make_alert(
        "ALERT-007",
        "admin",
        "198.51.100.30",
        ["EVT-007"]
    ),
    make_alert(
        "ALERT-008",
        "different.user",
        "203.0.113.30",
        ["EVT-007"]
    )
]

incidents, uncorrelated = correlate_alerts(alerts, [])

report_test(
    "Alerts referencing the same event are correlated",
    len(incidents) == 1
    and len(incidents[0]["alert_ids"]) == 2
    and len(uncorrelated) == 0
)


# --------------------------------------------------
# 7. TEST COMPLETELY UNRELATED ALERTS
# --------------------------------------------------

alerts = [
    make_alert(
        "ALERT-009",
        "user.one",
        "198.51.100.40",
        ["EVT-009"]
    ),
    make_alert(
        "ALERT-010",
        "user.two",
        "203.0.113.40",
        ["EVT-010"]
    )
]

events = [
    make_event("EVT-009", "2026-11-25T10:00:00+00:00"),
    make_event("EVT-010", "2026-11-25T10:02:00+00:00")
]

incidents, uncorrelated = correlate_alerts(alerts, events)

report_test(
    "Unrelated alerts remain separate",
    len(incidents) == 0 and len(uncorrelated) == 2
)


# --------------------------------------------------
# 8. FINAL SUMMARY
# --------------------------------------------------

print("\nCORRELATION TEST SUMMARY")
print("-" * 35)
print(f"Tests passed: {passed}")
print(f"Tests failed: {failed}")

if failed == 0:
    print("ALL CORRELATION TESTS PASSED")
else:
    print("SOME CORRELATION TESTS FAILED")
