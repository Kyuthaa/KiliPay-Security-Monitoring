
from remediation import (
    prepare_response_plans,
    update_response_status
)


# --------------------------------------------------
# 1. SYNTHETIC INCIDENT DATA
# --------------------------------------------------

def make_incident(incident_id, detection_ids, severity):
    """Create a synthetic incident for testing."""

    return {
        "incident_id": incident_id,
        "alert_ids": ["ALERT-001", "ALERT-002"],
        "detection_ids": detection_ids,
        "severity": severity,
        "status": "Requires Investigation"
    }


# Test incidents
critical_incident = make_incident(
    "INC-0001",
    ["DET-004"],
    "Critical"
)

high_incident = make_incident(
    "INC-0002",
    ["DET-003"],
    "High"
)

medium_incident = make_incident(
    "INC-0003",
    ["DET-001"],
    "Medium"
)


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
print("KILIPAY INCIDENT RESPONSE TESTS")
print("=" * 50)


# --------------------------------------------------
# 3. TEST RESPONSE PLAN GENERATION
# --------------------------------------------------

incidents = [
    critical_incident,
    high_incident,
    medium_incident
]

response_plans, rejected = prepare_response_plans(incidents)


# Test 1: All valid incidents
report_test(
    "All valid incidents produce response plans",
    len(response_plans) == 3 and len(rejected) == 0
)


# Test 2: Critical incident priority
critical_plan = response_plans[0]

report_test(
    "Critical incident receives Immediate priority",
    critical_plan["priority"] == "Immediate"
    and critical_plan["escalation_required"] is True
)


# Test 3: High incident priority
high_plan = response_plans[1]

report_test(
    "High incident receives Urgent priority",
    high_plan["priority"] == "Urgent"
    and high_plan["escalation_required"] is True
)


# Test 4: Medium incident priority
medium_plan = response_plans[2]

report_test(
    "Medium incident receives Standard priority",
    medium_plan["priority"] == "Standard"
    and medium_plan["escalation_required"] is False
)


# Test 5: Response recommendations
report_test(
    "Response recommendations are generated",
    len(critical_plan["recommended_actions"]) > 0
)


# --------------------------------------------------
# 4. TEST INVALID INCIDENT
# --------------------------------------------------

invalid_incident = {
    "incident_id": "INC-INVALID",
    "severity": "High"
}

plans, rejected = prepare_response_plans([invalid_incident])

report_test(
    "Incomplete incident record is rejected",
    len(plans) == 0 and len(rejected) == 1
)


# --------------------------------------------------
# 5. TEST DUPLICATE INCIDENT IDs
# --------------------------------------------------

duplicate_incidents = [
    make_incident("INC-0004", ["DET-001"], "Medium"),
    make_incident("INC-0004", ["DET-003"], "High")
]

plans, rejected = prepare_response_plans(duplicate_incidents)

report_test(
    "Duplicate incident IDs are rejected",
    len(plans) == 1 and len(rejected) == 1
)


# --------------------------------------------------
# 6. TEST RESPONSE STATUS UPDATE
# --------------------------------------------------

success, message = update_response_status(
    response_plans,
    "INC-0001",
    "Under Investigation"
)

report_test(
    "Valid response status update succeeds",
    success is True
    and response_plans[0]["response_status"] == "Under Investigation"
)


# --------------------------------------------------
# 7. TEST INVALID RESPONSE STATUS
# --------------------------------------------------

success, message = update_response_status(
    response_plans,
    "INC-0001",
    "Investigating"
)

report_test(
    "Invalid response status is rejected",
    success is False
)


# --------------------------------------------------
# 8. TEST UNKNOWN INCIDENT ID
# --------------------------------------------------

success, message = update_response_status(
    response_plans,
    "INC-9999",
    "Resolved"
)

report_test(
    "Unknown incident ID is handled correctly",
    success is False
)


# --------------------------------------------------
# 9. FINAL SUMMARY
# --------------------------------------------------

print("\nINCIDENT RESPONSE TEST SUMMARY")
print("-" * 40)
print(f"Tests passed: {passed}")
print(f"Tests failed: {failed}")

if failed == 0:
    print("ALL INCIDENT RESPONSE TESTS PASSED")
else:
    print("SOME INCIDENT RESPONSE TESTS FAILED")
