
import json
from pathlib import Path

from alert_manager import manage_alerts, update_alert_status


# --------------------------------------------------
# 1. LOAD EXISTING ALERTS
# --------------------------------------------------

with Path("output/alerts.json").open("r", encoding="utf-8") as file:
    alerts = json.load(file)


print("=" * 45)
print("KILIPAY ALERT MANAGER TESTS")
print("=" * 45)


# --------------------------------------------------
# 2. TEST ACTUAL ALERTS
# --------------------------------------------------

managed_alerts, rejected_alerts = manage_alerts(alerts)

print("\nTEST 1: Process existing alerts")

print(f"Accepted alerts: {len(managed_alerts)}")
print(f"Rejected alerts: {len(rejected_alerts)}")

if len(managed_alerts) == 3 and len(rejected_alerts) == 0:
    print("PASS | All existing alerts accepted")
else:
    print("FAIL | Unexpected alert validation result")


# --------------------------------------------------
# 3. TEST DUPLICATE ALERT IDs
# --------------------------------------------------

duplicate_data = alerts + [alerts[0].copy()]

managed, rejected = manage_alerts(duplicate_data)

print("\nTEST 2: Duplicate alert ID")

if len(managed) == 3 and len(rejected) == 1:
    print("PASS | Duplicate alert ID rejected")
    print(f"Reason: {rejected[0]['reason']}")
else:
    print("FAIL | Duplicate alert handling incorrect")


# --------------------------------------------------
# 4. TEST INVALID SEVERITY
# --------------------------------------------------

invalid_alert = alerts[0].copy()
invalid_alert["severity"] = "Severe"

managed, rejected = manage_alerts([invalid_alert])

print("\nTEST 3: Invalid severity")

if len(managed) == 0 and len(rejected) == 1:
    print("PASS | Invalid severity rejected")
    print(f"Reason: {rejected[0]['reason']}")
else:
    print("FAIL | Invalid severity was not rejected")


# --------------------------------------------------
# 5. TEST ALERT STATUS UPDATE
# --------------------------------------------------

test_alerts = [alert.copy() for alert in managed_alerts]

target_id = test_alerts[0]["alert_id"]

success, message = update_alert_status(
    test_alerts,
    target_id,
    "Under Investigation"
)

print("\nTEST 4: Update alert status")

if success and test_alerts[0]["status"] == "Under Investigation":
    print("PASS | Alert status updated")
    print(f"New status: {test_alerts[0]['status']}")
else:
    print("FAIL | Alert status update failed")


# --------------------------------------------------
# 6. TEST INVALID STATUS
# --------------------------------------------------

success, message = update_alert_status(
    test_alerts,
    target_id,
    "Investigating"
)

print("\nTEST 5: Invalid status")

if not success:
    print("PASS | Invalid status rejected")
    print(f"Reason: {message}")
else:
    print("FAIL | Invalid status accepted")


# --------------------------------------------------
# 7. TEST UNKNOWN ALERT ID
# --------------------------------------------------

success, message = update_alert_status(
    test_alerts,
    "ALERT-UNKNOWN-9999",
    "Resolved"
)

print("\nTEST 6: Unknown alert ID")

if not success:
    print("PASS | Unknown alert ID handled correctly")
else:
    print("FAIL | Unknown alert ID accepted")


print("\nALERT MANAGER TESTING COMPLETE")
