
from datetime import datetime, timedelta, timezone
import sys

from detection import (
    detect_repeated_authentication_failures,
    detect_payment_configuration_changes,
)


def make_auth_events(count, interval_minutes):
    """Create synthetic failed authentication events."""

    start = datetime(2026, 11, 23, 10, 0, tzinfo=timezone.utc)

    events = []

    for number in range(count):
        timestamp = start + timedelta(
            minutes=number * interval_minutes
        )

        events.append({
            "event_id": f"BOUNDARY-AUTH-{number + 1:03}",
            "timestamp": timestamp.isoformat(),
            "asset_id": "AUTH-GW-01",
            "event_type": "authentication",
            "username": "admin",
            "source_ip": "192.0.2.100",
            "result": "failure",
        })

    return events


def make_config_event(
    username,
    authorized=None,
    is_privileged=False,
):
    """Create a synthetic payment configuration event."""

    event = {
        "event_id": "BOUNDARY-CONFIG-001",
        "timestamp": "2026-11-23T10:00:00+00:00",
        "asset_id": "PAY-CORE-01",
        "event_type": "configuration_change",
        "username": username,
        "source_ip": "192.0.2.101",
        "result": "success",
        "is_privileged": is_privileged,
    }

    if authorized is not None:
        event["authorized"] = authorized

    return event


def run_test(name, condition):
    status = "PASS" if condition else "FAIL"
    print(f"{status} | {name}")
    return condition


def main():
    print("=" * 55)
    print("KILIPAY DETECTION BOUNDARY TESTS")
    print("=" * 55)

    results = []

    # Test 1: Four failures must not trigger DET-001.
    events = make_auth_events(4, 1)
    alerts = detect_repeated_authentication_failures(events)

    results.append(
        run_test(
            "Four failed logins do not trigger an alert",
            len(alerts) == 0,
        )
    )

    # Test 2: Five failures within four minutes must trigger DET-001.
    events = make_auth_events(5, 1)
    alerts = detect_repeated_authentication_failures(events)

    results.append(
        run_test(
            "Five failed logins within five minutes trigger an alert",
            any(a["detection_id"] == "DET-001" for a in alerts),
        )
    )

    # Test 3: Five failures spread across eight minutes
    # must not trigger the five-minute threshold.
    events = make_auth_events(5, 2)
    alerts = detect_repeated_authentication_failures(events)

    results.append(
        run_test(
            "Five failed logins across eight minutes do not trigger an alert",
            len(alerts) == 0,
        )
    )

    # Test 4: Authorized and expected privileged change
    # must not trigger DET-003.
    event = make_config_event(
        username="platform.admin",
        authorized=True,
        is_privileged=True,
    )

    alerts = detect_payment_configuration_changes([event])

    results.append(
        run_test(
            "Authorized payment configuration change is not alerted",
            len(alerts) == 0,
        )
    )

    # Test 5: Unknown account with no authorization record
    # must trigger DET-003.
    event = make_config_event(
        username="unknown.user",
        authorized=None,
        is_privileged=False,
    )

    alerts = detect_payment_configuration_changes([event])

    results.append(
        run_test(
            "Unexpected configuration change without authorization is alerted",
            any(a["detection_id"] == "DET-003" for a in alerts),
        )
    )

    passed = sum(results)
    failed = len(results) - passed

    print("\nBOUNDARY TEST SUMMARY")
    print("-" * 30)
    print(f"Tests passed: {passed}")
    print(f"Tests failed: {failed}")

    if failed:
        print("BOUNDARY TESTS REQUIRE REVIEW")
        sys.exit(1)

    print("ALL BOUNDARY TESTS PASSED")


if __name__ == "__main__":
    main()
