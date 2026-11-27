

from datetime import datetime, timedelta, time
from collections import defaultdict


# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

DETECTION_THRESHOLDS = {
    "failed_login_threshold": 5,
    "authentication_window_minutes": 5,
    "multiple_account_threshold": 3,
    "multiple_account_window_minutes": 10,
    "successful_login_window_minutes": 10,
    "business_start": time(8, 0),
    "business_end": time(18, 0),
}

ASSET_CRITICALITY = {
    "AUTH-GW-01": "Critical",
    "PAY-CORE-01": "Critical",
    "PAY-CORE-02": "Critical",
    "ADM-JUMP-01": "Critical",
    "WORK-POOL-01": "Medium",
}

RISK_MAPPING = {
    "DET-001": "R-001",
    "DET-002": "R-002",
    "DET-003": "R-003",
    "DET-004": "R-004",
    "DET-005": "R-005",
    "DET-006": "R-006",
    "DET-007": "R-007",
}

PRIVILEGED_ACCOUNTS = {
    "admin",
    "soc.admin",
    "security.admin",
    "root",
}


# --------------------------------------------------
# 2. COMMON HELPER FUNCTIONS
# --------------------------------------------------

def parse_timestamp(event):
    """Convert an event timestamp into a datetime object."""

    timestamp = event["timestamp"].replace("Z", "+00:00")

    return datetime.fromisoformat(timestamp)


def create_alert(
    detection_id,
    severity,
    title,
    event,
    description,
    mitre_attack=None
):
    """Create a consistent security alert."""

    return {
        "detection_id": detection_id,
        "risk_id": RISK_MAPPING[detection_id],
        "severity": severity,
        "title": title,
        "username": event.get("username", "Unknown"),
        "asset_id": event.get("asset_id", "Unknown"),
        "source_ip": event.get("source_ip", ""),
        "event_ids": [event.get("event_id", "Unknown")],
        "description": description,
        "mitre_attack": mitre_attack or [],
        "status": "Requires Investigation",
    }


def assign_alert_ids(alerts):
    """Assign reproducible identifiers to alerts."""

    counters = defaultdict(int)

    for alert in alerts:
        detection_id = alert["detection_id"]

        counters[detection_id] += 1

        alert["alert_id"] = (
            f"ALERT-{detection_id}-"
            f"{counters[detection_id]:04d}"
        )

    return alerts


# --------------------------------------------------
# 3. DET-001: REPEATED AUTHENTICATION FAILURES
# --------------------------------------------------

def detect_repeated_authentication_failures(events):

    alerts = []

    failures = [
        event for event in events
        if event.get("event_type") == "authentication"
        and event.get("result", "").lower() == "failure"
    ]

    grouped = defaultdict(list)

    # Group failures by username and source IP.
    for event in failures:
        key = (
            event.get("username"),
            event.get("source_ip")
        )

        grouped[key].append(event)

    threshold = DETECTION_THRESHOLDS["failed_login_threshold"]

    window = timedelta(
        minutes=DETECTION_THRESHOLDS[
            "authentication_window_minutes"
        ]
    )

    success_window = timedelta(
        minutes=DETECTION_THRESHOLDS[
            "successful_login_window_minutes"
        ]
    )

    # Check repeated failures against one account.
    for (username, source_ip), attempts in grouped.items():

        attempts.sort(key=parse_timestamp)

        for index, first in enumerate(attempts):

            start = parse_timestamp(first)

            matching = [
                attempt for attempt in attempts[index:]
                if parse_timestamp(attempt) - start <= window
            ]

            if len(matching) < threshold:
                continue

            last_failure_time = parse_timestamp(matching[-1])

            successful_login = any(
                event.get("event_type") == "authentication"
                and event.get("username") == username
                and event.get("source_ip") == source_ip
                and event.get("result", "").lower() == "success"
                and timedelta(0) < (
                    parse_timestamp(event) - last_failure_time
                ) <= success_window
                for event in events
            )

            severity = "High" if successful_login else "Medium"

            # Repeated attempts against one account support
            # password-guessing detection.
            mitre_mapping = ["T1110", "T1110.001"]

            alert = create_alert(
                "DET-001",
                severity,
                "Repeated Authentication Failures",
                first,
                (
                    f"{len(matching)} failed authentication attempts "
                    f"for {username} from {source_ip} within five minutes."
                ),
                mitre_mapping,
            )

            alert["event_ids"] = [
                event["event_id"] for event in matching
            ]

            if successful_login:
                alert["description"] += (
                    " A successful authentication followed the failures."
                )

            alerts.append(alert)

            # One alert per username/source IP group.
            break

    # Check whether one source IP is failing authentication
    # against multiple usernames.
    by_ip = defaultdict(list)

    for event in failures:
        by_ip[event.get("source_ip")].append(event)

    multiple_account_window = timedelta(
        minutes=DETECTION_THRESHOLDS[
            "multiple_account_window_minutes"
        ]
    )

    for source_ip, attempts in by_ip.items():

        attempts.sort(key=parse_timestamp)

        for index, first in enumerate(attempts):

            start = parse_timestamp(first)

            matching = [
                event for event in attempts[index:]
                if parse_timestamp(event) - start
                <= multiple_account_window
            ]

            usernames = {
                event.get("username") for event in matching
            }

            if len(usernames) < DETECTION_THRESHOLDS[
                "multiple_account_threshold"
            ]:
                continue

            alert = create_alert(
                "DET-001",
                "Medium",
                "Multiple Account Authentication Failures",
                first,
                (
                    f"{len(usernames)} different usernames received "
                    f"failed authentication attempts from {source_ip} "
                    f"within ten minutes."
                ),
                ["T1110", "T1110.003"],
            )

            alert["event_ids"] = [
                event["event_id"] for event in matching
            ]

            alerts.append(alert)
            break

    return alerts


# --------------------------------------------------
# 4. DET-002: SUSPICIOUS PRIVILEGED ACCOUNT ACTIVITY
# --------------------------------------------------

def detect_privileged_activity(events):

    alerts = []

    authentication_events = [
        event for event in events
        if event.get("event_type") == "authentication"
        and event.get("result", "").lower() == "success"
    ]

    administrative_events = [
        event for event in events
        if event.get("event_type") in (
            "privileged_activity",
            "configuration_change",
            "administrative_activity",
        )
    ]

    for event in administrative_events:

        username = event.get("username", "")

        is_privileged = (
            event.get("is_privileged", False)
            or username in PRIVILEGED_ACCOUNTS
        )

        if not is_privileged:
            continue

        timestamp = parse_timestamp(event)
        event_time = timestamp.time()

        outside_hours = (
            event_time < DETECTION_THRESHOLDS["business_start"]
            or event_time >= DETECTION_THRESHOLDS["business_end"]
        )

        reasons = []

        if outside_hours:
            reasons.append("Activity outside business hours")

        if event.get("unexpected_access", False):
            reasons.append(
                "Unexpected privileged access to a monitored asset"
            )

        if event.get("unusual_admin_activity", False):
            reasons.append("Unusual administrative activity")

        # Check for a successful privileged authentication
        # shortly before the administrative activity.
        related_authentication = [
            auth_event
            for auth_event in authentication_events
            if auth_event.get("username") == username
            and timedelta(0) <= (
                timestamp - parse_timestamp(auth_event)
            ) <= timedelta(minutes=10)
        ]

        if related_authentication:
            reasons.append(
                "Privileged authentication followed by administrative activity"
            )

        if not reasons:
            continue

        # Only map valid-account abuse when the event contains
        # supporting evidence of misuse.
        mitre_mapping = []

        if event.get("valid_account_misuse", False):
            mitre_mapping.append("T1078")

        if (
            event.get("account_settings_changed", False)
            or event.get("event_type") == "account_change"
        ):
            mitre_mapping.append("T1098")

        alert = create_alert(
            "DET-002",
            "High",
            "Suspicious Privileged Account Activity",
            event,
            "; ".join(reasons),
            mitre_mapping,
        )

        if related_authentication:
            alert["event_ids"] = [
                auth_event["event_id"]
                for auth_event in related_authentication
            ] + [event["event_id"]]

        alerts.append(alert)

    return alerts


# --------------------------------------------------
# 5. DET-003: PAYMENT CONFIGURATION CHANGES
# --------------------------------------------------


def detect_payment_configuration_changes(events):
    alerts = []

    for event in events:
        if event.get("event_type") != "configuration_change":
            continue

        if event.get("asset_id") != "PAY-CORE-01":
            continue

        username = event.get("username", "")

        is_privileged = (
            event.get("is_privileged", False)
            or username in PRIVILEGED_ACCOUNTS
        )

        has_authorization = event.get("authorized") is True
        unexpected_change = event.get("unexpected_change", False)
        unexpected_account = event.get("unexpected_account", False)

        # A fully authorized and expected change by a
        # recognized privileged account is considered benign.
        if (
            has_authorization
            and not unexpected_change
            and not unexpected_account
            and is_privileged
        ):
            continue

        alerts.append(
            create_alert(
                "DET-003",
                "High",
                "Unauthorized Payment Configuration Change",
                event,
                (
                    "A payment configuration change was detected "
                    "without sufficient evidence of authorization "
                    "and expected administrative activity."
                ),
                (
                    ["T1098"]
                    if event.get("account_settings_changed", False)
                    else []
                ),
            )
        )

    return alerts




# --------------------------------------------------
# 6. DET-004: SUSPICIOUS LEDGER MODIFICATION
# --------------------------------------------------

def detect_ledger_modifications(events):

    alerts = []

    for event in events:

        if event.get("event_type") != "ledger_modification":
            continue

        if event.get("asset_id") != "PAY-CORE-02":
            continue

        has_authorization = event.get("authorized") is True

        unexpected_account = event.get(
            "unexpected_account",
            False
        )

        account_not_authorized = (
            event.get("account_authorized") is False
        )

        if has_authorization and not unexpected_account:
            continue

        if (
            has_authorization
            and not account_not_authorized
        ):
            continue

        if (
            not has_authorization
            or unexpected_account
            or account_not_authorized
        ):
            alerts.append(
                create_alert(
                    "DET-004",
                    "High",
                    "Suspicious Ledger Modification",
                    event,
                    (
                        "A ledger modification was associated with "
                        "an unexpected or unauthorized account, or "
                        "no matching simulated authorization was recorded."
                    ),
                    ["T1565.001"],
                )
            )

    return alerts


# --------------------------------------------------
# 7. DET-005: SUSPICIOUS EMPLOYEE ENDPOINT ACTIVITY
# --------------------------------------------------

def detect_endpoint_activity(events):

    alerts = []

    for event in events:

        if event.get("asset_id") != "WORK-POOL-01":
            continue

        if event.get("event_type") != "endpoint_activity":
            continue

        unusual_activity = event.get("unusual_activity", False)
        unexpected_access = event.get("unexpected_access", False)

        if not unusual_activity and not unexpected_access:
            continue

        mitre_mapping = []

        # T1078 is included only when valid-account misuse
        # is explicitly supported by the event evidence.
        if event.get("valid_account_misuse", False):
            mitre_mapping.append("T1078")

        alerts.append(
            create_alert(
                "DET-005",
                "Medium",
                "Suspicious Employee Endpoint Activity",
                event,
                (
                    "Unusual or unexpected employee endpoint activity "
                    "requires additional analyst investigation."
                ),
                mitre_mapping,
            )
        )

    return alerts


# --------------------------------------------------
# 8. DET-006: TELEMETRY INTEGRITY AND VISIBILITY
# --------------------------------------------------

def detect_telemetry_gaps(rejected_events):

    alerts = []

    for item in rejected_events:

        event = item.get("event", {})

        asset_id = event.get("asset_id", "Unknown")

        severity = (
            "High"
            if ASSET_CRITICALITY.get(asset_id) == "Critical"
            else "Medium"
        )

        alerts.append({
            "detection_id": "DET-006",
            "risk_id": RISK_MAPPING["DET-006"],
            "severity": severity,
            "title": "Security Telemetry Validation Failure",
            "username": event.get("username", "Unknown"),
            "asset_id": asset_id,
            "source_ip": event.get("source_ip", ""),
            "event_ids": [
                event.get("event_id", "Unknown")
            ],
            "description": item.get(
                "reason",
                "Telemetry validation failed."
            ),
            "mitre_attack": [],
            "status": "Requires Investigation",
        })

    return alerts


# --------------------------------------------------
# 9. RUN DETECTION RULES
# --------------------------------------------------

def run_all_detections(events, rejected_events=None):

    if rejected_events is None:
        rejected_events = []

    alerts = []

    alerts.extend(
        detect_repeated_authentication_failures(events)
    )

    alerts.extend(
        detect_privileged_activity(events)
    )

    alerts.extend(
        detect_payment_configuration_changes(events)
    )

    alerts.extend(
        detect_ledger_modifications(events)
    )

    alerts.extend(
        detect_endpoint_activity(events)
    )

    alerts.extend(
        detect_telemetry_gaps(rejected_events)
    )

    return assign_alert_ids(alerts)
