
from datetime import datetime


# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

CORRELATION_WINDOW_MINUTES = 10

SEVERITY_PRIORITY = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


# --------------------------------------------------
# 2. TIMESTAMP PROCESSING
# --------------------------------------------------

def parse_timestamp(value):
    """Convert an ISO timestamp into a timezone-aware datetime."""

    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None

    if timestamp.tzinfo is None:
        return None

    return timestamp


def get_alert_timestamps(alert, event_lookup):
    """Find timestamps belonging to an alert's source events."""

    timestamps = []

    for event_id in alert.get("event_ids", []):

        event = event_lookup.get(event_id)

        if not event:
            continue

        timestamp = parse_timestamp(event.get("timestamp"))

        if timestamp is not None:
            timestamps.append(timestamp)

    return timestamps


# --------------------------------------------------
# 3. ALERT CORRELATION
# --------------------------------------------------

def compare_alerts(
    alert_a,
    alert_b,
    event_lookup,
    window_minutes=CORRELATION_WINDOW_MINUTES
):
    """Determine whether two alerts have supporting correlation evidence."""

    # Check for shared underlying event evidence.
    shared_event_ids = (
        set(alert_a.get("event_ids", []))
        & set(alert_b.get("event_ids", []))
    )

    if shared_event_ids:
        return True, "Shared event evidence"

    # Compare usernames and source IP addresses.
    username_a = alert_a.get("username", "").strip().casefold()
    username_b = alert_b.get("username", "").strip().casefold()

    source_ip_a = alert_a.get("source_ip", "").strip()
    source_ip_b = alert_b.get("source_ip", "").strip()

    if (
        not username_a
        or username_a == "unknown"
        or username_a != username_b
        or not source_ip_a
        or source_ip_a != source_ip_b
    ):
        return False, None

    # Retrieve timestamps for both alerts.
    timestamps_a = get_alert_timestamps(
        alert_a,
        event_lookup
    )

    timestamps_b = get_alert_timestamps(
        alert_b,
        event_lookup
    )

    # Check whether their timestamps fall within the window.
    for time_a in timestamps_a:
        for time_b in timestamps_b:

            difference = abs(
                (time_a - time_b).total_seconds()
            )

            if difference <= window_minutes * 60:
                return (
                    True,
                    f"Same username and source IP within {window_minutes} minutes"
                )

    return False, None


# --------------------------------------------------
# 4. INCIDENT CORRELATION
# --------------------------------------------------

def correlate_alerts(
    alerts,
    events,
    window_minutes=CORRELATION_WINDOW_MINUTES
):
    """Group alerts connected by the configured correlation criteria."""

    # Create an event lookup dictionary.
    event_lookup = {
        event["event_id"]: event
        for event in events
        if isinstance(event, dict)
        and isinstance(event.get("event_id"), str)
    }

    # Build relationships between alerts.
    relationships = {
        index: set()
        for index in range(len(alerts))
    }

    correlation_reasons = []

    for first_index in range(len(alerts)):

        for second_index in range(first_index + 1, len(alerts)):

            is_related, reason = compare_alerts(
                alerts[first_index],
                alerts[second_index],
                event_lookup,
                window_minutes
            )

            if is_related:

                relationships[first_index].add(second_index)
                relationships[second_index].add(first_index)

                correlation_reasons.append((
                    first_index,
                    second_index,
                    reason
                ))

    # Find connected groups of related alerts.
    visited = set()
    incidents = []
    correlated_indices = set()

    for start_index in range(len(alerts)):

        if start_index in visited:
            continue

        if not relationships[start_index]:
            continue

        stack = [start_index]
        group_indices = []

        while stack:

            current_index = stack.pop()

            if current_index in visited:
                continue

            visited.add(current_index)
            group_indices.append(current_index)

            for related_index in relationships[current_index]:

                if related_index not in visited:
                    stack.append(related_index)

        # Only groups containing two or more alerts become incidents.
        if len(group_indices) < 2:
            continue

        correlated_indices.update(group_indices)

        group_alerts = [
            alerts[index]
            for index in group_indices
        ]

        group_alert_ids = [
            alert["alert_id"]
            for alert in group_alerts
        ]

        group_reasons = []

        for first, second, reason in correlation_reasons:

            if (
                first in group_indices
                and second in group_indices
                and reason not in group_reasons
            ):
                group_reasons.append(reason)

        # Determine the highest severity in the group.
        highest_severity = max(
            (
                alert["severity"]
                for alert in group_alerts
            ),
            key=lambda severity: SEVERITY_PRIORITY.get(
                severity, 0
            )
        )

        incidents.append({
            "incident_id": f"INC-{len(incidents) + 1:04d}",
            "alert_ids": group_alert_ids,
            "detection_ids": [
                alert["detection_id"]
                for alert in group_alerts
            ],
            "severity": highest_severity,
            "status": "Requires Investigation",
            "correlation_reasons": group_reasons
        })

    # Preserve alerts that did not meet correlation criteria.
    uncorrelated_alerts = [
        alert
        for index, alert in enumerate(alerts)
        if index not in correlated_indices
    ]

    return incidents, uncorrelated_alerts
