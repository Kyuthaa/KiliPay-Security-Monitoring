
# --------------------------------------------------
# KILIPAY CLOUD - ALERT MANAGEMENT
# --------------------------------------------------

# 1. CONFIGURATION

REQUIRED_ALERT_FIELDS = {
    "detection_id",
    "risk_id",
    "severity",
    "title",
    "username",
    "asset_id",
    "source_ip",
    "event_ids",
    "description",
    "mitre_attack",
    "status",
    "alert_id",
}

VALID_SEVERITIES = {
    "Low",
    "Medium",
    "High",
    "Critical",
}

VALID_STATUSES = {
    "Requires Investigation",
    "Under Investigation",
    "Resolved",
    "Closed",
}


# --------------------------------------------------
# 2. ALERT VALIDATION
# --------------------------------------------------

def validate_alert(alert):
    """Check whether a security alert has valid data."""

    if not isinstance(alert, dict):
        return False, "Alert must be a dictionary"

    missing_fields = REQUIRED_ALERT_FIELDS - alert.keys()

    if missing_fields:
        return False, f"Missing fields: {', '.join(sorted(missing_fields))}"

    # Check required text fields.
    text_fields = (
        "detection_id",
        "risk_id",
        "severity",
        "title",
        "username",
        "asset_id",
        "description",
        "status",
        "alert_id",
    )

    for field in text_fields:
        if not isinstance(alert[field], str) or not alert[field].strip():
            return False, f"Invalid or empty field: {field}"

    # Check severity.
    if alert["severity"] not in VALID_SEVERITIES:
        return False, "Invalid alert severity"

    # Check investigation status.
    if alert["status"] not in VALID_STATUSES:
        return False, "Invalid alert status"

    # Check source IP data type.
    if not isinstance(alert["source_ip"], str):
        return False, "Source IP must be a string"

    # Check event references.
    if not isinstance(alert["event_ids"], list) or not alert["event_ids"]:
        return False, "Invalid or empty event ID list"

    if not all(
        isinstance(event_id, str) and event_id.strip()
        for event_id in alert["event_ids"]
    ):
        return False, "Invalid event ID"

    # Check MITRE ATT&CK references.
    if not isinstance(alert["mitre_attack"], list):
        return False, "MITRE ATT&CK references must be a list"

    if not all(
        isinstance(technique, str) and technique.strip()
        for technique in alert["mitre_attack"]
    ):
        return False, "Invalid MITRE ATT&CK reference"

    return True, None


# --------------------------------------------------
# 3. ALERT MANAGEMENT
# --------------------------------------------------

def manage_alerts(alerts):
    """Validate alerts and reject duplicate alert IDs."""

    managed_alerts = []
    rejected_alerts = []
    seen_ids = set()

    for alert in alerts:

        is_valid, reason = validate_alert(alert)

        if not is_valid:
            rejected_alerts.append({
                "alert": alert,
                "reason": reason
            })
            continue

        alert_id = alert["alert_id"]

        if alert_id in seen_ids:
            rejected_alerts.append({
                "alert": alert,
                "reason": "Duplicate alert ID"
            })
            continue

        seen_ids.add(alert_id)
        managed_alerts.append(alert)

    return managed_alerts, rejected_alerts


# --------------------------------------------------
# 4. ALERT STATUS MANAGEMENT
# --------------------------------------------------

def update_alert_status(alerts, alert_id, new_status):
    """Update the investigation status of an alert."""

    if not isinstance(new_status, str) or new_status not in VALID_STATUSES:
        return False, "Invalid alert status"

    for alert in alerts:

        if alert.get("alert_id") == alert_id:

            alert["status"] = new_status

            return True, "Alert status updated successfully"

    return False, "Alert ID not found"
