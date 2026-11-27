
# --------------------------------------------------
# KILIPAY CLOUD - INCIDENT RESPONSE MANAGEMENT
# --------------------------------------------------

# 1. CONFIGURATION

VALID_SEVERITIES = {
    "Low",
    "Medium",
    "High",
    "Critical"
}

VALID_RESPONSE_STATUSES = {
    "Pending Analyst Review",
    "Under Investigation",
    "Escalated",
    "Monitoring",
    "Resolved",
    "Closed"
}

ESCALATION_SEVERITIES = {
    "High",
    "Critical"
}


# --------------------------------------------------
# 2. RESPONSE RECOMMENDATIONS
# --------------------------------------------------

RESPONSE_GUIDANCE = {

    "DET-001": [
        "Preserve relevant authentication logs and event records.",
        "Review recent sign-in activity for the affected account.",
        "Check whether a successful login followed the failed attempts.",
        "Escalate if privileged account activity or continued suspicious activity is identified."
    ],

    "DET-002": [
        "Review privileged activity against approved access records.",
        "Confirm the account owner and business justification.",
        "Preserve relevant administrative session and audit records."
    ],

    "DET-003": [
        "Verify the payment configuration change against approved change records.",
        "Ask the payment platform owner to confirm whether the change was expected.",
        "Preserve relevant configuration evidence and audit logs.",
        "Escalate the incident to the SOC lead because payment processing is affected."
    ],

    "DET-004": [
        "Review the affected ledger records and associated event evidence.",
        "Verify whether the modification had documented authorization.",
        "Preserve relevant application and audit records.",
        "Escalate the incident to the SOC lead because ledger integrity may be affected."
    ],

    "DET-005": [
        "Review endpoint activity and associated account activity.",
        "Check whether the activity matches the employee's approved responsibilities.",
        "Preserve relevant endpoint telemetry.",
        "Escalate if additional suspicious activity is identified."
    ],

    "DET-006": [
        "Identify the affected telemetry source and asset.",
        "Review log forwarding, timestamp and field-validation health.",
        "Preserve the original rejected records and validation reasons.",
        "Escalate visibility gaps affecting critical assets."
    ]
}


# --------------------------------------------------
# 3. INCIDENT VALIDATION
# --------------------------------------------------

def validate_incident(incident):
    """Check whether an incident contains the required information."""

    if not isinstance(incident, dict):
        return False, "Incident must be a dictionary"

    required_fields = {
        "incident_id",
        "alert_ids",
        "detection_ids",
        "severity",
        "status"
    }

    missing_fields = required_fields - incident.keys()

    if missing_fields:
        return False, f"Missing fields: {', '.join(sorted(missing_fields))}"

    if not isinstance(incident["incident_id"], str) or not incident["incident_id"].strip():
        return False, "Invalid incident ID"

    if incident["severity"] not in VALID_SEVERITIES:
        return False, "Invalid incident severity"

    if not isinstance(incident["alert_ids"], list) or not incident["alert_ids"]:
        return False, "Invalid or empty alert ID list"

    if not all(
        isinstance(item, str) and item.strip()
        for item in incident["alert_ids"]
    ):
        return False, "Invalid alert ID"

    if not isinstance(incident["detection_ids"], list) or not incident["detection_ids"]:
        return False, "Invalid or empty detection ID list"

    if not all(
        isinstance(item, str) and item.strip()
        for item in incident["detection_ids"]
    ):
        return False, "Invalid detection ID"

    return True, None


# --------------------------------------------------
# 4. RESPONSE PRIORITY
# --------------------------------------------------

def determine_response_priority(severity):
    """Assign a response priority based on incident severity."""

    priority_mapping = {
        "Critical": "Immediate",
        "High": "Urgent",
        "Medium": "Standard",
        "Low": "Routine"
    }

    return priority_mapping.get(severity, "Unclassified")


# --------------------------------------------------
# 5. GENERATE INCIDENT RESPONSE PLAN
# --------------------------------------------------

def generate_response_plan(incident):
    """Generate defensive response recommendations for an incident."""

    is_valid, reason = validate_incident(incident)

    if not is_valid:
        return None, reason

    recommendations = []

    for detection_id in incident["detection_ids"]:

        guidance = RESPONSE_GUIDANCE.get(detection_id)

        if guidance:
            for recommendation in guidance:
                if recommendation not in recommendations:
                    recommendations.append(recommendation)

    if not recommendations:
        recommendations.append(
            "Review the incident evidence and obtain guidance from the SOC lead."
        )

    escalation_required = (
        incident["severity"] in ESCALATION_SEVERITIES
    )

    response_plan = {
        "incident_id": incident["incident_id"],
        "alert_ids": incident["alert_ids"],
        "severity": incident["severity"],
        "priority": determine_response_priority(
            incident["severity"]
        ),
        "escalation_required": escalation_required,
        "assigned_team": "Security Operations Team",
        "response_status": "Pending Analyst Review",
        "recommended_actions": recommendations
    }

    return response_plan, None


# --------------------------------------------------
# 6. PROCESS MULTIPLE INCIDENTS
# --------------------------------------------------

def prepare_response_plans(incidents):
    """Generate response plans for valid incidents."""

    response_plans = []
    rejected_incidents = []
    seen_ids = set()

    for incident in incidents:

        response_plan, reason = generate_response_plan(incident)

        if response_plan is None:
            rejected_incidents.append({
                "incident": incident,
                "reason": reason
            })
            continue

        incident_id = incident["incident_id"]

        if incident_id in seen_ids:
            rejected_incidents.append({
                "incident": incident,
                "reason": "Duplicate incident ID"
            })
            continue

        seen_ids.add(incident_id)
        response_plans.append(response_plan)

    return response_plans, rejected_incidents


# --------------------------------------------------
# 7. RESPONSE STATUS MANAGEMENT
# --------------------------------------------------

def update_response_status(response_plans, incident_id, new_status):
    """Update the response status of an incident."""

    if new_status not in VALID_RESPONSE_STATUSES:
        return False, "Invalid response status"

    for plan in response_plans:

        if plan["incident_id"] == incident_id:

            plan["response_status"] = new_status

            return True, "Response status updated successfully"

    return False, "Incident ID not found"
