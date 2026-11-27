
# --------------------------------------------------
# KILIPAY CLOUD - INCIDENT REPORTING
# --------------------------------------------------


# --------------------------------------------------
# 1. BUILD AN INDIVIDUAL INCIDENT REPORT
# --------------------------------------------------

def build_incident_report(incident, response_plan, alerts):
    """Build a structured report for one incident."""

    if not isinstance(incident, dict):
        return None, "Invalid incident record"

    if not isinstance(response_plan, dict):
        return None, "Invalid response plan"

    incident_id = incident.get("incident_id")

    if not incident_id:
        return None, "Missing incident ID"

    if response_plan.get("incident_id") != incident_id:
        return None, "Incident and response plan IDs do not match"

    alert_ids = incident.get("alert_ids")

    if not isinstance(alert_ids, list) or not alert_ids:
        return None, "Incident has no alert references"

    # Create a lookup of available alerts.
    alert_lookup = {
        alert["alert_id"]: alert
        for alert in alerts
        if isinstance(alert, dict)
        and isinstance(alert.get("alert_id"), str)
    }

    # Check that every referenced alert exists.
    missing_alerts = [
        alert_id
        for alert_id in alert_ids
        if alert_id not in alert_lookup
    ]

    if missing_alerts:
        return None, f"Missing alert records: {', '.join(missing_alerts)}"

    # Retrieve alerts belonging to this incident.
    related_alerts = [
        alert_lookup[alert_id]
        for alert_id in alert_ids
    ]

    # Collect the underlying event references.
    evidence_event_ids = sorted({
        event_id
        for alert in related_alerts
        for event_id in alert.get("event_ids", [])
        if isinstance(event_id, str)
    })

    # Build the final report.
    report = {
        "report_id": f"REPORT-{incident_id}",

        "incident_id": incident_id,

        "severity": incident.get("severity"),

        "incident_status": incident.get("status"),

        "detection_ids": incident.get("detection_ids", []),

        "alert_ids": alert_ids,

        "correlation_reasons": incident.get(
            "correlation_reasons", []
        ),

        "priority": response_plan["priority"],

        "escalation_required": response_plan[
            "escalation_required"
        ],

        "assigned_team": response_plan["assigned_team"],

        "response_status": response_plan["response_status"],

        "recommended_actions": response_plan[
            "recommended_actions"
        ],

        "evidence_event_ids": evidence_event_ids,

        "related_alerts": [
            {
                "alert_id": alert["alert_id"],
                "detection_id": alert.get("detection_id"),
                "title": alert.get("title"),
                "severity": alert.get("severity"),
                "asset_id": alert.get("asset_id"),
                "username": alert.get("username"),
                "source_ip": alert.get("source_ip"),
                "event_ids": alert.get("event_ids", [])
            }
            for alert in related_alerts
        ]
    }

    return report, None


# --------------------------------------------------
# 2. GENERATE REPORTS FOR MULTIPLE INCIDENTS
# --------------------------------------------------

def generate_incident_reports(
    incidents,
    response_plans,
    alerts
):
    """Generate reports for incidents with valid response plans."""

    reports = []
    rejected_reports = []
    seen_ids = set()

    # Create a response plan lookup.
    plan_lookup = {
        plan["incident_id"]: plan
        for plan in response_plans
        if isinstance(plan, dict)
        and isinstance(plan.get("incident_id"), str)
    }

    for incident in incidents:

        if not isinstance(incident, dict):
            rejected_reports.append({
                "incident": incident,
                "reason": "Invalid incident record"
            })
            continue

        incident_id = incident.get("incident_id")

        if not isinstance(incident_id, str) or not incident_id.strip():
            rejected_reports.append({
                "incident": incident,
                "reason": "Missing or invalid incident ID"
            })
            continue

        if incident_id in seen_ids:
            rejected_reports.append({
                "incident": incident,
                "reason": "Duplicate incident ID"
            })
            continue

        seen_ids.add(incident_id)

        response_plan = plan_lookup.get(incident_id)

        if response_plan is None:
            rejected_reports.append({
                "incident": incident,
                "reason": "No response plan found"
            })
            continue

        report, reason = build_incident_report(
            incident,
            response_plan,
            alerts
        )

        if report is None:
            rejected_reports.append({
                "incident": incident,
                "reason": reason
            })
            continue

        reports.append(report)

    return reports, rejected_reports
