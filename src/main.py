
import json
from pathlib import Path

from ingestion import run_ingestion
from detection import run_all_detections
from alert_manager import manage_alerts
from correlation_engine import correlate_alerts
from remediation import prepare_response_plans
from incident_report import generate_incident_reports


# --------------------------------------------------
# 1. OUTPUT MANAGEMENT
# --------------------------------------------------

def save_json(data, filename):
    """Save project data as formatted JSON."""

    output_dir = Path("output")
    output_dir.mkdir(parents=True, exist_ok=True)

    output_file = output_dir / filename

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    print(f"Saved: {output_file}")

    return output_file


# --------------------------------------------------
# 2. MAIN PIPELINE
# --------------------------------------------------

def main():

    print("=" * 50)
    print("KILIPAY CLOUD SECURITY MONITORING")
    print("=" * 50)

    # Stage 1: Ingest and validate events.
    print("\nSTAGE 1: EVENT INGESTION")

    valid_events, rejected_events = run_ingestion(
        "data/raw/security_events.json"
    )

    # Stage 2: Generate security alerts.
    print("\nSTAGE 2: DETECTION ENGINE")

    generated_alerts = run_all_detections(
        valid_events,
        rejected_events
    )

    print(f"Generated alerts: {len(generated_alerts)}")

    # Stage 3: Manage and validate alerts.
    print("\nSTAGE 3: ALERT MANAGEMENT")

    managed_alerts, rejected_alerts = manage_alerts(
        generated_alerts
    )

    print(f"Accepted alerts: {len(managed_alerts)}")
    print(f"Rejected alerts: {len(rejected_alerts)}")

    # Stage 4: Correlate related alerts.
    print("\nSTAGE 4: INCIDENT CORRELATION")

    incidents, uncorrelated_alerts = correlate_alerts(
        managed_alerts,
        valid_events
    )

    print(f"Incidents identified: {len(incidents)}")
    print(f"Uncorrelated alerts: {len(uncorrelated_alerts)}")

    # Stage 5: Prepare incident response plans.
    print("\nSTAGE 5: INCIDENT RESPONSE")

    response_plans, rejected_incidents = prepare_response_plans(
        incidents
    )

    print(f"Response plans generated: {len(response_plans)}")
    print(f"Rejected incidents: {len(rejected_incidents)}")

    # Stage 6: Generate incident reports.
    print("\nSTAGE 6: INCIDENT REPORTING")

    incident_reports, rejected_reports = generate_incident_reports(
        incidents,
        response_plans,
        managed_alerts
    )

    print(f"Incident reports generated: {len(incident_reports)}")
    print(f"Rejected reports: {len(rejected_reports)}")

    # Stage 7: Save all project outputs.
    print("\nSTAGE 7: SAVE PROJECT OUTPUTS")

    save_json(generated_alerts, "generated_alerts.json")
    save_json(managed_alerts, "alerts.json")
    save_json(rejected_alerts, "rejected_alerts.json")
    save_json(incidents, "incidents.json")
    save_json(uncorrelated_alerts, "uncorrelated_alerts.json")
    save_json(response_plans, "response_plans.json")
    save_json(rejected_incidents, "rejected_incidents.json")
    save_json(incident_reports, "incident_reports.json")
    save_json(rejected_reports, "rejected_incident_reports.json")

    # Stage 8: Display final monitoring summary.
    print("\nFINAL MONITORING SUMMARY")
    print("-" * 40)

    print(f"Events analysed: {len(valid_events)}")
    print(f"Rejected events: {len(rejected_events)}")
    print(f"Alerts generated: {len(generated_alerts)}")
    print(f"Alerts accepted: {len(managed_alerts)}")
    print(f"Alerts rejected: {len(rejected_alerts)}")
    print(f"Incidents identified: {len(incidents)}")
    print(f"Uncorrelated alerts: {len(uncorrelated_alerts)}")
    print(f"Response plans generated: {len(response_plans)}")
    print(f"Rejected incidents: {len(rejected_incidents)}")
    print(f"Incident reports generated: {len(incident_reports)}")
    print(f"Rejected reports: {len(rejected_reports)}")

    # Display managed alerts.
    print("\nMANAGED ALERTS")

    for alert in managed_alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_id']} - "
            f"{alert['title']}"
        )

    # Display incident records.
    print("\nINCIDENT RECORDS")

    for incident in incidents:
        print(
            f"[{incident['severity']}] "
            f"{incident['incident_id']} - "
            f"{len(incident['alert_ids'])} related alerts"
        )

    # Display response plans.
    print("\nINCIDENT RESPONSE PLANS")

    for plan in response_plans:
        print(
            f"[{plan['priority']}] "
            f"{plan['incident_id']} - "
            f"{plan['response_status']}"
        )

    # Display incident reports.
    print("\nINCIDENT REPORTS")

    for report in incident_reports:
        print(
            f"{report['report_id']} - "
            f"{report['incident_id']} - "
            f"{report['priority']}"
        )

    print("\nKILIPAY MONITORING PIPELINE COMPLETE")


# --------------------------------------------------
# 3. APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    main()
