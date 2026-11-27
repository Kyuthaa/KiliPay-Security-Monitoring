
import json
from pathlib import Path

from ingestion import read_log_file, process_events
from detection import run_all_detections


def main():
    print("=" * 45)
    print("KILIPAY TELEMETRY INTEGRITY TEST")
    print("=" * 45)

    # Load the telemetry test dataset.
    events = read_log_file("data/raw/telemetry_test.json")

    # Validate records and identify duplicates.
    valid_events, rejected_events = process_events(events)

    print(f"\nTotal records: {len(events)}")
    print(f"Valid records: {len(valid_events)}")
    print(f"Rejected records: {len(rejected_events)}")

    print("\nREJECTION DETAILS")
    print("-" * 30)

    for item in rejected_events:
        event = item["event"]
        event_id = event.get("event_id", "UNKNOWN")

        print(f"{event_id}: {item['reason']}")

    # Run the detection engine.
    alerts = run_all_detections(
        valid_events,
        rejected_events
    )

    # Save telemetry alerts separately.
    output_dir = Path("output")
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "telemetry_alerts.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(alerts, file, indent=4)

    print("\nDETECTION RESULTS")
    print("-" * 30)

    for alert in alerts:
        print(
            f"{alert['detection_id']} | "
            f"{alert['severity']} | "
            f"{alert['description']}"
        )

    print(f"\nAlerts generated: {len(alerts)}")
    print("Results saved to output/telemetry_alerts.json")
    print("\nTELEMETRY TEST COMPLETE")


if __name__ == "__main__":
    main()
