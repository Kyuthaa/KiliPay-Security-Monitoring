
import json
from pathlib import Path

from ingestion import read_log_file, process_events
from detection import run_all_detections


def save_test_results(alerts, rejected_events):
    """Save test alerts and rejected test records."""

    output_dir = Path("output")
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "test_alerts.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(alerts, file, indent=4)

    with (output_dir / "test_rejected_events.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(rejected_events, file, indent=4)


def display_results(alerts):
    """Display a summary of generated test alerts."""

    print("\nTEST ALERT SUMMARY")
    print("-" * 40)

    if not alerts:
        print("No alerts generated.")
        return

    for alert in alerts:
        print(
            f"{alert['detection_id']} | "
            f"{alert['severity']} | "
            f"{alert['title']}"
        )


def main():
    print("=" * 45)
    print("KILIPAY SECURITY DETECTION TEST RUNNER")
    print("=" * 45)

    # Load synthetic test events.
    test_file = "data/raw/test_scenarios.json"
    events = read_log_file(test_file)

    # Validate test events.
    valid_events, rejected_events = process_events(events)

    print(f"\nTest events loaded: {len(events)}")
    print(f"Valid test events: {len(valid_events)}")
    print(f"Rejected test events: {len(rejected_events)}")

    # Execute detection rules.
    print("\nRunning detection rules...")

    alerts = run_all_detections(
        valid_events,
        rejected_events
    )

    # Save results separately.
    save_test_results(alerts, rejected_events)

    # Display results.
    display_results(alerts)

    print("\nTEST RUN COMPLETE")
    print(f"Alerts generated: {len(alerts)}")
    print("Results saved in the output directory.")


if __name__ == "__main__":
    main()
