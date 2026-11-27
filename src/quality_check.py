
import json
from pathlib import Path

from ingestion import read_log_file, process_events
from detection import run_all_detections


# Each positive scenario contains the event IDs expected to
# contribute to a suspicious activity alert.
EXPECTED_POSITIVE_SCENARIOS = {
    "Repeated authentication failures": [
        "TEST-003",
        "TEST-004",
        "TEST-005",
        "TEST-006",
        "TEST-007"
    ],
    "Suspicious privileged activity": [
        "TEST-001"
    ],
    "Suspicious endpoint activity": [
        "TEST-002"
    ]
}

# These are legitimate operations that should not trigger alerts.
EXPECTED_BENIGN_SCENARIOS = {
    "Authorized configuration change": ["TEST-009"],
    "Authorized ledger modification": ["TEST-010"]
}


def evaluate_detections(alerts):
    """Evaluate detection performance at scenario level."""

    detected_event_ids = set()

    for alert in alerts:
        detected_event_ids.update(alert.get("event_ids", []))

    true_positives = 0
    false_negatives = 0
    false_positives = 0
    true_negatives = 0

    scenario_results = []

    # Evaluate suspicious scenarios.
    for scenario, expected_ids in EXPECTED_POSITIVE_SCENARIOS.items():

        detected = bool(
            set(expected_ids).intersection(detected_event_ids)
        )

        if detected:
            true_positives += 1
            status = "Detected"
        else:
            false_negatives += 1
            status = "Missed"

        scenario_results.append({
            "scenario": scenario,
            "expected": "Alert",
            "actual": status,
            "result": "PASS" if detected else "FAIL"
        })

    # Evaluate benign scenarios.
    for scenario, expected_ids in EXPECTED_BENIGN_SCENARIOS.items():

        detected = bool(
            set(expected_ids).intersection(detected_event_ids)
        )

        if detected:
            false_positives += 1
            status = "Incorrect alert"
        else:
            true_negatives += 1
            status = "No alert"

        scenario_results.append({
            "scenario": scenario,
            "expected": "No alert",
            "actual": status,
            "result": "FAIL" if detected else "PASS"
        })

    total = (
        true_positives
        + false_positives
        + true_negatives
        + false_negatives
    )

    precision_denominator = true_positives + false_positives
    recall_denominator = true_positives + false_negatives

    precision = (
        true_positives / precision_denominator
        if precision_denominator else 0
    )

    recall = (
        true_positives / recall_denominator
        if recall_denominator else 0
    )

    accuracy = (
        (true_positives + true_negatives) / total
        if total else 0
    )

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    return {
        "evaluation_level": "Scenario-level",
        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,
        "precision_percent": round(precision * 100, 2),
        "recall_percent": round(recall * 100, 2),
        "accuracy_percent": round(accuracy * 100, 2),
        "f1_score_percent": round(f1_score * 100, 2),
        "scenarios": scenario_results
    }


def main():
    print("=" * 45)
    print("KILIPAY DETECTION QUALITY EVALUATION")
    print("=" * 45)

    events = read_log_file("data/raw/test_scenarios.json")

    valid_events, rejected_events = process_events(events)

    alerts = run_all_detections(
        valid_events,
        rejected_events
    )

    results = evaluate_detections(alerts)

    print("\nSCENARIO RESULTS")
    print("-" * 45)

    for scenario in results["scenarios"]:
        print(
            f"{scenario['result']} | "
            f"{scenario['scenario']} | "
            f"{scenario['actual']}"
        )

    print("\nQUALITY METRICS")
    print("-" * 30)

    for metric, value in results.items():
        if metric != "scenarios":
            print(f"{metric.replace('_', ' ').title()}: {value}")

    output_dir = Path("output")
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "quality_report.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(results, file, indent=4)

    print("\nQuality report saved.")
    print("DETECTION QUALITY EVALUATION COMPLETE")


if __name__ == "__main__":
    main()
