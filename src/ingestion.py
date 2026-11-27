from datetime import datetime


import csv
import json
import ipaddress
from datetime import datetime, timezone
from pathlib import Path


REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "asset_id",
    "event_type",
    "username",
    "source_ip",
    "result",
}


def validate_event(event):
    """Check whether one security event contains valid basic data."""

    if not isinstance(event, dict):
        return False, "Event must be a dictionary"

    missing_fields = REQUIRED_FIELDS - event.keys()

    if missing_fields:
        return False, f"Missing fields: {', '.join(sorted(missing_fields))}"

    # Check required text fields.
    for field in ("event_id", "asset_id", "event_type", "username", "result"):
     if not isinstance(event[field], str) or not event[field].strip():
        return False, f"Invalid or empty field: {field}"
    # Check timestamp.
    try:
        timestamp = datetime.fromisoformat(
            str(event["timestamp"]).replace("Z", "+00:00")
        )
    except (ValueError, TypeError):
        return False, "Invalid timestamp format"

    if timestamp.tzinfo is None:
        return False, "Timestamp must include a timezone"

    # Check source IP when one is provided.

    # Check source IP.
    source_ip = event["source_ip"]

    if not isinstance(source_ip, str) or not source_ip.strip():
        return False, "Invalid or empty field: source_ip"

    try:
        ipaddress.ip_address(source_ip.strip())
    except ValueError:
        return False, "Invalid source IP address"

    return True, None

def read_log_file(file_path):
    """Read CSV or JSON security logs."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    if path.suffix.lower() == ".csv":
        with path.open("r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))

    if path.suffix.lower() == ".json":
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data.get("events", [data])

        if isinstance(data, list):
            return data

        raise ValueError("JSON must contain an event or a list of events")

    raise ValueError("Unsupported file type. Use CSV or JSON.")


def process_events(events):
    """Separate valid events from rejected events."""

    valid_events = []
    rejected_events = []
    seen_ids = set()

    for event in events:
        is_valid, reason = validate_event(event)

        if not is_valid:
            rejected_events.append({
                "event": event,
                "reason": reason
            })
            continue

        if event["event_id"] in seen_ids:
            rejected_events.append({
                "event": event,
                "reason": "Duplicate event ID"
            })
            continue

        seen_ids.add(event["event_id"])
        valid_events.append(event)

    return valid_events, rejected_events


def save_processed_events(valid_events, rejected_events):
    """Save validation results without modifying the original logs."""

    output_dir = Path("data/processed")
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "valid_events.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(valid_events, file, indent=4)

    with (output_dir / "rejected_events.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(rejected_events, file, indent=4)


def run_ingestion(file_path):
    """Run the complete ingestion and validation process."""

    events = read_log_file(file_path)

    valid_events, rejected_events = process_events(events)

    save_processed_events(valid_events, rejected_events)

    print("INGESTION COMPLETE")
    print("------------------")
    print(f"Total events: {len(events)}")
    print(f"Valid events: {len(valid_events)}")
    print(f"Rejected events: {len(rejected_events)}")

    return valid_events, rejected_events
