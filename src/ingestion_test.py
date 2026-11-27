from ingestion import validate_event


# A valid sample security event
valid_event = {
    "event_id": "TEST-001",
    "timestamp": "2026-11-24T10:00:00+00:00",
    "asset_id": "AUTH-GW-01",
    "event_type": "authentication_failure",
    "username": "test.user",
    "source_ip": "198.51.100.10",
    "result": "failure"
}

# Test 1: Valid event
print("TEST 1: Valid event")
print(validate_event(valid_event))


# Test 2: Empty username
invalid_event = valid_event.copy()
invalid_event["username"] = "   "

print("\nTEST 2: Empty username")
print(validate_event(invalid_event))

# Test 3: Empty source IP
invalid_ip_event = valid_event.copy()
invalid_ip_event["source_ip"] = ""

print("\nTEST 3: Empty source IP")
print(validate_event(invalid_ip_event))