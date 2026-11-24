
from app.containment.validator import ContainmentValidator


validator = ContainmentValidator()

USER = "employee-001"
SESSION = "session-001"


def make_event(event_id, action, timestamp, event_type, metadata=None):
    return {
        "event_id": event_id,
        "session_id": SESSION,
        "user_id": USER,
        "action": action,
        "timestamp": timestamp,
        "event_type": event_type,
        "metadata": metadata or {},
    }


def build_events():
    events = []

    # Five distinct failed-login events.
    for i in range(5):
        events.append(
            make_event(
                f"failed-{i + 1}",
                "login_failed",
                f"2026-11-14T10:0{i}:00+00:00",
                "authentication",
            )
        )

    # Successful login after the failed attempts.
    events.append(
        make_event(
            "success-1",
            "login_success",
            "2026-11-14T10:05:00+00:00",
            "authentication",
        )
    )

    # Successful sensitive-data access after login.
    events.append(
        make_event(
            "access-1",
            "read_sensitive_data",
            "2026-11-14T10:06:00+00:00",
            "data_access",
            {
                "data_type": "sensitive",
                "access_status": "success",
                "authorization": "allowed",
            },
        )
    )

    return events


def build_finding():
    return {
        "session_id": SESSION,
        "user_id": USER,
        "attack_stages": [
            "BRUTE_FORCE_ATTEMPT",
            "ACCOUNT_COMPROMISE",
            "SENSITIVE_DATA_ACCESS",
        ],
        "security_indicators": [
            "repeated_failed_authentication",
            "successful_login_after_failures",
            "sensitive_data_access",
        ],
        "evidence": {
            "failed_login_count": 5,
            "failed_login_event_ids": [
                f"failed-{i}" for i in range(1, 6)
            ],
            "successful_login_event_id": "success-1",
            "sensitive_access_event_ids": ["access-1"],
        },
    }


def validate(events=None, finding=None, conflicts=None):
    return validator.validate(
        finding=finding or build_finding(),
        events=events if events is not None else build_events(),
        trusted_user_id=USER,
        event_id_conflicts=conflicts,
    )


# Test 1: Valid evidence.
result = validate()
assert result["containment_eligible"] is True
assert result["failed_events_valid"] is True
assert result["success_event_valid"] is True
assert result["sensitive_events_valid"] is True
assert result["chronology_valid"] is True
print("Valid IAM evidence: PASS")


# Test 2: Fewer than five actual failed-login events.
events = build_events()
events = [
    event for event in events
    if event["event_id"] != "failed-5"
]
result = validate(events=events)
assert result["containment_eligible"] is False
assert result["evidence_ids_valid"] is False
print("Missing failed-login event: PASS")


# Test 3: Successful login occurs before failed attempts.
events = build_events()
events[5]["timestamp"] = "2026-11-14T09:00:00+00:00"
result = validate(events=events)
assert result["containment_eligible"] is False
assert result["chronology_valid"] is False
print("Incorrect chronology: PASS")


# Test 4: Sensitive data access was denied.
events = build_events()
events[-1]["metadata"]["access_status"] = "denied"
events[-1]["metadata"]["authorization"] = "denied"
result = validate(events=events)
assert result["containment_eligible"] is False
assert result["sensitive_events_valid"] is False
print("Denied sensitive-data access: PASS")


# Test 5: Identity mismatch.
result = validator.validate(
    finding=build_finding(),
    events=build_events(),
    trusted_user_id="different-user",
)
assert result["containment_eligible"] is False
print("Identity mismatch: PASS")


# Test 6: Conflicting evidence event ID.
result = validate(
    conflicts=[{"event_id": "success-1"}]
)
assert result["containment_eligible"] is False
assert result["conflict_free"] is False
print("Conflicting evidence rejection: PASS")


print("All strengthened containment validator tests passed.")
