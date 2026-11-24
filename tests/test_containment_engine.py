
from app.containment.engine import ContainmentEngine

engine = ContainmentEngine()

USER = "employee-001"


def valid_events():
    events = []

    # Five distinct failed logins across separate sessions.
    for i in range(5):
        events.append({
            "event_id": f"failed-{i + 1}",
            "session_id": f"login-session-{i + 1}",
            "user_id": USER,
            "component": "identity",
            "event_type": "authentication",
            "action": "login_failed",
            "timestamp": f"2026-11-14T10:0{i}:00+00:00",
            "metadata": {},
        })

    # Successful login after the failures.
    events.append({
        "event_id": "success-1",
        "session_id": "login-success-session",
        "user_id": USER,
        "component": "identity",
        "event_type": "authentication",
        "action": "login_success",
        "timestamp": "2026-11-14T10:05:00+00:00",
        "metadata": {},
    })

    # Successful sensitive data access in another session.
    events.append({
        "event_id": "access-1",
        "session_id": "app-session-2",
        "user_id": USER,
        "component": "data_access",
        "event_type": "data_access",
        "action": "read_sensitive_data",
        "timestamp": "2026-11-14T10:06:00+00:00",
        "metadata": {
            "data_type": "sensitive",
            "access_status": "success",
            "authorization": "allowed",
        },
    })

    return events


finding = {
    "session_id": "app-session-2",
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
        "failed_login_event_ids": [
            f"failed-{i}" for i in range(1, 6)
        ],
        "successful_login_event_id": "success-1",
        "sensitive_access_event_ids": ["access-1"],
    },
}

events = valid_events()
risk = {"risk_level": "CRITICAL"}


# Test 1: Trusted cross-session evidence.
result = engine.evaluate(
    risk_result=risk,
    finding=finding,
    events=events,
    trusted_user_id=USER,
    trusted_source=True,
)

assert result["containment_eligible"] is True
assert result["account_suspension_authorized"] is False

print("Trusted cross-session evidence: PASS")


# Test 2: Untrusted source.
result = engine.evaluate(
    risk_result=risk,
    finding=finding,
    events=events,
    trusted_user_id=USER,
    trusted_source=False,
)

assert result["containment_eligible"] is False
assert result["validated_user_id"] is None

print("Untrusted source rejection: PASS")


# Test 3: Identity mismatch.
result = engine.evaluate(
    risk_result=risk,
    finding=finding,
    events=events,
    trusted_user_id="employee-999",
    trusted_source=True,
)

assert result["containment_eligible"] is False

print("Identity mismatch rejection: PASS")


# Test 4: HIGH risk cannot authorize containment.
result = engine.evaluate(
    risk_result={"risk_level": "HIGH"},
    finding=finding,
    events=events,
    trusted_user_id=USER,
    trusted_source=True,
)

assert result["containment_eligible"] is False
assert result["account_suspension_authorized"] is False

print("High-risk restriction: PASS")


# Test 5: Conflicting evidence.
result = engine.evaluate(
    risk_result=risk,
    finding=finding,
    events=events,
    trusted_user_id=USER,
    trusted_source=True,
    event_id_conflicts=[
        {"event_id": "success-1"}
    ],
)

assert result["containment_eligible"] is False

print("Conflicting evidence rejection: PASS")


print("\nAll containment engine tests passed.")
