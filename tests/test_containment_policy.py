
from app.containment.policy import ContainmentPolicy


policy = ContainmentPolicy()

test_cases = [
    ("LOW", "MONITOR"),
    ("MEDIUM", "ALERT"),
    ("HIGH", "ANALYST_REVIEW"),
    ("CRITICAL", "URGENT_ANALYST_REVIEW"),
]

for risk_level, expected_action in test_cases:
    result = policy.evaluate(
        risk_result={"risk_level": risk_level},
        finding={
            "session_id": "session-001",
            "user_id": "employee-001",
        },
        trusted_identity=False,
        evidence_valid=False,
    )

    assert result["recommended_action"] == expected_action
    assert result["account_suspension_authorized"] is False

    print(f"{risk_level}: PASS")


# Verify critical risk alone cannot authorize containment.
result = policy.evaluate(
    risk_result={"risk_level": "CRITICAL"},
    finding={
        "session_id": "session-002",
        "user_id": "employee-001",
    },
    trusted_identity=True,
    evidence_valid=True,
)

assert result["containment_eligible"] is True
assert result["account_suspension_authorized"] is False

print("Critical evidence validation: PASS")
print("All containment policy tests passed.")
