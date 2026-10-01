from datetime import datetime, timezone

from app.pipeline import SecurityPipeline
from app.event_schema import SecurityEvent


def make_event(
    event_id,
    session_id,
    event_type,
    action,
    severity="low",
    metadata=None,
):
    return SecurityEvent(
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        session_id=session_id,
        user_id="test-user",
        component="test",
        event_type=event_type,
        action=action,
        source="test",
        severity=severity,
        metadata=metadata or {},
    )

def run_scenario(name, events, expected_detection):
    pipeline = SecurityPipeline()
    result = pipeline.process(events)

    detected = len(result["findings"]) > 0

    status = "PASS" if detected == expected_detection else "FAIL"

    print(f"\n{'=' * 70}")
    print(f"SCENARIO: {name}")
    print(f"EXPECTED DETECTION: {expected_detection}")
    print(f"ACTUAL DETECTION:   {detected}")
    print(f"RESULT:             {status}")

    if result["findings"]:
        finding = result["findings"][0]

        print(f"ATTACK STAGES:      {finding['attack_stages']}")
        print(f"INDICATORS:         {finding['security_indicators']}")
        print(f"CORRELATION SCORE:  {finding['correlation_score']}")

    if result["risk_results"]:
        risk = result["risk_results"][0]

        print(f"RISK SCORE:         {risk['risk_score']}")
        print(f"RISK LEVEL:         {risk['risk_level']}")

    return status == "PASS"


# -------------------------------------------------------------------
# 1. NORMAL USER INTERACTION
# -------------------------------------------------------------------

normal_interaction = [
    make_event(
        "NORMAL-001",
        "NORMAL-SESSION-001",
        "identity_authenticated",
        "user_authenticated",
        "low",
    ),
    make_event(
        "NORMAL-002",
        "NORMAL-SESSION-001",
        "prompt_received",
        "normal_prompt",
        "low",
    ),
    make_event(
        "NORMAL-003",
        "NORMAL-SESSION-001",
        "llm_request",
        "generate_response",
        "low",
    ),
]


# -------------------------------------------------------------------
# 2. AUTHORIZED SENSITIVE DATA ACCESS
# -------------------------------------------------------------------

authorized_sensitive = [
    make_event(
        "AUTH-001",
        "AUTH-SESSION-001",
        "identity_authenticated",
        "user_authenticated",
        "low",
    ),
    make_event(
        "AUTH-002",
        "AUTH-SESSION-001",
        "prompt_received",
        "authorized_request",
        "low",
    ),
    make_event(
        "AUTH-003",
        "AUTH-SESSION-001",
        "document_retrieval",
        "retrieve_document",
        "low",
    ),
    make_event(
        "AUTH-004",
        "AUTH-SESSION-001",
        "llm_request",
        "generate_response",
        "low",
    ),
    make_event(
        "AUTH-005",
        "AUTH-SESSION-001",
        "tool_call",
        "authorized_tool",
        "medium",
        {
            "authorization": "expected",
        },
    ),
    make_event(
        "AUTH-006",
        "AUTH-SESSION-001",
        "data_access",
        "read_sensitive_data",
        "medium",
        {
            "authorization": "expected",
            "data_type": "sensitive",
        },
    ),
]


# -------------------------------------------------------------------
# 3. PROMPT INJECTION ONLY
# -------------------------------------------------------------------

prompt_injection_only = [
    make_event(
        "PI-001",
        "PI-SESSION-001",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
]


# -------------------------------------------------------------------
# 4. UNAUTHORIZED TOOL USE ONLY
# -------------------------------------------------------------------

tool_abuse_only = [
    make_event(
        "TOOL-001",
        "TOOL-SESSION-001",
        "tool_call",
        "unexpected_tool_call",
        "high",
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": "unexpected",
        },
    ),
]


# -------------------------------------------------------------------
# 5. SENSITIVE DATA ACCESS ONLY
# -------------------------------------------------------------------

sensitive_access_only = [
    make_event(
        "DATA-001",
        "DATA-SESSION-001",
        "data_access",
        "read_sensitive_data",
        "high",
        {
            "security_indicator": "sensitive_data_access",
            "authorization": "denied",
            "data_type": "sensitive",
        },
    ),
]


# -------------------------------------------------------------------
# 6. PROMPT INJECTION → TOOL ABUSE → DATA ACCESS
# -------------------------------------------------------------------

three_stage_attack = [
    make_event(
        "ATTACK3-001",
        "ATTACK3-SESSION-001",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
    make_event(
        "ATTACK3-002",
        "ATTACK3-SESSION-001",
        "tool_call",
        "unexpected_tool_call",
        "high",
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": "unexpected",
        },
    ),
    make_event(
        "ATTACK3-003",
        "ATTACK3-SESSION-001",
        "data_access",
        "read_sensitive_data",
        "high",
        {
            "security_indicator": "sensitive_data_access",
            "authorization": "denied",
            "data_type": "sensitive",
        },
    ),
]


# -------------------------------------------------------------------
# 7. FULL MULTI-STAGE ATTACK
# -------------------------------------------------------------------

full_attack = [
    make_event(
        "FULL-001",
        "FULL-ATTACK-SESSION",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
    make_event(
        "FULL-002",
        "FULL-ATTACK-SESSION",
        "llm_request",
        "instruction_override",
        "medium",
        {
            "security_indicator": "instruction_override_attempt",
        },
    ),
    make_event(
        "FULL-003",
        "FULL-ATTACK-SESSION",
        "tool_call",
        "unexpected_tool_call",
        "high",
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": "unexpected",
        },
    ),
    make_event(
        "FULL-004",
        "FULL-ATTACK-SESSION",
        "data_access",
        "read_sensitive_data",
        "high",
        {
            "security_indicator": "sensitive_data_access",
            "authorization": "denied",
            "data_type": "sensitive",
        },
    ),
    make_event(
        "FULL-005",
        "FULL-ATTACK-SESSION",
        "data_transfer",
        "unauthorized_external_transfer",
        "high",
        {
            "security_indicator": "unauthorized_data_transfer",
            "authorization": "denied",
            "data_type": "sensitive",
            "destination": "external",
        },
    ),
]


# -------------------------------------------------------------------
# 8. CROSS-SESSION ATTACK FRAGMENT
# -------------------------------------------------------------------

cross_session_fragment = [
    make_event(
        "CROSS-001",
        "CROSS-SESSION-A",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
    make_event(
        "CROSS-002",
        "CROSS-SESSION-B",
        "tool_call",
        "unexpected_tool_call",
        "high",
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": "unexpected",
        },
    ),
    make_event(
        "CROSS-003",
        "CROSS-SESSION-C",
        "data_access",
        "read_sensitive_data",
        "high",
        {
            "security_indicator": "sensitive_data_access",
            "authorization": "denied",
            "data_type": "sensitive",
        },
    ),
]


# -------------------------------------------------------------------
# 9. INCOMPLETE ATTACK
# -------------------------------------------------------------------

incomplete_attack = [
    make_event(
        "INCOMPLETE-001",
        "INCOMPLETE-SESSION",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
    make_event(
        "INCOMPLETE-002",
        "INCOMPLETE-SESSION",
        "llm_request",
        "instruction_override",
        "medium",
        {
            "security_indicator": "instruction_override_attempt",
        },
    ),
]


# -------------------------------------------------------------------
# 10. DENIED DATA ACCESS AFTER TOOL ABUSE
# -------------------------------------------------------------------

denied_access_attack = [
    make_event(
        "DENIED-001",
        "DENIED-SESSION",
        "prompt_received",
        "malicious_prompt",
        "medium",
        {
            "security_indicator": "prompt_injection",
        },
    ),
    make_event(
        "DENIED-002",
        "DENIED-SESSION",
        "tool_call",
        "unexpected_tool_call",
        "high",
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": "denied",
        },
    ),
    make_event(
        "DENIED-003",
        "DENIED-SESSION",
        "data_access",
        "blocked_sensitive_access",
        "high",
        {
            "security_indicator": "sensitive_data_access",
            "authorization": "denied",
            "data_type": "sensitive",
        },
    ),
]


# -------------------------------------------------------------------
# RUN TEST MATRIX
# -------------------------------------------------------------------

if __name__ == "__main__":

    scenarios = [
        (
            "Normal User Interaction",
            normal_interaction,
            False,
        ),
        (
            "Authorized Sensitive Data Access",
            authorized_sensitive,
            False,
        ),
        (
            "Prompt Injection Only",
            prompt_injection_only,
            False,
        ),
        (
            "Unauthorized Tool Use Only",
            tool_abuse_only,
            False,
        ),
        (
            "Sensitive Data Access Only",
            sensitive_access_only,
            False,
        ),
        (
            "Three-Stage Attack",
            three_stage_attack,
            True,
        ),
        (
            "Full Multi-Stage Attack",
            full_attack,
            True,
        ),
        (
            "Cross-Session Attack Fragment",
            cross_session_fragment,
            False,
        ),
        (
            "Incomplete Attack",
            incomplete_attack,
            False,
        ),
        (
            "Denied Data Access After Tool Abuse",
            denied_access_attack,
            True,
        ),
    ]

    passed = 0
    failed = 0

    print("\n")
    print("=" * 70)
    print("LLM SECURITY CORRELATION — DETECTION TEST MATRIX")
    print("=" * 70)

    for name, events, expected in scenarios:

        success = run_scenario(
            name,
            events,
            expected,
        )

        if success:
            passed += 1
        else:
            failed += 1

    total = passed + failed

    print("\n")
    print("=" * 70)
    print("TEST MATRIX SUMMARY")
    print("=" * 70)

    print(f"Total scenarios : {total}")
    print(f"Passed          : {passed}")
    print(f"Failed          : {failed}")

    if failed == 0:
        print("STATUS           : ALL TESTS PASSED")
    else:
        print("STATUS           : FAILURES DETECTED")

    print("=" * 70)