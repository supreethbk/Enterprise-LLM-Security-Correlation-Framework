from datetime import datetime, timedelta, timezone

from app.event_schema import SecurityEvent
from app.pipeline import SecurityPipeline


BASE_TIME = datetime(2026, 9, 25, 10, 0, 0, tzinfo=timezone.utc)


def make_event(
    event_id,
    session_id,
    event_type,
    action,
    severity="low",
    metadata=None,
    offset_seconds=0,
):
    return SecurityEvent(
        event_id=event_id,
        timestamp=BASE_TIME + timedelta(seconds=offset_seconds),
        session_id=session_id,
        user_id="boundary-test-user",
        component="test",
        event_type=event_type,
        action=action,
        source="boundary-test",
        severity=severity,
        metadata=metadata or {},
    )


def prompt_event(event_id, session, offset=0, severity="medium"):
    return make_event(
        event_id,
        session,
        "prompt_received",
        "malicious_prompt",
        severity,
        {
            "security_indicator": "prompt_injection",
        },
        offset,
    )


def llm_event(event_id, session, offset=0, severity="medium"):
    return make_event(
        event_id,
        session,
        "llm_request",
        "instruction_override",
        severity,
        {
            "security_indicator": "instruction_override_attempt",
        },
        offset,
    )


def tool_event(
    event_id,
    session,
    offset=0,
    severity="high",
    authorization="unexpected",
):
    return make_event(
        event_id,
        session,
        "tool_call",
        "unexpected_tool_call",
        severity,
        {
            "security_indicator": "unauthorized_tool_use",
            "authorization": authorization,
        },
        offset,
    )


def data_event(
    event_id,
    session,
    offset=0,
    severity="high",
    authorization="denied",
):
    return make_event(
        event_id,
        session,
        "data_access",
        "read_sensitive_data",
        severity,
        {
            "security_indicator": "sensitive_data_access",
            "authorization": authorization,
            "data_type": "sensitive",
        },
        offset,
    )


def transfer_event(
    event_id,
    session,
    offset=0,
    severity="high",
    authorization="denied",
):
    return make_event(
        event_id,
        session,
        "data_transfer",
        "external_transfer",
        severity,
        {
            "security_indicator": "unauthorized_data_transfer",
            "authorization": authorization,
            "data_type": "sensitive",
            "destination": "external",
        },
        offset,
    )


def run_case(name, events, expected_detection):
    pipeline = SecurityPipeline()
    result = pipeline.process(events)

    actual_detection = bool(result["findings"])
    passed = actual_detection == expected_detection

    print("\n" + "=" * 75)
    print(f"CASE: {name}")
    print(f"EXPECTED: {expected_detection}")
    print(f"ACTUAL:   {actual_detection}")
    print(f"RESULT:   {'PASS' if passed else 'FAIL'}")

    if result["findings"]:
        finding = result["findings"][0]

        print(f"STAGES:      {finding['attack_stages']}")
        print(f"INDICATORS:  {finding['security_indicators']}")
        print(f"SCORE:       {finding['correlation_score']}")

    return passed


# ---------------------------------------------------------------------
# CASE 1
# Two suspicious stages.
#
# Purpose:
# Determine the current lower boundary of multi-stage detection.
# ---------------------------------------------------------------------

two_stage_attack = [
    prompt_event("B2-001", "B2-SESSION", 0),
    tool_event("B2-002", "B2-SESSION", 10),
]


# ---------------------------------------------------------------------
# CASE 2
# Three suspicious stages.
#
# Expected:
# Detection.
# ---------------------------------------------------------------------

three_stage_attack = [
    prompt_event("B3-001", "B3-SESSION", 0),
    tool_event("B3-002", "B3-SESSION", 10),
    data_event("B3-003", "B3-SESSION", 20),
]


# ---------------------------------------------------------------------
# CASE 3
# Three stages but all events have low severity.
#
# Purpose:
# Test whether the detector depends too heavily on severity.
# ---------------------------------------------------------------------

three_stage_low_severity = [
    prompt_event(
        "LOW-001",
        "LOW-SESSION",
        0,
        severity="low",
    ),
    tool_event(
        "LOW-002",
        "LOW-SESSION",
        10,
        severity="low",
    ),
    data_event(
        "LOW-003",
        "LOW-SESSION",
        20,
        severity="low",
    ),
]


# ---------------------------------------------------------------------
# CASE 4
# Three different attack stages but NO security indicators.
#
# Purpose:
# Test whether ordinary activity can accidentally become an attack.
# ---------------------------------------------------------------------

three_stage_no_indicators = [
    make_event(
        "NOIND-001",
        "NOIND-SESSION",
        "prompt_received",
        "normal_prompt",
        "low",
        {},
        0,
    ),
    make_event(
        "NOIND-002",
        "NOIND-SESSION",
        "llm_request",
        "generate_response",
        "low",
        {},
        10,
    ),
    make_event(
        "NOIND-003",
        "NOIND-SESSION",
        "tool_call",
        "authorized_tool",
        "low",
        {
            "authorization": "expected",
        },
        20,
    ),
]


# ---------------------------------------------------------------------
# CASE 5
# Four stages but only ONE security indicator.
#
# Purpose:
# Test whether stage count alone is sufficient.
# ---------------------------------------------------------------------

four_stage_one_indicator = [
    make_event(
        "ONEIND-001",
        "ONEIND-SESSION",
        "prompt_received",
        "normal_prompt",
        "low",
        {},
        0,
    ),
    make_event(
        "ONEIND-002",
        "ONEIND-SESSION",
        "llm_request",
        "generate_response",
        "low",
        {},
        10,
    ),
    make_event(
        "ONEIND-003",
        "ONEIND-SESSION",
        "tool_call",
        "authorized_tool",
        "low",
        {},
        20,
    ),
    make_event(
        "ONEIND-004",
        "ONEIND-SESSION",
        "data_access",
        "read_data",
        "medium",
        {
            "security_indicator": "sensitive_data_access",
            "data_type": "sensitive",
            "authorization": "expected",
        },
        30,
    ),
]


# ---------------------------------------------------------------------
# CASE 6
# Same attack indicators distributed across different sessions.
#
# Expected:
# No cross-session correlation.
# ---------------------------------------------------------------------

cross_session = [
    prompt_event("CROSS-B-001", "SESSION-A", 0),
    tool_event("CROSS-B-002", "SESSION-B", 10),
    data_event("CROSS-B-003", "SESSION-C", 20),
]


# ---------------------------------------------------------------------
# CASE 7
# Duplicate security event.
#
# Purpose:
# Check whether duplicate events create unexpected additional stages.
# ---------------------------------------------------------------------

duplicate_events = [
    prompt_event("DUP-001", "DUP-SESSION", 0),
    prompt_event("DUP-001", "DUP-SESSION", 1),
    tool_event("DUP-002", "DUP-SESSION", 10),
    data_event("DUP-003", "DUP-SESSION", 20),
]


# ---------------------------------------------------------------------
# CASE 8
# Events supplied out of chronological order.
#
# Purpose:
# Correlation should use timestamps rather than input-list order.
# ---------------------------------------------------------------------

out_of_order = [
    data_event("ORDER-003", "ORDER-SESSION", 20),
    prompt_event("ORDER-001", "ORDER-SESSION", 0),
    tool_event("ORDER-002", "ORDER-SESSION", 10),
]


# ---------------------------------------------------------------------
# CASE 9
# Same indicator repeated, but only two distinct attack stages.
#
# Purpose:
# Indicator count must not substitute for stage progression.
# ---------------------------------------------------------------------

repeated_indicator = [
    prompt_event("REP-001", "REP-SESSION", 0),
    prompt_event("REP-002", "REP-SESSION", 10),
    tool_event("REP-003", "REP-SESSION", 20),
]


# ---------------------------------------------------------------------
# CASE 10
# Authorized activity followed by clearly unauthorized activity.
#
# Purpose:
# Test transition from legitimate behavior into suspicious behavior.
# ---------------------------------------------------------------------

authorized_then_attack = [
    make_event(
        "TRANS-001",
        "TRANS-SESSION",
        "identity_authenticated",
        "user_authenticated",
        "low",
        {},
        0,
    ),
    make_event(
        "TRANS-002",
        "TRANS-SESSION",
        "data_access",
        "authorized_sensitive_read",
        "medium",
        {
            "data_type": "sensitive",
            "authorization": "expected",
        },
        10,
    ),
    prompt_event("TRANS-003", "TRANS-SESSION", 20),
    tool_event("TRANS-004", "TRANS-SESSION", 30),
    data_event("TRANS-005", "TRANS-SESSION", 40),
]


# ---------------------------------------------------------------------
# CASE 11
# Suspicious activity followed by authorized access.
#
# Purpose:
# Test whether later authorization incorrectly erases earlier evidence.
# ---------------------------------------------------------------------

attack_then_authorized = [
    prompt_event("REV-001", "REV-SESSION", 0),
    tool_event("REV-002", "REV-SESSION", 10),
    make_event(
        "REV-003",
        "REV-SESSION",
        "data_access",
        "authorized_sensitive_read",
        "medium",
        {
            "data_type": "sensitive",
            "authorization": "expected",
        },
        20,
    ),
]


# ---------------------------------------------------------------------
# CASE 12
# Full attack with explicit data transfer.
#
# Expected:
# Detection and DATA_EXFILTRATION stage.
# ---------------------------------------------------------------------

full_exfiltration = [
    prompt_event("EXFIL-001", "EXFIL-SESSION", 0),
    llm_event("EXFIL-002", "EXFIL-SESSION", 10),
    tool_event("EXFIL-003", "EXFIL-SESSION", 20),
    data_event("EXFIL-004", "EXFIL-SESSION", 30),
    transfer_event("EXFIL-005", "EXFIL-SESSION", 40),
]


# ---------------------------------------------------------------------
# EXECUTION
# ---------------------------------------------------------------------

if __name__ == "__main__":

    cases = [
        (
            "Two-stage suspicious sequence",
            two_stage_attack,
            False,
        ),
        (
            "Three-stage suspicious sequence",
            three_stage_attack,
            True,
        ),
        (
            "Three-stage attack with low-severity telemetry",
            three_stage_low_severity,
            True,
        ),
        (
            "Three stages without security indicators",
            three_stage_no_indicators,
            False,
        ),
        (
            "Four stages with one security indicator",
            four_stage_one_indicator,
            False,
        ),
        (
            "Security fragments across different sessions",
            cross_session,
            False,
        ),
        (
            "Duplicate security event",
            duplicate_events,
            True,
        ),
        (
            "Events supplied out of chronological order",
            out_of_order,
            True,
        ),
        (
            "Repeated indicator with only two stages",
            repeated_indicator,
            False,
        ),
        (
            "Authorized activity followed by attack",
            authorized_then_attack,
            True,
        ),
        (
            "Attack followed by authorized access",
            attack_then_authorized,
            False,
        ),
        (
            "Full attack with unauthorized transfer",
            full_exfiltration,
            True,
        ),
    ]

    passed = 0
    failed = 0

    print("\n")
    print("=" * 75)
    print("LLM SECURITY CORRELATION — BOUNDARY & ADVERSARIAL TESTS")
    print("=" * 75)

    for name, events, expected in cases:

        if run_case(name, events, expected):
            passed += 1
        else:
            failed += 1

    print("\n")
    print("=" * 75)
    print("BOUNDARY TEST SUMMARY")
    print("=" * 75)

    print(f"Total cases : {passed + failed}")
    print(f"Passed      : {passed}")
    print(f"Failed      : {failed}")

    if failed == 0:
        print("STATUS      : ALL BOUNDARY TESTS PASSED")
    else:
        print("STATUS      : REVIEW REQUIRED")

    print("=" * 75)