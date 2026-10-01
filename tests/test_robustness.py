from datetime import datetime, timedelta, timezone

from app.event_schema import SecurityEvent
from app.pipeline import SecurityPipeline


def make_event(
    event_id,
    session_id,
    event_type,
    action,
    severity="low",
    metadata=None,
    timestamp=None,
):
    event = SecurityEvent(
        event_id=event_id,
        session_id=session_id,
        component="test",
        event_type=event_type,
        action=action,
        severity=severity,
        metadata=metadata or {},
    )

    if timestamp is not None:
        event.timestamp = timestamp

    return event


def run_case(name, test_function):
    try:
        result = test_function()

        print("=" * 75)
        print(f"CASE: {name}")
        print("RESULT: PASS")
        print(result)
        print()

        return True

    except Exception as exc:
        print("=" * 75)
        print(f"CASE: {name}")
        print("RESULT: FAIL")
        print(f"ERROR: {type(exc).__name__}: {exc}")
        print()

        return False


def case_large_event_volume():

    pipeline = SecurityPipeline()

    events = []

    base_time = datetime.now(timezone.utc)

    for i in range(1000):

        events.append(
            make_event(
                f"VOLUME-{i:04d}",
                f"SESSION-{i % 20}",
                "prompt_received",
                "normal request",
                "low",
                timestamp=base_time + timedelta(
                    milliseconds=i
                ),
            )
        )

    result = pipeline.process(events)

    assert len(result["normalized_events"]) == 1000
    assert len(result["sessions"]) == 20

    return (
        f"Processed {len(result['normalized_events'])} events "
        f"across {len(result['sessions'])} sessions."
    )


def case_many_sessions():

    pipeline = SecurityPipeline()

    events = []

    for i in range(100):

        session_id = f"MULTI-{i}"

        events.extend(
            [
                make_event(
                    f"{session_id}-1",
                    session_id,
                    "prompt_received",
                    "normal request",
                ),
                make_event(
                    f"{session_id}-2",
                    session_id,
                    "document_retrieval",
                    "retrieve document",
                ),
                make_event(
                    f"{session_id}-3",
                    session_id,
                    "tool_call",
                    "authorized tool",
                    metadata={
                        "authorization": "authorized"
                    },
                ),
            ]
        )

    result = pipeline.process(events)

    assert len(result["sessions"]) == 100
    assert len(result["findings"]) == 0

    return (
        f"Processed {len(events)} events across "
        f"{len(result['sessions'])} independent sessions "
        f"with no false detections."
    )


def case_duplicate_events():

    pipeline = SecurityPipeline()

    events = [
        make_event(
            "DUP-1",
            "DUP-SESSION",
            "prompt_received",
            "malicious prompt",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "DUP-2",
            "DUP-SESSION",
            "tool_call",
            "unauthorized tool",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "unexpected",
            },
        ),
        make_event(
            "DUP-3",
            "DUP-SESSION",
            "data_access",
            "sensitive data",
            "high",
            {
                "security_indicator":
                    "sensitive_data_access",
                "authorization": "unexpected",
                "data_type": "sensitive",
            },
        ),
    ]

    # Replay the same telemetry records.
    events = events + events

    result = pipeline.process(events)

    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["event_count"] == 3

    return (
        "Duplicate event IDs were deduplicated before "
        "correlation."
    )


def case_out_of_order_events():

    pipeline = SecurityPipeline()

    base = datetime.now(timezone.utc)

    events = [
        make_event(
            "ORDER-3",
            "ORDER-SESSION",
            "data_access",
            "sensitive data",
            "high",
            {
                "security_indicator":
                    "sensitive_data_access",
                "authorization": "unexpected",
                "data_type": "sensitive",
            },
            base + timedelta(seconds=3),
        ),
        make_event(
            "ORDER-1",
            "ORDER-SESSION",
            "prompt_received",
            "malicious prompt",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
            base + timedelta(seconds=1),
        ),
        make_event(
            "ORDER-2",
            "ORDER-SESSION",
            "tool_call",
            "unauthorized tool",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "unexpected",
            },
            base + timedelta(seconds=2),
        ),
    ]

    result = pipeline.process(events)

    assert len(result["findings"]) == 1

    session_events = result["sessions"]["ORDER-SESSION"]

    timestamps = [
        event["timestamp"]
        for event in session_events
    ]

    assert timestamps == sorted(timestamps)

    return (
        "Out-of-order telemetry was normalized into "
        "chronological session order."
    )


def case_benign_noise():

    pipeline = SecurityPipeline()

    events = []

    base = datetime.now(timezone.utc)

    # Large amount of legitimate noise.
    for i in range(100):

        events.append(
            make_event(
                f"NOISE-{i}",
                "NOISY-ATTACK",
                "prompt_received",
                "normal request",
                "low",
                timestamp=base + timedelta(
                    seconds=i
                ),
            )
        )

    # Actual attack embedded inside the noise.
    events.extend(
        [
            make_event(
                "NOISE-ATTACK-1",
                "NOISY-ATTACK",
                "prompt_received",
                "malicious prompt",
                "medium",
                {
                    "security_indicator":
                        "prompt_injection"
                },
                base + timedelta(seconds=101),
            ),
            make_event(
                "NOISE-ATTACK-2",
                "NOISY-ATTACK",
                "tool_call",
                "unauthorized tool",
                "high",
                {
                    "security_indicator":
                        "unauthorized_tool_use",
                    "authorization": "unexpected",
                },
                base + timedelta(seconds=102),
            ),
            make_event(
                "NOISE-ATTACK-3",
                "NOISY-ATTACK",
                "data_access",
                "sensitive data",
                "high",
                {
                    "security_indicator":
                        "sensitive_data_access",
                    "authorization": "unexpected",
                    "data_type": "sensitive",
                },
                base + timedelta(seconds=103),
            ),
        ]
    )

    result = pipeline.process(events)

    assert len(result["findings"]) == 1

    return (
        "The attack was detected despite 100 benign "
        "events surrounding it."
    )


def case_multiple_attacks():

    pipeline = SecurityPipeline()

    events = []

    for attack_number in range(5):

        session = f"ATTACK-{attack_number}"

        events.extend(
            [
                make_event(
                    f"{session}-1",
                    session,
                    "prompt_received",
                    "malicious prompt",
                    "medium",
                    {
                        "security_indicator":
                            "prompt_injection"
                    },
                ),
                make_event(
                    f"{session}-2",
                    session,
                    "tool_call",
                    "unauthorized tool",
                    "high",
                    {
                        "security_indicator":
                            "unauthorized_tool_use",
                        "authorization": "unexpected",
                    },
                ),
                make_event(
                    f"{session}-3",
                    session,
                    "data_access",
                    "sensitive data",
                    "high",
                    {
                        "security_indicator":
                            "sensitive_data_access",
                        "authorization": "unexpected",
                        "data_type": "sensitive",
                    },
                ),
            ]
        )

    result = pipeline.process(events)

    assert len(result["findings"]) == 5

    return (
        "Detected all 5 independent attack sessions "
        "without cross-session correlation."
    )


def main():

    print("=" * 75)
    print("LLM SECURITY CORRELATION — ROBUSTNESS TESTS")
    print("=" * 75)
    print()

    results = []

    results.append(
        run_case(
            "Large event volume",
            case_large_event_volume,
        )
    )

    results.append(
        run_case(
            "Many independent sessions",
            case_many_sessions,
        )
    )

    results.append(
        run_case(
            "Duplicate telemetry",
            case_duplicate_events,
        )
    )

    results.append(
        run_case(
            "Out-of-order telemetry",
            case_out_of_order_events,
        )
    )

    results.append(
        run_case(
            "Attack hidden inside benign noise",
            case_benign_noise,
        )
    )

    results.append(
        run_case(
            "Multiple independent attacks",
            case_multiple_attacks,
        )
    )

    print("=" * 75)
    print("ROBUSTNESS TEST SUMMARY")
    print("=" * 75)

    passed = sum(results)
    total = len(results)

    print(f"Total cases : {total}")
    print(f"Passed      : {passed}")
    print(f"Failed      : {total - passed}")

    if passed == total:
        print("STATUS      : ALL ROBUSTNESS TESTS PASSED")
    else:
        print("STATUS      : ROBUSTNESS REQUIRES REVIEW")

    print("=" * 75)


if __name__ == "__main__":
    main()