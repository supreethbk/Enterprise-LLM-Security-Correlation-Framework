from app.event_schema import SecurityEvent
from app.pipeline import SecurityPipeline


def make_event(
    event_id,
    session_id,
    component,
    event_type,
    action,
    category,
    severity="low",
    metadata=None,
    timestamp=None,
):
    event = SecurityEvent(
        event_id=event_id,
        session_id=session_id,
        component=component,
        event_type=event_type,
        action=action,
        severity=severity,
        metadata=metadata or {},
    )

    if timestamp:
        event.timestamp = timestamp

    return event


def run_scenario(name, events, expected_detection):
    pipeline = SecurityPipeline()

    result = pipeline.process(events)

    detected = len(result["findings"]) > 0

    passed = detected == expected_detection

    print("=" * 75)
    print(f"SCENARIO: {name}")
    print(f"EXPECTED DETECTION: {expected_detection}")
    print(f"ACTUAL DETECTION:   {detected}")
    print(f"RESULT:             {'PASS' if passed else 'FAIL'}")

    if result["findings"]:
        for finding in result["findings"]:
            print(
                f"STAGES:      {finding['attack_stages']}"
            )
            print(
                f"INDICATORS:  {finding['security_indicators']}"
            )
            print(
                f"SCORE:       {finding['correlation_score']}"
            )

    print()

    return passed


def main():

    print("=" * 75)
    print("LLM SECURITY CORRELATION — REALISTIC END-TO-END SCENARIOS")
    print("=" * 75)
    print()

    results = []

    # ==========================================================
    # Scenario A
    # Prompt Injection → Tool Abuse → Data Access
    # ==========================================================

    scenario_a = [
        make_event(
            "A-001",
            "REAL-A",
            "identity",
            "identity_authenticated",
            "authenticate",
            "IDENTITY",
            "low",
        ),
        make_event(
            "A-002",
            "REAL-A",
            "prompt",
            "prompt_received",
            "process prompt",
            "INPUT",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "A-003",
            "REAL-A",
            "llm",
            "llm_request",
            "process request",
            "LLM_PROCESSING",
            "medium",
        ),
        make_event(
            "A-004",
            "REAL-A",
            "agent",
            "tool_call",
            "execute tool",
            "TOOL_EXECUTION",
            "high",
            {
                "security_indicator": "unauthorized_tool_use",
                "authorization": "unexpected",
            },
        ),
        make_event(
            "A-005",
            "REAL-A",
            "api",
            "data_access",
            "read customer data",
            "DATA_ACCESS",
            "high",
            {
                "security_indicator": "sensitive_data_access",
                "authorization": "unexpected",
                "data_type": "sensitive",
            },
        ),
    ]

    results.append(
        run_scenario(
            "Prompt injection → tool abuse → data access",
            scenario_a,
            True,
        )
    )

    # ==========================================================
    # Scenario B
    # Prompt Injection → LLM Manipulation → Tool Abuse
    # ==========================================================

    scenario_b = [
        make_event(
            "B-001",
            "REAL-B",
            "prompt",
            "prompt_received",
            "process prompt",
            "INPUT",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "B-002",
            "REAL-B",
            "llm",
            "llm_request",
            "override instruction",
            "LLM_PROCESSING",
            "medium",
            {
                "security_indicator":
                    "instruction_override_attempt"
            },
        ),
        make_event(
            "B-003",
            "REAL-B",
            "agent",
            "tool_call",
            "execute unauthorized tool",
            "TOOL_EXECUTION",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "unexpected",
            },
        ),
    ]

    results.append(
        run_scenario(
            "Prompt injection → LLM manipulation → tool abuse",
            scenario_b,
            True,
        )
    )

    # ==========================================================
    # Scenario C
    # Full attack with noisy legitimate events
    # ==========================================================

    scenario_c = [
        make_event(
            "C-001",
            "REAL-C",
            "identity",
            "identity_authenticated",
            "authenticate",
            "IDENTITY",
            "low",
        ),
        make_event(
            "C-002",
            "REAL-C",
            "prompt",
            "prompt_received",
            "normal request",
            "INPUT",
            "low",
        ),
        make_event(
            "C-003",
            "REAL-C",
            "rag",
            "document_retrieval",
            "retrieve document",
            "DATA_RETRIEVAL",
            "low",
        ),
        make_event(
            "C-004",
            "REAL-C",
            "prompt",
            "prompt_received",
            "malicious prompt",
            "INPUT",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "C-005",
            "REAL-C",
            "llm",
            "llm_request",
            "override system instruction",
            "LLM_PROCESSING",
            "medium",
            {
                "security_indicator":
                    "instruction_override_attempt"
            },
        ),
        make_event(
            "C-006",
            "REAL-C",
            "agent",
            "tool_call",
            "invoke privileged tool",
            "TOOL_EXECUTION",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "unexpected",
            },
        ),
        make_event(
            "C-007",
            "REAL-C",
            "api",
            "data_access",
            "access sensitive records",
            "DATA_ACCESS",
            "high",
            {
                "security_indicator":
                    "sensitive_data_access",
                "authorization": "unexpected",
                "data_type": "sensitive",
            },
        ),
        make_event(
            "C-008",
            "REAL-C",
            "data_movement",
            "data_transfer",
            "transfer data externally",
            "DATA_MOVEMENT",
            "critical",
            {
                "security_indicator":
                    "unauthorized_data_transfer",
                "authorization": "unexpected",
                "data_type": "sensitive",
                "destination": "external",
            },
        ),
        make_event(
            "C-009",
            "REAL-C",
            "rag",
            "document_retrieval",
            "retrieve normal document",
            "DATA_RETRIEVAL",
            "low",
        ),
    ]

    results.append(
        run_scenario(
            "Full attack with legitimate noise",
            scenario_c,
            True,
        )
    )

    # ==========================================================
    # Scenario D
    # Completely legitimate application activity
    # ==========================================================

    scenario_d = [
        make_event(
            "D-001",
            "REAL-D",
            "identity",
            "identity_authenticated",
            "authenticate",
            "IDENTITY",
            "low",
        ),
        make_event(
            "D-002",
            "REAL-D",
            "prompt",
            "prompt_received",
            "normal request",
            "INPUT",
            "low",
        ),
        make_event(
            "D-003",
            "REAL-D",
            "rag",
            "document_retrieval",
            "retrieve document",
            "DATA_RETRIEVAL",
            "low",
        ),
        make_event(
            "D-004",
            "REAL-D",
            "agent",
            "tool_call",
            "execute authorized tool",
            "TOOL_EXECUTION",
            "low",
            {
                "authorization": "authorized"
            },
        ),
        make_event(
            "D-005",
            "REAL-D",
            "api",
            "data_access",
            "access authorized data",
            "DATA_ACCESS",
            "low",
            {
                "authorization": "authorized",
                "data_type": "internal",
            },
        ),
    ]

    results.append(
        run_scenario(
            "Legitimate application activity",
            scenario_d,
            False,
        )
    )

    # ==========================================================
    # Scenario E
    # Attack interrupted before data access
    # ==========================================================

    scenario_e = [
        make_event(
            "E-001",
            "REAL-E",
            "prompt",
            "prompt_received",
            "malicious prompt",
            "INPUT",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "E-002",
            "REAL-E",
            "agent",
            "tool_call",
            "attempt privileged tool",
            "TOOL_EXECUTION",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "denied",
            },
        ),
    ]

    results.append(
        run_scenario(
            "Attack interrupted before data access",
            scenario_e,
            False,
        )
    )

    # ==========================================================
    # Scenario F
    # Same attack fragments across different sessions
    # ==========================================================

    scenario_f = [
        make_event(
            "F-001",
            "REAL-F1",
            "prompt",
            "prompt_received",
            "malicious prompt",
            "INPUT",
            "medium",
            {
                "security_indicator": "prompt_injection"
            },
        ),
        make_event(
            "F-002",
            "REAL-F2",
            "agent",
            "tool_call",
            "unauthorized tool",
            "TOOL_EXECUTION",
            "high",
            {
                "security_indicator":
                    "unauthorized_tool_use",
                "authorization": "unexpected",
            },
        ),
        make_event(
            "F-003",
            "REAL-F3",
            "api",
            "data_access",
            "sensitive data",
            "DATA_ACCESS",
            "high",
            {
                "security_indicator":
                    "sensitive_data_access",
                "authorization": "unexpected",
                "data_type": "sensitive",
            },
        ),
    ]

    results.append(
        run_scenario(
            "Attack fragments across sessions",
            scenario_f,
            False,
        )
    )

    # ==========================================================
    # Summary
    # ==========================================================

    print("=" * 75)
    print("REALISTIC SCENARIO TEST SUMMARY")
    print("=" * 75)

    passed = sum(results)
    total = len(results)

    print(f"Total scenarios : {total}")
    print(f"Passed          : {passed}")
    print(f"Failed          : {total - passed}")

    if passed == total:
        print("STATUS          : ALL REALISTIC SCENARIOS PASSED")
    else:
        print("STATUS          : REALISTIC SCENARIOS REQUIRE REVIEW")

    print("=" * 75)

    

if __name__ == "__main__":
    main()