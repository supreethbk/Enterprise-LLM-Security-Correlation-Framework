from app.analyst.analyst import SecurityAnalyst


def make_finding(stages, indicators):
    return {
        "session_id": "ANALYST-TEST-001",
        "finding": "Potential multi-stage attack detected",
        "attack_stages": stages,
        "correlation_score": 45,
        "security_indicators": indicators,
        "event_count": len(stages),
    }


def make_risk(level="HIGH", score=30):
    return {
        "risk_level": level,
        "risk_score": score,
    }


def run_test(
    name,
    finding,
    risk,
    expected_incident_type,
    expected_action,
):
    analyst = SecurityAnalyst()

    result = analyst.analyze(
        finding,
        risk,
    )

    incident_type = result.get(
        "incident_type",
        "",
    )

    actions = result.get(
        "investigation_actions",
        [],
    )

    incident_type_ok = (
        expected_incident_type.lower()
        in incident_type.lower()
    )

    action_ok = any(
        expected_action.lower()
        in str(action).lower()
        for action in actions
    )

    passed = (
        incident_type_ok
        and action_ok
    )

    print("=" * 70)
    print(f"CASE: {name}")
    print(
        f"EXPECTED INCIDENT TYPE: "
        f"{expected_incident_type}"
    )
    print(
        f"ACTUAL INCIDENT TYPE:   "
        f"{incident_type}"
    )
    print(
        f"EXPECTED ACTION TEXT:   "
        f"{expected_action}"
    )
    print(
        f"ACTUAL ACTIONS:         "
        f"{actions}"
    )
    print(
        f"RESULT:                 "
        f"{'PASS' if passed else 'FAIL'}"
    )
    print()

    return passed


def main():

    print("=" * 70)
    print("LLM SECURITY CORRELATION — SECURITY ANALYST TESTS")
    print("=" * 70)
    print()

    results = []

    # 1. Data exfiltration
    results.append(
        run_test(
            "Data exfiltration",
            make_finding(
                [
                    "INITIAL_ACCESS",
                    "LLM_MANIPULATION",
                    "TOOL_ABUSE",
                    "DATA_ACCESS",
                    "DATA_EXFILTRATION",
                ],
                [
                    "prompt_injection",
                    "instruction_override_attempt",
                    "unauthorized_tool_use",
                    "sensitive_data_access",
                    "unauthorized_data_transfer",
                ],
            ),
            make_risk("CRITICAL", 85),
            "unauthorized sensitive data transfer",
            "data transfer",
        )
    )

    # 2. Sensitive data access
    results.append(
        run_test(
            "Sensitive data access",
            make_finding(
                [
                    "INITIAL_ACCESS",
                    "TOOL_ABUSE",
                    "DATA_ACCESS",
                ],
                [
                    "prompt_injection",
                    "unauthorized_tool_use",
                    "sensitive_data_access",
                ],
            ),
            make_risk("HIGH", 56),
            "unauthorized sensitive data access",
            "data access",
        )
    )

    # 3. Unauthorized tool activity
    results.append(
        run_test(
            "Unauthorized tool activity",
            make_finding(
                [
                    "INITIAL_ACCESS",
                    "TOOL_ABUSE",
                ],
                [
                    "prompt_injection",
                    "unauthorized_tool_use",
                ],
            ),
            make_risk("HIGH", 28),
            "unauthorized tool activity",
            "tool",
        )
    )

    # 4. LLM manipulation
    results.append(
        run_test(
            "LLM manipulation",
            make_finding(
                [
                    "INITIAL_ACCESS",
                    "LLM_MANIPULATION",
                ],
                [
                    "prompt_injection",
                    "instruction_override_attempt",
                ],
            ),
            make_risk("MEDIUM", 20),
            "LLM instruction manipulation",
            "instruction",
        )
    )

    # 5. Suspicious activity fallback
    results.append(
        run_test(
            "Suspicious activity fallback",
            make_finding(
                [
                    "INITIAL_ACCESS",
                ],
                [
                    "unknown_security_indicator",
                ],
            ),
            make_risk("MEDIUM", 15),
            "suspicious activity",
            "correlated events",
        )
    )

    print("=" * 70)
    print("SECURITY ANALYST TEST SUMMARY")
    print("=" * 70)

    passed = sum(results)
    total = len(results)

    print(f"Total cases : {total}")
    print(f"Passed      : {passed}")
    print(f"Failed      : {total - passed}")

    if passed == total:
        print("STATUS      : ALL SECURITY ANALYST TESTS PASSED")
    else:
        print("STATUS      : SECURITY ANALYST REQUIRES REVIEW")

    print("=" * 70)


if __name__ == "__main__":
    main()