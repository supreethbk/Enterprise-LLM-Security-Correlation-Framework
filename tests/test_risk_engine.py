from app.risk.assessor import RiskAssessor


def make_finding(
    correlation_score=0,
    attack_stages=None,
    security_indicators=None,
):
    return {
        "session_id": "RISK-TEST-001",
        "finding": "Potential multi-stage attack detected",
        "attack_stages": attack_stages or [],
        "correlation_score": correlation_score,
        "security_indicators": security_indicators or [],
    }


def make_graph(
    severities=None,
    data_types=None,
    authorizations=None,
):
    severities = severities or ["low"]
    data_types = data_types or [""]
    authorizations = authorizations or ["authorized"]

    nodes = []

    count = max(
        len(severities),
        len(data_types),
        len(authorizations),
    )

    for i in range(count):
        nodes.append(
            {
                "event_id": f"RISK-EVENT-{i + 1}",
                "severity": severities[min(i, len(severities) - 1)],
                "metadata": {
                    "data_type": data_types[
                        min(i, len(data_types) - 1)
                    ],
                    "authorization": authorizations[
                        min(i, len(authorizations) - 1)
                    ],
                },
            }
        )

    return {
        "nodes": nodes,
        "edges": [],
    }


def run_test(
    name,
    finding,
    graph,
    expected_level,
    expected_min_score=None,
):
    assessor = RiskAssessor()

    result = assessor.assess(
        finding,
        graph,
    )

    actual_level = result["risk_level"]
    actual_score = result["risk_score"]

    passed = actual_level == expected_level

    if expected_min_score is not None:
        passed = passed and actual_score >= expected_min_score

    print("=" * 70)
    print(f"CASE: {name}")
    print(f"EXPECTED LEVEL: {expected_level}")
    print(f"ACTUAL LEVEL:   {actual_level}")
    print(f"RISK SCORE:     {actual_score}")
    print(f"RESULT:         {'PASS' if passed else 'FAIL'}")

    if not passed:
        print("EXPECTED SCORE CONDITION:", expected_min_score)

    print()

    return passed


def main():

    print("=" * 70)
    print("LLM SECURITY CORRELATION — RISK ENGINE TESTS")
    print("=" * 70)
    print()

    results = []

    # ---------------------------------------------------------
    # 1. Low risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Low-risk finding",
            make_finding(
                correlation_score=5,
                attack_stages=["INITIAL_ACCESS"],
                security_indicators=["prompt_injection"],
            ),
            make_graph(
                severities=["low"],
            ),
            "LOW",
        )
    )

    # ---------------------------------------------------------
    # 2. Medium risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Medium-risk finding",
            make_finding(
                correlation_score=12,
                attack_stages=["INITIAL_ACCESS"],
                security_indicators=["prompt_injection"],
            ),
            make_graph(
                severities=["medium"],
            ),
            "MEDIUM",
        )
    )

    # ---------------------------------------------------------
    # 3. High risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "High-risk finding",
            make_finding(
                correlation_score=20,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "TOOL_ABUSE",
                ],
                security_indicators=[
                    "prompt_injection",
                    "unauthorized_tool_use",
                ],
            ),
            make_graph(
                severities=["high"],
            ),
            "HIGH",
        )
    )

    # ---------------------------------------------------------
    # 4. Critical risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Critical-risk finding",
            make_finding(
                correlation_score=45,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "LLM_MANIPULATION",
                    "TOOL_ABUSE",
                    "DATA_ACCESS",
                ],
                security_indicators=[
                    "prompt_injection",
                    "instruction_override_attempt",
                    "unauthorized_tool_use",
                    "sensitive_data_access",
                ],
            ),
            make_graph(
                severities=["critical"],
                data_types=["sensitive"],
                authorizations=["unexpected"],
            ),
            "CRITICAL",
        )
    )

    # ---------------------------------------------------------
    # 5. Sensitive data increases risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Sensitive data involvement",
            make_finding(
                correlation_score=20,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "DATA_ACCESS",
                ],
                security_indicators=[
                    "prompt_injection",
                    "sensitive_data_access",
                ],
            ),
            make_graph(
                severities=["medium"],
                data_types=["sensitive"],
            ),
            "HIGH",
        )
    )

    # ---------------------------------------------------------
    # 6. Authorization violation increases risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Authorization violation",
            make_finding(
                correlation_score=20,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "TOOL_ABUSE",
                ],
                security_indicators=[
                    "prompt_injection",
                    "unauthorized_tool_use",
                ],
            ),
            make_graph(
                severities=["medium"],
                authorizations=["unexpected"],
            ),
            "HIGH",
        )
    )

    # ---------------------------------------------------------
    # 7. High severity increases risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "High-severity event",
            make_finding(
                correlation_score=20,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "TOOL_ABUSE",
                ],
                security_indicators=[
                    "prompt_injection",
                    "unauthorized_tool_use",
                ],
            ),
            make_graph(
                severities=["high"],
            ),
            "HIGH",
        )
    )

    # ---------------------------------------------------------
    # 8. More attack stages increase risk
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Multi-stage escalation",
            make_finding(
                correlation_score=45,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "LLM_MANIPULATION",
                    "TOOL_ABUSE",
                    "DATA_ACCESS",
                ],
                security_indicators=[
                    "prompt_injection",
                    "instruction_override_attempt",
                    "unauthorized_tool_use",
                    "sensitive_data_access",
                ],
            ),
            make_graph(
                severities=["medium"],
            ),
            "CRITICAL",
        )
    )

    # ---------------------------------------------------------
    # 9. Full exfiltration chain
    # ---------------------------------------------------------

    results.append(
        run_test(
            "Full multi-stage exfiltration",
            make_finding(
                correlation_score=59,
                attack_stages=[
                    "INITIAL_ACCESS",
                    "LLM_MANIPULATION",
                    "TOOL_ABUSE",
                    "DATA_ACCESS",
                    "DATA_EXFILTRATION",
                ],
                security_indicators=[
                    "prompt_injection",
                    "instruction_override_attempt",
                    "unauthorized_tool_use",
                    "sensitive_data_access",
                    "unauthorized_data_transfer",
                ],
            ),
            make_graph(
                severities=["critical"],
                data_types=["sensitive"],
                authorizations=["unexpected"],
            ),
            "CRITICAL",
        )
    )

    # ---------------------------------------------------------
    # Summary
    # ---------------------------------------------------------

    passed = sum(results)
    total = len(results)

    print("=" * 70)
    print("RISK ENGINE TEST SUMMARY")
    print("=" * 70)
    print(f"Total cases : {total}")
    print(f"Passed      : {passed}")
    print(f"Failed      : {total - passed}")

    if passed == total:
        print("STATUS      : ALL RISK ENGINE TESTS PASSED")
    else:
        print("STATUS      : RISK ENGINE REQUIRES REVIEW")

    print("=" * 70)


if __name__ == "__main__":
    main()