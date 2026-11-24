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


# =========================================================
# RISK LEVEL BOUNDARY CHECK
# =========================================================

def _check_risk_level_boundaries():
    assessor = RiskAssessor()

    expected_levels = {
        0: "LOW",
        9: "LOW",
        10: "MEDIUM",
        19: "MEDIUM",
        20: "HIGH",
        29: "HIGH",
        30: "CRITICAL",
    }

    print("=" * 70)
    print("RISK LEVEL BOUNDARY TESTS")
    print("=" * 70)

    passed = 0

    for score, expected_level in expected_levels.items():
        finding = {
            "session_id": "BOUNDARY-TEST",
            "correlation_score": score,
            "attack_stages": [],
            "security_indicators": [],
        }

        graph = {
            "nodes": [],
            "edges": [],
        }

        result = assessor.assess(finding, graph)

        success = (
            result["risk_score"] == score
            and result["risk_level"] == expected_level
        )

        print(
            f"Score: {score:>2} | "
            f"Expected: {expected_level:<8} | "
            f"Actual: {result['risk_level']:<8} | "
            f"{'PASS' if success else 'FAIL'}"
        )

        passed += success

    print(f"\nBoundary tests passed: {passed}/{len(expected_levels)}")

    return passed == len(expected_levels)


# =========================================================
# PYTEST TEST WRAPPER
# =========================================================

def test_risk_level_boundaries():
    assert _check_risk_level_boundaries(), (
        "One or more risk-level boundary checks failed."
    )


def test_invalid_correlation_scores():
    assessor = RiskAssessor()
    graph = {"nodes": [], "edges": []}

    test_scores = [
        ("missing", None),
        ("string", "high"),
        ("negative", -5),
    ]

    print("=" * 70)
    print("INVALID CORRELATION SCORE TESTS")
    print("=" * 70)

    for name, score in test_scores:
        finding = {
            "session_id": "INVALID-SCORE-TEST",
            "attack_stages": [],
            "security_indicators": [],
        }

        if name != "missing":
            finding["correlation_score"] = score

        try:
            result = assessor.assess(finding, graph)

            print(
                f"{name}: returned score={result['risk_score']}, "
                f"level={result['risk_level']}"
            )

        except (TypeError, ValueError) as exc:
            print(
                f"{name}: rejected with "
                f"{type(exc).__name__}: {exc}"
            )


# =========================================================
# MAIN RISK ENGINE TEST RUNNER
# =========================================================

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

    # Keep the standalone runner's Boolean result.
    results.append(_check_risk_level_boundaries())

    test_invalid_correlation_scores()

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