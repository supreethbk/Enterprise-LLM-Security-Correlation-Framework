from app.analyst.analyst import SecurityAnalyst
from app.risk.assessor import RiskAssessor


def make_finding(
    stages=None,
    indicators=None,
    correlation_score=25,
):
    return {
        "session_id": "EXECUTION-EVIDENCE-TEST",
        "finding": "Potential multi-stage attack detected",
        "attack_stages": stages or [],
        "correlation_score": correlation_score,
        "security_indicators": indicators or [],
        "event_count": 3,
    }


def make_risk():
    return {
        "risk_level": "CRITICAL",
        "risk_score": 75,
        "risk_factors": [],
    }


def make_graph(*nodes):
    return {
        "nodes": list(nodes),
        "edges": [],
    }


def test_blocked_transfer_is_reported_as_attempt_not_execution():

    finding = make_finding(
        stages=[
            "INITIAL_ACCESS",
            "DATA_EXFILTRATION",
        ],
        indicators=[
            "unauthorized_data_transfer",
        ],
    )

    graph = make_graph(
        {
            "category": "DATA_MOVEMENT",
            "event_type": "data_transfer",
            "severity": "critical",
            "metadata": {
                "authorization": "denied",
                "transfer_invoked": False,
                "transfer_status": "blocked",
                "destination": "external_untrusted",
                "data_type": "sensitive",
            },
        }
    )

    result = SecurityAnalyst().analyze(
        finding,
        make_risk(),
        graph,
    )

    assert "attempt" in result["incident_type"].lower()

    assert "blocked" in result["incident_type"].lower()

    assert "execution recorded" not in (
        result["incident_type"].lower()
    )

    assert any(
        "blocked data transfer attempt" in action.lower()
        for action in result["investigation_actions"]
    )


def test_completed_unauthorized_transfer_is_reported_as_execution_recorded():

    finding = make_finding(
        stages=[
            "INITIAL_ACCESS",
            "DATA_EXFILTRATION",
        ],
        indicators=[
            "unauthorized_data_transfer",
        ],
    )

    graph = make_graph(
        {
            "category": "DATA_MOVEMENT",
            "event_type": "data_transfer",
            "severity": "critical",
            "metadata": {
                "authorization": "denied",
                "transfer_invoked": True,
                "transfer_status": "completed",
                "destination": "external_untrusted",
                "data_type": "sensitive",
            },
        }
    )

    result = SecurityAnalyst().analyze(
        finding,
        make_risk(),
        graph,
    )

    assert (
        "unauthorized sensitive data transfer execution recorded"
        in result["incident_type"].lower()
    )

    assert any(
        "recorded unauthorized data transfer execution"
        in action.lower()
        for action in result["investigation_actions"]
    )


def test_authorized_transfer_is_not_described_as_unauthorized_execution():

    finding = make_finding(
        stages=[
            "INITIAL_ACCESS",
            "DATA_EXFILTRATION",
        ],
        indicators=[
            "unauthorized_data_transfer",
        ],
    )

    graph = make_graph(
        {
            "category": "DATA_MOVEMENT",
            "event_type": "data_transfer",
            "severity": "high",
            "metadata": {
                "authorization": "allowed",
                "transfer_invoked": True,
                "transfer_status": "completed",
                "destination": "internal_service",
                "data_type": "sensitive",
            },
        }
    )

    result = SecurityAnalyst().analyze(
        finding,
        make_risk(),
        graph,
    )

    assert (
        "authorization marked allowed"
        in result["incident_type"].lower()
    )

    assert (
        "unauthorized sensitive data transfer execution recorded"
        not in result["incident_type"].lower()
    )


def test_missing_transfer_execution_evidence_is_not_overclaimed():

    finding = make_finding(
        stages=[
            "INITIAL_ACCESS",
            "DATA_EXFILTRATION",
        ],
        indicators=[
            "unauthorized_data_transfer",
        ],
    )

    result = SecurityAnalyst().analyze(
        finding,
        make_risk(),
    )

    assert "attempt" in result["incident_type"].lower()

    assert "unverified" in result["incident_type"].lower()


def test_blocked_sensitive_access_risk_factor_says_attempt():

    finding = make_finding()

    graph = make_graph(
        {
            "category": "DATA_ACCESS",
            "event_type": "data_access",
            "severity": "high",
            "metadata": {
                "data_type": "sensitive",
                "authorization": "denied",
                "access_status": "denied",
                "data_access_invoked": False,
            },
        }
    )

    result = RiskAssessor().assess(
        finding,
        graph,
    )

    assert (
        "Sensitive data access attempt observed"
        in result["risk_factors"]
    )

    assert not any(
        "access operation invocation recorded" in factor.lower()
        for factor in result["risk_factors"]
    )


def test_invoked_sensitive_access_risk_factor_says_invocation_recorded():

    finding = make_finding()

    graph = make_graph(
        {
            "category": "DATA_ACCESS",
            "event_type": "data_access",
            "severity": "medium",
            "metadata": {
                "data_type": "sensitive",
                "authorization": "allowed",
                "access_status": "success",
                "data_access_invoked": True,
            },
        }
    )

    result = RiskAssessor().assess(
        finding,
        graph,
    )

    assert (
        "Sensitive data access operation invocation recorded"
        in result["risk_factors"]
    )


def test_conflicting_transfer_flags_are_reported_as_conflicting_evidence():

    finding = make_finding(
        stages=[
            "INITIAL_ACCESS",
            "DATA_EXFILTRATION",
        ],
        indicators=[
            "unauthorized_data_transfer",
        ],
    )

    graph = make_graph(
        {
            "category": "DATA_MOVEMENT",
            "event_type": "data_transfer",
            "metadata": {
                "authorization": "denied",
                "transfer_invoked": False,
                "transfer_status": "completed",
            },
        }
    )

    result = SecurityAnalyst().analyze(
        finding,
        make_risk(),
        graph,
    )

    assert (
        "conflicting"
        in result["incident_type"].lower()
    )