from app.normalizer import normalize_event
from app.correlation.engine import CorrelationEngine
from app.attack_graph.graph_builder import AttackGraphBuilder
from app.risk.assessor import RiskAssessor
from app.analyst.analyst import SecurityAnalyst

from tests.scenarios.attack_scenario import create_attack_scenario


events = create_attack_scenario()

normalized_events = [
    normalize_event(event)
    for event in events
]


# --------------------------------------------------
# Correlation
# --------------------------------------------------

engine = CorrelationEngine()

sessions = engine.correlate(
    normalized_events
)

findings = engine.detect_sequences(
    sessions
)


# --------------------------------------------------
# Attack Graph
# --------------------------------------------------

graph_builder = AttackGraphBuilder()

graph = graph_builder.build_graph(
    sessions
)


# --------------------------------------------------
# Risk Assessment
# --------------------------------------------------

risk_assessor = RiskAssessor()


# --------------------------------------------------
# Security Analyst
# --------------------------------------------------

analyst = SecurityAnalyst()


print()
print("=" * 70)
print("AI SECURITY ANALYST TEST")
print("=" * 70)


if not findings:

    print("\nNo security findings detected.")

else:

    for finding in findings:

        risk_result = risk_assessor.assess(
            finding,
            graph
        )

        analysis = analyst.analyze(
            finding,
            risk_result
        )

        print(
            f"\nSession: "
            f"{analysis['session_id']}"
        )

        print(
            f"\nIncident Type:"
        )

        print(
            f"  {analysis['incident_type']}"
        )

        print(
            f"\nRisk:"
        )

        print(
            f"  Level: "
            f"{analysis['risk_level']}"
        )

        print(
            f"  Score: "
            f"{analysis['risk_score']}"
        )

        print(
            "\nAttack Stages:"
        )

        for stage in analysis[
            "attack_stages"
        ]:

            print(
                f"  - {stage}"
            )

        print(
            "\nSecurity Indicators:"
        )

        for indicator in analysis[
            "security_indicators"
        ]:

            print(
                f"  - {indicator}"
            )

        print(
            "\nRisk Factors:"
        )

        for factor in analysis[
            "risk_factors"
        ]:

            print(
                f"  - {factor}"
            )

        print(
            "\nAnalyst Summary:"
        )

        print(
            f"  {analysis['summary']}"
        )

        print(
            "\nInvestigation Actions:"
        )

        for action in analysis[
            "investigation_actions"
        ]:

            print(
                f"  - {action}"
            )