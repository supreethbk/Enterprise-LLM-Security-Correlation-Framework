from app.normalizer import normalize_event
from app.correlation.engine import CorrelationEngine
from app.attack_graph.graph_builder import AttackGraphBuilder
from app.risk.assessor import RiskAssessor

from tests.scenarios.attack_scenario import create_attack_scenario


events = create_attack_scenario()

normalized_events = [
    normalize_event(event)
    for event in events
]

# Correlation
engine = CorrelationEngine()

sessions = engine.correlate(
    normalized_events
)

findings = engine.detect_sequences(
    sessions
)

# Attack graph
graph_builder = AttackGraphBuilder()

graph = graph_builder.build_graph(
    sessions
)

# Risk assessment
assessor = RiskAssessor()


print()
print("=" * 70)
print("RISK ASSESSMENT TEST")
print("=" * 70)


if not findings:

    print("\nNo correlation findings detected.")
    print("Risk assessment cannot be performed.")

else:

    for finding in findings:

        risk_result = assessor.assess(
            finding,
            graph
        )

        print(
            f"\nSession: "
            f"{risk_result['session_id']}"
        )

        print(
            f"Risk Score: "
            f"{risk_result['risk_score']}"
        )

        print(
            f"Risk Level: "
            f"{risk_result['risk_level']}"
        )

        print(
            "\nAttack Stages:"
        )

        for stage in risk_result[
            "attack_stages"
        ]:

            print(
                f"  - {stage}"
            )

        print(
            "\nSecurity Indicators:"
        )

        for indicator in risk_result[
            "security_indicators"
        ]:

            print(
                f"  - {indicator}"
            )

        print(
            "\nRisk Factors:"
        )

        for factor in risk_result[
            "risk_factors"
        ]:

            print(
                f"  - {factor}"
            )

        print(
            "\nGraph:"
        )

        print(
            f"  Nodes: "
            f"{risk_result['graph_node_count']}"
        )

        print(
            f"  Edges: "
            f"{risk_result['graph_edge_count']}"
        )