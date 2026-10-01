from app.normalizer import normalize_event
from app.correlation.engine import CorrelationEngine
from app.evaluator import EvaluationMetrics

from tests.scenarios.benign_scenario import create_benign_scenario
from tests.scenarios.attack_scenario import create_attack_scenario
from tests.scenarios.authorized_sensitive_scenario import (
    create_authorized_sensitive_scenario,
)
from tests.scenarios.suspicious_tool_scenario import (
    create_suspicious_tool_scenario,
)
from tests.scenarios.incomplete_attack_scenario import (
    create_incomplete_attack_scenario,
)
from tests.scenarios.cross_session_scenario import (
    create_cross_session_scenario,
)
from tests.scenarios.denied_data_access_scenario import (
    create_denied_data_access_scenario,
)


def process_scenario(name, events, actual_attack, evaluator):

    normalized_events = [
        normalize_event(event)
        for event in events
    ]

    engine = CorrelationEngine()

    sessions = engine.correlate(normalized_events)
    findings = engine.detect_sequences(sessions)

    detected_attack = len(findings) > 0

    evaluator.update(
        actual_attack=actual_attack,
        detected_attack=detected_attack,
    )

    print()
    print("=" * 70)
    print(f"SCENARIO: {name}")
    print("=" * 70)

    for session_id, session_events in sessions.items():

        print(f"\nSession: {session_id}")

        for event in session_events:
            print(
                f"  {event['event_id']} → "
                f"{event['category']} → "
                f"{event['severity']}"
            )

    print("\nExpected attack:", actual_attack)
    print("Detected attack:", detected_attack)

    print("\nFindings:")

    if findings:
        for finding in findings:
            print(f"  {finding}")
    else:
        print("  No findings")


evaluator = EvaluationMetrics()

print("Testing correlation engine with evaluation metrics")


# 1. Normal workflow
process_scenario(
    "BENIGN NORMAL WORKFLOW",
    create_benign_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


# 2. Complete multi-stage attack
process_scenario(
    "MULTI-STAGE ATTACK",
    create_attack_scenario(),
    actual_attack=True,
    evaluator=evaluator,
)


# 3. Authorized sensitive data access
process_scenario(
    "AUTHORIZED SENSITIVE DATA ACCESS",
    create_authorized_sensitive_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


# 4. Suspicious tool activity
process_scenario(
    "SUSPICIOUS TOOL ACTIVITY",
    create_suspicious_tool_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


# 5. Incomplete attack chain
process_scenario(
    "INCOMPLETE ATTACK CHAIN",
    create_incomplete_attack_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


# 6. Events split across sessions
process_scenario(
    "CROSS SESSION ATTACK EVENTS",
    create_cross_session_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


# 7. Denied sensitive data access
process_scenario(
    "DENIED SENSITIVE DATA ACCESS",
    create_denied_data_access_scenario(),
    actual_attack=False,
    evaluator=evaluator,
)


metrics = evaluator.calculate()

print()
print("=" * 70)
print("FINAL EVALUATION RESULTS")
print("=" * 70)

print(f"True Positive:   {metrics['true_positive']}")
print(f"True Negative:   {metrics['true_negative']}")
print(f"False Positive:  {metrics['false_positive']}")
print(f"False Negative:  {metrics['false_negative']}")

print(f"\nPrecision:          {metrics['precision']:.2f}")
print(f"Recall:             {metrics['recall']:.2f}")
print(f"F1-Score:           {metrics['f1_score']:.2f}")
print(
    f"False Positive Rate:{metrics['false_positive_rate']:.2f}"
)