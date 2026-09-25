from app.event_generator import generate_test_events
from app.normalizer import normalize_event
from app.correlation.engine import CorrelationEngine


# Generate raw events
raw_events = generate_test_events()

# Normalize events
normalized_events = [
    normalize_event(event)
    for event in raw_events
]

# Create correlation engine
engine = CorrelationEngine()

# Correlate events
sessions = engine.correlate(normalized_events)

print("Correlated Sessions:")
print()

for session_id, events in sessions.items():

    print(f"Session: {session_id}")

    for event in events:
        print(
            f"  {event['event_id']} → "
            f"{event['category']} → "
            f"{event['action']}"
        )


# Detect suspicious sequences
findings = engine.detect_sequences(sessions)

print()
print("Correlation Findings:")
print()

for finding in findings:
    print(finding)