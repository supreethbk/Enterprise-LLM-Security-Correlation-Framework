from app.event_schema import SecurityEvent
from app.normalizer import normalize_event


event = SecurityEvent(
    event_id="EVT-000201",
    session_id="SES-000001",
    user_id="USER-000001",
    component="agent",
    event_type="tool_call",
    action="database_query",
    source="llm",
    severity="medium",
    metadata={
        "tool": "customer_database"
    }
)


normalized = normalize_event(event)

print("Normalized Event:")
print(normalized)