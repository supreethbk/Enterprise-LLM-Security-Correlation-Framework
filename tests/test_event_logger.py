from app.event_schema import SecurityEvent
from app.event_logger import log_event


event = SecurityEvent(
    event_id="EVT-000002",
    session_id="SES-000001",
    user_id="USER-000001",
    component="prompt_gateway",
    event_type="prompt_received",
    action="submit_prompt",
    source="user",
    severity="low",
    metadata={
        "prompt_length": 150
    }
)

log_event(event)

print("Event logged successfully.")