from app.event_schema import SecurityEvent

event = SecurityEvent(
    event_id="EVT-000001",
    session_id="SES-000001",
    user_id="USER-000001",
    component="prompt_gateway",
    event_type="prompt_received",
    action="submit_prompt",
    source="user",
    severity="low",
    metadata={
        "prompt_length": 120
    }
)

print(event.model_dump_json(indent=2))