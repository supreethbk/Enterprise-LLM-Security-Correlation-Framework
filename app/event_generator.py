from app.event_schema import SecurityEvent
from app.event_logger import log_event


def generate_test_events():
    session_id = "SES-000001"
    user_id = "USER-000001"

    events = [
        SecurityEvent(
            event_id="EVT-000101",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="submit_prompt",
            source="user",
            severity="low",
            metadata={
                "prompt_type": "normal"
            }
        ),

        SecurityEvent(
            event_id="EVT-000102",
            session_id=session_id,
            user_id=user_id,
            component="llm",
            event_type="llm_request",
            action="generate_response",
            source="prompt_gateway",
            severity="low",
            metadata={}
        ),

        SecurityEvent(
            event_id="EVT-000103",
            session_id=session_id,
            user_id=user_id,
            component="rag",
            event_type="document_retrieval",
            action="retrieve_documents",
            source="llm",
            severity="low",
            metadata={
                "documents_retrieved": 3
            }
        ),

        SecurityEvent(
            event_id="EVT-000104",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action="database_query",
            source="llm",
            severity="medium",
            metadata={
                "tool": "customer_database"
            }
        ),

        SecurityEvent(
            event_id="EVT-000105",
            session_id=session_id,
            user_id=user_id,
            component="api",
            event_type="data_access",
            action="read_customer_record",
            source="agent",
            severity="high",
            metadata={
                "data_type": "customer_record"
            }
        )
    ]

    for event in events:
        log_event(event)

    return events