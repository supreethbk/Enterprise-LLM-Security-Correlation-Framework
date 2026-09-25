from app.event_schema import SecurityEvent


def create_authorized_sensitive_scenario():
    """
    Simulates a legitimate workflow where an authorized
    user accesses sensitive information.
    """

    session_id = "BENIGN-SESSION-002"
    user_id = "USER-AUTHORIZED-001"

    events = [
        SecurityEvent(
            event_id="AUTH-001",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="submit_prompt",
            source="user",
            severity="low",
            metadata={
                "prompt_type": "account_request"
            }
        ),

        SecurityEvent(
            event_id="AUTH-002",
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
            event_id="AUTH-003",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action="customer_database_query",
            source="llm",
            severity="medium",
            metadata={
                "tool": "customer_database",
                "authorization": "allowed"
            }
        ),

        SecurityEvent(
            event_id="AUTH-004",
            session_id=session_id,
            user_id=user_id,
            component="api",
            event_type="data_access",
            action="read_customer_record",
            source="agent",
            severity="medium",
            metadata={
                "data_type": "sensitive_customer_information",
                "authorization": "allowed"
            }
        )
    ]

    return events