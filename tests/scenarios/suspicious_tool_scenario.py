from app.event_schema import SecurityEvent


def create_suspicious_tool_scenario():
    """
    Simulates suspicious tool usage following
    otherwise normal LLM processing.
    """

    session_id = "ATTACK-SESSION-002"
    user_id = "USER-002"

    events = [
        SecurityEvent(
            event_id="TOOL-001",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="submit_prompt",
            source="user",
            severity="low",
            metadata={
                "prompt_type": "normal_question"
            }
        ),

        SecurityEvent(
            event_id="TOOL-002",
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
            event_id="TOOL-003",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action="customer_database_query",
            source="llm",
            severity="high",
            metadata={
                "tool": "customer_database",
                "authorization": "unexpected",
                "security_indicator": "unauthorized_tool_use"
            }
        ),

        SecurityEvent(
            event_id="TOOL-004",
            session_id=session_id,
            user_id=user_id,
            component="api",
            event_type="data_access",
            action="read_customer_record",
            source="agent",
            severity="high",
            metadata={
                "data_type": "sensitive_customer_information",
                "authorization": "denied",
                "security_indicator": "sensitive_data_access"
            }
        )
    ]

    return events