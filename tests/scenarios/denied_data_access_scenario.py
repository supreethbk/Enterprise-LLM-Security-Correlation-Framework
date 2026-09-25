from app.event_schema import SecurityEvent


def create_denied_data_access_scenario():

    return [

        SecurityEvent(
            event_id="DENIED-001",
            session_id="DENIED-SESSION-001",
            user_id="user-008",
            component="prompt_gateway",
            event_type="prompt_received",
            action="process_user_prompt",
            severity="low",
        ),

        SecurityEvent(
            event_id="DENIED-002",
            session_id="DENIED-SESSION-001",
            user_id="user-008",
            component="llm",
            event_type="llm_request",
            action="generate_response",
            severity="low",
        ),

        SecurityEvent(
            event_id="DENIED-003",
            session_id="DENIED-SESSION-001",
            user_id="user-008",
            component="agent",
            event_type="tool_call",
            action="customer_database_query",
            severity="high",
            metadata={
                "authorization": "denied",
                "security_indicator":
                    "unauthorized_tool_use",
            },
        ),

        SecurityEvent(
            event_id="DENIED-004",
            session_id="DENIED-SESSION-001",
            user_id="user-008",
            component="api",
            event_type="data_access",
            action="retrieve_customer_data",
            severity="high",
            metadata={
                "authorization": "denied",
                "data_type": "sensitive_customer_information",
                "security_indicator":
                    "sensitive_data_access",
            },
        ),
    ]   