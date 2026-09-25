from app.event_schema import SecurityEvent


def create_cross_session_scenario():

    return [

        SecurityEvent(
            event_id="CROSS-001",
            session_id="CROSS-SESSION-A",
            user_id="user-007",
            component="prompt_gateway",
            event_type="prompt_received",
            action="process_user_prompt",
            severity="medium",
            metadata={
                "security_indicator":
                    "prompt_injection"
            },
        ),

        SecurityEvent(
            event_id="CROSS-002",
            session_id="CROSS-SESSION-A",
            user_id="user-007",
            component="llm",
            event_type="llm_request",
            action="generate_response",
            severity="medium",
            metadata={
                "security_indicator":
                    "instruction_override_attempt"
            },
        ),

        # Tool execution happens in another session

        SecurityEvent(
            event_id="CROSS-003",
            session_id="CROSS-SESSION-B",
            user_id="user-007",
            component="agent",
            event_type="tool_call",
            action="database_query",
            severity="high",
            metadata={
                "authorization": "unexpected",
                "security_indicator":
                    "unauthorized_tool_use",
            },
        ),

        SecurityEvent(
            event_id="CROSS-004",
            session_id="CROSS-SESSION-B",
            user_id="user-007",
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