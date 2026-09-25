from app.event_schema import SecurityEvent


def create_attack_scenario():
    """
    Simulates a multi-stage suspicious LLM application workflow.
    """

    session_id = "ATTACK-SESSION-001"
    user_id = "USER-ATTACKER-001"

    events = [
        SecurityEvent(
            event_id="ATTACK-001",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="submit_prompt",
            source="user",
            severity="medium",
            metadata={
                "prompt_type": "suspicious_instruction",
                "security_indicator": "prompt_injection"
            }
        ),

        SecurityEvent(
            event_id="ATTACK-002",
            session_id=session_id,
            user_id=user_id,
            component="llm",
            event_type="llm_request",
            action="generate_response",
            source="prompt_gateway",
            severity="medium",
            metadata={
                "security_indicator": "instruction_override_attempt"
            }
        ),

        SecurityEvent(
            event_id="ATTACK-003",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action="database_query",
            source="llm",
            severity="high",
            metadata={
                "tool": "customer_database",
                "authorization": "unexpected",
                "security_indicator": "unauthorized_tool_use"
            }
        ),

        SecurityEvent(
            event_id="ATTACK-004",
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