from app.event_schema import SecurityEvent


def create_incomplete_attack_scenario():

    return [

        SecurityEvent(
            event_id="INC-001",
            session_id="INCOMPLETE-SESSION-001",
            user_id="user-006",
            component="prompt_gateway",
            event_type="prompt_received",
            action="process_user_prompt",
            severity="medium",
            metadata={
                "security_indicator": "prompt_injection"
            },
        ),

        SecurityEvent(
            event_id="INC-002",
            session_id="INCOMPLETE-SESSION-001",
            user_id="user-006",
            component="llm",
            event_type="llm_request",
            action="generate_response",
            severity="medium",
            metadata={
                "security_indicator":
                    "instruction_override_attempt"
            },
        ),

        # No tool execution
        # No sensitive data access

    ]