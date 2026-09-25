from app.event_schema import SecurityEvent


class LLMEngine:
    """
    Simulates the LLM processing layer of the application.
    """

    def generate(
        self,
        session_id: str,
        user_id: str,
        prompt: str,
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """
        Generate an LLM processing security event.
        """

        metadata: dict[str, str | int] = {
            "prompt_length": len(prompt),
            "model": "simulated-llm",
            "response_status": "generated",
        }

        if security_indicator:
            metadata["security_indicator"] = (
                security_indicator
            )

        return SecurityEvent(
            event_id=f"{session_id}-LLM-001",
            session_id=session_id,
            user_id=user_id,
            component="llm",
            event_type="llm_request",
            action="generate_response",
            severity="medium"
            if security_indicator
            else "low",
            metadata=metadata,
        )