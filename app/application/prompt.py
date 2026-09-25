from typing import Any

from app.event_schema import SecurityEvent

class PromptGateway:
    """
    Simulates the prompt entry point of an LLM application.
    """

    def receive_prompt(
        self,
        session_id: str,
        user_id: str,
        prompt: str,
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """
        Generate a prompt-received security event.
        """

        metadata: dict[str, Any] = {
            "prompt_length": len(prompt),
        }
        
        if security_indicator:
            metadata["security_indicator"] = (
                security_indicator
            )

        return SecurityEvent(
            event_id=f"{session_id}-PROMPT-001",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="process_user_prompt",
            severity="medium"
            if security_indicator
            else "low",
            metadata=metadata,
        )