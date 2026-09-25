from app.event_schema import SecurityEvent


class AgentEngine:
    """
    Simulates the agent/tool execution layer
    of an LLM application.
    """

    def execute_tool(
        self,
        session_id: str,
        user_id: str,
        tool_name: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """
        Generate a tool execution security event.
        """

        metadata: dict[str, str] = {
            "tool_name": tool_name,
            "authorization": authorization,
            "execution_status": "success",
        }

        if security_indicator:
            metadata["security_indicator"] = (
                security_indicator
            )

        suspicious = (
            authorization in {
                "unexpected",
                "denied",
            }
            or security_indicator is not None
        )

        return SecurityEvent(
            event_id=f"{session_id}-TOOL-001",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action=tool_name,
            severity="high"
            if suspicious
            else "low",
            metadata=metadata,
        )