
from collections.abc import Callable
from typing import Any

from app.event_schema import SecurityEvent


class AgentEngine:
    """
    Simulated agent/tool execution layer with explicit
    authorization enforcement.

    Only registered tools can be executed. Authorization
    is checked before a registered tool is invoked.
    """

    def __init__(
        self,
        tool_registry: dict[str, Callable[..., Any]] | None = None,
    ) -> None:
        self.tool_registry = tool_registry or {}

    def execute_tool(
        self,
        session_id: str,
        user_id: str,
        tool_name: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """Authorize, execute a registered tool, and emit an event."""

        registered = tool_name in self.tool_registry
        authorized = authorization == "allowed" and registered

        metadata: dict[str, Any] = {
            "tool_name": tool_name,
            "authorization": authorization,
            "tool_registered": registered,
            "execution_status": "blocked",
        }

        if security_indicator:
            metadata["security_indicator"] = security_indicator

        suspicious = (
            not authorized or security_indicator is not None
        )

        severity = "high" if suspicious else "low"

        if authorized:
            try:
                # Invocation happens only after authorization succeeds.
                result = self.tool_registry[tool_name](
                    session_id=session_id,
                    user_id=user_id,
                )
                metadata["execution_status"] = "success"
                metadata["result_type"] = type(result).__name__
            except Exception:
                # Avoid putting exception details or sensitive data
                # into security telemetry.
                metadata["execution_status"] = "error"
                metadata["error_type"] = "ToolExecutionError"
                severity = "high"

        return SecurityEvent(
            event_id=f"{session_id}-TOOL-001",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action=tool_name,
            severity=severity,
            metadata=metadata,
        )
