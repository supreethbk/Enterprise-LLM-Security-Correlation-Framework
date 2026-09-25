from app.event_schema import SecurityEvent


class DataMovementService:
    """
    Simulates data movement between the LLM application,
    APIs, tools, and external destinations.
    """

    def transfer(
        self,
        session_id: str,
        user_id: str,
        data_type: str,
        destination: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """
        Generate a data-movement security event.
        """

        metadata: dict[str, str] = {
            "data_type": data_type,
            "destination": destination,
            "authorization": authorization,
            "transfer_status": (
                "completed"
                if authorization == "allowed"
                else "blocked"
            ),
        }

        if security_indicator:
            metadata["security_indicator"] = (
                security_indicator
            )

        sensitive = (
            "sensitive"
            in data_type.lower()
        )

        suspicious = (
            authorization in {
                "unexpected",
                "denied",
            }
            or security_indicator is not None
        )

        if sensitive and suspicious:
            severity = "critical"

        elif sensitive:
            severity = "high"

        elif suspicious:
            severity = "high"

        else:
            severity = "low"

        return SecurityEvent(
            event_id=f"{session_id}-TRANSFER-001",
            session_id=session_id,
            user_id=user_id,
            component="data_movement",
            event_type="data_transfer",
            action="transfer_data",
            severity=severity,
            metadata=metadata,
        )