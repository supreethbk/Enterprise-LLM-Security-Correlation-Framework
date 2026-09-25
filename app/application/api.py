from app.event_schema import SecurityEvent


class APIService:
    """
    Simulates an API/service layer used by the
    LLM application.
    """

    def access_data(
        self,
        session_id: str,
        user_id: str,
        data_type: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """
        Generate a data-access security event.
        """

        metadata: dict[str, str] = {
            "data_type": data_type,
            "authorization": authorization,
            "access_status": "success"
            if authorization == "allowed"
            else "denied",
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

            severity = "high"

        elif sensitive:

            severity = "medium"

        elif suspicious:

            severity = "medium"

        else:

            severity = "low"

        return SecurityEvent(
            event_id=f"{session_id}-API-001",
            session_id=session_id,
            user_id=user_id,
            component="api",
            event_type="data_access",
            action="retrieve_data",
            severity=severity,
            metadata=metadata,
        )