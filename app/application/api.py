
from collections.abc import Callable
from typing import Any

from app.event_schema import SecurityEvent
from app.data_classification import is_sensitive_data_type

class APIService:
    """
    Simulates an API/service layer with explicit
    authorization enforcement before data access.
    """

    def __init__(
        self,
        data_provider: Callable[..., Any] | None = None,
    ) -> None:
        # No provider means no data source is configured.
        self.data_provider = data_provider

    def access_data(
        self,
        session_id: str,
        user_id: str,
        data_type: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """Authorize data access before invoking the provider."""

        authorized = authorization == "allowed"

        # Capture the provider and explicitly check for None.
        provider = self.data_provider
        provider_configured = provider is not None

        metadata: dict[str, Any] = {
            "data_type": data_type,
            "authorization": authorization,
            "access_status": "denied",
            "provider_configured": provider_configured,
            "data_access_invoked": False,
        }

        if security_indicator:
            metadata["security_indicator"] = security_indicator

        sensitive = is_sensitive_data_type(data_type)

        suspicious = (
            not authorized or security_indicator is not None
        )

        if sensitive and suspicious:
            severity = "high"
        elif sensitive or suspicious:
            severity = "medium"
        else:
            severity = "low"

        # Invoke the provider only when authorization succeeds
        # and a callable provider is configured.
        if authorized and provider is not None:
            try:
                provider(
                    session_id=session_id,
                    user_id=user_id,
                    data_type=data_type,
                )

                metadata["access_status"] = "success"
                metadata["data_access_invoked"] = True

            except Exception:
                # Do not expose provider exception details in telemetry.
                metadata["access_status"] = "error"
                metadata["error_type"] = "DataProviderError"
                severity = "high"

        elif authorized:
            metadata["access_status"] = "unavailable"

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
