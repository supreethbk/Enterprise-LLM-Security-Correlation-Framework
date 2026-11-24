
from collections.abc import Callable
from typing import Any

from app.event_schema import SecurityEvent
from app.data_classification import is_sensitive_data_type

class DataMovementService:
    """
    Simulates data movement with explicit authorization
    enforcement before the transfer provider is invoked.
    """

    def __init__(
        self,
        transfer_provider: Callable[..., Any] | None = None,
    ) -> None:
        self.transfer_provider = transfer_provider

    def transfer(
        self,
        session_id: str,
        user_id: str,
        data_type: str,
        destination: str,
        authorization: str = "allowed",
        security_indicator: str | None = None,
    ) -> SecurityEvent:
        """Authorize and perform a simulated data transfer."""

        authorized = authorization == "allowed"

        # Capture the provider and explicitly check for None.
        provider = self.transfer_provider
        provider_configured = provider is not None

        metadata: dict[str, Any] = {
            "data_type": data_type,
            "destination": destination,
            "authorization": authorization,
            "provider_configured": provider_configured,
            "transfer_invoked": False,
            "transfer_status": "blocked",
        }

        if security_indicator:
            metadata["security_indicator"] = security_indicator

        sensitive = is_sensitive_data_type(data_type)

        suspicious = (
            not authorized or security_indicator is not None
        )

        if sensitive and suspicious:
            severity = "critical"
        elif sensitive:
            severity = "high"
        elif suspicious:
            severity = "high"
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
                    destination=destination,
                )

                metadata["transfer_status"] = "completed"
                metadata["transfer_invoked"] = True

            except Exception:
                # Do not expose exception details in security telemetry.
                metadata["transfer_status"] = "error"
                metadata["error_type"] = "TransferProviderError"
                severity = "critical" if sensitive else "high"

        elif authorized:
            metadata["transfer_status"] = "unavailable"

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
