from app.event_schema import SecurityEvent


EVENT_CATEGORY_MAP = {
    "identity_authenticated": "IDENTITY",
    "authentication": "IDENTITY",
    "login": "IDENTITY",
    "authorization": "IDENTITY",
    "account_status": "IDENTITY",
    "prompt_received": "INPUT",
    "llm_request": "LLM_PROCESSING",
    "document_retrieval": "DATA_RETRIEVAL",
    "tool_call": "TOOL_EXECUTION",
    "data_access": "DATA_ACCESS",
    "data_transfer": "DATA_MOVEMENT",
}


SEVERITY_SCORE_MAP = {
    "low": 1,
    "medium": 3,
    "high": 5,
    "critical": 8,
}


def normalize_event(event: SecurityEvent) -> dict:
    """
    Convert a SecurityEvent into the normalized format
    consumed by the correlation engine.
    """

    event_type = str(event.event_type or "").strip().lower()
    component = str(event.component or "").strip().lower()
    severity = str(event.severity or "low").strip().lower()

    category = EVENT_CATEGORY_MAP.get(event_type, "UNKNOWN")

    # Fallback for IAM events with non-standard event types.
    if category == "UNKNOWN" and component in {
        "identity",
        "iam",
        "authentication",
        "authorization",
    }:
        category = "IDENTITY"

    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "session_id": event.session_id,
        "user_id": event.user_id,
        "component": event.component,
        "event_type": event.event_type,
        "category": category,
        "action": str(event.action or "").strip().lower(),
        "source": event.source,
        "severity": severity,
        "severity_score": SEVERITY_SCORE_MAP.get(severity, 0),
        "metadata": event.metadata or {},
    }