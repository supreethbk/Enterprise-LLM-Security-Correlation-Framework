from app.event_schema import SecurityEvent


EVENT_CATEGORY_MAP = {
    "identity_authenticated": "IDENTITY",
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
    Convert a SecurityEvent into a normalized format
    that can be consumed by the correlation engine.
    """

    category = EVENT_CATEGORY_MAP.get(
        event.event_type,
        "UNKNOWN"
    )

    severity_score = SEVERITY_SCORE_MAP.get(
        event.severity.lower(),
        0
    )

    normalized_event = {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "session_id": event.session_id,
        "user_id": event.user_id,
        "component": event.component,
        "event_type": event.event_type,
        "category": category,
        "action": event.action,
        "source": event.source,
        "severity": event.severity,
        "severity_score": severity_score,
        "metadata": event.metadata,
    }

    return normalized_event