from typing import Any, Dict, List


_COMPLETED_STATUSES = {
    "completed",
    "complete",
    "success",
    "succeeded",
    "successful",
}

_BLOCKED_STATUSES = {
    "blocked",
    "denied",
    "rejected",
    "prevented",
    "not_executed",
    "not_invoked",
}

_DENIED_AUTHORIZATIONS = {"denied", "unexpected"}
_ALLOWED_AUTHORIZATIONS = {"allowed", "authorized"}


_OPERATION_MATCHERS = {
    "data_access": {
        "categories": {"DATA_ACCESS"},
        "event_types": {"data_access"},
        "actions": {
            "retrieve_data",
            "sensitive_data_access",
            "unauthorized_data_access",
            "restricted_data_access",
        },
        "invoked_key": "data_access_invoked",
        "status_key": "access_status",
    },
    "data_transfer": {
        "categories": {"DATA_MOVEMENT"},
        "event_types": {"data_transfer"},
        "actions": {"transfer_data", "data_transfer"},
        "invoked_key": "transfer_invoked",
        "status_key": "transfer_status",
    },
}


def _as_lower_text(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _matching_operation_nodes(
    graph: Dict[str, Any],
    operation: str,
) -> List[Dict[str, Any]]:

    matcher = _OPERATION_MATCHERS.get(operation)

    if matcher is None:
        raise ValueError(f"Unsupported operation: {operation}")

    nodes = graph.get("nodes", [])

    if not isinstance(nodes, list):
        return []

    matches: List[Dict[str, Any]] = []

    for node in nodes:

        if not isinstance(node, dict):
            continue

        metadata = node.get("metadata", {})

        if not isinstance(metadata, dict):
            metadata = {}

        category = _as_lower_text(node.get("category")).upper()
        event_type = _as_lower_text(node.get("event_type"))
        action = _as_lower_text(node.get("action"))

        is_match = (
            category in matcher["categories"]
            or event_type in matcher["event_types"]
            or action in matcher["actions"]
            or matcher["invoked_key"] in metadata
            or matcher["status_key"] in metadata
        )

        if is_match:
            matches.append({
                "node": node,
                "metadata": metadata,
            })

    return matches


def classify_operation_evidence(
    graph: Any,
    operation: str,
) -> str:
    """
    Classify operation evidence without inferring successful execution.

    A completed execution requires an explicit boolean invoked flag
    and a successful completion status.

    Return values:

    blocked
    executed_unauthorized
    executed_authorized
    executed_authorization_unknown
    invoked_outcome_unknown
    conflicting_evidence
    mixed
    unknown
    """

    if not isinstance(graph, dict):
        return "unknown"

    matches = _matching_operation_nodes(
        graph,
        operation,
    )

    if not matches:
        return "unknown"

    matcher = _OPERATION_MATCHERS[operation]

    states: List[str] = []

    for item in matches:

        metadata = item["metadata"]

        invoked = metadata.get(
            matcher["invoked_key"]
        )

        status = _as_lower_text(
            metadata.get(matcher["status_key"])
        )

        authorization = _as_lower_text(
            metadata.get("authorization")
        )

        status_completed = (
            status in _COMPLETED_STATUSES
        )

        status_blocked = (
            status in _BLOCKED_STATUSES
        )

        authorization_denied = (
            authorization in _DENIED_AUTHORIZATIONS
        )

        authorization_allowed = (
            authorization in _ALLOWED_AUTHORIZATIONS
        )

        # Detect contradictory execution evidence.
        if (
            (invoked is False and status_completed)
            or (invoked is True and status_blocked)
        ):
            states.append("conflicting_evidence")
            continue

        # Execution is recorded only with both explicit
        # invocation and a completion status.
        if invoked is True and status_completed:

            if authorization_denied:
                states.append("executed_unauthorized")

            elif authorization_allowed:
                states.append("executed_authorized")

            else:
                states.append(
                    "executed_authorization_unknown"
                )

            continue

        # Invocation occurred, but outcome is unknown.
        if invoked is True:
            states.append("invoked_outcome_unknown")
            continue

        # Explicitly blocked or not invoked.
        if (
            invoked is False
            or status_blocked
            or authorization_denied
        ):
            states.append("blocked")
            continue

        states.append("unknown")

    informative_states = {
        state
        for state in states
        if state != "unknown"
    }

    if not informative_states:
        return "unknown"

    if "conflicting_evidence" in informative_states:
        return "conflicting_evidence"

    if len(informative_states) > 1:
        return "mixed"

    return next(iter(informative_states))