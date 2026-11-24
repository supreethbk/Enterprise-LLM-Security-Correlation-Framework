
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.data_classification import (
    SENSITIVE_DATA_TYPES,
    is_sensitive_data_type,
)

class ContainmentValidator:
    """Validate trusted identity, cross-session evidence and chronology."""

    REQUIRED_IAM_INDICATORS = {
        "repeated_failed_authentication",
        "successful_login_after_failures",
        "sensitive_data_access",
    }

    IAM_STAGES = {
        "BRUTE_FORCE_ATTEMPT",
        "ACCOUNT_COMPROMISE",
        "SENSITIVE_DATA_ACCESS",
    }

    SENSITIVE_TYPES = SENSITIVE_DATA_TYPES

    LOGIN_FAILURE_ACTIONS = {
        "login_failed",
        "failed_login",
        "authentication_failed",
        "auth_failed",
    }

    LOGIN_SUCCESS_ACTIONS = {
        "login_success",
        "successful_login",
        "authentication_success",
        "auth_success",
    }

    @staticmethod
    def _parse_timestamp(
        event: Dict[str, Any],
    ) -> Optional[datetime]:

        value = event.get("timestamp")

        if isinstance(value, datetime):
            parsed = value

        elif isinstance(value, str) and value.strip():
            try:
                parsed = datetime.fromisoformat(
                    value.strip().replace("Z", "+00:00")
                )
            except ValueError:
                return None

        else:
            return None

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None

        return parsed.astimezone(timezone.utc)

    @classmethod
    def _is_login_failure(
        cls,
        event: Dict[str, Any],
    ) -> bool:

        return (
            str(event.get("action", "")).strip().lower()
            in cls.LOGIN_FAILURE_ACTIONS
        )

    @classmethod
    def _is_login_success(
        cls,
        event: Dict[str, Any],
    ) -> bool:

        return (
            str(event.get("action", "")).strip().lower()
            in cls.LOGIN_SUCCESS_ACTIONS
        )

    def _is_successful_sensitive_access(
        self,
        event: Dict[str, Any],
    ) -> bool:

        metadata = event.get("metadata")

        if (
            event.get("event_type") != "data_access"
            or not isinstance(metadata, dict)
        ):
            return False

        data_type = metadata.get("data_type")

        if not isinstance(data_type, str):
            return False

        sensitive = is_sensitive_data_type(data_type)

        status = str(
            metadata.get("access_status", "")
        ).strip().lower()

        authorization = str(
            metadata.get("authorization", "")
        ).strip().lower()

        return sensitive and (
            status in {"success", "successful", "allowed"}
            or authorization == "allowed"
        )

    def validate(
        self,
        finding: Dict[str, Any],
        events: List[Dict[str, Any]],
        trusted_user_id: Optional[str] = None,
        event_id_conflicts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:

        evidence = finding.get("evidence")

        if not isinstance(evidence, dict):
            evidence = {}

        raw_indicators = finding.get("security_indicators", [])
        raw_stages = finding.get("attack_stages", [])

        indicators = {
            item
            for item in raw_indicators
            if isinstance(item, str)
        } if isinstance(raw_indicators, list) else set()

        stages = {
            item
            for item in raw_stages
            if isinstance(item, str)
        } if isinstance(raw_stages, list) else set()

        is_iam_finding = bool(
            stages.intersection(self.IAM_STAGES)
        )

        valid_events = [
            event
            for event in events
            if isinstance(event, dict)
        ]

        failed_ids = evidence.get("failed_login_event_ids")
        sensitive_ids = evidence.get("sensitive_access_event_ids")
        success_id = evidence.get("successful_login_event_id")

        failed_ids = (
            failed_ids if isinstance(failed_ids, list) else []
        )

        sensitive_ids = (
            sensitive_ids if isinstance(sensitive_ids, list) else []
        )

        evidence_ids = (
            failed_ids
            + [success_id]
            + sensitive_ids
        )

        ids_well_formed = (
            bool(failed_ids)
            and bool(sensitive_ids)
            and isinstance(success_id, str)
            and bool(success_id)
            and all(
                isinstance(event_id, str) and bool(event_id)
                for event_id in evidence_ids
            )
            and len(evidence_ids) == len(set(evidence_ids))
        )

        # Resolve evidence across all supplied events.
        by_id: Dict[str, List[Dict[str, Any]]] = {}

        for event in valid_events:
            event_id = event.get("event_id")

            if isinstance(event_id, str) and event_id:
                by_id.setdefault(event_id, []).append(event)

        # Every referenced ID must resolve to exactly one event.
        evidence_exists = bool(
            ids_well_formed
            and all(
                len(by_id.get(event_id, [])) == 1
                for event_id in evidence_ids
                if isinstance(event_id, str)
            )
        )

        selected: List[Dict[str, Any]] = (
            [by_id[event_id][0] for event_id in evidence_ids]
            if evidence_exists
            else []
        )

        failed_events = (
            selected[:len(failed_ids)]
            if evidence_exists
            else []
        )

        success_event: Optional[Dict[str, Any]] = (
            selected[len(failed_ids)]
            if evidence_exists
            else None
        )

        sensitive_events = (
            selected[len(failed_ids) + 1:]
            if evidence_exists
            else []
        )

        # Verify finding identity against authenticated identity.
        identity_valid = bool(
            isinstance(trusted_user_id, str)
            and trusted_user_id
            and finding.get("user_id") == trusted_user_id
        )

        # Every evidence event must belong to that identity.
        identity_consistent = (
            bool(evidence_exists)
            and all(
                event.get("user_id") == trusted_user_id
                for event in selected
            )
        )

        # Parse and normalize timezone-aware timestamps.
        parsed_times = [
            self._parse_timestamp(event)
            for event in selected
        ]

        # Explicitly narrow Optional[datetime] to datetime.
        valid_times: List[datetime] = [
            timestamp
            for timestamp in parsed_times
            if timestamp is not None
        ]

        timestamps_valid = (
            bool(evidence_exists)
            and len(valid_times) == len(selected)
        )

        chronology_valid = False

        if timestamps_valid:
            failed_times = valid_times[:len(failed_ids)]

            success_time = valid_times[len(failed_ids)]

            sensitive_times = valid_times[
                len(failed_ids) + 1:
            ]

            chronology_valid = (
                all(
                    timestamp < success_time
                    for timestamp in failed_times
                )
                and all(
                    success_time < timestamp
                    for timestamp in sensitive_times
                )
            )

        # Require five distinct actual failed-login events.
        failed_events_valid = bool(
            evidence_exists
            and len(failed_events) >= 5
            and all(
                self._is_login_failure(event)
                and event.get("user_id") == trusted_user_id
                for event in failed_events
            )
        )

        # Explicitly guard the optional success event.
        success_event_valid = bool(
            evidence_exists
            and success_event is not None
            and self._is_login_success(success_event)
            and success_event.get("user_id") == trusted_user_id
        )

        sensitive_events_valid = bool(
            evidence_exists
            and sensitive_events
            and all(
                self._is_successful_sensitive_access(event)
                and event.get("user_id") == trusted_user_id
                for event in sensitive_events
            )
        )

        # Validate the complete IAM attack sequence.
        iam_evidence_valid = (
            not is_iam_finding
            or (
                self.REQUIRED_IAM_INDICATORS.issubset(indicators)
                and failed_events_valid
                and success_event_valid
                and sensitive_events_valid
                and chronology_valid
            )
        )

        # Reject evidence IDs involved in recorded collisions.
        conflict_ids = {
            item.get("event_id")
            for item in (event_id_conflicts or [])
            if isinstance(item, dict)
        }

        conflict_free = not any(
            event_id in conflict_ids
            for event_id in evidence_ids
        )

        evidence_valid = bool(
            evidence_exists
            and iam_evidence_valid
            and conflict_free
        )

        containment_eligible = bool(
            identity_valid
            and identity_consistent
            and evidence_valid
        )

        evidence_session_ids: List[str] = []

        for event in selected:
            session_id = event.get("session_id")

            if isinstance(session_id, str):
                evidence_session_ids.append(session_id)

        evidence_session_ids = sorted(set(evidence_session_ids))

        return {
            "identity_valid": identity_valid,
            "identity_consistent": identity_consistent,
            "evidence_ids_valid": bool(evidence_exists),
            "failed_events_valid": failed_events_valid,
            "success_event_valid": success_event_valid,
            "sensitive_events_valid": sensitive_events_valid,
            "timestamps_valid": bool(timestamps_valid),
            "chronology_valid": chronology_valid,
            "iam_evidence_valid": iam_evidence_valid,
            "conflict_free": conflict_free,
            "evidence_valid": evidence_valid,
            "containment_eligible": containment_eligible,
            "validated_user_id": (
                trusted_user_id if identity_valid else None
            ),
            "validated_event_ids": (
                evidence_ids if evidence_valid else []
            ),
            "evidence_session_ids": evidence_session_ids,
        }
