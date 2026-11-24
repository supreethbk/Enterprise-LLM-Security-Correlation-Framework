from app.data_classification import is_sensitive_data_type
from typing import Dict, List, Optional


class CorrelationEngine:
    ATTACK_STAGES = {
        "INPUT": "INITIAL_ACCESS",
        "LLM_PROCESSING": "LLM_MANIPULATION",
        "TOOL_EXECUTION": "TOOL_ABUSE",
        "DATA_ACCESS": "DATA_ACCESS",
        "DATA_MOVEMENT": "DATA_EXFILTRATION",
    }

    SECURITY_INDICATORS = {
        "prompt_injection",
        "instruction_override_attempt",
        "unauthorized_tool_use",
        "sensitive_data_access",
        "unauthorized_data_transfer",
    }

    IAM_FAILED_LOGIN_THRESHOLD = 5

    def __init__(self):
        self.event_id_conflicts = []

    def correlate(self, events: List[dict]) -> Dict[str, List[dict]]:
        sessions = {}

        for event in events:
            session_id = event.get("session_id")

            if not isinstance(session_id, str) or not session_id:
                continue

            sessions.setdefault(session_id, []).append(event)

        for session_id in sessions:
            sessions[session_id].sort(
                key=lambda event: event.get("timestamp", "")
            )

        return sessions

    def _deduplicate_events(
        self,
        events: List[dict],
        reset_conflicts: bool = True,
        seen_events: Optional[Dict[str, dict]] = None,
    ) -> List[dict]:

        if reset_conflicts:
            self.event_id_conflicts = []
        elif not hasattr(self, "event_id_conflicts"):
            self.event_id_conflicts = []

        if seen_events is None:
            seen_events = {}

        unique_events = []

        for event in events:
            event_id = event.get("event_id")

            if not isinstance(event_id, str) or not event_id:
                unique_events.append(event)
                continue

            if event_id not in seen_events:
                seen_events[event_id] = event
                unique_events.append(event)
                continue

            original = seen_events[event_id]

            if event != original:
                self.event_id_conflicts.append({
                    "event_id": event_id,
                    "original_event": original,
                    "conflicting_event": event,
                })

        return unique_events

    def _get_security_indicators(self, event: dict) -> set:
        metadata = event.get("metadata") or {}
        indicators = set()

        indicator = metadata.get("security_indicator")

        if isinstance(indicator, str):
            indicators.add(indicator)

        listed_indicators = metadata.get("security_indicators", [])

        if isinstance(listed_indicators, list):
            indicators.update(
                item for item in listed_indicators
                if isinstance(item, str)
            )

        return indicators.intersection(self.SECURITY_INDICATORS)

    def _is_security_relevant_event(self, event: dict) -> bool:
        metadata = event.get("metadata") or {}

        if self._get_security_indicators(event):
            return True

        authorization = metadata.get("authorization")

        return authorization in {"unexpected", "denied"}

    def _extract_attack_stages(self, events: List[dict]) -> List[str]:
        stages = []

        for event in events:
            if not self._is_security_relevant_event(event):
                continue

            category = event.get("category")

            if not isinstance(category, str):
                continue

            stage = self.ATTACK_STAGES.get(category)

            if stage and stage not in stages:
                stages.append(stage)

        return stages

    def _calculate_security_score(self, events: List[dict]) -> int:
        score = 0

        for event in events:
            if not self._is_security_relevant_event(event):
                continue

            metadata = event.get("metadata") or {}

            try:
                severity_score = int(
                    event.get("severity_score", 0) or 0
                )
            except (TypeError, ValueError):
                severity_score = 0

            score += severity_score

            if self._get_security_indicators(event):
                score += 3

            if metadata.get("authorization") in {
                "unexpected", "denied"
            }:
                score += 3

            data_type = metadata.get("data_type")

            if is_sensitive_data_type(data_type):
                score += 3

        return score

    # ---------------------------------------------------------
    # IAM ATTACK DETECTION
    # ---------------------------------------------------------

    @staticmethod
    def _is_login_failure(event: dict) -> bool:
        action = str(event.get("action", "")).strip().lower()

        return action in {
            "login_failed",
            "failed_login",
            "authentication_failed",
            "auth_failed",
        }

    @staticmethod
    def _is_login_success(event: dict) -> bool:
        action = str(event.get("action", "")).strip().lower()

        return action in {
            "login_success",
            "successful_login",
            "authentication_success",
            "auth_success",
        }

    @staticmethod
    def _is_sensitive_data_access(event: dict) -> bool:
        action = str(event.get("action", "")).strip().lower()
        metadata = event.get("metadata") or {}

        if action in {
            "sensitive_data_access",
            "unauthorized_data_access",
            "restricted_data_access",
        }:
            return True

        if metadata.get("security_indicator") == "sensitive_data_access":
            return True

        data_type = metadata.get("data_type")

        return is_sensitive_data_type(data_type)

    def _detect_iam_sequence(
        self,
        session_id: str,
        events: List[dict],
    ) -> Optional[dict]:

        ordered = sorted(
            events,
            key=lambda event: event.get("timestamp", "")
        )

        for success_index, success_event in enumerate(ordered):

            if not self._is_login_success(success_event):
                continue

            user_id = success_event.get("user_id")

            if not user_id:
                continue

            failed_events = [
                event
                for event in ordered[:success_index]
                if (
                    self._is_login_failure(event)
                    and event.get("user_id") == user_id
                )
            ]

            reported_failures = 0

            for event in failed_events:
                metadata = event.get("metadata") or {}

                try:
                    reported_failures = max(
                        reported_failures,
                        int(metadata.get("failed_attempts", 0) or 0),
                    )
                except (TypeError, ValueError):
                    continue

            failure_count = max(
                len(failed_events),
                reported_failures,
            )

            if failure_count < self.IAM_FAILED_LOGIN_THRESHOLD:
                continue

            sensitive_events = [
                event
                for event in ordered[success_index + 1:]
                if (
                    event.get("user_id") == user_id
                    and self._is_sensitive_data_access(event)
                )
            ]

            if not sensitive_events:
                continue

            evidence_events = (
                failed_events
                + [success_event]
                + sensitive_events
            )

            severity_total = 0

            for event in evidence_events:
                try:
                    severity_total += int(
                        event.get("severity_score", 0) or 0
                    )
                except (TypeError, ValueError):
                    pass

            correlation_score = (
                severity_total
                + 10
                + min(failure_count, 10)
            )

            return {
                "session_id": session_id,
                "user_id": user_id,
                "finding": (
                    "Potential IAM account compromise: repeated "
                    "failed authentication followed by successful "
                    "login and sensitive-data access"
                ),
                "attack_stages": [
                    "BRUTE_FORCE_ATTEMPT",
                    "ACCOUNT_COMPROMISE",
                    "SENSITIVE_DATA_ACCESS",
                ],
                "correlation_score": correlation_score,
                "security_indicators": [
                    "repeated_failed_authentication",
                    "successful_login_after_failures",
                    "sensitive_data_access",
                ],
                "event_count": len(evidence_events),
                "evidence": {
                    "failed_login_count": failure_count,
                    "failed_login_event_ids": [
                        event.get("event_id")
                        for event in failed_events
                        if event.get("event_id")
                    ],
                    "successful_login_event_id": (
                        success_event.get("event_id")
                    ),
                    "sensitive_access_event_ids": [
                        event.get("event_id")
                        for event in sensitive_events
                    ],
                },
            }

        return None

    # ---------------------------------------------------------
    # MAIN CORRELATION
    # ---------------------------------------------------------

    def detect_sequences(
        self,
        sessions: Dict[str, List[dict]],
    ) -> List[dict]:

        self.event_id_conflicts = []

        findings = []
        seen_event_ids = {}

        for session_id, session_events in sessions.items():

            events = self._deduplicate_events(
                session_events,
                reset_conflicts=False,
                seen_events=seen_event_ids,
            )

            events.sort(
                key=lambda event: event.get("timestamp", "")
            )

            security_indicators = set()

            for event in events:
                if self._is_security_relevant_event(event):
                    security_indicators.update(
                        self._get_security_indicators(event)
                    )

            attack_stages = self._extract_attack_stages(events)

            correlation_score = self._calculate_security_score(
                events
            )

            if len(attack_stages) >= 4:
                correlation_score += 8
            elif len(attack_stages) == 3:
                correlation_score += 5
            elif len(attack_stages) == 2:
                correlation_score += 2

            # Existing LLM attack detection remains unchanged.
            if (
                security_indicators
                and len(attack_stages) >= 3
                and correlation_score >= 15
            ):
                findings.append({
                    "session_id": session_id,
                    "finding": "Potential multi-stage attack detected",
                    "attack_stages": attack_stages,
                    "correlation_score": correlation_score,
                    "security_indicators": sorted(
                        security_indicators
                    ),
                    "event_count": len(events),
                })

            # Add IAM detection.
            iam_finding = self._detect_iam_sequence(
                session_id,
                events,
            )

            if iam_finding:
                findings.append(iam_finding)

        return findings
