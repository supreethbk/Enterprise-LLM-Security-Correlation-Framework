from typing import Dict, List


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

    def correlate(self, events: List[dict]) -> Dict[str, List[dict]]:
        sessions: Dict[str, List[dict]] = {}

        for event in events:
            session_id = event["session_id"]

            if session_id not in sessions:
                sessions[session_id] = []

            sessions[session_id].append(event)

        for session_id in sessions:
            sessions[session_id].sort(
                key=lambda event: event["timestamp"]
            )

        return sessions

    def _deduplicate_events(
        self,
        events: List[dict],
    ) -> List[dict]:
        """
        Remove exact replayed events using event_id.

        Duplicate event IDs are treated as replayed copies of the
        same telemetry record and must not inflate correlation
        or risk scores.
        """

        unique_events = []
        seen_event_ids = set()

        for event in events:
            event_id = event.get("event_id")

            if not event_id:
                unique_events.append(event)
                continue

            if event_id in seen_event_ids:
                continue

            seen_event_ids.add(event_id)
            unique_events.append(event)

        return unique_events

    def _is_security_relevant_event(
        self,
        event: dict,
    ) -> bool:
        """
        Determine whether an event contains explicit security evidence.

        Normal application activity remains part of the application
        graph but does not automatically become an attack stage.

        An event is security-relevant when it contains:
        - a recognized security indicator, or
        - an unexpected/denied authorization decision.
        """

        metadata = event.get("metadata", {})

        indicator = metadata.get("security_indicator")

        if indicator in self.SECURITY_INDICATORS:
            return True

        authorization = metadata.get("authorization")

        if authorization in {"unexpected", "denied"}:
            return True

        return False

    def _extract_attack_stages(
        self,
        events: List[dict],
    ) -> List[str]:
        """
        Extract attack stages only from security-relevant events.

        Authorized application operations therefore remain visible
        in the application/session graph without incorrectly
        contributing to the correlated attack sequence.
        """

        stages = []

        for event in events:

            if not self._is_security_relevant_event(event):
                continue

            category = event["category"]

            stage = self.ATTACK_STAGES.get(category)

            if stage and stage not in stages:
                stages.append(stage)

        return stages

    def _calculate_security_score(
        self,
        events: List[dict],
    ) -> tuple[int, List[str]]:
        """
        Calculate the event-level security evidence score.

        Each recognized indicator contributes additional evidence.
        Authorization violations and sensitive-data access also
        contribute additional security evidence.
        """

        score = 0
        indicators_found = []

        for event in events:

            score += event.get("severity_score", 0)

            metadata = event.get("metadata", {})

            indicator = metadata.get("security_indicator")

            if indicator in self.SECURITY_INDICATORS:

                score += 3

                if indicator not in indicators_found:
                    indicators_found.append(indicator)

            authorization = metadata.get("authorization")

            if authorization in {"unexpected", "denied"}:
                score += 3

            data_type = metadata.get(
                "data_type",
                "",
            ).lower()

            if "sensitive" in data_type:
                score += 3

        return score, indicators_found

    def _calculate_stage_score(
        self,
        stages: List[str],
    ) -> int:

        stage_count = len(stages)

        if stage_count >= 4:
            return 8

        if stage_count == 3:
            return 5

        if stage_count == 2:
            return 2

        return 0

    def detect_sequences(
        self,
        sessions: Dict[str, List[dict]],
    ) -> List[dict]:

        findings = []

        for session_id, session_events in sessions.items():

            # Remove replayed duplicate telemetry before analysis.
            events = self._deduplicate_events(
                session_events
            )

            # Only security-relevant events contribute
            # to the correlated attack stages.
            stages = self._extract_attack_stages(
                events
            )

            security_score, indicators = (
                self._calculate_security_score(events)
            )

            stage_score = self._calculate_stage_score(
                stages
            )

            indicator_count = len(
                set(indicators)
            )

            if indicator_count == 0:
                continue

            total_score = (
                security_score +
                stage_score
            )

            if (
                len(stages) >= 3
                and total_score >= 15
            ):
                findings.append(
                    {
                        "session_id": session_id,
                        "finding": (
                            "Potential multi-stage "
                            "attack detected"
                        ),
                        "attack_stages": stages,
                        "correlation_score": total_score,
                        "security_indicators": indicators,
                        "event_count": len(events),
                    }
                )

        return findings