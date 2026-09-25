from typing import Dict, List


class CorrelationEngine:
    """
    Correlates normalized security events and detects
    multi-stage attack behavior using event sequences
    and security context.
    """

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
    
    def correlate(
        self,
        events: List[dict]
    ) -> Dict[str, List[dict]]:
        """
        Group events by session and order them chronologically.
        """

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

    def _extract_attack_stages(
        self,
        events: List[dict]
    ) -> List[str]:
        """
        Convert event categories into attack stages.
        """

        stages = []

        for event in events:

            category = event["category"]

            stage = self.ATTACK_STAGES.get(
                category
            )

            if stage and stage not in stages:
                stages.append(stage)

        return stages

    def _calculate_security_score(
        self,
        events: List[dict]
    ) -> tuple[int, List[str]]:
        """
        Calculate contextual security evidence.
        """

        score = 0
        indicators_found = []

        for event in events:

            score += event.get(
                "severity_score",
                0
            )

            metadata = event.get(
                "metadata",
                {}
            )

            indicator = metadata.get(
                "security_indicator"
            )

            if indicator in self.SECURITY_INDICATORS:

                score += 3

                indicators_found.append(
                    indicator
                )

            authorization = metadata.get(
                "authorization"
            )

            if authorization in {
                "unexpected",
                "denied"
            }:

                score += 3

            data_type = metadata.get(
                "data_type",
                ""
            ).lower()

            if "sensitive" in data_type:

                score += 3

        return score, indicators_found

    def _calculate_stage_score(
        self,
        stages: List[str]
    ) -> int:
        """
        Calculate additional evidence based on
        the number of distinct attack stages.
        """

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
        sessions: Dict[str, List[dict]]
    ) -> List[dict]:
        """
        Detect potentially malicious multi-stage activity
        using attack stages and contextual security evidence.
        """

        findings = []

        for session_id, events in sessions.items():

            stages = self._extract_attack_stages(
                events
            )

            security_score, indicators = (
                self._calculate_security_score(
                    events
                )
            )

            stage_score = (
                self._calculate_stage_score(
                    stages
                )
            )

            indicator_count = len(
                set(indicators)
            )

            # Require explicit security evidence.
            if indicator_count == 0:
                continue

            total_score = (
                security_score
                + stage_score
            )

            # Require at least three attack stages
            # and sufficient contextual evidence.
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

                        "correlation_score":
                            total_score,

                        "security_indicators":
                            indicators,

                        "event_count":
                            len(events),
                    }
                )

        return findings