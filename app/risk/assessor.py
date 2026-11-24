import math
from numbers import Real
from typing import Any, Dict, List

from app.data_classification import is_sensitive_data_type
from app.operation_evidence import classify_operation_evidence


class RiskAssessor:
    """
    Evaluates correlated security findings and
    assigns a contextual risk score and level.

    Existing scoring weights and risk boundaries
    are preserved.

    Evidence-aware risk factors distinguish attempted
    operations from operations whose execution is recorded.
    """

    RISK_LEVELS = {
        "LOW": (0, 9),
        "MEDIUM": (10, 19),
        "HIGH": (20, 29),
        "CRITICAL": (30, float("inf")),
    }

    @staticmethod
    def _has_sensitive_data(nodes: List[dict]) -> bool:

        for node in nodes:

            if not isinstance(node, dict):
                continue

            metadata = node.get("metadata", {})

            if not isinstance(metadata, dict):
                continue

            if is_sensitive_data_type(
                metadata.get("data_type", "")
            ):
                return True

        return False

    def _sensitive_data_risk_factor(
        self,
        graph: Dict[str, Any],
    ) -> str:

        state = classify_operation_evidence(
            graph,
            "data_access",
        )

        if state == "blocked":

            return (
                "Sensitive data access attempt observed"
            )

        if state in {
            "executed_unauthorized",
            "executed_authorized",
            "executed_authorization_unknown",
        }:

            return (
                "Sensitive data access operation invocation recorded"
            )

        if state == "invoked_outcome_unknown":

            return (
                "Sensitive data access invocation recorded; "
                "outcome unverified"
            )

        if state == "conflicting_evidence":

            return (
                "Conflicting sensitive data access execution evidence"
            )

        if state == "mixed":

            return (
                "Mixed sensitive data access outcomes observed"
            )

        return (
            "Sensitive data involved in correlated activity; "
            "access execution unverified"
        )

    @staticmethod
    def _transfer_risk_factor(
        graph: Dict[str, Any],
    ) -> str:

        state = classify_operation_evidence(
            graph,
            "data_transfer",
        )

        if state == "blocked":

            return (
                "Unauthorized data transfer attempt observed; "
                "operation blocked"
            )

        if state == "executed_unauthorized":

            return (
                "Unauthorized data transfer execution recorded"
            )

        if state == "executed_authorized":

            return (
                "Data transfer execution recorded with "
                "authorization allowed; reconcile the "
                "unauthorized-transfer indicator"
            )

        if state == "executed_authorization_unknown":

            return (
                "Data transfer execution recorded; "
                "authorization requires verification"
            )

        if state == "invoked_outcome_unknown":

            return (
                "Data transfer invocation recorded; "
                "outcome unverified"
            )

        if state == "conflicting_evidence":

            return (
                "Conflicting data transfer execution evidence"
            )

        if state == "mixed":

            return (
                "Mixed data transfer outcomes observed"
            )

        return (
            "Unauthorized data transfer signal observed; "
            "execution status unverified"
        )

    def assess(
        self,
        finding: Dict,
        graph: Dict,
    ) -> Dict:
        """
        Calculate contextual risk from a correlation
        finding and its corresponding attack graph.

        Existing numeric scoring weights remain unchanged.
        """

        raw_score = finding.get(
            "correlation_score",
            0,
        )

        if (
            isinstance(raw_score, bool)
            or not isinstance(raw_score, Real)
            or not math.isfinite(raw_score)
            or raw_score < 0
        ):

            raise ValueError(
                "correlation_score must be a finite, non-negative number"
            )

        score: float = float(raw_score)

        attack_stages = finding.get(
            "attack_stages",
            [],
        )

        indicators = finding.get(
            "security_indicators",
            [],
        )

        if not isinstance(attack_stages, list):
            attack_stages = []

        if not isinstance(indicators, list):
            indicators = []

        risk_factors: List[str] = []

        # Multi-stage activity.
        # Existing scoring weights preserved.

        if len(attack_stages) >= 4:

            score += 5

            risk_factors.append(
                "Multiple attack stages observed"
            )

        elif len(attack_stages) >= 3:

            score += 3

            risk_factors.append(
                "Multiple attack stages observed"
            )

        # Security indicators.

        indicator_values = {
            indicator
            for indicator in indicators
            if isinstance(indicator, str)
        }

        if indicator_values:

            indicator_count = len(indicator_values)

            score += indicator_count * 2

            risk_factors.append(
                f"{indicator_count} security indicator(s) observed"
            )

        # Analyze attack graph nodes.

        nodes = (
            graph.get("nodes", [])
            if isinstance(graph, dict)
            else []
        )

        if not isinstance(nodes, list):
            nodes = []

        high_severity_observed = False
        authorization_violation = False

        for node in nodes:

            if not isinstance(node, dict):
                continue

            severity = node.get(
                "severity",
                "",
            )

            if (
                isinstance(severity, str)
                and severity.lower() in {
                    "high",
                    "critical",
                }
            ):

                high_severity_observed = True

            metadata = node.get(
                "metadata",
                {},
            )

            if not isinstance(metadata, dict):
                metadata = {}

            authorization = metadata.get(
                "authorization"
            )

            if (
                isinstance(authorization, str)
                and authorization.lower() in {
                    "unexpected",
                    "denied",
                }
            ):

                authorization_violation = True

        sensitive_data_observed = (
            self._has_sensitive_data(nodes)
        )

        if high_severity_observed:

            score += 3

            risk_factors.append(
                "High-severity event observed"
            )

        if sensitive_data_observed:

            score += 4

            risk_factors.append(
                self._sensitive_data_risk_factor(
                    graph if isinstance(graph, dict) else {}
                )
            )

        if authorization_violation:

            score += 4

            risk_factors.append(
                "Authorization violation observed"
            )

        if "unauthorized_data_transfer" in indicator_values:

            risk_factors.append(
                self._transfer_risk_factor(
                    graph if isinstance(graph, dict) else {}
                )
            )

        # Determine risk level.
        # Existing boundaries preserved.

        risk_level = "LOW"

        for level, (minimum, maximum) in self.RISK_LEVELS.items():

            if minimum <= score <= maximum:

                risk_level = level
                break

        return {
            "session_id": finding.get("session_id"),
            "risk_score": score,
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "attack_stages": attack_stages,
            "security_indicators": indicators,
            "graph_node_count": len(nodes),
            "graph_edge_count": (
                len(graph.get("edges", []))
                if (
                    isinstance(graph, dict)
                    and isinstance(graph.get("edges", []), list)
                )
                else 0
            ),
        }