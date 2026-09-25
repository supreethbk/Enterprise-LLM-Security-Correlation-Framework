from typing import List, Dict


class RiskAssessor:
    """
    Evaluates correlated security findings and
    assigns a contextual risk score and level.
    """

    RISK_LEVELS = {
        "LOW": (0, 9),
        "MEDIUM": (10, 19),
        "HIGH": (20, 29),
        "CRITICAL": (30, float("inf")),
    }

    def assess(
        self,
        finding: Dict,
        graph: Dict
    ) -> Dict:
        """
        Calculate contextual risk from a correlation
        finding and its corresponding attack graph.
        """

        score = finding.get(
            "correlation_score",
            0
        )

        attack_stages = finding.get(
            "attack_stages",
            []
        )

        indicators = finding.get(
            "security_indicators",
            []
        )

        risk_factors: List[str] = []

        # Multi-stage activity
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

        # Security indicators
        if indicators:

            indicator_count = len(
                set(indicators)
            )

            score += indicator_count * 2

            risk_factors.append(
                f"{indicator_count} security "
                "indicator(s) observed"
            )

        # Analyze graph nodes
        nodes = graph.get(
            "nodes",
            []
        )

        sensitive_data_observed = False
        high_severity_observed = False
        authorization_violation = False

        for node in nodes:

            if node.get(
                "severity"
            ) in {
                "high",
                "critical",
            }:

                high_severity_observed = True

            metadata = node.get(
                "metadata",
                {}
            )

            data_type = metadata.get(
                "data_type",
                ""
            ).lower()

            if "sensitive" in data_type:

                sensitive_data_observed = True

            authorization = metadata.get(
                "authorization"
            )

            if authorization in {
                "unexpected",
                "denied",
            }:

                authorization_violation = True

        if high_severity_observed:

            score += 3

            risk_factors.append(
                "High-severity event observed"
            )

        if sensitive_data_observed:

            score += 4

            risk_factors.append(
                "Sensitive data access observed"
            )

        if authorization_violation:

            score += 4

            risk_factors.append(
                "Authorization violation observed"
            )

        # Determine risk level
        risk_level = "LOW"

        for level, (
            minimum,
            maximum
        ) in self.RISK_LEVELS.items():

            if minimum <= score <= maximum:

                risk_level = level
                break

        return {
            "session_id": finding.get(
                "session_id"
            ),

            "risk_score": score,

            "risk_level": risk_level,

            "risk_factors": risk_factors,

            "attack_stages":
                attack_stages,

            "security_indicators":
                indicators,

            "graph_node_count":
                len(nodes),

            "graph_edge_count":
                len(graph.get(
                    "edges",
                    []
                )),
        }