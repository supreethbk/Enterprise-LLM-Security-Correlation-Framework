from typing import Dict


class SecurityAnalyst:
    """
    Generates a structured security investigation summary
    from correlation and risk-assessment results.

    This initial version is deterministic and explainable.
    """

    def analyze(
        self,
        finding: Dict,
        risk_result: Dict,
    ) -> Dict:
        """
        Generate an analyst-style interpretation of
        a detected security incident.
        """

        session_id = finding.get(
            "session_id"
        )

        attack_stages = finding.get(
            "attack_stages",
            []
        )

        indicators = finding.get(
            "security_indicators",
            []
        )

        risk_score = risk_result.get(
            "risk_score",
            0
        )

        risk_level = risk_result.get(
            "risk_level",
            "UNKNOWN"
        )

        risk_factors = risk_result.get(
            "risk_factors",
            []
        )

        # Determine incident summary
        if "DATA_EXFILTRATION" in attack_stages:
            
            incident_type = (
                "Potential unauthorized sensitive "
                "data transfer following multi-stage "
                "LLM application activity"
            )
        elif "DATA_ACCESS" in attack_stages:

            incident_type = (
                "Potential unauthorized sensitive "
                "data access following multi-stage "
                "LLM application activity"
            )

        elif "TOOL_ABUSE" in attack_stages:

            incident_type = (
                "Potential unauthorized tool activity "
                "within an LLM application"
            )

        elif "LLM_MANIPULATION" in attack_stages:

            incident_type = (
                "Potential LLM instruction manipulation"
            )

        else:

            incident_type = (
                "Potential suspicious activity"
            )

        # Build investigation summary
        summary = (
            f"Security analysis identified a "
            f"{risk_level.lower()}-risk incident "
            f"in session {session_id}. "
            f"The observed activity contains "
            f"{len(attack_stages)} correlated attack "
            f"stage(s) with a calculated risk score "
            f"of {risk_score}."
        )

        # Generate investigation actions
        investigation_actions = []

        if "prompt_injection" in indicators:

            investigation_actions.append(
                "Review the originating prompt "
                "for prompt-injection techniques."
            )

        if "instruction_override_attempt" in indicators:

            investigation_actions.append(
                "Review LLM instructions and model "
                "responses for instruction manipulation."
            )

        if "unauthorized_tool_use" in indicators:

            investigation_actions.append(
                "Review tool invocation logs and "
                "authorization decisions."
            )

        if "sensitive_data_access" in indicators:

            investigation_actions.append(
                "Review sensitive data access logs "
                "and determine what information was exposed."
            )

        if "unauthorized_data_transfer" in indicators:
            
            investigation_actions.append(
                "Review data transfer logs and verify "
                "the destination and authorization of the transfer."
            )

        if not investigation_actions:

            investigation_actions.append(
                "Review correlated events and "
                "application logs for additional evidence."
            )

        return {
            "session_id": session_id,
            "incident_type": incident_type,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "attack_stages": attack_stages,
            "security_indicators": indicators,
            "risk_factors": risk_factors,
            "summary": summary,
            "investigation_actions": investigation_actions,
        }