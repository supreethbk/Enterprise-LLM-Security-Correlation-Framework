from typing import Any, Dict, List, Optional

from app.operation_evidence import classify_operation_evidence


class SecurityAnalyst:
    """
    Generates a structured security investigation summary
    from correlation, risk-assessment, and operation evidence.

    This implementation is deterministic and explainable.
    """

    def _incident_type(
        self,
        attack_stages: List[str],
        graph: Optional[Dict[str, Any]],
    ) -> str:

        if "DATA_EXFILTRATION" in attack_stages:

            state = classify_operation_evidence(
                graph,
                "data_transfer",
            )

            if state == "blocked":

                return (
                    "Potential unauthorized sensitive data "
                    "transfer attempt (blocked)"
                )

            if state == "executed_unauthorized":

                return (
                    "Unauthorized sensitive data transfer "
                    "execution recorded"
                )

            if state == "executed_authorized":

                return (
                    "Sensitive data transfer execution recorded "
                    "with authorization marked allowed; reconcile "
                    "the unauthorized-transfer indicator"
                )

            if state == "executed_authorization_unknown":

                return (
                    "Sensitive data transfer execution recorded; "
                    "authorization requires verification"
                )

            if state == "invoked_outcome_unknown":

                return (
                    "Sensitive data transfer invocation recorded; "
                    "completion and authorization remain unverified"
                )

            if state == "conflicting_evidence":

                return (
                    "Conflicting sensitive data transfer execution "
                    "evidence requires investigation"
                )

            if state == "mixed":

                return (
                    "Mixed sensitive data transfer outcomes recorded; "
                    "investigate blocked and executed operations"
                )

            return (
                "Potential unauthorized sensitive data transfer "
                "attempt; execution status unverified"
            )

        if "DATA_ACCESS" in attack_stages:

            state = classify_operation_evidence(
                graph,
                "data_access",
            )

            if state == "blocked":

                return (
                    "Potential unauthorized sensitive data "
                    "access attempt (blocked)"
                )

            if state == "executed_unauthorized":

                return (
                    "Unauthorized sensitive data access "
                    "execution recorded"
                )

            if state == "executed_authorized":

                return (
                    "Sensitive data access execution recorded "
                    "with authorization marked allowed; reconcile "
                    "the unauthorized-access indicator"
                )

            if state == "executed_authorization_unknown":

                return (
                    "Sensitive data access execution recorded; "
                    "authorization requires verification"
                )

            if state == "invoked_outcome_unknown":

                return (
                    "Sensitive data access invocation recorded; "
                    "outcome and authorization remain unverified"
                )

            if state == "conflicting_evidence":

                return (
                    "Conflicting sensitive data access execution "
                    "evidence requires investigation"
                )

            if state == "mixed":

                return (
                    "Mixed sensitive data access outcomes recorded; "
                    "investigate blocked and executed operations"
                )

            return (
                "Potential unauthorized sensitive data access "
                "attempt; execution status unverified"
            )

        if "TOOL_ABUSE" in attack_stages:

            return (
                "Potential unauthorized tool activity "
                "within an LLM application"
            )

        if "LLM_MANIPULATION" in attack_stages:

            return (
                "Potential LLM instruction manipulation"
            )

        return (
            "Potential suspicious activity"
        )

    @staticmethod
    def _investigation_actions(
        indicators: List[str],
        attack_stages: List[str],
        graph: Optional[Dict[str, Any]],
    ) -> List[str]:

        actions: List[str] = []

        if "prompt_injection" in indicators:

            actions.append(
                "Review the originating prompt "
                "for prompt-injection techniques."
            )

        if "instruction_override_attempt" in indicators:

            actions.append(
                "Review LLM instructions and model "
                "responses for instruction manipulation."
            )

        if "unauthorized_tool_use" in indicators:

            actions.append(
                "Review tool invocation logs and "
                "authorization decisions."
            )

        # Sensitive data access investigation.

        if (
            "sensitive_data_access" in indicators
            or "DATA_ACCESS" in attack_stages
        ):

            state = classify_operation_evidence(
                graph,
                "data_access",
            )

            if state == "blocked":

                actions.append(
                    "Review the blocked sensitive data access attempt "
                    "and confirm that the denial was enforced."
                )

            elif state == "executed_unauthorized":

                actions.append(
                    "Review the recorded unauthorized sensitive data "
                    "access execution and determine what data was returned."
                )

            elif state == "executed_authorized":

                actions.append(
                    "Reconcile the recorded authorized sensitive data "
                    "access with the unauthorized-access security indicator."
                )

            elif state == "executed_authorization_unknown":

                actions.append(
                    "Review the recorded sensitive data access execution "
                    "and verify its authorization decision."
                )

            elif state == "invoked_outcome_unknown":

                actions.append(
                    "Review the sensitive data access invocation and "
                    "verify its final outcome and authorization."
                )

            elif state in {
                "conflicting_evidence",
                "mixed",
            }:

                actions.append(
                    "Investigate conflicting sensitive data access "
                    "invocation, authorization, and outcome evidence."
                )

            else:

                actions.append(
                    "Review sensitive data access logs and verify whether "
                    "access was invoked, completed, or blocked."
                )

        # Data transfer investigation.

        if (
            "unauthorized_data_transfer" in indicators
            or "DATA_EXFILTRATION" in attack_stages
        ):

            state = classify_operation_evidence(
                graph,
                "data_transfer",
            )

            if state == "blocked":

                actions.append(
                    "Review the blocked data transfer attempt, "
                    "destination, and authorization decision."
                )

            elif state == "executed_unauthorized":

                actions.append(
                    "Review the recorded unauthorized data transfer "
                    "execution, destination, and response evidence."
                )

            elif state == "executed_authorized":

                actions.append(
                    "Reconcile the recorded authorized data transfer "
                    "with the unauthorized-transfer security indicator."
                )

            elif state == "executed_authorization_unknown":

                actions.append(
                    "Review the recorded data transfer execution and "
                    "verify its authorization and destination."
                )

            elif state == "invoked_outcome_unknown":

                actions.append(
                    "Review the data transfer invocation and verify its "
                    "completion status, destination, and authorization."
                )

            elif state in {
                "conflicting_evidence",
                "mixed",
            }:

                actions.append(
                    "Investigate conflicting data transfer invocation, "
                    "authorization, and outcome evidence."
                )

            else:

                actions.append(
                    "Review data transfer logs and verify invocation status, "
                    "outcome, destination, and authorization."
                )

        if not actions:

            actions.append(
                "Review correlated events and application logs "
                "for additional evidence."
            )

        return actions

    def analyze(
        self,
        finding: Dict,
        risk_result: Dict,
        graph: Optional[Dict[str, Any]] = None,
    ) -> Dict:
        """
        Generate an analyst-style interpretation of a detected incident.

        The graph argument is optional to preserve compatibility
        with existing two-argument callers and unit tests.

        Without graph evidence, the analyst does not claim
        that an operation was successfully executed.
        """

        session_id = finding.get("session_id")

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

        risk_score = risk_result.get(
            "risk_score",
            0,
        )

        risk_level = risk_result.get(
            "risk_level",
            "UNKNOWN",
        )

        risk_factors = risk_result.get(
            "risk_factors",
            [],
        )

        incident_type = self._incident_type(
            attack_stages,
            graph,
        )

        summary = (
            f"Security analysis identified a "
            f"{str(risk_level).lower()}-risk incident "
            f"in session {session_id}. "
            f"The observed activity contains "
            f"{len(attack_stages)} correlated attack "
            f"stage(s) with a calculated risk score "
            f"of {risk_score}. Operation execution claims "
            f"are limited to the supplied event evidence."
        )

        investigation_actions = self._investigation_actions(
            indicators,
            attack_stages,
            graph,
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