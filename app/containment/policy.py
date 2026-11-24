
from typing import Any, Dict


class ContainmentPolicy:
    """
    Determines the recommended containment response
    based on assessed risk and evidence quality.

    Risk level alone never authorizes account suspension.
    """

    ACTIONS = {
        "LOW": "MONITOR",
        "MEDIUM": "ALERT",
        "HIGH": "ANALYST_REVIEW",
        "CRITICAL": "URGENT_ANALYST_REVIEW",
    }

    def evaluate(
        self,
        risk_result: Dict[str, Any],
        finding: Dict[str, Any],
        trusted_identity: bool = False,
        evidence_valid: bool = False,
    ) -> Dict[str, Any]:

        risk_level = str(
            risk_result.get("risk_level", "LOW")
        ).upper()

        if risk_level not in self.ACTIONS:
            raise ValueError("Invalid risk level")

        action = self.ACTIONS[risk_level]

        user_id = finding.get("user_id")
        session_id = finding.get("session_id")

        eligible_for_containment = (
            risk_level == "CRITICAL"
            and trusted_identity is True
            and evidence_valid is True
            and bool(user_id)
            and bool(session_id)
        )

        return {
            "session_id": session_id,
            "user_id": user_id,
            "risk_level": risk_level,
            "recommended_action": action,
            "containment_eligible": eligible_for_containment,
            "account_suspension_authorized": False,
            "reason": (
                "Evidence and identity requirements satisfied. "
                "Additional authorization is required before "
                "account suspension."
                if eligible_for_containment
                else
                "Automatic account suspension is not permitted. "
                "Further evidence validation or analyst review "
                "is required."
            ),
        }
