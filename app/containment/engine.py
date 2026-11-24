
from typing import Any, Dict, List, Optional

from app.containment.policy import ContainmentPolicy
from app.containment.validator import ContainmentValidator


class ContainmentEngine:
    """
    Combines risk policy and evidence validation
    to produce a safe containment decision.

    This engine does not suspend accounts or revoke tokens.
    """

    def __init__(self):
        self.policy = ContainmentPolicy()
        self.validator = ContainmentValidator()

    def evaluate(
        self,
        risk_result: Dict[str, Any],
        finding: Dict[str, Any],
        events: List[Dict[str, Any]],
        trusted_user_id: Optional[str] = None,
        trusted_source: bool = False,
        event_id_conflicts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:

        # External event submissions cannot authorize containment.
        if trusted_source is not True:
            validation = {
                "identity_valid": False,
                "identity_consistent": False,
                "evidence_ids_valid": False,
                "iam_evidence_valid": False,
                "conflict_free": False,
                "evidence_valid": False,
                "containment_eligible": False,
                "validated_user_id": None,
                "validated_event_ids": [],
            }
        else:
            validation = self.validator.validate(
                finding=finding,
                events=events,
                trusted_user_id=trusted_user_id,
                event_id_conflicts=event_id_conflicts,
            )

        decision = self.policy.evaluate(
            risk_result=risk_result,
            finding=finding,
            trusted_identity=(
                trusted_source is True
                and validation["identity_valid"]
                and validation["identity_consistent"]
            ),
            evidence_valid=validation["evidence_valid"],
        )

        # Require both independent validation and policy approval.
        decision["containment_eligible"] = (
            decision["containment_eligible"]
            and validation["containment_eligible"]
        )

        decision["validated_user_id"] = validation["validated_user_id"]
        decision["validation"] = validation

        # Account suspension always requires a separate approval workflow.
        decision["account_suspension_authorized"] = False

        return decision
