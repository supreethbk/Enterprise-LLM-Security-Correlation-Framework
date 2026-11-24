
from typing import Dict, List, Optional


class AttackGraphBuilder:
    """Builds chronological and security-focused attack graphs."""

    def build_graph(self, sessions: Dict[str, List[dict]]) -> dict:
        graph = {"nodes": [], "edges": []}

        for session_id, events in sessions.items():
            previous_event = None

            for event in events:
                node = {
                    "event_id": event["event_id"],
                    "session_id": session_id,
                    "component": event["component"],
                    "event_type": event["event_type"],
                    "category": event["category"],
                    "severity": event["severity"],
                    "severity_score": event["severity_score"],
                    "timestamp": event["timestamp"],
                    "metadata": event["metadata"],
                }
                graph["nodes"].append(node)

                if previous_event is not None:
                    graph["edges"].append({
                        "source": previous_event["event_id"],
                        "target": event["event_id"],
                        "relationship": "LEADS_TO",
                        "session_id": session_id,
                    })

                previous_event = event

        return graph

    def build_attack_path(
        self,
        session_id: str,
        events: List[dict],
    ) -> dict:
        nodes = []
        edges = []
        previous_event = None

        for event in events:
            nodes.append({
                "event_id": event["event_id"],
                "component": event["component"],
                "event_type": event["event_type"],
                "category": event["category"],
                "severity": event["severity"],
                "metadata": event["metadata"],
            })

            if previous_event is not None:
                edges.append({
                    "source": previous_event["event_id"],
                    "target": event["event_id"],
                    "relationship": "LEADS_TO",
                })

            previous_event = event

        return {
            "session_id": session_id,
            "nodes": nodes,
            "edges": edges,
        }

    @staticmethod
    def _has_explicit_security_evidence(event: dict) -> bool:
        metadata = event.get("metadata") or {}

        indicator = metadata.get("security_indicator")
        indicators = metadata.get("security_indicators", [])

        return bool(
            indicator
            or indicators
            or metadata.get("authorization") in {
                "unexpected",
                "denied",
            }
        )

    @staticmethod
    def _is_iam_finding(finding: dict) -> bool:
        stages = set(finding.get("attack_stages", []))

        return bool(stages.intersection({
            "BRUTE_FORCE_ATTEMPT",
            "ACCOUNT_COMPROMISE",
            "SENSITIVE_DATA_ACCESS",
        }))

    def build_security_path(
        self,
        events: List[dict],
        findings: Optional[List[dict]] = None,
    ) -> dict:
        """
        Build a security-focused path.

        Include explicit security evidence and events that support
        a confirmed correlation finding, including IAM sequences.
        """

        findings = findings or []

        relevant_findings = [
            finding
            for finding in findings
            if self._is_iam_finding(finding)
        ]

        correlated_event_ids = set()

        for finding in relevant_findings:
            evidence = finding.get("evidence") or {}

            success_id = evidence.get("successful_login_event_id")
            if success_id:
                correlated_event_ids.add(success_id)

            correlated_event_ids.update(
                evidence.get("sensitive_access_event_ids", [])
            )

            target_user = finding.get("user_id")
            threshold = evidence.get("failed_login_count", 0)

            # Include failed-login events for the affected account.
            if threshold:
                for event in events:
                    action = str(event.get("action", "")).lower()

                    if (
                        event.get("user_id") == target_user
                        and action in {
                            "login_failed",
                            "failed_login",
                            "authentication_failed",
                            "auth_failed",
                        }
                    ):
                        correlated_event_ids.add(
                            event.get("event_id")
                        )

        security_events = []

        for event in events:
            event_id = event.get("event_id")

            if (
                self._has_explicit_security_evidence(event)
                or event_id in correlated_event_ids
            ):
                security_events.append(event)

        security_events.sort(
            key=lambda event: event.get("timestamp", "")
        )

        nodes = []
        edges = []
        previous_event = None

        for event in security_events:
            metadata = event.get("metadata") or {}

            node = {
                "event_id": event["event_id"],
                "component": event["component"],
                "event_type": event["event_type"],
                "category": event["category"],
                "severity": event["severity"],
                "metadata": metadata,
                "security_indicator": metadata.get(
                    "security_indicator"
                ),
                "authorization": metadata.get("authorization"),
                "data_type": metadata.get("data_type"),
                "destination": metadata.get("destination"),
            }

            nodes.append(node)

            if previous_event is not None:
                edges.append({
                    "source": previous_event["event_id"],
                    "target": event["event_id"],
                    "relationship": "SECURITY_SEQUENCE",
                })

            previous_event = event

        return {
            "nodes": nodes,
            "edges": edges,
        }
