from typing import Dict, List


class AttackGraphBuilder:
    """
    Builds a graph representation of correlated security events.

    Nodes represent security events.
    Edges represent chronological relationships
    between events within the same session.
    """

    def build_graph(
        self,
        sessions: Dict[str, List[dict]]
    ) -> dict:
        """
        Build an attack graph for all correlated sessions.
        """

        graph = {
            "nodes": [],
            "edges": [],
        }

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
                    "severity_score": event[
                        "severity_score"
                    ],
                    "timestamp": event["timestamp"],
                    "metadata": event["metadata"],
                }

                graph["nodes"].append(node)

                if previous_event is not None:

                    edge = {
                        "source": previous_event["event_id"],
                        "target": event["event_id"],
                        "relationship": "LEADS_TO",
                        "session_id": session_id,
                    }

                    graph["edges"].append(edge)

                previous_event = event

        return graph

    def build_attack_path(
        self,
        session_id: str,
        events: List[dict]
    ) -> dict:
        """
        Build a focused attack path for one session.
        """

        nodes = []
        edges = []

        previous_event = None

        for event in events:

            node = {
                "event_id": event["event_id"],
                "component": event["component"],
                "event_type": event["event_type"],
                "category": event["category"],
                "severity": event["severity"],
                "metadata": event["metadata"],
            }

            nodes.append(node)

            if previous_event is not None:

                edges.append(
                    {
                        "source":
                            previous_event["event_id"],
                        "target":
                            event["event_id"],
                        "relationship":
                            "LEADS_TO",
                    }
                )

            previous_event = event

        return {
            "session_id": session_id,
            "nodes": nodes,
            "edges": edges,
        }

    def build_security_path(
        self,
        events: List[dict]
    ) -> dict:
        """
        Build a security-focused path containing only
        events that carry explicit security evidence.
        """

        security_events = []

        for event in events:

            metadata = event.get(
                "metadata",
                {}
            )

            security_indicator = metadata.get(
                "security_indicator"
            )

            authorization = metadata.get(
                "authorization"
            )

            if (
                security_indicator
                or authorization in {
                    "unexpected",
                    "denied",
                }
            ):
                security_events.append(event)

        nodes = []
        edges = []

        previous_event = None

        for event in security_events:

            metadata = event.get(
                "metadata",
                {}
            )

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
                "authorization": metadata.get(
                    "authorization"
                ),
                "data_type": metadata.get(
                    "data_type"
                ),
                "destination": metadata.get(
                    "destination"
                ),
            }

            nodes.append(node)

            if previous_event is not None:

                edges.append(
                    {
                        "source":
                            previous_event["event_id"],
                        "target":
                            event["event_id"],
                        "relationship":
                            "SECURITY_SEQUENCE",
                    }
                )

            previous_event = event

        return {
            "nodes": nodes,
            "edges": edges,
        }