from app.normalizer import normalize_event
from app.correlation.engine import CorrelationEngine
from app.attack_graph.graph_builder import AttackGraphBuilder
from app.risk.assessor import RiskAssessor
from app.analyst.analyst import SecurityAnalyst


class SecurityPipeline:
    """
    End-to-end security analysis pipeline.

    Event
        |
    Normalization
        |
    Correlation
        |
    Attack Graph
        |
    Security Graph
        |
    Risk Assessment
        |
    Security Analyst
    """

    def __init__(self):

        self.correlation_engine = (
            CorrelationEngine()
        )

        self.graph_builder = (
            AttackGraphBuilder()
        )

        self.risk_assessor = (
            RiskAssessor()
        )

        self.security_analyst = (
            SecurityAnalyst()
        )

    @staticmethod
    def _unique_events(events: list) -> list:
        """Keep the first event for each event_id; keep ID-less events."""

        seen = set()
        unique = []

        for event in events:
            event_id = event.get("event_id")

            if isinstance(event_id, str) and event_id:
                if event_id in seen:
                    continue
                seen.add(event_id)

            unique.append(event)

        return unique

    def process(self, events: list) -> dict:
        """
        Process security events through the complete
        analysis pipeline.
        """

        # -----------------------------------------
        # 1. Normalize events
        # -----------------------------------------

        normalized_events = [
            normalize_event(event)
            for event in events
        ]

        # -----------------------------------------
        # 2. Correlation
        # -----------------------------------------

        sessions = (
            self.correlation_engine.correlate(
                normalized_events
            )
        )

        findings = (
            self.correlation_engine.detect_sequences(
                sessions
            )
        )

        # -----------------------------------------
        # 3. Attack graph
        # -----------------------------------------

        # Graphs use the same first-occurrence deduplication as the
        # correlation score; replayed events otherwise produced duplicate
        # nodes and self-loop edges (E1 -> E1) in the attack graph.
        raw_sessions = sessions
        sessions = {
            session_id: self._unique_events(session_events)
            for session_id, session_events in raw_sessions.items()
        }

        graph = self.graph_builder.build_graph(
            sessions
        )

        # -----------------------------------------
        # 3.1 Security-focused graphs
        # -----------------------------------------

        security_graphs = {}

        for session_id, session_events in sessions.items():

            session_findings = [
                finding
                for finding in findings
                if finding.get("session_id") == session_id
            ]

            security_graphs[session_id] = (
                self.graph_builder.build_security_path(
                    session_events,
                    session_findings,
                )
            )

        # -----------------------------------------
        # 4. Risk assessment
        # -----------------------------------------

        risk_results = []
        finding_graphs = []

        for finding in findings:

            session_id = finding[
                "session_id"
            ]

            session_events = sessions.get(
                session_id,
                []
            )

            session_graph = (
                self.graph_builder.build_attack_path(
                    session_id,
                    session_events
                )
            )

            risk_result = (
                self.risk_assessor.assess(
                    finding,
                    session_graph
                )
            )

            risk_results.append(
                risk_result
            )

            finding_graphs.append(
                session_graph
            )

        # -----------------------------------------
        # 5. Security analyst
        # -----------------------------------------

        analyst_results = []

        for index, finding in enumerate(
            findings
        ):

            risk_result = risk_results[
                index
            ]

            session_graph = finding_graphs[
                index
            ]

            analysis = (
                self.security_analyst.analyze(
                    finding,
                    risk_result,
                    session_graph,
                )
            )

            analyst_results.append(
                analysis
            )

        # -----------------------------------------
        # 6. Final result
        # -----------------------------------------

        return {
            "normalized_events": normalized_events,
            "sessions": raw_sessions,
            "findings": findings,
            "attack_graph": graph,
            "security_graphs": security_graphs,
            "risk_results": risk_results,
            "analyst_results": analyst_results,
            "event_id_conflicts": (
                self.correlation_engine.event_id_conflicts
            ),
        }