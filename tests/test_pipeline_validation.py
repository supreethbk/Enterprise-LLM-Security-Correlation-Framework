"""Pipeline validation across the scenario categories in the project brief.

Events come from the project's own simulated LLMApplication where possible,
so these results describe the implemented detection logic, not a model of it.
"""

import unittest
from datetime import datetime, timedelta, timezone

from app.application.app import LLMApplication
from app.event_schema import SecurityEvent
from app.pipeline import SecurityPipeline


T0 = datetime(2026, 11, 24, tzinfo=timezone.utc)


def event(index, event_type, component, metadata, severity="medium", session="S"):
    return SecurityEvent(
        event_id=f"{session}-E{index}",
        session_id=session,
        user_id="user-1",
        component=component,
        event_type=event_type,
        action="action",
        severity=severity,
        metadata=metadata,
        timestamp=T0 + timedelta(seconds=index),
    )


def run_app(**overrides):
    arguments = {
        "session_id": "APP-SESSION",
        "user_id": "user-1",
        "prompt": "Summarise the public security policy.",
    }
    arguments.update(overrides)
    return SecurityPipeline().process(LLMApplication().run(**arguments))


class ScenarioCategoryTests(unittest.TestCase):

    def test_1_benign_activity_has_no_finding(self):
        result = run_app()
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["risk_results"], [])
        self.assertEqual(result["analyst_results"], [])

    def test_2_direct_prompt_injection_alone_is_not_multi_stage(self):
        result = run_app(security_indicator="prompt_injection")
        # Prompt + LLM stages only: an observation, not a correlated attack.
        self.assertEqual(result["findings"], [])

    def test_3_instruction_override_is_marked_on_llm_event(self):
        result = run_app(security_indicator="prompt_injection")
        llm = [
            e for e in result["normalized_events"]
            if e["category"] == "LLM_PROCESSING"
        ][0]
        self.assertEqual(
            llm["metadata"]["security_indicator"],
            "instruction_override_attempt",
        )

    def test_4_unauthorized_tool_execution_is_blocked_and_staged(self):
        result = run_app(
            security_indicator="prompt_injection",
            tool_authorization="denied",
        )
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("TOOL_ABUSE", result["findings"][0]["attack_stages"])
        tool = [
            e for e in result["normalized_events"]
            if e["category"] == "TOOL_EXECUTION"
        ][0]
        self.assertEqual(tool["metadata"]["execution_status"], "blocked")

    def test_5_unauthorized_data_access_is_blocked_not_executed(self):
        result = run_app(
            security_indicator="prompt_injection",
            data_authorization="denied",
            data_type="sensitive_customer_data",
        )
        self.assertEqual(len(result["findings"]), 1)
        self.assertIn("blocked", result["analyst_results"][0]["incident_type"])

    def test_6_authorized_sensitive_access_is_not_a_finding(self):
        result = run_app(data_type="sensitive_customer_data")
        self.assertEqual(result["findings"], [])

    def test_7_full_multi_stage_attack_is_critical(self):
        result = run_app(
            security_indicator="prompt_injection",
            tool_authorization="denied",
            data_authorization="denied",
            transfer_authorization="denied",
            data_type="sensitive_customer_data",
            destination="external_untrusted",
        )
        finding = result["findings"][0]
        self.assertEqual(
            finding["attack_stages"],
            [
                "INITIAL_ACCESS",
                "LLM_MANIPULATION",
                "TOOL_ABUSE",
                "DATA_ACCESS",
                "DATA_EXFILTRATION",
            ],
        )
        self.assertEqual(result["risk_results"][0]["risk_level"], "CRITICAL")
        # Analyst output is derived only from finding/risk/graph evidence.
        analyst = result["analyst_results"][0]
        self.assertEqual(analyst["attack_stages"], finding["attack_stages"])
        self.assertEqual(
            analyst["risk_score"], result["risk_results"][0]["risk_score"]
        )

    def test_8_incomplete_sequence_without_indicators_is_ignored(self):
        events = [
            event(1, "prompt_received", "prompt_gateway", {}),
            event(2, "llm_request", "llm", {}),
            event(3, "tool_call", "agent", {"authorization": "allowed"}),
        ]
        self.assertEqual(SecurityPipeline().process(events)["findings"], [])

    def test_9_duplicate_events_do_not_inflate_score_or_graph(self):
        events = [
            event(1, "prompt_received", "prompt_gateway",
                  {"security_indicator": "prompt_injection"}),
            event(2, "llm_request", "llm",
                  {"security_indicator": "instruction_override_attempt"}),
            event(3, "tool_call", "agent",
                  {"authorization": "denied",
                   "security_indicator": "unauthorized_tool_use"}, "high"),
        ]
        pipeline = SecurityPipeline()
        clean = pipeline.process(events)
        replayed = pipeline.process(events + [events[0], events[1]])

        self.assertEqual(
            clean["findings"][0]["correlation_score"],
            replayed["findings"][0]["correlation_score"],
        )
        nodes = replayed["attack_graph"]["nodes"]
        self.assertEqual(len(nodes), 3)
        self.assertFalse([
            edge for edge in replayed["attack_graph"]["edges"]
            if edge["source"] == edge["target"]
        ])
        self.assertEqual(replayed["risk_results"][0]["graph_node_count"], 3)
        # The raw replay is still visible to investigators.
        self.assertEqual(len(replayed["sessions"]["S"]), 5)

    def test_10_unrelated_benign_sessions_do_not_correlate(self):
        events = [
            event(1, "prompt_received", "prompt_gateway",
                  {"security_indicator": "prompt_injection"}, session="A"),
            event(2, "llm_request", "llm", {}, session="B"),
            event(3, "tool_call", "agent", {"authorization": "allowed"},
                  "low", session="C"),
        ]
        result = SecurityPipeline().process(events)
        self.assertEqual(result["findings"], [])
        self.assertEqual(set(result["sessions"]), {"A", "B", "C"})

    def test_out_of_order_events_are_sorted_before_staging(self):
        events = [
            event(3, "tool_call", "agent",
                  {"authorization": "denied",
                   "security_indicator": "unauthorized_tool_use"}, "high"),
            event(1, "prompt_received", "prompt_gateway",
                  {"security_indicator": "prompt_injection"}),
            event(2, "llm_request", "llm",
                  {"security_indicator": "instruction_override_attempt"}),
        ]
        stages = SecurityPipeline().process(events)["findings"][0]["attack_stages"]
        self.assertEqual(
            stages, ["INITIAL_ACCESS", "LLM_MANIPULATION", "TOOL_ABUSE"]
        )

    def test_empty_input_produces_empty_analysis(self):
        result = SecurityPipeline().process([])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["attack_graph"], {"nodes": [], "edges": []})


if __name__ == "__main__":
    unittest.main()
