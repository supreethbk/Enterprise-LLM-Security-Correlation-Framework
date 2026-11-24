"""Headless Streamlit checks for dashboard/dashboard.py (no backend needed).

Live-backend workspaces (chat, incident history) need a running API and are
verified manually; see docs/FINAL_COMPLETION_REPORT.md.
"""

import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest


DASHBOARD = str(
    Path(__file__).resolve().parent.parent / "dashboard" / "dashboard.py"
)


class DashboardLocalModeTests(unittest.TestCase):

    def start_local(self):
        app = AppTest.from_file(DASHBOARD, default_timeout=60)
        app.run()
        app.sidebar.radio[0].set_value("Local Demo Scenarios").run()
        return app

    def test_live_mode_without_backend_renders_login(self):
        app = AppTest.from_file(DASHBOARD, default_timeout=60)
        app.run()
        self.assertFalse(app.exception)
        labels = [widget.label for widget in app.sidebar.text_input]
        self.assertIn("Username", labels)
        self.assertIn("Password", labels)

    def test_local_attack_scenario_renders_findings(self):
        app = self.start_local()
        self.assertFalse(app.exception)
        metrics = {metric.label: metric.value for metric in app.metric}
        self.assertEqual(metrics["Correlation Findings"], "1")
        self.assertEqual(metrics["Critical Incidents"], "1")

    def test_local_authorized_scenario_has_no_findings(self):
        app = self.start_local()
        app.sidebar.selectbox[0].set_value(
            "Authorized Sensitive Data Flow"
        ).run()
        app.sidebar.button[0].click().run()
        self.assertFalse(app.exception)
        metrics = {metric.label: metric.value for metric in app.metric}
        self.assertEqual(metrics["Correlation Findings"], "0")

    def test_comparative_evaluation_runs(self):
        app = self.start_local()
        [
            button for button in app.button
            if button.label == "Run Comparative Security Evaluation"
        ][0].click().run()
        self.assertFalse(app.exception)
        self.assertTrue(
            any("Multi-Stage Attack" in md.value for md in app.markdown)
        )


if __name__ == "__main__":
    unittest.main()
