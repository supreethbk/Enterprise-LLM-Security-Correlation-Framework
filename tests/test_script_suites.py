"""Run the script-style test modules under pytest.

Twenty-five modules in tests/ are written as executable scripts (main()
functions or module-level code) and define no test_* functions, so pytest
collected none of them. This bridge executes each one in a subprocess and
fails on a non-zero exit code or on any failure marker the scripts print
(several report failures without changing their exit code).
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = PROJECT_ROOT / "tests"

SCRIPT_SUITES = [
    "test_agent_authorization.py",
    "test_analyst.py",
    "test_analyst_validation.py",
    "test_api_authorization.py",
    "test_application.py",
    "test_application_attack.py",
    "test_application_pipeline.py",
    "test_attack_graph.py",
    "test_authorized_transfer.py",
    "test_containment_engine.py",
    "test_containment_policy.py",
    "test_containment_validator.py",
    "test_correlation.py",
    "test_detection_boundaries.py",
    "test_detection_matrix.py",
    "test_event_generator.py",
    "test_event_logger.py",
    "test_event_schema.py",
    "test_normalizer.py",
    "test_pipeline.py",
    "test_realistic_scenarios.py",
    "test_risk_assessor.py",
    "test_robustness.py",
    "test_security_graph.py",
    "scenarios/test_scenarios.py",
]

FAILURE_MARKERS = re.compile(
    r"RESULT:\s*FAIL"
    r"|\[FAIL\]"
    r"|^FAIL\b"
    r"|FAILURES DETECTED"
    r"|^\s*Failed\s*:\s*[1-9]"
    r"|Traceback \(most recent call last\)",
    re.MULTILINE,
)


@pytest.mark.parametrize("script", SCRIPT_SUITES)
def test_script_suite(script):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT)
    env["PYTHONIOENCODING"] = "utf-8"

    with tempfile.TemporaryDirectory() as temp_dir:
        # Keep the tracked data/logs/security_events.jsonl untouched.
        env["SECURITY_EVENT_LOG_PATH"] = str(
            Path(temp_dir) / "security_events.jsonl"
        )

        completed = subprocess.run(
            [sys.executable, str(TESTS_DIR / script)],
            cwd=PROJECT_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )

    output = completed.stdout + completed.stderr

    assert completed.returncode == 0, output[-4000:]
    assert not FAILURE_MARKERS.search(output), output[-4000:]
