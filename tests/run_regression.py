import os
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = PROJECT_ROOT / "tests"


TEST_SUITES = [
    ("Detection Matrix", TESTS_DIR / "test_detection_matrix.py"),
    ("Detection Boundaries", TESTS_DIR / "test_detection_boundaries.py"),
    ("Risk Engine", TESTS_DIR / "test_risk_engine.py"),
    ("Analyst Validation", TESTS_DIR / "test_analyst_validation.py"),
    ("Realistic Scenarios", TESTS_DIR / "test_realistic_scenarios.py"),
    ("Robustness", TESTS_DIR / "test_robustness.py"),
    ("Scenario Evaluation", TESTS_DIR / "scenarios" / "test_scenarios.py"),
]


def run_suite(name: str, script: Path) -> bool:
    print("\n" + "=" * 70)
    print(f"RUNNING: {name}")
    print("=" * 70)
    print(f"Script: {script.relative_to(PROJECT_ROOT)}")

    env = os.environ.copy()

    # Make the project root importable so tests can use:
    # from app....
    python_path = env.get("PYTHONPATH", "")

    if python_path:
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + python_path
    else:
        env["PYTHONPATH"] = str(PROJECT_ROOT)

    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=PROJECT_ROOT,
        env=env,
    )

    if result.returncode == 0:
        print(f"\n[PASS] {name}")
        return True

    print(f"\n[FAIL] {name}")
    print(f"Exit code: {result.returncode}")
    return False


def main() -> int:
    print("=" * 70)
    print("LLM SECURITY CORRELATION FRAMEWORK")
    print("FULL REGRESSION TEST")
    print("=" * 70)

    passed = 0
    failed = 0

    for name, script in TEST_SUITES:
        if not script.exists():
            print(f"\n[FAIL] {name}")
            print(f"Missing test file: {script}")
            failed += 1
            continue

        if run_suite(name, script):
            passed += 1
        else:
            failed += 1

    print("\n" + "=" * 70)
    print("REGRESSION SUMMARY")
    print("=" * 70)

    print(f"Total suites : {len(TEST_SUITES)}")
    print(f"Passed       : {passed}")
    print(f"Failed       : {failed}")

    if failed == 0:
        print("\nREGRESSION RESULT: PASS")
        print("All registered security test suites completed successfully.")
        return 0

    print("\nREGRESSION RESULT: FAIL")
    print("One or more security test suites failed.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())