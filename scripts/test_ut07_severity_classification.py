import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from detection_api.risk_engine import get_risk_level


def run_test():
    print("\n" + "=" * 65)
    print("UT-07: SEVERITY CLASSIFICATION FUNCTION")
    print("=" * 65)

    test_cases = [
        (0, "LOW"),
        (24, "LOW"),
        (25, "MEDIUM"),
        (49, "MEDIUM"),
        (50, "HIGH"),
        (74, "HIGH"),
        (75, "CRITICAL"),
        (100, "CRITICAL"),
    ]

    for score, expected in test_cases:
        actual = get_risk_level(score)
        assert actual == expected, (
            f"Score {score}: expected {expected}, got {actual}"
        )
        print(f"[PASS] Score {score} correctly classified as {actual}.")

    print("-" * 65)
    print("UT-07 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
