import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from detection_api.correlation_engine import TraceXEventCorrelationEngine


def run_test():
    print("\n" + "=" * 65)
    print("UT-08: SIMILARITY CALCULATION FUNCTION")
    print("=" * 65)

    similarity = TraceXEventCorrelationEngine._relative_similarity

    assert similarity(100, 110, tolerance=0.30) is True
    print("[PASS] Similar numerical values are correctly identified.")

    assert similarity(100, 5000, tolerance=0.30) is False
    print("[PASS] Dissimilar numerical values are correctly rejected.")

    assert similarity(100, 130, tolerance=0.30) is True
    print("[PASS] Values at the tolerance boundary are accepted.")

    assert similarity(100, 150, tolerance=0.30) is False
    print("[PASS] Values beyond the tolerance boundary are rejected.")

    assert similarity(None, 100) is False
    assert similarity(100, None) is False
    print("[PASS] Missing values are handled correctly.")

    assert similarity(100, 100) is True
    assert similarity(0, 0) is True
    print("[PASS] Equal numerical values are identified as similar.")

    print("-" * 65)
    print("UT-08 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
