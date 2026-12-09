import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from detection_api.risk_engine import calculate_risk


def run_test():
    print("\n" + "=" * 65)
    print("UT-06: RISK-SCORE CALCULATION FUNCTION")
    print("=" * 65)

    # Test 1: Weighted risk calculation.
    result = calculate_risk(
        final_prediction="DDoS",
        final_confidence=0.90,
        specialist_used=True,
        prediction_changed=True,
    )

    expected_score = 86.25

    assert result["risk_score"] == expected_score
    print("[PASS] Weighted risk score calculated correctly.")

    # Test 2: Attack severity component.
    assert result["attack_severity"] == 85.0
    print("[PASS] Attack severity component is correct.")

    # Test 3: Confidence conversion.
    assert result["confidence_score"] == 90.0
    print("[PASS] Confidence converted correctly from 0-1 to 0-100.")

    # Test 4: Specialist evidence contribution.
    assert result["evidence_score"] == 75.0
    print("[PASS] Specialist evidence contribution is correct.")

    # Test 5: Prediction escalation contribution.
    assert result["escalation_score"] == 100.0
    print("[PASS] Prediction escalation contribution is correct.")

    # Test 6: BENIGN traffic must always have zero risk.
    benign_result = calculate_risk(
        final_prediction="BENIGN",
        final_confidence=0.95,
        specialist_used=True,
        prediction_changed=True,
    )

    assert benign_result["risk_score"] == 0.0
    assert benign_result["risk_level"] == "LOW"
    print("[PASS] BENIGN traffic receives zero risk score.")

    # Test 7: Output score remains within valid boundaries.
    assert 0 <= result["risk_score"] <= 100
    print("[PASS] Risk score remains within 0-100.")

    print("\nCalculated DDoS risk score:", result["risk_score"])
    print("Calculated risk level:", result["risk_level"])

    print("-" * 65)
    print("UT-06 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
