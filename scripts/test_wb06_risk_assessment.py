import sys
from pathlib import Path

# Add the backend directory so the actual risk engine can be imported.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from detection_api.risk_engine import (
    calculate_risk,
    get_risk_level,
    get_attack_severity,
)

print("=" * 60)
print("WB-06: RISK ASSESSMENT TEST")
print("=" * 60)

passed = 0
failed = 0

def check(name, condition, details=""):
    global passed, failed

    if condition:
        print(f"{name}: PASS")
        passed += 1
    else:
        print(f"{name}: FAIL")
        if details:
            print("Details:", details)
        failed += 1

# TEST 1: Verify weighted risk calculation.
result = calculate_risk(
    final_prediction="DDoS",
    final_confidence=0.80,
    specialist_used=True,
    prediction_changed=True
)

expected_score = 83.75

check(
    "TEST 1 - Weighted risk calculation",
    result["risk_score"] == expected_score,
    f"Expected {expected_score}, got {result['risk_score']}"
)

print("Calculated risk score:", result["risk_score"])
print("Risk level:", result["risk_level"])

# TEST 2: Verify BENIGN traffic.
benign = calculate_risk(
    final_prediction="BENIGN",
    final_confidence=0.99,
    specialist_used=True,
    prediction_changed=True
)

check(
    "TEST 2 - BENIGN risk handling",
    benign["risk_score"] == 0.0
    and benign["risk_level"] == "LOW"
)

# TEST 3: Verify all severity thresholds.
threshold_tests = [
    (0, "LOW"),
    (24, "LOW"),
    (25, "MEDIUM"),
    (49, "MEDIUM"),
    (50, "HIGH"),
    (74, "HIGH"),
    (75, "CRITICAL"),
    (100, "CRITICAL"),
]

threshold_results = [
    get_risk_level(score) == expected
    for score, expected in threshold_tests
]

check(
    "TEST 3 - Risk severity thresholds",
    all(threshold_results),
    str([
        (score, get_risk_level(score), expected)
        for (score, expected), ok
        in zip(threshold_tests, threshold_results)
        if not ok
    ])
)

# TEST 4: Verify attack severity lookup.
check(
    "TEST 4 - Attack severity lookup",
    get_attack_severity("DDoS") == 85.0
    and get_attack_severity("Web Attack XSS") == 80.0
)

# TEST 5: Verify unknown attack default severity.
check(
    "TEST 5 - Unknown attack handling",
    get_attack_severity("Unknown Attack") == 50.0
)

# TEST 6: Verify score remains within 0-100.
check(
    "TEST 6 - Risk score range",
    0 <= result["risk_score"] <= 100
)

# TEST 7: Verify confidence conversion and clamping.
high_confidence = calculate_risk(
    final_prediction="DDoS",
    final_confidence=1.5
)

check(
    "TEST 7 - Confidence conversion and clamping",
    high_confidence["confidence_score"] == 100.0
)

print("\n" + "=" * 60)
print(f"WB-06 PASSED: {passed}")
print(f"WB-06 FAILED: {failed}")

if failed == 0:
    print("WB-06 OVERALL RESULT: PASS")
else:
    print("WB-06 OVERALL RESULT: FAIL")

print("=" * 60)
