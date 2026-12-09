import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from detection_api.correlation_engine import TraceXEventCorrelationEngine

engine = TraceXEventCorrelationEngine()

print("=" * 60)
print("WB-07: EVENT CORRELATION TEST")
print("=" * 60)

passed = 0
failed = 0

def check(name, condition):
    global passed, failed
    print(f"{name}: {'PASS' if condition else 'FAIL'}")
    if condition:
        passed += 1
    else:
        failed += 1

base_time = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)

def make_event(event_id, attack="DDoS", timestamp=None,
               port=443, multiplier=1):

    features = {
        "Destination Port": port,
        "Flow Duration": 100 * multiplier,
        "Flow IAT Mean": 10 * multiplier,
        "Flow IAT Std": 5 * multiplier,
        "Flow IAT Min": 2 * multiplier,
        "Flow IAT Max": 20 * multiplier,
        "Flow Packets/s": 10 * multiplier,
        "Flow Bytes/s": 100 * multiplier,
        "Subflow Fwd Bytes": 100 * multiplier,
        "Subflow Bwd Bytes": 200 * multiplier,
    }

    return SimpleNamespace(
        id=event_id,
        record_id=f"RECORD-{event_id}",
        final_prediction=attack,
        risk_score=80.0,
        risk_level="CRITICAL",
        detection_timestamp=timestamp or base_time,
        created_at=timestamp or base_time,
        flow_features=features,
    )

# TEST 1: Same attack type and destination port
event1 = make_event(1)
event2 = make_event(2, timestamp=base_time + timedelta(seconds=30))

score, reasons = engine.calculate_correlation_score(event1, event2)

check(
    "TEST 1 - Matching attack and destination port",
    score >= engine.MIN_CORRELATION_SCORE
    and "same_attack_type" in reasons
    and any("same_destination_port" in r for r in reasons)
)

print("Correlation score:", score)

# TEST 2: Verify the 60-second time contribution
near_event = make_event(
    3, timestamp=base_time + timedelta(seconds=30)
)
far_event = make_event(
    4, timestamp=base_time + timedelta(seconds=120)
)

near_score, _ = engine.calculate_correlation_score(event1, near_event)
far_score, _ = engine.calculate_correlation_score(event1, far_event)

check(
    "TEST 2 - 60-second time-window scoring",
    near_score == far_score + 1
)

print("Score within 60 seconds:", near_score)
print("Score outside 60 seconds:", far_score)

# TEST 3: Related events are grouped
groups = engine.correlate_results([event1, event2])

check(
    "TEST 3 - Related event grouping",
    len(groups) == 1
    and groups[0]["event_count"] == 2
)

# TEST 4: Outside-window events can still correlate
outside1 = make_event(5)
outside2 = make_event(
    6, timestamp=base_time + timedelta(seconds=120)
)

outside_groups = engine.correlate_results([outside1, outside2])

check(
    "TEST 4 - Correlation outside 60 seconds when score qualifies",
    len(outside_groups) == 1
    and outside_groups[0]["event_count"] == 2
)

# TEST 5: Different attack types remain separate
different1 = make_event(7, attack="DDoS")
different2 = make_event(
    8, attack="PortScan",
    timestamp=base_time + timedelta(seconds=10)
)

different_groups = engine.correlate_results(
    [different1, different2]
)

check(
    "TEST 5 - Different attack types are not grouped",
    len(different_groups) == 0
)

# TEST 6: Events below minimum correlation score are not grouped
weak1 = make_event(9, port=443)
weak2 = make_event(
    10,
    port=80,
    timestamp=base_time + timedelta(seconds=120),
    multiplier=100
)

weak_score, _ = engine.calculate_correlation_score(weak1, weak2)
weak_groups = engine.correlate_results([weak1, weak2])

check(
    "TEST 6 - Minimum correlation score enforcement",
    weak_score < engine.MIN_CORRELATION_SCORE
    and len(weak_groups) == 0
)

print("Below-threshold score:", weak_score)

# TEST 7: Deterministic correlation ID
det1 = make_event(20)
det2 = make_event(
    12, timestamp=base_time + timedelta(seconds=15)
)

group_a = engine.correlate_results([det1, det2])
group_b = engine.correlate_results([det2, det1])

check(
    "TEST 7 - Deterministic correlation ID",
    len(group_a) == 1
    and len(group_b) == 1
    and group_a[0]["correlation_id"] == "CORR-12"
    and group_a[0]["correlation_id"] == group_b[0]["correlation_id"]
)

# TEST 8: Empty input handling
check(
    "TEST 8 - Empty input handling",
    engine.correlate_results([]) == []
)

print("\n" + "=" * 60)
print("WB-07 PASSED:", passed)
print("WB-07 FAILED:", failed)
print(
    "WB-07 OVERALL RESULT:",
    "PASS" if failed == 0 else "FAIL"
)
print("=" * 60)
