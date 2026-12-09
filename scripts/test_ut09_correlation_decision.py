import sys
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from detection_api.correlation_engine import TraceXEventCorrelationEngine


def make_event(event_id, attack_type, destination_port=None):
    from datetime import datetime, timezone

    features = {}

    if destination_port is not None:
        features["Destination Port"] = destination_port

    timestamp = datetime.now(timezone.utc)

    return SimpleNamespace(
        id=event_id,
        record_id=f"REC-{event_id}",
        final_prediction=attack_type,
        flow_features=features,
        risk_score=60.0,
        risk_level="HIGH",
        detection_timestamp=timestamp,
        created_at=timestamp,
    )

def run_test():
    print("\n" + "=" * 65)
    print("UT-09: CORRELATION DECISION FUNCTION")
    print("=" * 65)

    engine = TraceXEventCorrelationEngine()

    # Test 1: Same attack type + same destination port = score 3.
    event1 = make_event(901, "DDoS", 443)
    event2 = make_event(902, "DDoS", 443)

    groups = engine.correlate_results([event1, event2])

    assert len(groups) == 1
    assert groups[0]["event_count"] == 2
    print("[PASS] Events meeting the correlation threshold are grouped.")

    # Test 2: Same attack type only = score 1.
    event3 = make_event(903, "DDoS")
    event4 = make_event(904, "DDoS")

    groups = engine.correlate_results([event3, event4])

    assert len(groups) == 0
    print("[PASS] Events below the minimum score remain ungrouped.")

    # Test 3: Different attack types are never compared.
    event5 = make_event(905, "DDoS", 443)
    event6 = make_event(906, "PortScan", 443)

    groups = engine.correlate_results([event5, event6])

    assert len(groups) == 0
    print("[PASS] Different attack types remain separate.")

    # Test 4: Empty input.
    groups = engine.correlate_results([])

    assert groups == []
    print("[PASS] Empty input returns an empty result.")

    print("-" * 65)
    print("UT-09 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
