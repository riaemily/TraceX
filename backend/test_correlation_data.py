import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(PROJECT_ROOT))

os.environ.setdefault(
    "DJANGO_SETTINGS_MODULE",
    "tracex_backend.settings"
)

import django
django.setup()

from detection_api.models import DetectionResult
from detection_api.correlation_engine import TraceXEventCorrelationEngine

print("\n" + "=" * 70)
print("TRACEX EVENT CORRELATION TEST")
print("=" * 70)

results = list(
    DetectionResult.objects
    .filter(final_prediction__isnull=False)
    .exclude(final_prediction="BENIGN")
    .order_by("-id")[:100]
)

print(f"\nAttack events: {len(results)}")
print("\n" + "=" * 70)
print("SAMPLE FLOW FEATURES")
print("=" * 70)

for result in results[:3]:
    print(f"\nID: {result.id}")
    print(f"Attack: {result.final_prediction}")
    print("Flow features:")

    for key, value in result.flow_features.items():
        print(f"  {key}: {value}")

engine = TraceXEventCorrelationEngine()

groups = engine.correlate_results(results)

print(f"Correlation groups: {len(groups)}")

for index, group in enumerate(groups, start=1):

    print("\n" + "-" * 70)
    print(f"CORRELATION GROUP {index}")
    print("-" * 70)

    print(f"Correlation ID: {group['correlation_id']}")
    print(f"Event count: {group['event_count']}")
    print(f"Attack types: {group['attack_types']}")
    print(f"Highest risk: {group['highest_risk_level']}")
    print(f"Maximum risk score: {group['maximum_risk_score']}")
    print(f"Average risk score: {group['average_risk_score']}")
    print(f"Destination ports: {group['destination_ports']}")
    print(f"Protocols: {group['protocols']}")
    print(f"Correlation reasons: {group['correlation_reasons']}")
    print(f"First seen: {group['first_seen']}")
    print(f"Last seen: {group['last_seen']}")

    print("\nAttack sequence:")

    for event in group["attack_sequence"]:
        print(
            f"  {event['sequence']}. "
            f"ID={event['event_id']} | "
            f"Record={event['record_id']} | "
            f"Attack={event['attack_type']} | "
            f"Risk={event['risk_score']} | "
            f"Level={event['risk_level']}"
        )

print("\n" + "=" * 70)
print("CORRELATION TEST COMPLETE")
print("=" * 70)