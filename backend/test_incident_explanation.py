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
from detection_api.incident_explanation_engine import (
    TraceXIncidentExplanationEngine,
)


print("\n" + "=" * 70)
print("TRACEX INCIDENT EXPLANATION TEST")
print("=" * 70)

results = list(
    DetectionResult.objects
    .filter(detection_status="ATTACK")
    .order_by("-id")[:100]
)

print(f"\nAttack events: {len(results)}")

correlation_engine = TraceXEventCorrelationEngine()

groups = correlation_engine.correlate_results(results)

print(f"Correlation groups: {len(groups)}")

if not groups:
    print("\nNo correlation groups found.")
    print("\n" + "=" * 70)
    print("TEST COMPLETE")
    print("=" * 70)
    sys.exit(0)

incident_engine = TraceXIncidentExplanationEngine()

for index, group in enumerate(groups, start=1):

    print("\n" + "-" * 70)
    print(f"INCIDENT EXPLANATION {index}")
    print("-" * 70)

    explanation = incident_engine.explain_correlation(group)

    print("\nCORRELATION ID:")
    print(explanation["correlation_id"])

    print("\nINCIDENT SUMMARY:")
    print(explanation["incident_summary"])

    print("\nATTACK PROGRESSION:")

    for step in explanation["attack_progression"]:
        print(
            f"  {step['step']}. "
            f"{step['title']}: "
            f"{step['description']}"
        )

    print("\nEVIDENCE:")

    for item in explanation["evidence"]:
        print(
            f"  - {item['title']}: "
            f"{item['description']}"
        )

    print("\nRISK ASSESSMENT:")
    print(
        f"  Level: {explanation['risk_assessment']['level']}"
    )
    print(
        f"  Maximum Score: "
        f"{explanation['risk_assessment']['maximum_score']}"
    )
    print(
        f"  Average Score: "
        f"{explanation['risk_assessment']['average_score']}"
    )
    print(
        f"  Reasoning: "
        f"{explanation['risk_assessment']['reasoning']}"
    )

    print("\nCONCLUSION:")
    print(explanation["conclusion"])

    print("\nLIMITATIONS:")

    for limitation in explanation["limitations"]:
        print(f"  - {limitation}")

print("\n" + "=" * 70)
print("INCIDENT EXPLANATION TEST COMPLETE")
print("=" * 70)
