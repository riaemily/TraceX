import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
from src.detection.detection_engine import TraceXDetectionEngine

engine = TraceXDetectionEngine()
encoder = engine.encoder

class_ids = np.arange(len(encoder.classes_))
decoded = encoder.inverse_transform(class_ids)
reencoded = encoder.transform(decoded)

test1 = len(decoded) == 15
test2 = np.array_equal(reencoded, class_ids)
test3 = np.array_equal(decoded, encoder.classes_)

print("WB-05: LABEL ENCODING TEST")
print("Number of classes:", len(encoder.classes_))
print("Decoded labels:", len(decoded))
print("Re-encoding matches original IDs:", test2)
print("Decoded labels match encoder classes:", test3)

print("\nClass mapping:")
for class_id, label in zip(class_ids, decoded):
    print(f"{class_id}: {label}")

print("\nWB-05 OVERALL RESULT:",
      "PASS" if test1 and test2 and test3 else "FAIL")
