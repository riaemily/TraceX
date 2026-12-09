import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
from src.detection.detection_engine import TraceXDetectionEngine


def run_test():
    print("\n" + "=" * 65)
    print("UT-05: CLASS DECODING FUNCTION")
    print("=" * 65)

    engine = TraceXDetectionEngine()
    encoder = engine.encoder

    encoded_ids = np.arange(len(encoder.classes_))
    decoded_labels = encoder.inverse_transform(encoded_ids)

    assert len(decoded_labels) == 15
    print("[PASS] All 15 encoded classes were decoded.")

    assert np.array_equal(decoded_labels, encoder.classes_)
    print("[PASS] Decoded labels match the encoder's original classes.")

    reencoded_ids = encoder.transform(decoded_labels)

    assert np.array_equal(reencoded_ids, encoded_ids)
    print("[PASS] Decoded labels map back to their original class IDs.")

    print("\nAvailable attack labels:")
    for class_id, label in enumerate(decoded_labels):
        print(f"  {class_id}: {label}")

    print("-" * 65)
    print("UT-05 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
