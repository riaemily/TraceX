import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
import pandas as pd

from src.detection.detection_engine import TraceXDetectionEngine


def run_test():
    print("\n" + "=" * 65)
    print("UT-03: MODEL PREDICTION FUNCTION")
    print("=" * 65)

    engine = TraceXDetectionEngine()

    # Prepare valid input using the actual model feature schema.
    rng = np.random.default_rng(42)
    input_df = pd.DataFrame(
        rng.random((5, 65)),
        columns=engine.feature_columns
    )

    # Test the deployed primary model.
    probabilities = engine.hybrid_model.predict_proba(input_df)

    assert probabilities.shape == (5, 15), (
        f"Unexpected probability shape: {probabilities.shape}"
    )
    print("[PASS] Prediction probabilities generated for 5 records.")
    print("[PASS] Model returned probabilities for all 15 classes.")

    assert np.isfinite(probabilities).all()
    print("[PASS] All prediction probabilities are finite.")

    assert np.all(probabilities >= 0)
    assert np.all(probabilities <= 1)
    print("[PASS] Probability values are within [0, 1].")

    assert np.allclose(probabilities.sum(axis=1), 1.0, atol=1e-5)
    print("[PASS] Each record's class probabilities sum to 1.")

    print("-" * 65)
    print("UT-03 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
