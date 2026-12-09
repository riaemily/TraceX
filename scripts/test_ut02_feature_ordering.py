import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd

from src.detection.detection_engine import TraceXDetectionEngine


def run_test():
    print("\n" + "=" * 65)
    print("UT-02: FEATURE ORDERING FUNCTION")
    print("=" * 65)

    engine = TraceXDetectionEngine()

    expected_order = list(engine.feature_columns)

    # Deliberately shuffle the input feature columns.
    shuffled_order = expected_order[::-1]

    data = {
        feature: [float(i + 1)]
        for i, feature in enumerate(shuffled_order)
    }

    input_df = pd.DataFrame(data)

    # Execute the actual validation and ordering logic.
    selected_df = engine.validate_flows(input_df)

    assert list(selected_df.columns) == expected_order, (
        "Feature order does not match the model's expected order."
    )

    print("[PASS] All 65 features follow the expected model order.")

    assert len(selected_df.columns) == 65
    print("[PASS] Feature count remains exactly 65.")

    print("-" * 65)
    print("UT-02 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
