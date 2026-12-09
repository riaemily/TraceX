import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import pandas as pd

from src.detection.detection_engine import TraceXDetectionEngine


def run_test():
    print("\n" + "=" * 65)
    print("UT-01: FEATURE SELECTION FUNCTION")
    print("=" * 65)

    engine = TraceXDetectionEngine()

    required_features = engine.feature_columns

    # Create input containing all 65 required features.
    data = {
        feature: [1.0, 2.0]
        for feature in required_features
    }

    # Add metadata columns that must not enter model input.
    data["Label"] = ["BENIGN", "DDoS"]
    data["Binary_Label"] = [0, 1]
    data["Extra_Metadata"] = ["A", "B"]

    input_df = pd.DataFrame(data)

    # Execute the actual feature-selection logic.
    selected_df = engine.validate_flows(input_df)

    # Verify exact feature count.
    assert len(selected_df.columns) == 65, (
        f"Expected 65 features, got {len(selected_df.columns)}"
    )
    print("[PASS] Exactly 65 features selected.")

    # Verify that every required feature is selected.
    assert set(selected_df.columns) == set(required_features), (
        "Selected features do not match the required feature set."
    )
    print("[PASS] All required model features are selected.")

    # Verify that metadata columns are excluded.
    excluded = {"Label", "Binary_Label", "Extra_Metadata"}
    assert excluded.isdisjoint(set(selected_df.columns)), (
        "Metadata columns were incorrectly selected."
    )
    print("[PASS] Extra metadata columns are excluded.")

    print("-" * 65)
    print("UT-01 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()
