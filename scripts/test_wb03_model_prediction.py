import sys
from pathlib import Path

# Always add the TraceX project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
import pandas as pd
from src.detection.detection_engine import TraceXDetectionEngine

print("=" * 60)
print("WB-03: MODEL LOADING AND PREDICTION TEST")
print("=" * 60)

# TEST 1: Load actual deployed models
engine = TraceXDetectionEngine()

test1 = (
    engine.models_loaded
    and engine.hybrid_model is not None
    and engine.specialist_model is not None
    and engine.encoder is not None
)

print("\nTEST 1 - Model loading:", "PASS" if test1 else "FAIL")
print("Primary model:", type(engine.hybrid_model).__name__)
print("Specialist model:", type(engine.specialist_model).__name__)
print("Number of classes:", len(engine.class_names))
print("Number of features:", len(engine.feature_columns))

# Load a small validation sample
validation_path = (
    engine.root / "dataset/interim/model_datasets/splits/validation.csv"
)

sample = pd.read_csv(validation_path, nrows=20)

# TEST 2: Primary model probabilities
X = engine.validate_flows(sample)
raw_probabilities = engine.hybrid_model.predict_proba(X)

test2 = (
    raw_probabilities.shape == (len(X), len(engine.class_names))
    and np.isfinite(raw_probabilities).all()
    and (raw_probabilities >= 0).all()
    and (raw_probabilities <= 1).all()
    and np.allclose(raw_probabilities.sum(axis=1), 1.0, atol=1e-5)
)

print("\nTEST 2 - Primary prediction probabilities:",
      "PASS" if test2 else "FAIL")
print("Probability shape:", raw_probabilities.shape)
print("Probability rows sum to 1:",
      np.allclose(raw_probabilities.sum(axis=1), 1.0, atol=1e-5))

# TEST 3: Temperature calibration
calibrated = engine.calibrate_probabilities(raw_probabilities)

test3 = (
    calibrated.shape == raw_probabilities.shape
    and np.isfinite(calibrated).all()
    and (calibrated >= 0).all()
    and (calibrated <= 1).all()
    and np.allclose(calibrated.sum(axis=1), 1.0, atol=1e-5)
)

print("\nTEST 3 - Probability calibration:",
      "PASS" if test3 else "FAIL")

# TEST 4: Complete prediction pipeline
results = engine.predict_flows(sample)

required_columns = [
    "parent_prediction",
    "final_prediction",
    "parent_confidence",
    "final_confidence",
    "specialist_used",
    "detection_status"
]

test4 = (
    len(results) == len(sample)
    and all(col in results.columns for col in required_columns)
    and results["final_prediction"].notna().all()
    and np.isfinite(results["final_confidence"]).all()
    and results["final_confidence"].between(0, 1).all()
)

print("\nTEST 4 - Complete prediction pipeline:",
      "PASS" if test4 else "FAIL")
print("Input records:", len(sample))
print("Output records:", len(results))

print("\nPrediction preview:")
print(results[[
    "parent_prediction",
    "final_prediction",
    "final_confidence",
    "detection_status"
]].head())

tests = [test1, test2, test3, test4]

print("\n" + "=" * 60)
print("WB-03 OVERALL RESULT:", "PASS" if all(tests) else "FAIL")
print("=" * 60)
