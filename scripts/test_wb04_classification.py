import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

import numpy as np
import pandas as pd
from src.detection.detection_engine import TraceXDetectionEngine

engine = TraceXDetectionEngine()

validation_path = (
    engine.root / "dataset/interim/model_datasets/splits/validation.csv"
)
sample = pd.read_csv(validation_path, nrows=50)

X = engine.validate_flows(sample)

probabilities = engine.hybrid_model.predict_proba(X)
predictions = np.asarray(engine.hybrid_model.predict(X)).astype(int)

expected = np.argmax(probabilities, axis=1)

test1 = np.array_equal(predictions, expected)
test2 = np.all((predictions >= 0) & (predictions < len(engine.class_names)))

print("WB-04: CLASSIFICATION TEST")
print("Input records:", len(X))
print("Probability shape:", probabilities.shape)
print("Predictions match argmax:", test1)
print("Predicted class IDs valid:", test2)
print("WB-04 OVERALL RESULT:", "PASS" if test1 and test2 else "FAIL")
