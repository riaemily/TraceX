
import sys
from pathlib import Path
import pandas as pd

# Get project root: E:\tracex\project
ROOT = Path(__file__).resolve().parents[1]

# Add project root to Python path
sys.path.insert(0, str(ROOT))

# Import detection engine
from src.detection.detection_engine import TraceXDetectionEngine

# -------------------------------------------------
# 1. INITIALIZE ENGINE
# -------------------------------------------------

engine = TraceXDetectionEngine()

ROOT = Path(r"E:\tracex\project")

VALIDATION_PATH = (
    ROOT
    / "dataset/interim/model_datasets/splits/validation.csv"
)

OUTPUT_DIR = (
    ROOT
    / "dataset/reports/detection_engine_testing"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# -------------------------------------------------
# 2. LOAD VALIDATION DATA
# -------------------------------------------------

print("\nLoading validation dataset...")

df = pd.read_csv(VALIDATION_PATH)

print("Total validation records:", len(df))


# -------------------------------------------------
# 3. SELECT RECORDS FROM DIFFERENT CLASSES
# -------------------------------------------------

selected_classes = [
    "BENIGN",
    "DDoS",
    "DoS Hulk",
    "PortScan",
    "Bot",
    "Web Attack Brute Force",
    "Web Attack XSS",
    "FTP-Patator"
]

sample_parts = []

for class_name in selected_classes:

    class_records = df[
        df["Label"] == class_name
    ]

    if len(class_records) == 0:
        print("Class not found:", class_name)
        continue

    # Select up to 100 records from each class.
    selected = class_records.sample(
        n=min(100, len(class_records)),
        random_state=42
    )

    sample_parts.append(selected)


test_sample = pd.concat(
    sample_parts,
    ignore_index=True
)

print("\nSelected records:", len(test_sample))


# -------------------------------------------------
# 4. RUN DETECTION ENGINE
# -------------------------------------------------

X = test_sample[
    engine.feature_columns
]

print("\nRunning TraceX detection...")

results = engine.predict_flows(X)


# -------------------------------------------------
# 5. ADD ACTUAL LABELS FOR TESTING
# -------------------------------------------------

results.insert(
    1,
    "actual_label",
    test_sample["Label"].to_numpy()
)


# -------------------------------------------------
# 6. DISPLAY RESULTS
# -------------------------------------------------

print("\nDETECTION RESULTS")

print(
    results[
        [
            "actual_label",
            "parent_prediction",
            "final_prediction",
            "parent_confidence",
            "final_confidence",
            "specialist_used",
            "prediction_changed",
            "detection_status"
        ]
    ].to_string(index=False)
)


# -------------------------------------------------
# 7. DETECTION SUMMARY
# -------------------------------------------------

print("\nDETECTION SUMMARY")

summary = engine.get_summary(results)

for key, value in summary.items():

    print(f"{key}: {value}")


# -------------------------------------------------
# 8. SPECIALIST SUMMARY
# -------------------------------------------------

print("\nSPECIALIST SUMMARY")

print(
    "Specialist activated:",
    int(results["specialist_used"].sum())
)

print(
    "Predictions changed:",
    int(results["prediction_changed"].sum())
)


# -------------------------------------------------
# 9. SAVE RESULTS
# -------------------------------------------------

results.to_csv(
    OUTPUT_DIR / "mixed_traffic_detection_results.csv",
    index=False
)

pd.DataFrame(
    [summary]
).to_csv(
    OUTPUT_DIR / "detection_summary.csv",
    index=False
)


# -------------------------------------------------
# 10. COMPLETION
# -------------------------------------------------

print("\nTesting completed.")

print("Reports saved to:")
print(OUTPUT_DIR)
