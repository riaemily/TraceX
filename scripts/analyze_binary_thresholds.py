
"""
TraceX - Binary Classification Threshold Analysis
--------------------------------------------------
Purpose:
1. Load the trained XGBoost model.
2. Generate attack probabilities on validation data.
3. Evaluate different classification thresholds.
4. Compare precision, recall, F1-score and F2-score.
5. Identify suitable operating thresholds.
6. Save threshold analysis reports and graphs.

IMPORTANT:
- Does not retrain the model.
- Does not access test.csv.
- Uses validation data only.
- Does not modify the trained model.
"""

import json
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

VALIDATION_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "interim"
    / "model_datasets"
    / "splits"
    / "validation.csv"
)

MODEL_PATH = (
    PROJECT_ROOT
    / "models"
    / "binary"
    / "xgboost.joblib"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "reports"
    / "binary_threshold_analysis"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. CONFIGURATION
# ============================================================

DEFAULT_THRESHOLD = 0.50

# Evaluate thresholds from 0.01 to 0.99.
THRESHOLDS = np.round(
    np.arange(0.01, 1.00, 0.01),
    2
)

# Add the original default threshold explicitly.
THRESHOLDS = np.unique(
    np.append(THRESHOLDS, DEFAULT_THRESHOLD)
)


# ============================================================
# 3. DISPLAY EXPERIMENT INFORMATION
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - XGBOOST THRESHOLD ANALYSIS")
print("=" * 75)

print("\nPurpose:")
print("Analyse different probability thresholds for binary threat detection.")

print("\nModel:", MODEL_PATH)
print("Validation data:", VALIDATION_PATH)
print("Output directory:", OUTPUT_DIR)


# ============================================================
# 4. CHECK INPUT FILES
# ============================================================

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained XGBoost model not found: {MODEL_PATH}"
    )

if not VALIDATION_PATH.exists():
    raise FileNotFoundError(
        f"Validation dataset not found: {VALIDATION_PATH}"
    )

print("\n[1/6] Input files verified.")


# ============================================================
# 5. LOAD MODEL
# ============================================================

print("\n[2/6] Loading trained XGBoost model...")

model = joblib.load(MODEL_PATH)

print("XGBoost model loaded successfully.")


# ============================================================
# 6. LOAD VALIDATION DATA
# ============================================================

print("\n[3/6] Loading validation dataset...")

validation_df = pd.read_csv(VALIDATION_PATH)

if "Binary_Label" not in validation_df.columns:
    raise ValueError("Binary_Label column is missing.")

if "Label" not in validation_df.columns:
    raise ValueError("Original Label column is missing.")

# Exclude both labels from model input.
# This prevents the original multiclass label from becoming
# an input feature.
feature_columns = [
    column
    for column in validation_df.columns
    if column not in ["Binary_Label", "Label"]
]

X_validation = validation_df[
    feature_columns
].to_numpy(dtype=np.float32)

y_validation = validation_df[
    "Binary_Label"
].to_numpy(dtype=np.int8)

print(f"Validation records: {len(y_validation):,}")
print(f"Number of features: {len(feature_columns)}")

print("\nActual class distribution:")
print(
    pd.Series(y_validation)
    .value_counts()
    .sort_index()
    .rename(index={
        0: "BENIGN",
        1: "ATTACK"
    })
)

if not np.isfinite(X_validation).all():
    raise ValueError(
        "Validation data contains NaN or infinite values."
    )

if not set(np.unique(y_validation)).issubset({0, 1}):
    raise ValueError("Unexpected values in Binary_Label.")

del validation_df


# ============================================================
# 7. GENERATE PREDICTION PROBABILITIES
# ============================================================

print("\n[4/6] Generating XGBoost prediction probabilities...")

probabilities = model.predict_proba(X_validation)[:, 1]

if not np.isfinite(probabilities).all():
    raise ValueError("Model generated invalid probabilities.")

print("Prediction probabilities generated.")

print("\nProbability statistics:")
print(f"Minimum: {probabilities.min():.6f}")
print(f"Maximum: {probabilities.max():.6f}")
print(f"Mean:    {probabilities.mean():.6f}")
print(f"Median:  {np.median(probabilities):.6f}")


# ============================================================
# 8. EVALUATE EACH THRESHOLD
# ============================================================

print("\n[5/6] Evaluating classification thresholds...")

results = []

for threshold in THRESHOLDS:

    # Probability >= threshold means ATTACK.
    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    tn, fp, fn, tp = confusion_matrix(
        y_validation,
        predictions,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(
        y_validation,
        predictions
    )

    precision = precision_score(
        y_validation,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_validation,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_validation,
        predictions,
        zero_division=0
    )

    # F2-score gives twice as much weight to recall as precision.
    if precision + recall > 0:
        f2 = (
            5 * precision * recall
        ) / (
            4 * precision + recall
        )
    else:
        f2 = 0.0

    specificity = (
        tn / (tn + fp)
        if (tn + fp) > 0
        else 0.0
    )

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0.0
    )

    false_negative_rate = (
        fn / (fn + tp)
        if (fn + tp) > 0
        else 0.0
    )

    results.append({
        "Threshold": float(threshold),
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "F2_Score": f2,
        "Specificity": specificity,
        "False_Positive_Rate": false_positive_rate,
        "False_Negative_Rate": false_negative_rate,
        "True_Negatives": int(tn),
        "False_Positives": int(fp),
        "False_Negatives": int(fn),
        "True_Positives": int(tp)
    })


# ============================================================
# 9. SAVE THRESHOLD COMPARISON
# ============================================================

results_df = pd.DataFrame(results)

comparison_path = (
    OUTPUT_DIR
    / "threshold_comparison.csv"
)

results_df.to_csv(
    comparison_path,
    index=False
)

print("\nThreshold comparison saved:")
print(comparison_path)


# ============================================================
# 10. IDENTIFY BEST THRESHOLDS
# ============================================================

best_f1_row = results_df.loc[
    results_df["F1_Score"].idxmax()
]

best_f2_row = results_df.loc[
    results_df["F2_Score"].idxmax()
]

best_recall_row = results_df.loc[
    results_df["Recall"].idxmax()
]

best_precision_row = results_df.loc[
    results_df["Precision"].idxmax()
]

# Find the highest precision among thresholds that achieve
# at least 99.9% recall, if such a threshold exists.
high_recall_candidates = results_df[
    results_df["Recall"] >= 0.999
]

if not high_recall_candidates.empty:

    best_high_recall_row = high_recall_candidates.loc[
        high_recall_candidates["Precision"].idxmax()
    ]

else:
    best_high_recall_row = None


# ============================================================
# 11. DISPLAY IMPORTANT THRESHOLDS
# ============================================================

print("\n" + "=" * 75)
print("THRESHOLD ANALYSIS RESULTS")
print("=" * 75)

print("\n1. Best F1-score threshold:")
print(f"Threshold: {best_f1_row['Threshold']:.2f}")
print(f"Precision: {best_f1_row['Precision']:.4f}")
print(f"Recall:    {best_f1_row['Recall']:.4f}")
print(f"F1-score:  {best_f1_row['F1_Score']:.4f}")

print("\n2. Best F2-score threshold (recall-focused):")
print(f"Threshold: {best_f2_row['Threshold']:.2f}")
print(f"Precision: {best_f2_row['Precision']:.4f}")
print(f"Recall:    {best_f2_row['Recall']:.4f}")
print(f"F2-score:  {best_f2_row['F2_Score']:.4f}")

print("\n3. Highest recall:")
print(f"Threshold: {best_recall_row['Threshold']:.2f}")
print(f"Recall:    {best_recall_row['Recall']:.4f}")

print("\n4. Highest precision:")
print(f"Threshold: {best_precision_row['Threshold']:.2f}")
print(f"Precision: {best_precision_row['Precision']:.4f}")

if best_high_recall_row is not None:

    print("\n5. Highest precision with recall >= 99.9%:")
    print(
        f"Threshold: "
        f"{best_high_recall_row['Threshold']:.2f}"
    )
    print(
        f"Precision: "
        f"{best_high_recall_row['Precision']:.4f}"
    )
    print(
        f"Recall: "
        f"{best_high_recall_row['Recall']:.4f}"
    )

else:
    print("\nNo threshold achieved recall >= 99.9%.")


# ============================================================
# 12. DEFAULT THRESHOLD COMPARISON
# ============================================================

default_row = results_df[
    results_df["Threshold"] == DEFAULT_THRESHOLD
].iloc[0]

print("\n" + "-" * 75)
print("DEFAULT THRESHOLD (0.50) VS BEST THRESHOLDS")
print("-" * 75)

comparison_rows = [
    ("Default 0.50", default_row),
    ("Best F1", best_f1_row),
    ("Best F2", best_f2_row)
]

for name, row in comparison_rows:

    print(f"\n{name}")
    print(f"Threshold: {row['Threshold']:.2f}")
    print(f"Precision: {row['Precision']:.4f}")
    print(f"Recall:    {row['Recall']:.4f}")
    print(f"F1-score:  {row['F1_Score']:.4f}")
    print(f"F2-score:  {row['F2_Score']:.4f}")
    print(f"False positives: {int(row['False_Positives']):,}")
    print(f"False negatives: {int(row['False_Negatives']):,}")


# ============================================================
# 13. SAVE SELECTED THRESHOLD CLASSIFICATION REPORTS
# ============================================================

print("\nSaving classification reports...")

selected_thresholds = {
    "default_0.50": float(DEFAULT_THRESHOLD),
    "best_f1": float(best_f1_row["Threshold"]),
    "best_f2": float(best_f2_row["Threshold"])
}

for report_name, threshold in selected_thresholds.items():

    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    report = classification_report(
        y_validation,
        predictions,
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    )

    report_path = (
        OUTPUT_DIR
        / f"{report_name}_classification_report.txt"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(f"Threshold: {threshold:.2f}\n\n")
        file.write(report)

    tn, fp, fn, tp = confusion_matrix(
        y_validation,
        predictions,
        labels=[0, 1]
    ).ravel()

    confusion_df = pd.DataFrame(
        [[tn, fp], [fn, tp]],
        index=["Actual BENIGN", "Actual ATTACK"],
        columns=["Predicted BENIGN", "Predicted ATTACK"]
    )

    confusion_df.to_csv(
        OUTPUT_DIR
        / f"{report_name}_confusion_matrix.csv"
    )


# ============================================================
# 14. PLOT METRICS AGAINST THRESHOLD
# ============================================================

print("\nGenerating threshold graphs...")

plt.figure(figsize=(12, 7))

plt.plot(
    results_df["Threshold"],
    results_df["Precision"],
    label="Precision"
)

plt.plot(
    results_df["Threshold"],
    results_df["Recall"],
    label="Recall"
)

plt.plot(
    results_df["Threshold"],
    results_df["F1_Score"],
    label="F1-score"
)

plt.plot(
    results_df["Threshold"],
    results_df["F2_Score"],
    label="F2-score"
)

plt.axvline(
    DEFAULT_THRESHOLD,
    linestyle="--",
    label="Default threshold (0.50)"
)

plt.axvline(
    best_f2_row["Threshold"],
    linestyle=":",
    label="Best F2 threshold"
)

plt.xlabel("Classification Threshold")
plt.ylabel("Metric Score")
plt.title("XGBoost - Classification Metrics vs Threshold")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "threshold_metrics.png",
    dpi=300
)

plt.close()


# ============================================================
# 15. PLOT FALSE POSITIVES AND FALSE NEGATIVES
# ============================================================

plt.figure(figsize=(12, 7))

plt.plot(
    results_df["Threshold"],
    results_df["False_Positives"],
    label="False Positives"
)

plt.plot(
    results_df["Threshold"],
    results_df["False_Negatives"],
    label="False Negatives"
)

plt.axvline(
    DEFAULT_THRESHOLD,
    linestyle="--",
    label="Default threshold (0.50)"
)

plt.xlabel("Classification Threshold")
plt.ylabel("Number of Records")
plt.title("XGBoost - False Positives vs False Negatives")
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "false_positives_vs_false_negatives.png",
    dpi=300
)

plt.close()


# ============================================================
# 16. SAVE THRESHOLD SUMMARY
# ============================================================

summary = {
    "experiment": "TraceX XGBoost Threshold Analysis",
    "validation_records": int(len(y_validation)),
    "number_of_features": int(len(feature_columns)),
    "test_dataset_used": False,
    "thresholds_evaluated": int(len(THRESHOLDS)),
    "default_threshold": float(DEFAULT_THRESHOLD),

    "best_f1": {
        "threshold": float(best_f1_row["Threshold"]),
        "precision": float(best_f1_row["Precision"]),
        "recall": float(best_f1_row["Recall"]),
        "f1_score": float(best_f1_row["F1_Score"]),
        "false_positives": int(best_f1_row["False_Positives"]),
        "false_negatives": int(best_f1_row["False_Negatives"])
    },

    "best_f2": {
        "threshold": float(best_f2_row["Threshold"]),
        "precision": float(best_f2_row["Precision"]),
        "recall": float(best_f2_row["Recall"]),
        "f2_score": float(best_f2_row["F2_Score"]),
        "false_positives": int(best_f2_row["False_Positives"]),
        "false_negatives": int(best_f2_row["False_Negatives"])
    }
}

if best_high_recall_row is not None:

    summary["best_precision_at_recall_99_9_percent"] = {
        "threshold": float(best_high_recall_row["Threshold"]),
        "precision": float(best_high_recall_row["Precision"]),
        "recall": float(best_high_recall_row["Recall"])
    }

summary_path = OUTPUT_DIR / "threshold_analysis_summary.json"

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    json.dump(summary, file, indent=4)


# ============================================================
# 17. FINAL OUTPUT
# ============================================================

print("\n" + "=" * 75)
print("THRESHOLD ANALYSIS COMPLETED")
print("=" * 75)

print("\nBest F1 threshold:", best_f1_row["Threshold"])
print("Best F2 threshold:", best_f2_row["Threshold"])

print("\nGenerated files:")
print("1. threshold_comparison.csv")
print("2. threshold_analysis_summary.json")
print("3. threshold_metrics.png")
print("4. false_positives_vs_false_negatives.png")
print("5. Classification reports")
print("6. Confusion matrices")

print("\nOutput directory:")
print(OUTPUT_DIR)

print("\nIMPORTANT:")
print("- Model was not retrained.")
print("- Test dataset was not used.")
print("- Threshold recommendations are based on validation data.")
print("- No threshold has been permanently applied to the model.")

print("\n" + "=" * 75)
print("TRACEX THRESHOLD ANALYSIS FINISHED")
print("=" * 75)
