
"""
TraceX - Final Binary Threat Detection Evaluation
-------------------------------------------------

Purpose:
1. Load the trained XGBoost model.
2. Load the untouched test dataset.
3. Generate attack probabilities.
4. Evaluate three previously selected thresholds:
       0.50 - Default threshold
       0.59 - Best F2 threshold from validation
       0.70 - Best F1 threshold from validation
5. Calculate classification metrics.
6. Generate confusion matrices and classification reports.
7. Save final test evaluation results.

IMPORTANT:
- Does not retrain the model.
- Does not use training or validation data for fitting.
- Does not select a new threshold using test results.
- Uses the test dataset only for final evaluation.
"""

import json
import time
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
    fbeta_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    classification_report
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

TEST_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "interim"
    / "model_datasets"
    / "splits"
    / "test.csv"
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
    / "binary_test_evaluation"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. PREVIOUSLY SELECTED THRESHOLDS
# ============================================================

THRESHOLDS = {
    "Default_0.50": 0.50,
    "Best_F2_0.59": 0.59,
    "Best_F1_0.70": 0.70
}


# ============================================================
# 3. DISPLAY EXPERIMENT INFORMATION
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - FINAL BINARY THREAT DETECTION EVALUATION")
print("=" * 75)

print("\nModel:", MODEL_PATH)
print("Test dataset:", TEST_PATH)
print("Output directory:", OUTPUT_DIR)

print("\nThresholds selected using validation data:")

for name, threshold in THRESHOLDS.items():
    print(f"{name}: {threshold:.2f}")


# ============================================================
# 4. VERIFY INPUT FILES
# ============================================================

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"XGBoost model not found: {MODEL_PATH}"
    )

if not TEST_PATH.exists():
    raise FileNotFoundError(
        f"Test dataset not found: {TEST_PATH}"
    )

print("\n[1/7] Input files verified.")


# ============================================================
# 5. LOAD TRAINED MODEL
# ============================================================

print("\n[2/7] Loading trained XGBoost model...")

model = joblib.load(MODEL_PATH)

print("Model loaded successfully.")


# ============================================================
# 6. LOAD TEST DATASET
# ============================================================

print("\n[3/7] Loading test dataset...")

test_df = pd.read_csv(TEST_PATH)

if "Binary_Label" not in test_df.columns:
    raise ValueError(
        "Binary_Label column is missing from test dataset."
    )

if "Label" not in test_df.columns:
    raise ValueError(
        "Original Label column is missing from test dataset."
    )

# Exclude both target columns from model input.
feature_columns = [
    col for col in test_df.columns
    if col not in ["Binary_Label", "Label"]
]

X_test = test_df[
    feature_columns
].to_numpy(dtype=np.float32)

y_test = test_df[
    "Binary_Label"
].to_numpy(dtype=np.int8)

# Preserve original multiclass labels for later analysis.
original_labels = test_df["Label"].copy()

print(f"Test records: {len(y_test):,}")
print(f"Number of features: {len(feature_columns)}")
print(f"Feature matrix shape: {X_test.shape}")

print("\nTest class distribution:")

print(
    pd.Series(y_test)
    .value_counts()
    .sort_index()
    .rename(index={
        0: "BENIGN",
        1: "ATTACK"
    })
)

# Validate input data.
if not np.isfinite(X_test).all():
    raise ValueError(
        "Test dataset contains missing or infinite feature values."
    )

if not set(np.unique(y_test)).issubset({0, 1}):
    raise ValueError(
        "Binary_Label contains values other than 0 and 1."
    )

# Validate feature count and ordering against the trained model.
if hasattr(model, "n_features_in_"):
    if model.n_features_in_ != len(feature_columns):
        raise ValueError(
            "Test feature count does not match trained model."
        )

if hasattr(model, "feature_names_in_"):
    if list(model.feature_names_in_) != feature_columns:
        raise ValueError(
            "Test feature order does not match trained model."
        )

print("\nTest data validation passed.")

del test_df


# ============================================================
# 7. GENERATE TEST PREDICTION PROBABILITIES
# ============================================================

print("\n[4/7] Generating XGBoost test predictions...")

prediction_start = time.time()

probabilities = model.predict_proba(X_test)[:, 1]

prediction_time = time.time() - prediction_start

if not np.isfinite(probabilities).all():
    raise ValueError(
        "Model generated invalid prediction probabilities."
    )

print("Predictions generated successfully.")
print(f"Prediction time: {prediction_time:.2f} seconds")

print("\nProbability statistics:")
print(f"Minimum: {probabilities.min():.6f}")
print(f"Maximum: {probabilities.max():.6f}")
print(f"Mean:    {probabilities.mean():.6f}")
print(f"Median:  {np.median(probabilities):.6f}")


# ============================================================
# 8. SAVE TEST PREDICTION PROBABILITIES
# ============================================================

print("\n[5/7] Saving test prediction probabilities...")

probability_df = pd.DataFrame({
    "Actual_Binary_Label": y_test,
    "Attack_Probability": probabilities,
    "Original_Label": original_labels.to_numpy()
})

probability_path = (
    OUTPUT_DIR
    / "test_prediction_probabilities.csv"
)

probability_df.to_csv(
    probability_path,
    index=False
)

print("Saved:", probability_path)

del probability_df


# ============================================================
# 9. EVALUATE EACH SELECTED THRESHOLD
# ============================================================

print("\n[6/7] Evaluating selected thresholds...")

results = []
confusion_matrices = {}

for threshold_name, threshold in THRESHOLDS.items():

    print("\n" + "-" * 75)
    print(f"THRESHOLD: {threshold_name} ({threshold:.2f})")
    print("-" * 75)

    # Convert probabilities into binary predictions.
    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    # Confusion matrix.
    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    # Evaluation metrics.
    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    f2 = fbeta_score(
        y_test,
        predictions,
        beta=2,
        zero_division=0
    )

    roc_auc = roc_auc_score(
        y_test,
        probabilities
    )

    pr_auc = average_precision_score(
        y_test,
        probabilities
    )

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

    # Save confusion matrix.
    cm = np.array([
        [tn, fp],
        [fn, tp]
    ])

    confusion_matrices[threshold_name] = cm

    cm_df = pd.DataFrame(
        cm,
        index=["Actual BENIGN", "Actual ATTACK"],
        columns=["Predicted BENIGN", "Predicted ATTACK"]
    )

    cm_path = (
        OUTPUT_DIR
        / f"{threshold_name}_confusion_matrix.csv"
    )

    cm_df.to_csv(cm_path)

    # Save classification report.
    report = classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    )

    report_path = (
        OUTPUT_DIR
        / f"{threshold_name}_classification_report.txt"
    )

    with open(
        report_path,
        "w",
        encoding="utf-8"
    ) as file:
        file.write(f"Threshold: {threshold:.2f}\n\n")
        file.write(report)

    # Save metrics.
    results.append({
        "Threshold_Name": threshold_name,
        "Threshold": threshold,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "F2_Score": f2,
        "ROC_AUC": roc_auc,
        "PR_AUC": pr_auc,
        "Specificity": specificity,
        "False_Positive_Rate": false_positive_rate,
        "False_Negative_Rate": false_negative_rate,
        "True_Negatives": int(tn),
        "False_Positives": int(fp),
        "False_Negatives": int(fn),
        "True_Positives": int(tp)
    })

    print(f"Accuracy:    {accuracy:.4f}")
    print(f"Precision:   {precision:.4f}")
    print(f"Recall:      {recall:.4f}")
    print(f"F1-score:    {f1:.4f}")
    print(f"F2-score:    {f2:.4f}")
    print(f"ROC-AUC:     {roc_auc:.4f}")
    print(f"PR-AUC:      {pr_auc:.4f}")
    print(f"Specificity: {specificity:.4f}")

    print("\nConfusion Matrix:")
    print(cm_df)

    print("\nFalse positives:", f"{fp:,}")
    print("False negatives:", f"{fn:,}")


# ============================================================
# 10. SAVE FINAL TEST COMPARISON
# ============================================================

results_df = pd.DataFrame(results)

comparison_path = (
    OUTPUT_DIR
    / "binary_test_model_evaluation.csv"
)

results_df.to_csv(
    comparison_path,
    index=False
)

print("\n" + "=" * 75)
print("FINAL TEST PERFORMANCE COMPARISON")
print("=" * 75)

display_columns = [
    "Threshold_Name",
    "Accuracy",
    "Precision",
    "Recall",
    "F1_Score",
    "F2_Score",
    "ROC_AUC",
    "PR_AUC",
    "False_Positives",
    "False_Negatives"
]

print(
    results_df[display_columns].to_string(
        index=False,
        formatters={
            "Accuracy": "{:.4f}".format,
            "Precision": "{:.4f}".format,
            "Recall": "{:.4f}".format,
            "F1_Score": "{:.4f}".format,
            "F2_Score": "{:.4f}".format,
            "ROC_AUC": "{:.4f}".format,
            "PR_AUC": "{:.4f}".format
        }
    )
)


# ============================================================
# 11. GENERATE CONFUSION MATRIX GRAPH
# ============================================================

print("\nGenerating confusion matrix graphs...")

for threshold_name, cm in confusion_matrices.items():

    plt.figure(figsize=(7, 6))

    plt.imshow(cm, interpolation="nearest")
    plt.title(
        f"XGBoost Test Confusion Matrix - {threshold_name}"
    )

    plt.colorbar()

    tick_marks = np.arange(2)

    plt.xticks(
        tick_marks,
        ["BENIGN", "ATTACK"]
    )

    plt.yticks(
        tick_marks,
        ["BENIGN", "ATTACK"]
    )

    plt.xlabel("Predicted Label")
    plt.ylabel("Actual Label")

    for i in range(2):
        for j in range(2):
            plt.text(
                j,
                i,
                f"{cm[i, j]:,}",
                ha="center",
                va="center",
                color="white" if cm[i, j] > cm.max() / 2 else "black",
                fontsize=12
            )

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR
        / f"{threshold_name}_confusion_matrix.png",
        dpi=300
    )

    plt.close()


# ============================================================
# 12. GENERATE TEST METRICS COMPARISON GRAPH
# ============================================================

plt.figure(figsize=(11, 7))

metrics = [
    "Precision",
    "Recall",
    "F1_Score",
    "F2_Score"
]

x = np.arange(len(results_df))
width = 0.18

for i, metric in enumerate(metrics):

    plt.bar(
        x + (i - 1.5) * width,
        results_df[metric],
        width,
        label=metric
    )

plt.xticks(
    x,
    results_df["Threshold_Name"],
    rotation=15
)

plt.ylabel("Score")
plt.ylim(0, 1.05)

plt.title(
    "XGBoost - Test Performance Across Selected Thresholds"
)

plt.legend()
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "test_threshold_metrics_comparison.png",
    dpi=300
)

plt.close()


# ============================================================
# 13. GENERATE CLASSIFICATION ERROR COMPARISON
# ============================================================

plt.figure(figsize=(10, 6))

x = np.arange(len(results_df))
width = 0.35

plt.bar(
    x - width / 2,
    results_df["False_Positives"],
    width,
    label="False Positives"
)

plt.bar(
    x + width / 2,
    results_df["False_Negatives"],
    width,
    label="False Negatives"
)

plt.xticks(
    x,
    results_df["Threshold_Name"],
    rotation=15
)

plt.ylabel("Number of Records")
plt.title("XGBoost - Test Classification Errors")
plt.legend()
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "test_classification_errors.png",
    dpi=300
)

plt.close()


# ============================================================
# 14. SAVE FINAL EVALUATION SUMMARY
# ============================================================

summary = {
    "experiment": "TraceX Final Binary Threat Detection Test",
    "model": "XGBoost",
    "test_records": int(len(y_test)),
    "number_of_features": int(len(feature_columns)),
    "prediction_time_seconds": float(prediction_time),
    "thresholds_selected_using": "Validation dataset",
    "test_dataset_used_only_for_final_evaluation": True,
    "model_retrained": False,
    "thresholds": {}
}

for _, row in results_df.iterrows():

    name = row["Threshold_Name"]

    summary["thresholds"][name] = {
        "threshold": float(row["Threshold"]),
        "accuracy": float(row["Accuracy"]),
        "precision": float(row["Precision"]),
        "recall": float(row["Recall"]),
        "f1_score": float(row["F1_Score"]),
        "f2_score": float(row["F2_Score"]),
        "roc_auc": float(row["ROC_AUC"]),
        "pr_auc": float(row["PR_AUC"]),
        "true_negatives": int(row["True_Negatives"]),
        "false_positives": int(row["False_Positives"]),
        "false_negatives": int(row["False_Negatives"]),
        "true_positives": int(row["True_Positives"])
    }

summary_path = (
    OUTPUT_DIR
    / "final_test_evaluation_summary.json"
)

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        summary,
        file,
        indent=4
    )


# ============================================================
# 15. FINAL OUTPUT
# ============================================================

print("\n" + "=" * 75)
print("FINAL TEST EVALUATION COMPLETED")
print("=" * 75)

print(f"\nTest records evaluated: {len(y_test):,}")

print("\nSaved comparison:")
print(comparison_path)

print("\nSaved summary:")
print(summary_path)

print("\nOutput directory:")
print(OUTPUT_DIR)

print("\nIMPORTANT RESEARCH NOTES:")
print("1. The test dataset was not used for training.")
print("2. Thresholds were selected using validation data.")
print("3. No threshold was changed based on test performance.")
print("4. These results measure performance on this random test split.")
print("5. Unseen-day and unseen-network generalisation still require testing.")

print("\n" + "=" * 75)
print("TRACEX FINAL TEST EVALUATION FINISHED")
print("=" * 75)
