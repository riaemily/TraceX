
"""
TraceX - Multiclass Performance Analysis
-----------------------------------------

Purpose:
1. Load the trained XGBoost multiclass model.
2. Load the saved label encoder.
3. Generate predictions on validation data.
4. Calculate class-wise performance metrics.
5. Generate a 15 x 15 confusion matrix.
6. Identify frequently confused attack categories.
7. Generate class-wise performance charts.
8. Save detailed analysis reports.

IMPORTANT:
- Does not retrain the model.
- Does not access test.csv.
- Uses validation data only.
- Uses the existing saved XGBoost model.
"""

import gc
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
    classification_report,
    balanced_accuracy_score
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
    / "multiclass"
    / "xgboost.joblib"
)

ENCODER_PATH = (
    PROJECT_ROOT
    / "models"
    / "multiclass"
    / "label_encoder.joblib"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "reports"
    / "multiclass_performance_analysis"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. CONFIGURATION
# ============================================================

TOP_CONFUSIONS = 20

# Use normalized confusion matrix for the heatmap.
# Each row represents the proportion of actual records
# assigned to each predicted class.
NORMALIZE_CONFUSION_MATRIX = True


# ============================================================
# 3. DISPLAY EXPERIMENT INFORMATION
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - MULTICLASS PERFORMANCE ANALYSIS")
print("=" * 75)

print("\nModel:", MODEL_PATH)
print("Encoder:", ENCODER_PATH)
print("Validation dataset:", VALIDATION_PATH)
print("Output directory:", OUTPUT_DIR)


# ============================================================
# 4. VERIFY INPUT FILES
# ============================================================

if not VALIDATION_PATH.exists():
    raise FileNotFoundError(
        f"Validation dataset not found: {VALIDATION_PATH}"
    )

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"XGBoost model not found: {MODEL_PATH}"
    )

if not ENCODER_PATH.exists():
    raise FileNotFoundError(
        f"Label encoder not found: {ENCODER_PATH}"
    )

print("\n[1/8] Input files verified.")


# ============================================================
# 5. LOAD MODEL AND LABEL ENCODER
# ============================================================

print("\n[2/8] Loading XGBoost model and label encoder...")

model = joblib.load(MODEL_PATH)
label_encoder = joblib.load(ENCODER_PATH)

class_names = label_encoder.classes_
number_of_classes = len(class_names)

print("Model loaded successfully.")
print("Label encoder loaded successfully.")
print(f"Number of classes: {number_of_classes}")

print("\nClass mapping:")

for index, class_name in enumerate(class_names):
    print(f"{index}: {class_name}")


# ============================================================
# 6. LOAD VALIDATION DATASET
# ============================================================

print("\n[3/8] Loading validation dataset...")

validation_df = pd.read_csv(VALIDATION_PATH)

if "Label" not in validation_df.columns:
    raise ValueError("Label column is missing.")

# Exclude both target columns.
feature_columns = [
    column
    for column in validation_df.columns
    if column not in ["Label", "Binary_Label"]
]

actual_labels = validation_df["Label"].astype(str)

unknown_classes = (
    set(actual_labels.unique())
    - set(class_names)
)

if unknown_classes:
    raise ValueError(
        f"Unknown validation classes: {unknown_classes}"
    )

X_validation = validation_df[
    feature_columns
].to_numpy(dtype=np.float32)

y_actual = label_encoder.transform(
    actual_labels
)

print(f"Validation records: {len(validation_df):,}")
print(f"Number of features: {len(feature_columns)}")

if not np.isfinite(X_validation).all():
    raise ValueError(
        "Validation data contains NaN or infinite values."
    )

# Validate model feature count.
if hasattr(model, "n_features_in_"):
    if model.n_features_in_ != len(feature_columns):
        raise ValueError(
            "Feature count does not match trained model."
        )

del validation_df, actual_labels
gc.collect()


# ============================================================
# 7. GENERATE MODEL PREDICTIONS
# ============================================================

print("\n[4/8] Generating multiclass predictions...")

probabilities = model.predict_proba(
    X_validation
)

predicted_labels = np.argmax(
    probabilities,
    axis=1
)

print("Predictions generated successfully.")

print("Prediction matrix shape:", probabilities.shape)


# ============================================================
# 8. OVERALL PERFORMANCE METRICS
# ============================================================

print("\n[5/8] Calculating overall performance...")

accuracy = accuracy_score(
    y_actual,
    predicted_labels
)

macro_precision = precision_score(
    y_actual,
    predicted_labels,
    average="macro",
    zero_division=0
)

macro_recall = recall_score(
    y_actual,
    predicted_labels,
    average="macro",
    zero_division=0
)

macro_f1 = f1_score(
    y_actual,
    predicted_labels,
    average="macro",
    zero_division=0
)

weighted_precision = precision_score(
    y_actual,
    predicted_labels,
    average="weighted",
    zero_division=0
)

weighted_recall = recall_score(
    y_actual,
    predicted_labels,
    average="weighted",
    zero_division=0
)

weighted_f1 = f1_score(
    y_actual,
    predicted_labels,
    average="weighted",
    zero_division=0
)

balanced_accuracy = balanced_accuracy_score(
    y_actual,
    predicted_labels
)

print("\nOverall validation performance:")
print(f"Accuracy:           {accuracy:.4f}")
print(f"Macro Precision:    {macro_precision:.4f}")
print(f"Macro Recall:       {macro_recall:.4f}")
print(f"Macro F1:           {macro_f1:.4f}")
print(f"Weighted Precision: {weighted_precision:.4f}")
print(f"Weighted Recall:    {weighted_recall:.4f}")
print(f"Weighted F1:        {weighted_f1:.4f}")
print(f"Balanced Accuracy:  {balanced_accuracy:.4f}")


# ============================================================
# 9. CLASS-WISE PERFORMANCE REPORT
# ============================================================

print("\n[6/8] Calculating class-wise performance...")

report_dict = classification_report(
    y_actual,
    predicted_labels,
    labels=np.arange(number_of_classes),
    target_names=class_names,
    output_dict=True,
    zero_division=0
)

report_df = pd.DataFrame(
    report_dict
).transpose()

# Keep individual classes only.
class_metrics = report_df.loc[
    class_names
].copy()

class_metrics.index.name = "Attack_Class"

class_metrics = class_metrics.reset_index()

class_metrics = class_metrics.rename(
    columns={
        "precision": "Precision",
        "recall": "Recall",
        "f1-score": "F1_Score",
        "support": "Support"
    }
)

class_metrics["Support"] = (
    class_metrics["Support"].astype(int)
)

class_metrics = class_metrics.sort_values(
    by="F1_Score",
    ascending=True
)

class_metrics.to_csv(
    OUTPUT_DIR / "class_wise_performance.csv",
    index=False
)

print("\nClass-wise performance:")
print(
    class_metrics[
        [
            "Attack_Class",
            "Precision",
            "Recall",
            "F1_Score",
            "Support"
        ]
    ].to_string(
        index=False,
        formatters={
            "Precision": "{:.4f}".format,
            "Recall": "{:.4f}".format,
            "F1_Score": "{:.4f}".format
        }
    )
)


# ============================================================
# 10. IDENTIFY BEST AND WORST PERFORMING CLASSES
# ============================================================

print("\nIdentifying best and weakest classes...")

best_classes = class_metrics.sort_values(
    by="F1_Score",
    ascending=False
).head(5)

weakest_classes = class_metrics.head(5)

print("\nTop 5 classes by F1-score:")
print(
    best_classes[
        ["Attack_Class", "F1_Score", "Support"]
    ].to_string(index=False)
)

print("\n5 classes with the lowest F1-score:")
print(
    weakest_classes[
        ["Attack_Class", "F1_Score", "Support"]
    ].to_string(index=False)
)


# ============================================================
# 11. CONFUSION MATRIX
# ============================================================

print("\nGenerating multiclass confusion matrix...")

cm = confusion_matrix(
    y_actual,
    predicted_labels,
    labels=np.arange(number_of_classes)
)

cm_df = pd.DataFrame(
    cm,
    index=class_names,
    columns=class_names
)

cm_df.index.name = "Actual_Class"
cm_df.to_csv(
    OUTPUT_DIR / "multiclass_confusion_matrix.csv"
)

# Normalized confusion matrix.
row_totals = cm.sum(axis=1, keepdims=True)

normalized_cm = np.divide(
    cm,
    row_totals,
    out=np.zeros_like(cm, dtype=float),
    where=row_totals != 0
)

normalized_cm_df = pd.DataFrame(
    normalized_cm,
    index=class_names,
    columns=class_names
)

normalized_cm_df.index.name = "Actual_Class"

normalized_cm_df.to_csv(
    OUTPUT_DIR / "normalized_confusion_matrix.csv"
)


# ============================================================
# 12. CONFUSION MATRIX HEATMAP
# ============================================================

plt.figure(figsize=(17, 14))

if NORMALIZE_CONFUSION_MATRIX:

    matrix_to_plot = normalized_cm

    colorbar_label = "Proportion of actual class"

else:

    matrix_to_plot = cm

    colorbar_label = "Number of records"

image = plt.imshow(
    matrix_to_plot,
    interpolation="nearest",
    aspect="auto"
)

plt.title(
    "TraceX - Multiclass Confusion Matrix",
    fontsize=15
)

plt.colorbar(
    image,
    label=colorbar_label
)

tick_marks = np.arange(number_of_classes)

plt.xticks(
    tick_marks,
    class_names,
    rotation=75,
    ha="right"
)

plt.yticks(
    tick_marks,
    class_names
)

plt.xlabel("Predicted Class")
plt.ylabel("Actual Class")

plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "multiclass_confusion_matrix.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()


# ============================================================
# 13. IDENTIFY MOST CONFUSED CLASS PAIRS
# ============================================================

print("\nIdentifying frequently confused classes...")

confusion_records = []

for actual_index in range(number_of_classes):

    for predicted_index in range(number_of_classes):

        if actual_index == predicted_index:
            continue

        error_count = int(
            cm[actual_index, predicted_index]
        )

        if error_count > 0:

            actual_support = int(
                cm[actual_index].sum()
            )

            error_rate = (
                error_count / actual_support
                if actual_support > 0
                else 0.0
            )

            confusion_records.append({
                "Actual_Class": class_names[actual_index],
                "Predicted_Class": class_names[predicted_index],
                "Misclassified_Count": error_count,
                "Actual_Class_Support": actual_support,
                "Class_Error_Rate": error_rate
            })

confusion_pairs_df = pd.DataFrame(
    confusion_records
)

if not confusion_pairs_df.empty:

    confusion_pairs_df = confusion_pairs_df.sort_values(
        by="Misclassified_Count",
        ascending=False
    )

    confusion_pairs_df.to_csv(
        OUTPUT_DIR / "class_confusion_pairs.csv",
        index=False
    )

    print(
        f"\nTop {TOP_CONFUSIONS} confusion pairs:"
    )

    print(
        confusion_pairs_df.head(TOP_CONFUSIONS).to_string(
            index=False
        )
    )

else:

    print("No classification errors found.")


# ============================================================
# 14. CLASS-WISE F1-SCORE GRAPH
# ============================================================

print("\nGenerating class-wise F1-score graph...")

plot_df = class_metrics.sort_values(
    by="F1_Score",
    ascending=True
)

plt.figure(figsize=(12, 8))

plt.barh(
    plot_df["Attack_Class"],
    plot_df["F1_Score"]
)

plt.xlabel("F1-score")
plt.ylabel("Attack Class")

plt.title(
    "TraceX - F1-score by Attack Category"
)

plt.xlim(0, 1.05)
plt.grid(axis="x", alpha=0.3)

plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "class_wise_f1_scores.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()


# ============================================================
# 15. PRECISION AND RECALL COMPARISON GRAPH
# ============================================================

print("Generating precision and recall graph...")

plt.figure(figsize=(13, 8))

x = np.arange(len(class_metrics))
width = 0.35

plt.bar(
    x - width / 2,
    class_metrics["Precision"],
    width,
    label="Precision"
)

plt.bar(
    x + width / 2,
    class_metrics["Recall"],
    width,
    label="Recall"
)

plt.xticks(
    x,
    class_metrics["Attack_Class"],
    rotation=75,
    ha="right"
)

plt.ylabel("Score")
plt.ylim(0, 1.05)

plt.title(
    "TraceX - Class-wise Precision and Recall"
)

plt.legend()
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "class_wise_precision_recall.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()


# ============================================================
# 16. CLASS SUPPORT VS F1-SCORE
# ============================================================

print("Generating class support analysis...")

plt.figure(figsize=(12, 7))

plt.scatter(
    class_metrics["Support"],
    class_metrics["F1_Score"]
)

for _, row in class_metrics.iterrows():

    plt.annotate(
        row["Attack_Class"],
        (
            row["Support"],
            row["F1_Score"]
        ),
        fontsize=7
    )

plt.xlabel("Number of Validation Records")
plt.ylabel("F1-score")

plt.title(
    "TraceX - Class Support vs Classification Performance"
)

plt.xscale("log")
plt.ylim(-0.05, 1.05)
plt.grid(alpha=0.3)
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "class_support_vs_f1.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()


# ============================================================
# 17. SAVE MISCLASSIFIED RECORD SUMMARY
# ============================================================

print("\nSaving misclassification details...")

misclassified_mask = (
    y_actual != predicted_labels
)

misclassified_indices = np.flatnonzero(
    misclassified_mask
)

misclassified_df = pd.DataFrame({
    "Validation_Row_Index": misclassified_indices,
    "Actual_Class": class_names[
        y_actual[misclassified_mask]
    ],
    "Predicted_Class": class_names[
        predicted_labels[misclassified_mask]
    ],
    "Actual_Class_Probability": probabilities[
        misclassified_mask
    ][
        np.arange(len(misclassified_indices)),
        y_actual[misclassified_mask]
    ],
    "Predicted_Class_Probability": probabilities[
        misclassified_mask
    ][
        np.arange(len(misclassified_indices)),
        predicted_labels[misclassified_mask]
    ]
})

misclassified_df.to_csv(
    OUTPUT_DIR / "misclassified_records_summary.csv",
    index=False
)

print(
    f"Misclassified validation records: "
    f"{len(misclassified_df):,}"
)


# ============================================================
# 18. SAVE OVERALL SUMMARY
# ============================================================

summary = {
    "experiment": "TraceX Multiclass Performance Analysis",
    "model": "XGBoost",
    "validation_records": int(len(y_actual)),
    "number_of_features": int(len(feature_columns)),
    "number_of_classes": int(number_of_classes),
    "class_names": class_names.tolist(),

    "overall_metrics": {
        "accuracy": float(accuracy),
        "macro_precision": float(macro_precision),
        "macro_recall": float(macro_recall),
        "macro_f1": float(macro_f1),
        "weighted_precision": float(weighted_precision),
        "weighted_recall": float(weighted_recall),
        "weighted_f1": float(weighted_f1),
        "balanced_accuracy": float(balanced_accuracy)
    },

    "misclassified_records": int(
        len(misclassified_indices)
    ),

    "correctly_classified_records": int(
        len(y_actual) - len(misclassified_indices)
    ),

    "test_dataset_used": False
}

with open(
    OUTPUT_DIR / "multiclass_performance_summary.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        summary,
        file,
        indent=4
    )


# ============================================================
# 19. FINAL OUTPUT
# ============================================================

print("\n" + "=" * 75)
print("MULTICLASS PERFORMANCE ANALYSIS COMPLETED")
print("=" * 75)

print(f"\nValidation records: {len(y_actual):,}")
print(f"Correct predictions: {len(y_actual) - len(misclassified_indices):,}")
print(f"Incorrect predictions: {len(misclassified_indices):,}")

print(f"\nAccuracy: {accuracy:.4f}")
print(f"Macro F1: {macro_f1:.4f}")
print(f"Weighted F1: {weighted_f1:.4f}")

print("\nGenerated reports:")
print("1. class_wise_performance.csv")
print("2. multiclass_confusion_matrix.csv")
print("3. normalized_confusion_matrix.csv")
print("4. class_confusion_pairs.csv")
print("5. misclassified_records_summary.csv")
print("6. multiclass_performance_summary.json")

print("\nGenerated graphs:")
print("1. multiclass_confusion_matrix.png")
print("2. class_wise_f1_scores.png")
print("3. class_wise_precision_recall.png")
print("4. class_support_vs_f1.png")

print("\nOutput directory:")
print(OUTPUT_DIR)

print("\nIMPORTANT:")
print("- Model was not retrained.")
print("- Validation dataset was used for analysis.")
print("- Test dataset was NOT accessed.")
print("- Rare-class results must be interpreted carefully.")

print("\n" + "=" * 75)
print("TRACEX MULTICLASS ANALYSIS FINISHED")
print("=" * 75)
