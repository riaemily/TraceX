
"""
TraceX - Binary Threat Detection
--------------------------------
Trains and compares:
1. Logistic Regression
2. Decision Tree
3. Random Forest
4. XGBoost

Training:
- Uses a stratified sample of 300,000 records from train.csv.
- Evaluates on the complete validation.csv.
- Does NOT use test.csv.

Target:
- Binary_Label: 0 = BENIGN, 1 = ATTACK

Important:
- Original Label is excluded from model features to prevent label leakage.
- Models and reports are saved separately.
"""

import os
import sys
import time
import json
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    classification_report
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. PROJECT PATHS AND CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "interim"
    / "model_datasets"
    / "splits"
)

TRAIN_PATH = DATA_DIR / "train.csv"
VALIDATION_PATH = DATA_DIR / "validation.csv"

MODEL_DIR = PROJECT_ROOT / "models" / "binary"
REPORT_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "reports"
    / "binary_model_comparison"
)

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42

# Same training sample for all models
TRAIN_SAMPLE_SIZE = 300_000

# Random Forest configuration
RF_ESTIMATORS = 100
RF_MAX_DEPTH = 20

# XGBoost configuration
XGB_ESTIMATORS = 100
XGB_MAX_DEPTH = 6


# ============================================================
# 2. CHECK INPUT FILES
# ============================================================

print("\n" + "=" * 70)
print("TRACEX - BINARY THREAT DETECTION MODEL TRAINING")
print("=" * 70)

if not TRAIN_PATH.exists():
    raise FileNotFoundError(
        f"Training dataset not found: {TRAIN_PATH}"
    )

if not VALIDATION_PATH.exists():
    raise FileNotFoundError(
        f"Validation dataset not found: {VALIDATION_PATH}"
    )

print("\n[1/7] Input files verified.")
print(f"Training file:   {TRAIN_PATH}")
print(f"Validation file: {VALIDATION_PATH}")


# ============================================================
# 3. LOAD TRAINING DATA
# ============================================================

print("\n[2/7] Loading training dataset...")

train_df = pd.read_csv(TRAIN_PATH)

if "Binary_Label" not in train_df.columns:
    raise ValueError("Binary_Label column is missing from train.csv.")

if "Label" not in train_df.columns:
    raise ValueError("Original Label column is missing from train.csv.")

# Remove target and original multiclass label from input features.
# Keeping Label would cause target leakage.
feature_columns = [
    col for col in train_df.columns
    if col not in ["Binary_Label", "Label"]
]

X_all = train_df[feature_columns]
y_all = train_df["Binary_Label"].astype("int8")

if not set(y_all.unique()).issubset({0, 1}):
    raise ValueError("Binary_Label must contain only 0 and 1.")

print(f"Training records available: {len(train_df):,}")
print(f"Number of input features:   {len(feature_columns)}")

print("\nFull training class distribution:")
print(y_all.value_counts().sort_index().rename(
    index={0: "BENIGN", 1: "ATTACK"}
))


# ============================================================
# 4. CREATE STRATIFIED TRAINING SAMPLE
# ============================================================

print("\n[3/7] Creating stratified training sample...")

sample_size = min(TRAIN_SAMPLE_SIZE, len(train_df))

if sample_size < len(train_df):
    sample_indices, _ = train_test_split(
        np.arange(len(train_df)),
        train_size=sample_size,
        stratify=y_all,
        random_state=RANDOM_STATE
    )
else:
    sample_indices = np.arange(len(train_df))

X_train = (
    X_all.iloc[sample_indices]
    .to_numpy(dtype=np.float32)
)

y_train = (
    y_all.iloc[sample_indices]
    .to_numpy(dtype=np.int8)
)

print(f"Sampled training records: {len(y_train):,}")
print(f"Feature matrix shape:    {X_train.shape}")

print("\nSampled training distribution:")
print(
    pd.Series(y_train)
    .value_counts()
    .sort_index()
    .rename(index={0: "BENIGN", 1: "ATTACK"})
)

# Release the full training DataFrame and intermediate objects.
del train_df, X_all, y_all, sample_indices


# ============================================================
# 5. LOAD VALIDATION DATA
# ============================================================

print("\n[4/7] Loading validation dataset...")

validation_df = pd.read_csv(VALIDATION_PATH)

X_validation = (
    validation_df[feature_columns]
    .to_numpy(dtype=np.float32)
)

y_validation = (
    validation_df["Binary_Label"]
    .to_numpy(dtype=np.int8)
)

del validation_df

print(f"Validation records: {len(y_validation):,}")
print(f"Validation shape:   {X_validation.shape}")

if X_validation.shape[1] != X_train.shape[1]:
    raise ValueError("Training and validation feature counts do not match.")

if not np.isfinite(X_train).all():
    raise ValueError("Training features contain NaN or infinite values.")

if not np.isfinite(X_validation).all():
    raise ValueError("Validation features contain NaN or infinite values.")


# ============================================================
# 6. CALCULATE CLASS IMBALANCE
# ============================================================

negative_count = int(np.sum(y_train == 0))
positive_count = int(np.sum(y_train == 1))

if positive_count == 0:
    raise ValueError("No ATTACK records found in training sample.")

scale_pos_weight = negative_count / positive_count

print("\nClass imbalance information:")
print(f"BENIGN records: {negative_count:,}")
print(f"ATTACK records: {positive_count:,}")
print(f"Negative/positive ratio: {scale_pos_weight:.4f}")


# ============================================================
# 7. DEFINE MODELS
# ============================================================

models = {}

# Model 1: Logistic Regression
# StandardScaler is fitted only on the training sample.
models["Logistic Regression"] = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(
        max_iter=200,
        solver="lbfgs",
        class_weight="balanced",
        random_state=RANDOM_STATE
    ))
])

# Model 2: Decision Tree
models["Decision Tree"] = DecisionTreeClassifier(
    max_depth=20,
    min_samples_leaf=5,
    class_weight="balanced",
    random_state=RANDOM_STATE
)

# Model 3: Random Forest
models["Random Forest"] = RandomForestClassifier(
    n_estimators=RF_ESTIMATORS,
    max_depth=RF_MAX_DEPTH,
    min_samples_leaf=5,
    max_features="sqrt",
    class_weight="balanced_subsample",
    n_jobs=-1,
    random_state=RANDOM_STATE
)

# Model 4: XGBoost
try:
    from xgboost import XGBClassifier

    models["XGBoost"] = XGBClassifier(
        n_estimators=XGB_ESTIMATORS,
        max_depth=XGB_MAX_DEPTH,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        scale_pos_weight=scale_pos_weight,
        objective="binary:logistic",
        eval_metric="logloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=RANDOM_STATE
    )

except ImportError:
    print("\nWARNING: XGBoost is not installed.")
    print("Install it using: pip install xgboost")
    print("The other three models will still be trained.")


# ============================================================
# 8. TRAIN AND EVALUATE MODELS
# ============================================================

print("\n[5/7] Starting model training...")

results = []
trained_models = {}

for model_name, model in models.items():

    print("\n" + "-" * 70)
    print(f"TRAINING: {model_name}")
    print("-" * 70)

    start_time = time.time()

    # Train model
    model.fit(X_train, y_train)

    training_time = time.time() - start_time

    print(f"Training completed in {training_time:.2f} seconds.")

    # Predict probabilities
    prediction_start = time.time()

    probabilities = model.predict_proba(X_validation)[:, 1]

    prediction_time = time.time() - prediction_start

    # Default classification threshold
    threshold = 0.50

    predictions = (
        probabilities >= threshold
    ).astype(np.int8)

    # Evaluation metrics
    accuracy = accuracy_score(
        y_validation, predictions
    )

    precision = precision_score(
        y_validation, predictions, zero_division=0
    )

    recall = recall_score(
        y_validation, predictions, zero_division=0
    )

    f1 = f1_score(
        y_validation, predictions, zero_division=0
    )

    roc_auc = roc_auc_score(
        y_validation, probabilities
    )

    pr_auc = average_precision_score(
        y_validation, probabilities
    )

    cm = confusion_matrix(
        y_validation,
        predictions,
        labels=[0, 1]
    )

    # Save model
    model_filename = (
        model_name.lower()
        .replace(" ", "_")
        + ".joblib"
    )

    model_path = MODEL_DIR / model_filename

    joblib.dump(model, model_path)

    trained_models[model_name] = model

    # Save confusion matrix
    cm_df = pd.DataFrame(
        cm,
        index=["Actual BENIGN", "Actual ATTACK"],
        columns=["Predicted BENIGN", "Predicted ATTACK"]
    )

    cm_filename = (
        model_name.lower()
        .replace(" ", "_")
        + "_confusion_matrix.csv"
    )

    cm_df.to_csv(REPORT_DIR / cm_filename)

    # Save classification report
    report = classification_report(
        y_validation,
        predictions,
        labels=[0, 1],
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    )

    report_filename = (
        model_name.lower()
        .replace(" ", "_")
        + "_classification_report.txt"
    )

    with open(
        REPORT_DIR / report_filename,
        "w",
        encoding="utf-8"
    ) as file:
        file.write(report)

    # Store results
    results.append({
        "Model": model_name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1_Score": f1,
        "ROC_AUC": roc_auc,
        "PR_AUC": pr_auc,
        "Training_Time_Seconds": training_time,
        "Prediction_Time_Seconds": prediction_time,
        "Threshold": threshold
    })

    print("\nValidation results:")
    print(f"Accuracy:  {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1-score:  {f1:.4f}")
    print(f"ROC-AUC:   {roc_auc:.4f}")
    print(f"PR-AUC:    {pr_auc:.4f}")

    print("\nConfusion Matrix:")
    print(cm_df)

    print(f"\nSaved model: {model_path}")


# ============================================================
# 9. SAVE MODEL COMPARISON
# ============================================================

print("\n[6/7] Saving comparison results...")

results_df = pd.DataFrame(results)

# Sort by PR-AUC, useful for imbalanced binary detection.
results_df = results_df.sort_values(
    by="PR_AUC",
    ascending=False
).reset_index(drop=True)

comparison_path = (
    REPORT_DIR / "binary_model_comparison.csv"
)

results_df.to_csv(comparison_path, index=False)

print("\n" + "=" * 70)
print("BINARY MODEL COMPARISON")
print("=" * 70)

print(
    results_df.to_string(
        index=False,
        formatters={
            "Accuracy": "{:.4f}".format,
            "Precision": "{:.4f}".format,
            "Recall": "{:.4f}".format,
            "F1_Score": "{:.4f}".format,
            "ROC_AUC": "{:.4f}".format,
            "PR_AUC": "{:.4f}".format
        }
    )
)


# ============================================================
# 10. IDENTIFY BEST BASELINE MODEL
# ============================================================

best_model_name = results_df.iloc[0]["Model"]
best_pr_auc = float(results_df.iloc[0]["PR_AUC"])

best_model_filename = (
    best_model_name.lower()
    .replace(" ", "_")
    + ".joblib"
)

best_model_path = MODEL_DIR / best_model_filename

summary = {
    "experiment": "TraceX Binary Threat Detection",
    "training_sample_size": int(len(y_train)),
    "validation_size": int(len(y_validation)),
    "number_of_features": int(len(feature_columns)),
    "random_state": RANDOM_STATE,
    "threshold_used": 0.50,
    "selection_metric": "PR_AUC",
    "best_baseline_model": best_model_name,
    "best_validation_pr_auc": best_pr_auc,
    "best_model_path": str(best_model_path),
    "test_dataset_used": False
}

summary_path = REPORT_DIR / "training_summary.json"

with open(summary_path, "w", encoding="utf-8") as file:
    json.dump(summary, file, indent=4)


# ============================================================
# 11. FINAL OUTPUT
# ============================================================

print("\n[7/7] TRAINING COMPLETED")
print("=" * 70)

print(f"Best baseline model: {best_model_name}")
print(f"Validation PR-AUC:   {best_pr_auc:.4f}")

print("\nSaved models:")
print(MODEL_DIR)

print("\nSaved reports:")
print(REPORT_DIR)

print("\nIMPORTANT:")
print("The test dataset was NOT used.")
print("Model selection is based on validation PR-AUC.")
print("The selected model still needs final testing.")

print("\n" + "=" * 70)
print("TRACEX BINARY MODEL TRAINING FINISHED")
print("=" * 70)
