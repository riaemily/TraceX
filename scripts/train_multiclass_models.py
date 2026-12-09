
"""
TraceX - Multiclass Attack Classification
-----------------------------------------

Models:
1. Logistic Regression
2. Decision Tree
3. Random Forest
4. XGBoost

Target:
Original Label column containing 15 traffic categories.

Training:
- Uses a stratified sample of up to 300,000 records.
- Retains every training record for classes with <= 100 records.
- Evaluates on the complete validation dataset.
- Does NOT access test.csv.

Important:
- Original Label is the target, never an input feature.
- Binary_Label is also excluded from model inputs.
- All models use the same training sample.
- Rare classes are retained but their metrics require caution.
"""

import gc
import json
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.pipeline import Pipeline

from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    log_loss,
    top_k_accuracy_score,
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

MODEL_DIR = PROJECT_ROOT / "models" / "multiclass"

REPORT_DIR = (
    PROJECT_ROOT
    / "dataset"
    / "reports"
    / "multiclass_model_comparison"
)

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42

TRAIN_SAMPLE_SIZE = 300_000

# Classes with this many or fewer training records
# will be retained completely in the training sample.
RARE_CLASS_LIMIT = 100

RF_ESTIMATORS = 100
RF_MAX_DEPTH = 20

XGB_ESTIMATORS = 100
XGB_MAX_DEPTH = 6


# ============================================================
# 2. VERIFY INPUT FILES
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - MULTICLASS ATTACK CLASSIFICATION")
print("=" * 75)

if not TRAIN_PATH.exists():
    raise FileNotFoundError(
        f"Training dataset not found: {TRAIN_PATH}"
    )

if not VALIDATION_PATH.exists():
    raise FileNotFoundError(
        f"Validation dataset not found: {VALIDATION_PATH}"
    )

print("\n[1/8] Input files verified.")
print("Training:", TRAIN_PATH)
print("Validation:", VALIDATION_PATH)


# ============================================================
# 3. LOAD TRAINING DATA
# ============================================================

print("\n[2/8] Loading training dataset...")

train_df = pd.read_csv(TRAIN_PATH)

if "Label" not in train_df.columns:
    raise ValueError("Label column is missing.")

feature_columns = [
    col for col in train_df.columns
    if col not in ["Label", "Binary_Label"]
]

X_all = train_df[feature_columns]
y_all = train_df["Label"].astype(str)

print(f"Training records: {len(train_df):,}")
print(f"Number of features: {len(feature_columns)}")
print(f"Number of classes: {y_all.nunique()}")

print("\nOriginal training class distribution:")
print(y_all.value_counts())


# ============================================================
# 4. ENCODE MULTICLASS LABELS
# ============================================================

print("\n[3/8] Encoding multiclass labels...")

label_encoder = LabelEncoder()

y_all_encoded = label_encoder.fit_transform(y_all)

class_names = label_encoder.classes_
number_of_classes = len(class_names)

class_mapping = {
    str(index): str(class_name)
    for index, class_name in enumerate(class_names)
}

print("\nClass mapping:")

for index, class_name in enumerate(class_names):
    print(f"{index}: {class_name}")

# Save encoder for use during inference.
joblib.dump(
    label_encoder,
    MODEL_DIR / "label_encoder.joblib"
)


# ============================================================
# 5. CREATE RARE-CLASS-PRESERVING SAMPLE
# ============================================================

print("\n[4/8] Creating training sample...")

class_counts = y_all.value_counts()

rare_classes = class_counts[
    class_counts <= RARE_CLASS_LIMIT
].index.tolist()

rare_mask = y_all.isin(rare_classes)

rare_indices = np.flatnonzero(
    rare_mask.to_numpy()
)

common_indices = np.flatnonzero(
    (~rare_mask).to_numpy()
)

print("\nRare classes retained completely:")

for class_name in rare_classes:
    print(
        f"{class_name}: "
        f"{int(class_counts[class_name]):,} records"
    )

sample_size = min(
    TRAIN_SAMPLE_SIZE,
    len(train_df)
)

common_sample_size = sample_size - len(rare_indices)

if common_sample_size < 0:
    raise ValueError(
        "Rare-class records exceed the configured sample size. "
        "Increase TRAIN_SAMPLE_SIZE."
    )

if common_sample_size > len(common_indices):
    raise ValueError(
        "Requested common-class sample is too large."
    )

if common_sample_size < len(common_indices):

    common_sample_indices, _ = train_test_split(
        common_indices,
        train_size=common_sample_size,
        stratify=y_all.iloc[common_indices],
        random_state=RANDOM_STATE
    )

else:
    common_sample_indices = common_indices

sample_indices = np.concatenate([
    rare_indices,
    common_sample_indices
])

# Shuffle the combined sample.
rng = np.random.default_rng(RANDOM_STATE)
rng.shuffle(sample_indices)

X_train = (
    X_all.iloc[sample_indices]
    .to_numpy(dtype=np.float32)
)

y_train = y_all_encoded[sample_indices].astype(np.int32)

sample_distribution = pd.Series(
    y_train
).value_counts().sort_index()

sample_distribution.index = [
    class_names[index]
    for index in sample_distribution.index
]

print(f"\nSampled training records: {len(y_train):,}")
print(f"Feature matrix shape: {X_train.shape}")

print("\nSampled training distribution:")
print(sample_distribution)

# Save sample distribution.
sample_distribution.rename(
    "Record_Count"
).to_csv(
    REPORT_DIR / "training_sample_class_distribution.csv"
)

# Release original training data.
del train_df, X_all, y_all, y_all_encoded
del rare_indices, common_indices
del common_sample_indices, sample_indices
gc.collect()


# ============================================================
# 6. LOAD VALIDATION DATA
# ============================================================

print("\n[5/8] Loading validation dataset...")

validation_df = pd.read_csv(VALIDATION_PATH)

if "Label" not in validation_df.columns:
    raise ValueError("Validation Label column is missing.")

validation_labels = validation_df["Label"].astype(str)

unknown_classes = (
    set(validation_labels.unique())
    - set(class_names)
)

if unknown_classes:
    raise ValueError(
        f"Validation contains unknown classes: {unknown_classes}"
    )

X_validation = (
    validation_df[feature_columns]
    .to_numpy(dtype=np.float32)
)

y_validation = label_encoder.transform(
    validation_labels
).astype(np.int32)

del validation_df, validation_labels
gc.collect()

print(f"Validation records: {len(y_validation):,}")
print(f"Validation shape: {X_validation.shape}")

if X_validation.shape[1] != X_train.shape[1]:
    raise ValueError(
        "Training and validation feature counts do not match."
    )

if not np.isfinite(X_train).all():
    raise ValueError("Training data contains invalid values.")

if not np.isfinite(X_validation).all():
    raise ValueError("Validation data contains invalid values.")

print("\nValidation class distribution:")

validation_distribution = pd.Series(
    y_validation
).value_counts().sort_index()

for index, count in validation_distribution.items():
    print(f"{class_names[index]}: {count:,}")


# ============================================================
# 7. DEFINE CLASSIFICATION MODELS
# ============================================================

print("\n[6/8] Preparing classification models...")

models = {}

# ------------------------------------------------------------
# Model 1: Logistic Regression
# ------------------------------------------------------------

models["Logistic Regression"] = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(
        max_iter=200,
        solver="lbfgs",
        class_weight="balanced",
        random_state=RANDOM_STATE
    ))
])


# ------------------------------------------------------------
# Model 2: Decision Tree
# ------------------------------------------------------------

models["Decision Tree"] = DecisionTreeClassifier(
    max_depth=20,
    min_samples_leaf=5,
    class_weight="balanced",
    random_state=RANDOM_STATE
)


# ------------------------------------------------------------
# Model 3: Random Forest
# ------------------------------------------------------------

models["Random Forest"] = RandomForestClassifier(
    n_estimators=RF_ESTIMATORS,
    max_depth=RF_MAX_DEPTH,
    min_samples_leaf=5,
    max_features="sqrt",
    class_weight="balanced_subsample",
    n_jobs=-1,
    random_state=RANDOM_STATE
)


# ------------------------------------------------------------
# Model 4: XGBoost
# ------------------------------------------------------------

try:
    from xgboost import XGBClassifier
    from sklearn.utils.class_weight import compute_sample_weight

    xgb_sample_weights = compute_sample_weight(
        class_weight="balanced",
        y=y_train
    )

    models["XGBoost"] = XGBClassifier(
        objective="multi:softprob",
        num_class=number_of_classes,
        n_estimators=XGB_ESTIMATORS,
        max_depth=XGB_MAX_DEPTH,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=RANDOM_STATE
    )

except ImportError:
    print("\nWARNING: XGBoost is not installed.")
    print("Install using: pip install xgboost")
    xgb_sample_weights = None


# ============================================================
# 8. TRAIN AND EVALUATE MODELS
# ============================================================

print("\n[7/8] Starting multiclass model training...")

results = []

for model_name, model in models.items():

    print("\n" + "=" * 75)
    print(f"TRAINING: {model_name}")
    print("=" * 75)

    start_time = time.time()

    # XGBoost supports sample weights for multiclass training.
    if model_name == "XGBoost":
        model.fit(
            X_train,
            y_train,
            sample_weight=xgb_sample_weights
        )
    else:
        model.fit(
            X_train,
            y_train
        )

    training_time = time.time() - start_time

    print(f"Training time: {training_time:.2f} seconds")

    # Generate probability predictions.
    prediction_start = time.time()

    probabilities = model.predict_proba(
        X_validation
    )

    prediction_time = time.time() - prediction_start

    # Convert highest probability to predicted class.
    predictions = np.argmax(
        probabilities,
        axis=1
    )

    # Evaluation metrics.
    accuracy = accuracy_score(
        y_validation,
        predictions
    )

    macro_precision = precision_score(
        y_validation,
        predictions,
        average="macro",
        zero_division=0
    )

    macro_recall = recall_score(
        y_validation,
        predictions,
        average="macro",
        zero_division=0
    )

    macro_f1 = f1_score(
        y_validation,
        predictions,
        average="macro",
        zero_division=0
    )

    weighted_f1 = f1_score(
        y_validation,
        predictions,
        average="weighted",
        zero_division=0
    )

    balanced_accuracy = balanced_accuracy_score(
        y_validation,
        predictions
    )

    validation_log_loss = log_loss(
        y_validation,
        probabilities,
        labels=np.arange(number_of_classes)
    )

    top3_accuracy = top_k_accuracy_score(
        y_validation,
        probabilities,
        k=3,
        labels=np.arange(number_of_classes)
    )

    # Confusion matrix.
    cm = confusion_matrix(
        y_validation,
        predictions,
        labels=np.arange(number_of_classes)
    )

    cm_df = pd.DataFrame(
        cm,
        index=class_names,
        columns=class_names
    )

    model_slug = (
        model_name.lower()
        .replace(" ", "_")
    )

    # Save trained model.
    model_path = MODEL_DIR / f"{model_slug}.joblib"

    joblib.dump(
        model,
        model_path
    )

    # Save confusion matrix.
    cm_df.to_csv(
        REPORT_DIR / f"{model_slug}_confusion_matrix.csv"
    )

    # Save detailed classification report.
    report_dict = classification_report(
        y_validation,
        predictions,
        labels=np.arange(number_of_classes),
        target_names=class_names,
        output_dict=True,
        zero_division=0
    )

    report_text = classification_report(
        y_validation,
        predictions,
        labels=np.arange(number_of_classes),
        target_names=class_names,
        zero_division=0
    )

    with open(
        REPORT_DIR / f"{model_slug}_classification_report.txt",
        "w",
        encoding="utf-8"
    ) as file:
        file.write(report_text)

    # Save per-class metrics.
    per_class_df = pd.DataFrame(
        report_dict
    ).transpose()

    per_class_df.to_csv(
        REPORT_DIR / f"{model_slug}_per_class_metrics.csv"
    )

    # Save comparison metrics.
    results.append({
        "Model": model_name,
        "Accuracy": accuracy,
        "Macro_Precision": macro_precision,
        "Macro_Recall": macro_recall,
        "Macro_F1": macro_f1,
        "Weighted_F1": weighted_f1,
        "Balanced_Accuracy": balanced_accuracy,
        "Top_3_Accuracy": top3_accuracy,
        "Log_Loss": validation_log_loss,
        "Training_Time_Seconds": training_time,
        "Prediction_Time_Seconds": prediction_time
    })

    print("\nValidation performance:")
    print(f"Accuracy:          {accuracy:.4f}")
    print(f"Macro Precision:   {macro_precision:.4f}")
    print(f"Macro Recall:      {macro_recall:.4f}")
    print(f"Macro F1:          {macro_f1:.4f}")
    print(f"Weighted F1:       {weighted_f1:.4f}")
    print(f"Balanced Accuracy: {balanced_accuracy:.4f}")
    print(f"Top-3 Accuracy:    {top3_accuracy:.4f}")
    print(f"Log Loss:          {validation_log_loss:.4f}")

    print(f"\nSaved model: {model_path}")

    del probabilities, predictions, cm
    gc.collect()

    # Release XGBoost weights after its training.
    if model_name == "XGBoost":
        del xgb_sample_weights
        gc.collect()


# ============================================================
# 9. SAVE MODEL COMPARISON
# ============================================================

print("\n[8/8] Saving model comparison...")

results_df = pd.DataFrame(results)

# Macro F1 is the primary comparison metric because
# it gives every class equal importance.
results_df = results_df.sort_values(
    by="Macro_F1",
    ascending=False
).reset_index(drop=True)

comparison_path = (
    REPORT_DIR / "multiclass_model_comparison.csv"
)

results_df.to_csv(
    comparison_path,
    index=False
)

print("\n" + "=" * 75)
print("MULTICLASS MODEL COMPARISON")
print("=" * 75)

print(
    results_df.to_string(
        index=False,
        formatters={
            "Accuracy": "{:.4f}".format,
            "Macro_Precision": "{:.4f}".format,
            "Macro_Recall": "{:.4f}".format,
            "Macro_F1": "{:.4f}".format,
            "Weighted_F1": "{:.4f}".format,
            "Balanced_Accuracy": "{:.4f}".format,
            "Top_3_Accuracy": "{:.4f}".format,
            "Log_Loss": "{:.4f}".format
        }
    )
)


# ============================================================
# 10. IDENTIFY BEST BASELINE MODEL
# ============================================================

best_model_name = results_df.iloc[0]["Model"]

best_macro_f1 = float(
    results_df.iloc[0]["Macro_F1"]
)

best_model_slug = (
    best_model_name.lower()
    .replace(" ", "_")
)

best_model_path = (
    MODEL_DIR / f"{best_model_slug}.joblib"
)

summary = {
    "experiment": "TraceX Multiclass Attack Classification",
    "number_of_classes": int(number_of_classes),
    "class_names": class_names.tolist(),
    "number_of_features": int(len(feature_columns)),
    "training_sample_size": int(len(y_train)),
    "validation_size": int(len(y_validation)),
    "rare_class_limit": RARE_CLASS_LIMIT,
    "rare_classes_retained_completely": rare_classes,
    "primary_selection_metric": "Macro_F1",
    "best_baseline_model": best_model_name,
    "best_validation_macro_f1": best_macro_f1,
    "best_model_path": str(best_model_path),
    "test_dataset_used": False,
    "class_mapping": class_mapping
}

with open(
    REPORT_DIR / "multiclass_training_summary.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(
        summary,
        file,
        indent=4
    )


# ============================================================
# 11. GENERATE MODEL COMPARISON GRAPH
# ============================================================

plt.figure(figsize=(11, 6))

x = np.arange(len(results_df))
width = 0.2

metrics = [
    "Accuracy",
    "Macro_F1",
    "Weighted_F1",
    "Balanced_Accuracy"
]

for i, metric in enumerate(metrics):

    plt.bar(
        x + (i - 1.5) * width,
        results_df[metric],
        width,
        label=metric
    )

plt.xticks(
    x,
    results_df["Model"],
    rotation=15
)

plt.ylabel("Score")
plt.ylim(0, 1.05)

plt.title(
    "TraceX - Multiclass Model Performance Comparison"
)

plt.legend()
plt.grid(axis="y", alpha=0.3)
plt.tight_layout()

plt.savefig(
    REPORT_DIR / "multiclass_model_comparison.png",
    dpi=300
)

plt.close()


# ============================================================
# 12. FINAL OUTPUT
# ============================================================

print("\n" + "=" * 75)
print("MULTICLASS TRAINING COMPLETED")
print("=" * 75)

print(f"\nNumber of classes: {number_of_classes}")
print(f"Training sample: {len(y_train):,}")
print(f"Validation records: {len(y_validation):,}")

print(f"\nBest baseline model: {best_model_name}")
print(f"Validation Macro F1: {best_macro_f1:.4f}")

print("\nSaved models:")
print(MODEL_DIR)

print("\nSaved reports:")
print(REPORT_DIR)

print("\nIMPORTANT:")
print("- Original Label was used as the prediction target.")
print("- Binary_Label was excluded from model features.")
print("- All 15 classes were retained.")
print("- Test dataset was NOT used.")
print("- Rare-class metrics require cautious interpretation.")
print("- Model selection is based on validation Macro F1.")

print("\n" + "=" * 75)
print("TRACEX MULTICLASS TRAINING FINISHED")
print("=" * 75)
