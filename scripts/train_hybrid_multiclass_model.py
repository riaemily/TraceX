
"""
TRACEX - HYBRID MULTICLASS MODEL TRAINING

Experiment:
1. Baseline XGBoost
2. Correctly capped class-weighted XGBoost
3. Targeted oversampling XGBoost
4. Hybrid XGBoost (targeted oversampling + capped class weights)

IMPORTANT:
- Uses training and validation datasets only.
- Does NOT access test.csv.
- Does NOT overwrite existing baseline models.
- Uses the same initial training sample for all experiments.
- Class weights are capped AFTER calculation.
- No normalization is applied after capping.
"""

from pathlib import Path
import json
import time
import warnings

import joblib
import numpy as np
import pandas as pd

from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    classification_report,
    log_loss
)
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.utils import resample

warnings.filterwarnings("ignore")


# ============================================================
# 1. CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(r"E:\tracex\project")

TRAIN_PATH = (
    PROJECT_ROOT
    / "dataset/interim/model_datasets/splits/train.csv"
)

VALIDATION_PATH = (
    PROJECT_ROOT
    / "dataset/interim/model_datasets/splits/validation.csv"
)

BASELINE_MODEL_PATH = (
    PROJECT_ROOT / "models/multiclass/xgboost.joblib"
)

LABEL_ENCODER_PATH = (
    PROJECT_ROOT / "models/multiclass/label_encoder.joblib"
)

OUTPUT_MODEL_DIR = (
    PROJECT_ROOT / "models/multiclass_hybrid"
)

REPORT_DIR = (
    PROJECT_ROOT
    / "dataset/reports/hybrid_multiclass_comparison"
)

OUTPUT_MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)


# Experiment settings
RANDOM_STATE = 42

TRAIN_SAMPLE_SIZE = 300_000

# Targeted oversampling
XSS_TARGET = 1_500
BRUTE_FORCE_TARGET = 2_000

# Maximum sample weight
MAX_CLASS_WEIGHT = 5.0

# XGBoost configuration
N_ESTIMATORS = 300
MAX_DEPTH = 8
LEARNING_RATE = 0.10
SUBSAMPLE = 0.80
COLSAMPLE_BYTREE = 0.80


# ============================================================
# 2. LOAD DATA
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - HYBRID MULTICLASS MODEL TRAINING")
print("=" * 75)

print("\n[1/9] Loading training and validation datasets...")

if not TRAIN_PATH.exists():
    raise FileNotFoundError(f"Training dataset not found: {TRAIN_PATH}")

if not VALIDATION_PATH.exists():
    raise FileNotFoundError(
        f"Validation dataset not found: {VALIDATION_PATH}"
    )

if not BASELINE_MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Baseline model not found: {BASELINE_MODEL_PATH}"
    )

if not LABEL_ENCODER_PATH.exists():
    raise FileNotFoundError(
        f"Label encoder not found: {LABEL_ENCODER_PATH}"
    )

train_df = pd.read_csv(TRAIN_PATH)
val_df = pd.read_csv(VALIDATION_PATH)

label_encoder = joblib.load(LABEL_ENCODER_PATH)

baseline_model = joblib.load(BASELINE_MODEL_PATH)

print("Training shape:", train_df.shape)
print("Validation shape:", val_df.shape)

print("\nTest dataset has NOT been loaded.")


# ============================================================
# 3. PREPARE FEATURES AND TARGET
# ============================================================

print("\n[2/9] Preparing features and target labels...")

TARGET_COLUMN = "Label"

if TARGET_COLUMN not in train_df.columns:
    raise ValueError("Label column missing from training data.")

if TARGET_COLUMN not in val_df.columns:
    raise ValueError("Label column missing from validation data.")

# Exclude both target columns from model features
excluded_columns = ["Label", "Binary_Label"]

feature_columns = [
    col for col in train_df.columns
    if col not in excluded_columns
]

X_train_full = train_df[feature_columns]
X_val = val_df[feature_columns]

# Convert class names into encoded integers
y_train_full = label_encoder.transform(
    train_df[TARGET_COLUMN]
)

y_val = label_encoder.transform(
    val_df[TARGET_COLUMN]
)

num_classes = len(label_encoder.classes_)

print("Number of features:", len(feature_columns))
print("Number of classes:", num_classes)

print("\nClass mapping:")

for index, class_name in enumerate(label_encoder.classes_):
    print(f"{index}: {class_name}")


# ============================================================
# 4. CREATE A COMMON TRAINING SAMPLE
# ============================================================

print("\n[3/9] Creating common training sample...")

rng = np.random.RandomState(RANDOM_STATE)

training_indices = []

# Retain every rare-class observation (count <= 100)
class_counts = pd.Series(y_train_full).value_counts()

rare_class_indices = np.where(
    pd.Series(y_train_full).map(class_counts).values <= 100
)[0]

common_class_indices = np.where(
    pd.Series(y_train_full).map(class_counts).values > 100
)[0]

training_indices.extend(rare_class_indices.tolist())

remaining_sample_size = (
    TRAIN_SAMPLE_SIZE - len(rare_class_indices)
)

if remaining_sample_size <= 0:
    raise ValueError(
        "Rare-class records exceed the configured training sample size."
    )

# Proportional sampling from common classes
common_labels = y_train_full[common_class_indices]

common_sample_df = pd.DataFrame({
    "index": common_class_indices,
    "label": common_labels
})

sampled_common_indices = []

for class_id, group in common_sample_df.groupby("label"):
    class_indices = group["index"].values

    proportion = len(class_indices) / len(common_class_indices)

    n_samples = max(
        1,
        int(round(remaining_sample_size * proportion))
    )

    n_samples = min(n_samples, len(class_indices))

    selected = rng.choice(
        class_indices,
        size=n_samples,
        replace=False
    )

    sampled_common_indices.extend(selected.tolist())

# Correct sample size if rounding created a small difference
if len(sampled_common_indices) > remaining_sample_size:
    sampled_common_indices = rng.choice(
        sampled_common_indices,
        size=remaining_sample_size,
        replace=False
    ).tolist()

elif len(sampled_common_indices) < remaining_sample_size:
    available = np.setdiff1d(
        common_class_indices,
        np.array(sampled_common_indices)
    )

    additional_count = min(
        remaining_sample_size - len(sampled_common_indices),
        len(available)
    )

    if additional_count > 0:
        additional = rng.choice(
            available,
            size=additional_count,
            replace=False
        )

        sampled_common_indices.extend(additional.tolist())

training_indices.extend(sampled_common_indices)

training_indices = np.array(training_indices)

rng.shuffle(training_indices)

X_train = (
    X_train_full
    .iloc[training_indices]
    .reset_index(drop=True)
)

y_train = y_train_full[training_indices]

print("Common training sample:", len(X_train))
print("Validation records:", len(X_val))

print("\nTraining class distribution:")

initial_distribution = pd.Series(
    label_encoder.inverse_transform(y_train)
).value_counts()

print(initial_distribution.to_string())


# ============================================================
# 5. TARGETED OVERSAMPLING
# ============================================================

print("\n[4/9] Performing targeted oversampling...")

class_names = list(label_encoder.classes_)

if "Web Attack XSS" not in class_names:
    raise ValueError("Web Attack XSS class not found.")

if "Web Attack Brute Force" not in class_names:
    raise ValueError("Web Attack Brute Force class not found.")

xss_id = class_names.index("Web Attack XSS")
brute_force_id = class_names.index("Web Attack Brute Force")

X_parts = [X_train]
y_parts = [y_train]

def add_oversampled_class(
    X,
    y,
    class_id,
    target_count,
    class_name
):
    """
    Add replacement samples until the specified class reaches
    its target count.
    """

    class_indices = np.where(y == class_id)[0]

    current_count = len(class_indices)

    if current_count == 0:
        raise ValueError(
            f"No training records available for {class_name}"
        )

    if current_count >= target_count:
        print(
            f"{class_name}: already has {current_count} records. "
            "No oversampling required."
        )
        return None, None

    required_count = target_count - current_count

    X_class = X.iloc[class_indices]
    y_class = y[class_indices]

    X_extra, y_extra = resample(
        X_class,
        y_class,
        replace=True,
        n_samples=required_count,
        random_state=RANDOM_STATE
    )

    print(
        f"{class_name}: {current_count} -> "
        f"{target_count} records"
    )

    return X_extra, y_extra


# Oversample XSS
X_xss_extra, y_xss_extra = add_oversampled_class(
    X_train,
    y_train,
    xss_id,
    XSS_TARGET,
    "Web Attack XSS"
)

if X_xss_extra is not None:
    X_parts.append(X_xss_extra)
    y_parts.append(y_xss_extra)


# Oversample Brute Force
X_bf_extra, y_bf_extra = add_oversampled_class(
    X_train,
    y_train,
    brute_force_id,
    BRUTE_FORCE_TARGET,
    "Web Attack Brute Force"
)

if X_bf_extra is not None:
    X_parts.append(X_bf_extra)
    y_parts.append(y_bf_extra)


X_hybrid = pd.concat(
    X_parts,
    ignore_index=True
)

y_hybrid = np.concatenate(y_parts)

# Shuffle hybrid dataset
hybrid_order = rng.permutation(len(X_hybrid))

X_hybrid = X_hybrid.iloc[hybrid_order].reset_index(drop=True)
y_hybrid = y_hybrid[hybrid_order]

print("\nHybrid training records:", len(X_hybrid))

print("\nHybrid class distribution:")

hybrid_distribution = pd.Series(
    label_encoder.inverse_transform(y_hybrid)
).value_counts()

print(hybrid_distribution.to_string())


# ============================================================
# 6. CALCULATE CORRECTLY CAPPED CLASS WEIGHTS
# ============================================================

print("\n[5/9] Calculating correctly capped class weights...")

def calculate_capped_weights(y, maximum_weight=5.0):
    """
    Calculate balanced sample weights and cap each weight.

    IMPORTANT:
    No normalization is performed after capping.
    Therefore, the final maximum weight cannot exceed
    maximum_weight.
    """

    weights = compute_sample_weight(
        class_weight="balanced",
        y=y
    )

    weights = np.minimum(
        weights,
        maximum_weight
    )

    return weights


hybrid_weights = calculate_capped_weights(
    y_hybrid,
    MAX_CLASS_WEIGHT
)

print("Minimum sample weight:", hybrid_weights.min())
print("Maximum sample weight:", hybrid_weights.max())

if hybrid_weights.max() > MAX_CLASS_WEIGHT:
    raise RuntimeError("Class weight cap was exceeded.")

# Display effective class weights
weight_summary = []

for class_id, class_name in enumerate(class_names):

    class_mask = y_hybrid == class_id

    if np.any(class_mask):
        weight_summary.append({
            "Class": class_name,
            "Records": int(class_mask.sum()),
            "Mean_Weight": float(
                hybrid_weights[class_mask].mean()
            ),
            "Maximum_Weight": float(
                hybrid_weights[class_mask].max()
            )
        })

weight_summary_df = pd.DataFrame(weight_summary)

print("\nHybrid class-weight summary:")
print(weight_summary_df.to_string(index=False))

weight_summary_df.to_csv(
    REPORT_DIR / "hybrid_class_weight_summary.csv",
    index=False
)


# ============================================================
# 7. TRAIN HYBRID XGBOOST
# ============================================================

print("\n[6/9] Training hybrid XGBoost model...")

hybrid_model = XGBClassifier(
    objective="multi:softprob",
    num_class=num_classes,

    n_estimators=N_ESTIMATORS,
    max_depth=MAX_DEPTH,
    learning_rate=LEARNING_RATE,

    subsample=SUBSAMPLE,
    colsample_bytree=COLSAMPLE_BYTREE,

    tree_method="hist",
    eval_metric="mlogloss",

    random_state=RANDOM_STATE,
    n_jobs=-1
)

start_time = time.time()

hybrid_model.fit(
    X_hybrid,
    y_hybrid,
    sample_weight=hybrid_weights,
    verbose=False
)

training_time = time.time() - start_time

print(
    f"\nHybrid model training completed in "
    f"{training_time:.2f} seconds."
)


# ============================================================
# 8. EVALUATE ON VALIDATION DATA
# ============================================================

print("\n[7/9] Evaluating hybrid model on validation data...")

y_pred = hybrid_model.predict(X_val)

y_probability = hybrid_model.predict_proba(X_val)

metrics = {
    "Model": "Hybrid XGBoost",
    "Accuracy": accuracy_score(y_val, y_pred),
    "Macro_Precision": precision_score(
        y_val,
        y_pred,
        average="macro",
        zero_division=0
    ),
    "Macro_Recall": recall_score(
        y_val,
        y_pred,
        average="macro",
        zero_division=0
    ),
    "Macro_F1": f1_score(
        y_val,
        y_pred,
        average="macro",
        zero_division=0
    ),
    "Weighted_F1": f1_score(
        y_val,
        y_pred,
        average="weighted",
        zero_division=0
    ),
    "Balanced_Accuracy": balanced_accuracy_score(
        y_val,
        y_pred
    ),
    "Log_Loss": log_loss(
        y_val,
        y_probability,
        labels=np.arange(num_classes)
    ),
    "Training_Time_Seconds": training_time
}

print("\nHYBRID MODEL RESULTS")
print("=" * 60)

for key, value in metrics.items():
    if isinstance(value, (float, np.floating)):
        print(f"{key}: {value:.6f}")
    else:
        print(f"{key}: {value}")


# ============================================================
# 9. CLASS-WISE PERFORMANCE
# ============================================================

print("\n[8/9] Generating class-wise performance report...")

report_dict = classification_report(
    y_val,
    y_pred,
    labels=np.arange(num_classes),
    target_names=class_names,
    output_dict=True,
    zero_division=0
)

report_df = pd.DataFrame(report_dict).transpose()

print("\nClass-wise classification report:")
print(report_df.to_string())

report_df.to_csv(
    REPORT_DIR / "hybrid_classification_report.csv"
)

# Save predictions and confidence for error investigation
prediction_df = pd.DataFrame({
    "Actual_Encoded": y_val,
    "Predicted_Encoded": y_pred,
    "Actual_Label": label_encoder.inverse_transform(y_val),
    "Predicted_Label": label_encoder.inverse_transform(y_pred),
    "Prediction_Confidence": y_probability.max(axis=1)
})

prediction_df.to_csv(
    REPORT_DIR / "hybrid_validation_predictions.csv",
    index=False
)


# ============================================================
# 10. COMPARE ALL FOUR EXPERIMENTS
# ============================================================

print("\n[9/9] Comparing all experiments...")

# Baseline predictions
baseline_pred = baseline_model.predict(X_val)
baseline_prob = baseline_model.predict_proba(X_val)

def evaluate_model(name, y_true, predictions, probabilities):
    return {
        "Model": name,
        "Accuracy": accuracy_score(y_true, predictions),
        "Macro_Precision": precision_score(
            y_true,
            predictions,
            average="macro",
            zero_division=0
        ),
        "Macro_Recall": recall_score(
            y_true,
            predictions,
            average="macro",
            zero_division=0
        ),
        "Macro_F1": f1_score(
            y_true,
            predictions,
            average="macro",
            zero_division=0
        ),
        "Weighted_F1": f1_score(
            y_true,
            predictions,
            average="weighted",
            zero_division=0
        ),
        "Balanced_Accuracy": balanced_accuracy_score(
            y_true,
            predictions
        ),
        "Log_Loss": log_loss(
            y_true,
            probabilities,
            labels=np.arange(num_classes)
        )
    }


comparison_rows = [
    evaluate_model(
        "Baseline XGBoost",
        y_val,
        baseline_pred,
        baseline_prob
    ),
    evaluate_model(
        "Hybrid XGBoost",
        y_val,
        y_pred,
        y_probability
    )
]

comparison_df = pd.DataFrame(comparison_rows)

# Existing candidate models are evaluated if available.
candidate_paths = {
    "Corrected Class-Weighted XGBoost": (
        PROJECT_ROOT
        / "models/multiclass_improved/xgboost_class_weighted.joblib"
    ),
    "Targeted Oversampling XGBoost": (
        PROJECT_ROOT
        / "models/multiclass_improved/xgboost_targeted_oversampling.joblib"
    )
}

for model_name, model_path in candidate_paths.items():

    if not model_path.exists():
        print(
            f"\nSkipping {model_name}: model file not found."
        )
        continue

    candidate_model = joblib.load(model_path)

    candidate_pred = candidate_model.predict(X_val)
    candidate_prob = candidate_model.predict_proba(X_val)

    comparison_rows.append(
        evaluate_model(
            model_name,
            y_val,
            candidate_pred,
            candidate_prob
        )
    )

comparison_df = pd.DataFrame(comparison_rows)

comparison_df.to_csv(
    REPORT_DIR / "hybrid_model_comparison.csv",
    index=False
)

print("\nFINAL MODEL COMPARISON")
print("=" * 100)

print(
    comparison_df.sort_values(
        "Macro_F1",
        ascending=False
    ).to_string(index=False)
)


# ============================================================
# 11. SAVE HYBRID MODEL AND EXPERIMENT DETAILS
# ============================================================

hybrid_model_path = (
    OUTPUT_MODEL_DIR / "xgboost_hybrid.joblib"
)

joblib.dump(
    hybrid_model,
    hybrid_model_path
)

experiment_details = {
    "experiment": "Hybrid Multiclass XGBoost",
    "training_sample_size_before_oversampling": int(len(X_train)),
    "training_sample_size_after_oversampling": int(len(X_hybrid)),
    "validation_size": int(len(X_val)),
    "number_of_features": int(len(feature_columns)),
    "number_of_classes": int(num_classes),
    "xss_target": XSS_TARGET,
    "brute_force_target": BRUTE_FORCE_TARGET,
    "maximum_class_weight": MAX_CLASS_WEIGHT,
    "actual_maximum_sample_weight": float(hybrid_weights.max()),
    "random_state": RANDOM_STATE,
    "training_time_seconds": training_time,
    "metrics": {
        key: float(value)
        for key, value in metrics.items()
        if isinstance(value, (float, np.floating))
    },
    "test_dataset_accessed": False
}

with open(
    REPORT_DIR / "hybrid_experiment_details.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(
        experiment_details,
        file,
        indent=4
    )

print("\n" + "=" * 75)
print("HYBRID MULTICLASS EXPERIMENT COMPLETED")
print("=" * 75)

print("\nSaved model:")
print(hybrid_model_path)

print("\nSaved reports:")
print(REPORT_DIR)

print("\nTest dataset was not accessed.")
print("Existing baseline and candidate models were not overwritten.")
