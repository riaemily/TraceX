
"""
TRACEX - IMPROVED MULTICLASS MODEL TRAINING

Experiments:
1. Existing XGBoost baseline.
2. XGBoost with capped balanced class weights.
3. XGBoost with targeted oversampling of:
   - Web Attack XSS
   - Web Attack Brute Force

Evaluation:
- Accuracy
- Macro Precision, Recall and F1
- Weighted F1
- Balanced Accuracy
- Per-class precision, recall and F1
- Confusion matrices
- Top confusion pairs

IMPORTANT:
- Existing baseline model is not modified.
- New models are saved separately.
- Training data is used for model development.
- Validation data is used for model selection.
- Test data is NOT accessed.
"""

from pathlib import Path
import json
import time
import warnings

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from xgboost import XGBClassifier

from sklearn.model_selection import train_test_split
from sklearn.utils.class_weight import compute_sample_weight

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. PATH CONFIGURATION
# ============================================================

BASE_DIR = Path(r"E:\tracex\project")

BASELINE_MODEL_PATH = (
    BASE_DIR / "models" / "multiclass" / "xgboost.joblib"
)

ENCODER_PATH = (
    BASE_DIR / "models" / "multiclass" / "label_encoder.joblib"
)

TRAIN_PATH = (
    BASE_DIR / "dataset" / "interim" /
    "model_datasets" / "splits" / "train.csv"
)

VALIDATION_PATH = (
    BASE_DIR / "dataset" / "interim" /
    "model_datasets" / "splits" / "validation.csv"
)

MODEL_OUTPUT_DIR = (
    BASE_DIR / "models" / "multiclass_improved"
)

REPORT_OUTPUT_DIR = (
    BASE_DIR / "dataset" / "reports" /
    "improved_multiclass_comparison"
)

MODEL_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. EXPERIMENT CONFIGURATION
# ============================================================

RANDOM_STATE = 42

TRAIN_SAMPLE_SIZE = 300000

# Classes with no more than this number of training
# records are retained completely during sampling.
RARE_CLASS_LIMIT = 100

# Balanced class weights are capped to prevent extremely
# large weights for classes with only a few records.
MAX_CLASS_WEIGHT = 5.0

# Target counts for controlled oversampling.
XSS_TARGET_COUNT = 1500
BRUTE_FORCE_TARGET_COUNT = 2000

XSS_CLASS = "Web Attack XSS"
BRUTE_FORCE_CLASS = "Web Attack Brute Force"

TARGET_COLUMNS = ["Label", "Binary_Label"]


# ============================================================
# 3. HELPER FUNCTIONS
# ============================================================

def print_section(message):

    print("\n" + "=" * 78)
    print(message)
    print("=" * 78)


def save_dataframe(dataframe, filename):

    path = REPORT_OUTPUT_DIR / filename
    dataframe.to_csv(path, index=False)

    print(f"Saved: {path}")


def save_json(data, filename):

    path = REPORT_OUTPUT_DIR / filename

    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, default=str)

    print(f"Saved: {path}")


def create_xgboost_model(baseline_model):

    """
    Reuse the existing XGBoost model configuration,
    but create a new, independent model instance.
    """

    if not isinstance(baseline_model, XGBClassifier):

        raise TypeError(
            "The saved baseline model is not an "
            "XGBClassifier. Inspect its type before proceeding."
        )

    params = baseline_model.get_params(deep=True)

    # Explicitly configure training behaviour.
    params.update({
        "objective": "multi:softprob",
        "num_class": len(class_names),
        "eval_metric": "mlogloss",
        "tree_method": "hist",
        "n_jobs": -1,
        "random_state": RANDOM_STATE
    })

    return XGBClassifier(**params)


def evaluate_model(
    model_name,
    model,
    X_validation,
    y_validation,
    class_names
):

    """
    Evaluate a trained model on the validation dataset.
    """

    print(f"\nEvaluating: {model_name}")

    predictions_encoded = model.predict(X_validation)

    predictions_encoded = np.asarray(
        predictions_encoded
    ).reshape(-1).astype(int)

    predictions = encoder.inverse_transform(
        predictions_encoded
    )

    accuracy = accuracy_score(
        y_validation,
        predictions
    )

    macro_precision = precision_score(
        y_validation,
        predictions,
        labels=class_names,
        average="macro",
        zero_division=0
    )

    macro_recall = recall_score(
        y_validation,
        predictions,
        labels=class_names,
        average="macro",
        zero_division=0
    )

    macro_f1 = f1_score(
        y_validation,
        predictions,
        labels=class_names,
        average="macro",
        zero_division=0
    )

    weighted_f1 = f1_score(
        y_validation,
        predictions,
        labels=class_names,
        average="weighted",
        zero_division=0
    )

    balanced_accuracy = balanced_accuracy_score(
        y_validation,
        predictions
    )

    weighted_precision = precision_score(
        y_validation,
        predictions,
        labels=class_names,
        average="weighted",
        zero_division=0
    )

    weighted_recall = recall_score(
        y_validation,
        predictions,
        labels=class_names,
        average="weighted",
        zero_division=0
    )

    metrics = {
        "Model": model_name,
        "Accuracy": float(accuracy),
        "Macro_Precision": float(macro_precision),
        "Macro_Recall": float(macro_recall),
        "Macro_F1": float(macro_f1),
        "Weighted_Precision": float(weighted_precision),
        "Weighted_Recall": float(weighted_recall),
        "Weighted_F1": float(weighted_f1),
        "Balanced_Accuracy": float(balanced_accuracy)
    }

    print("\nOverall validation metrics:")

    for key, value in metrics.items():

        if key != "Model":
            print(f"{key}: {value:.6f}")

    report = classification_report(
        y_validation,
        predictions,
        labels=class_names,
        output_dict=True,
        zero_division=0
    )

    class_report = pd.DataFrame(
        [
            {
                "Attack_Class": class_name,
                "Precision": report[class_name]["precision"],
                "Recall": report[class_name]["recall"],
                "F1_Score": report[class_name]["f1-score"],
                "Support": int(report[class_name]["support"])
            }
            for class_name in class_names
        ]
    )

    confusion = confusion_matrix(
        y_validation,
        predictions,
        labels=class_names
    )

    confusion_df = pd.DataFrame(
        confusion,
        index=class_names,
        columns=class_names
    )

    confusion_df.index.name = "Actual_Class"

    # Save predictions only for the two target web attack classes.
    target_mask = np.isin(
        y_validation,
        [XSS_CLASS, BRUTE_FORCE_CLASS]
    )

    target_predictions = pd.DataFrame({
        "Actual_Class": y_validation[target_mask],
        "Predicted_Class": predictions[target_mask]
    })

    target_predictions["Correct"] = (
        target_predictions["Actual_Class"] ==
        target_predictions["Predicted_Class"]
    )

    return (
        metrics,
        class_report,
        confusion_df,
        target_predictions
    )


def save_model_evaluation(
    model_name,
    class_report,
    confusion_df,
    target_predictions
):

    safe_name = (
        model_name.lower()
        .replace(" ", "_")
        .replace("-", "_")
    )

    save_dataframe(
        class_report,
        f"{safe_name}_class_performance.csv"
    )

    save_dataframe(
        confusion_df.reset_index(),
        f"{safe_name}_confusion_matrix.csv"
    )

    save_dataframe(
        target_predictions,
        f"{safe_name}_web_attack_predictions.csv"
    )

    # Confusion matrix graph.
    plt.figure(figsize=(13, 11))

    plt.imshow(
        confusion_df.values,
        interpolation="nearest",
        aspect="auto"
    )

    plt.colorbar(label="Number of records")

    plt.xticks(
        np.arange(len(class_names)),
        class_names,
        rotation=90
    )

    plt.yticks(
        np.arange(len(class_names)),
        class_names
    )

    plt.xlabel("Predicted Class")
    plt.ylabel("Actual Class")

    plt.title(
        f"Confusion Matrix - {model_name}"
    )

    plt.tight_layout()

    plt.savefig(
        REPORT_OUTPUT_DIR /
        f"{safe_name}_confusion_matrix.png",
        dpi=250
    )

    plt.close()


def create_confusion_pairs(confusion_df, model_name):

    rows = []

    for actual_class in class_names:

        for predicted_class in class_names:

            if actual_class == predicted_class:
                continue

            count = int(
                confusion_df.loc[
                    actual_class,
                    predicted_class
                ]
            )

            if count > 0:

                support = int(
                    confusion_df.loc[actual_class].sum()
                )

                rows.append({
                    "Model": model_name,
                    "Actual_Class": actual_class,
                    "Predicted_Class": predicted_class,
                    "Misclassified_Count": count,
                    "Actual_Class_Support": support,
                    "Class_Error_Rate": (
                        count / support if support else 0
                    )
                })

    result = pd.DataFrame(rows)

    if not result.empty:

        result = result.sort_values(
            "Misclassified_Count",
            ascending=False
        )

    return result


# ============================================================
# 4. VERIFY INPUT FILES
# ============================================================

print_section("TRACEX - IMPROVED MULTICLASS MODEL TRAINING")

print(f"Baseline model: {BASELINE_MODEL_PATH}")
print(f"Encoder: {ENCODER_PATH}")
print(f"Training dataset: {TRAIN_PATH}")
print(f"Validation dataset: {VALIDATION_PATH}")

print(f"Model output: {MODEL_OUTPUT_DIR}")
print(f"Report output: {REPORT_OUTPUT_DIR}")

required_files = [
    BASELINE_MODEL_PATH,
    ENCODER_PATH,
    TRAIN_PATH,
    VALIDATION_PATH
]

for path in required_files:

    if not path.exists():
        raise FileNotFoundError(
            f"Required file not found: {path}"
        )

print("\nAll input files verified.")


# ============================================================
# 5. LOAD BASELINE MODEL AND ENCODER
# ============================================================

print_section("[1/10] LOADING BASELINE MODEL AND ENCODER")

baseline_model = joblib.load(BASELINE_MODEL_PATH)
encoder = joblib.load(ENCODER_PATH)

class_names = list(encoder.classes_)

print("Baseline XGBoost loaded successfully.")
print("Label encoder loaded successfully.")
print(f"Number of classes: {len(class_names)}")

if not isinstance(baseline_model, XGBClassifier):

    raise TypeError(
        f"Unexpected baseline model type: {type(baseline_model)}"
    )


# ============================================================
# 6. LOAD TRAINING AND VALIDATION DATA
# ============================================================

print_section("[2/10] LOADING TRAINING AND VALIDATION DATA")

train_df = pd.read_csv(TRAIN_PATH)
validation_df = pd.read_csv(VALIDATION_PATH)

print(f"Training records: {len(train_df):,}")
print(f"Validation records: {len(validation_df):,}")

if "Label" not in train_df.columns:
    raise ValueError("Training dataset has no Label column.")

if "Label" not in validation_df.columns:
    raise ValueError("Validation dataset has no Label column.")

feature_columns = [
    column
    for column in train_df.columns
    if column not in TARGET_COLUMNS
]

validation_features = [
    column
    for column in validation_df.columns
    if column not in TARGET_COLUMNS
]

if feature_columns != validation_features:

    raise ValueError(
        "Training and validation feature columns do not match."
    )

if len(feature_columns) != baseline_model.n_features_in_:

    raise ValueError(
        "Feature count does not match the baseline model."
    )

X_validation = validation_df[feature_columns].copy()

y_validation = (
    validation_df["Label"].astype(str).to_numpy()
)

y_train_all = train_df["Label"].astype(str)

for feature in feature_columns:

    train_df[feature] = pd.to_numeric(
        train_df[feature],
        errors="coerce"
    )

    X_validation[feature] = pd.to_numeric(
        X_validation[feature],
        errors="coerce"
    )

if train_df[feature_columns].isna().any().any():

    raise ValueError(
        "Missing or non-numeric training features detected."
    )

if X_validation.isna().any().any():

    raise ValueError(
        "Missing or non-numeric validation features detected."
    )

if not np.isfinite(
    train_df[feature_columns].to_numpy()
).all():

    raise ValueError(
        "Infinite values detected in training data."
    )

if not np.isfinite(
    X_validation.to_numpy()
).all():

    raise ValueError(
        "Infinite values detected in validation data."
    )

if not set(y_validation).issubset(set(class_names)):

    raise ValueError(
        "Unexpected class labels in validation data."
    )

print(f"Number of features: {len(feature_columns)}")
print("Feature validation completed.")


# ============================================================
# 7. CREATE COMMON STRATIFIED TRAINING SAMPLE
# ============================================================

print_section("[3/10] CREATING STRATIFIED TRAINING SAMPLE")

class_counts = y_train_all.value_counts()

rare_classes = class_counts[
    class_counts <= RARE_CLASS_LIMIT
].index.tolist()

common_classes = class_counts[
    class_counts > RARE_CLASS_LIMIT
].index.tolist()

rare_df = train_df[
    train_df["Label"].astype(str).isin(rare_classes)
].copy()

common_df = train_df[
    train_df["Label"].astype(str).isin(common_classes)
].copy()

remaining_count = TRAIN_SAMPLE_SIZE - len(rare_df)

if remaining_count <= 0:

    raise ValueError(
        "Rare class records exceed the configured sample size."
    )

if remaining_count > len(common_df):

    raise ValueError(
        "Not enough common-class records for the requested sample."
    )

common_sample, _ = train_test_split(
    common_df,
    train_size=remaining_count,
    stratify=common_df["Label"].astype(str),
    random_state=RANDOM_STATE
)

training_sample = pd.concat(
    [common_sample, rare_df],
    ignore_index=True
)

training_sample = training_sample.sample(
    frac=1,
    random_state=RANDOM_STATE
).reset_index(drop=True)

X_train = training_sample[feature_columns].copy()

y_train = (
    training_sample["Label"].astype(str).to_numpy()
)

y_train_encoded = encoder.transform(y_train)

print(f"Original training records: {len(train_df):,}")
print(f"Rare-class records retained: {len(rare_df):,}")
print(f"Common-class records sampled: {len(common_sample):,}")
print(f"Final training sample: {len(training_sample):,}")

sample_distribution = (
    pd.Series(y_train)
    .value_counts()
    .rename_axis("Attack_Class")
    .reset_index(name="Training_Sample_Count")
)

save_dataframe(
    sample_distribution,
    "common_training_sample_distribution.csv"
)


# ============================================================
# 8. EVALUATE EXISTING BASELINE
# ============================================================

print_section("[4/10] EVALUATING EXISTING BASELINE MODEL")

baseline_results = evaluate_model(
    "Existing Baseline XGBoost",
    baseline_model,
    X_validation,
    y_validation,
    class_names
)

(
    baseline_metrics,
    baseline_class_report,
    baseline_confusion,
    baseline_target_predictions
) = baseline_results

save_model_evaluation(
    "Existing Baseline XGBoost",
    baseline_class_report,
    baseline_confusion,
    baseline_target_predictions
)

baseline_metrics["Training_Time_Seconds"] = 0.0


# ============================================================
# 9. EXPERIMENT 1: CAPPED BALANCED CLASS WEIGHTS
# ============================================================

print_section("[5/10] EXPERIMENT 1 - CLASS-WEIGHTED XGBOOST")

weighted_model = create_xgboost_model(
    baseline_model
)

balanced_weights = compute_sample_weight(
    class_weight="balanced",
    y=y_train
)

# Prevent very small classes from receiving excessively
# large weights.
balanced_weights = np.minimum(
    balanced_weights,
    MAX_CLASS_WEIGHT
)

# Normalize weights so their average is approximately 1.
balanced_weights = (
    balanced_weights / np.mean(balanced_weights)
)

print("Class-weight summary:")

weight_summary = pd.DataFrame({
    "Attack_Class": y_train,
    "Sample_Weight": balanced_weights
}).groupby(
    "Attack_Class"
)["Sample_Weight"].agg(
    ["count", "mean", "min", "max"]
).reset_index()

print(weight_summary.to_string(index=False))

save_dataframe(
    weight_summary,
    "class_weight_summary.csv"
)

start_time = time.time()

weighted_model.fit(
    X_train,
    y_train_encoded,
    sample_weight=balanced_weights,
    verbose=False
)

weighted_training_time = time.time() - start_time

print(
    f"\nClass-weighted training completed in "
    f"{weighted_training_time:.2f} seconds."
)

weighted_model_path = (
    MODEL_OUTPUT_DIR / "xgboost_class_weighted.joblib"
)

joblib.dump(
    weighted_model,
    weighted_model_path
)

print(f"Saved model: {weighted_model_path}")

weighted_results = evaluate_model(
    "Class Weighted XGBoost",
    weighted_model,
    X_validation,
    y_validation,
    class_names
)

(
    weighted_metrics,
    weighted_class_report,
    weighted_confusion,
    weighted_target_predictions
) = weighted_results

save_model_evaluation(
    "Class Weighted XGBoost",
    weighted_class_report,
    weighted_confusion,
    weighted_target_predictions
)

weighted_metrics["Training_Time_Seconds"] = (
    weighted_training_time
)


# ============================================================
# 10. EXPERIMENT 2: TARGETED OVERSAMPLING
# ============================================================

print_section("[6/10] EXPERIMENT 2 - TARGETED OVERSAMPLING")

oversampled_parts = [training_sample]

oversampling_log = []

for target_class, target_count in [
    (XSS_CLASS, XSS_TARGET_COUNT),
    (BRUTE_FORCE_CLASS, BRUTE_FORCE_TARGET_COUNT)
]:

    class_data = training_sample[
        training_sample["Label"].astype(str) == target_class
    ]

    current_count = len(class_data)

    if current_count == 0:

        raise ValueError(
            f"No training examples found for {target_class}"
        )

    if current_count < target_count:

        additional_count = target_count - current_count

        additional_records = class_data.sample(
            n=additional_count,
            replace=True,
            random_state=RANDOM_STATE
        )

        oversampled_parts.append(
            additional_records
        )

    else:

        additional_count = 0

    oversampling_log.append({
        "Attack_Class": target_class,
        "Original_Count": current_count,
        "Additional_Records": additional_count,
        "Final_Target_Count": max(
            current_count,
            target_count
        )
    })

    print(
        f"{target_class}: {current_count} -> "
        f"{max(current_count, target_count)}"
    )

oversampled_train = pd.concat(
    oversampled_parts,
    ignore_index=True
)

oversampled_train = oversampled_train.sample(
    frac=1,
    random_state=RANDOM_STATE
).reset_index(drop=True)

X_oversampled = oversampled_train[
    feature_columns
].copy()

y_oversampled = (
    oversampled_train["Label"].astype(str).to_numpy()
)

y_oversampled_encoded = encoder.transform(
    y_oversampled
)

oversampling_log_df = pd.DataFrame(
    oversampling_log
)

save_dataframe(
    oversampling_log_df,
    "targeted_oversampling_summary.csv"
)

oversampled_distribution = (
    pd.Series(y_oversampled)
    .value_counts()
    .rename_axis("Attack_Class")
    .reset_index(name="Training_Sample_Count")
)

save_dataframe(
    oversampled_distribution,
    "oversampled_training_distribution.csv"
)

print(
    f"\nOriginal sample: {len(training_sample):,}"
)

print(
    f"Oversampled dataset: {len(oversampled_train):,}"
)

oversampled_model = create_xgboost_model(
    baseline_model
)

start_time = time.time()

oversampled_model.fit(
    X_oversampled,
    y_oversampled_encoded,
    verbose=False
)

oversampled_training_time = time.time() - start_time

print(
    f"\nOversampled training completed in "
    f"{oversampled_training_time:.2f} seconds."
)

oversampled_model_path = (
    MODEL_OUTPUT_DIR / "xgboost_targeted_oversampling.joblib"
)

joblib.dump(
    oversampled_model,
    oversampled_model_path
)

print(f"Saved model: {oversampled_model_path}")

oversampled_results = evaluate_model(
    "Targeted Oversampling XGBoost",
    oversampled_model,
    X_validation,
    y_validation,
    class_names
)

(
    oversampled_metrics,
    oversampled_class_report,
    oversampled_confusion,
    oversampled_target_predictions
) = oversampled_results

save_model_evaluation(
    "Targeted Oversampling XGBoost",
    oversampled_class_report,
    oversampled_confusion,
    oversampled_target_predictions
)

oversampled_metrics["Training_Time_Seconds"] = (
    oversampled_training_time
)


# ============================================================
# 11. COMBINE MODEL RESULTS
# ============================================================

print_section("[7/10] COMPARING ALL THREE MODELS")

all_metrics = pd.DataFrame([
    baseline_metrics,
    weighted_metrics,
    oversampled_metrics
])

all_metrics = all_metrics.sort_values(
    "Macro_F1",
    ascending=False
).reset_index(drop=True)

save_dataframe(
    all_metrics,
    "improved_multiclass_model_comparison.csv"
)

print("\nModel comparison:")

print(
    all_metrics.to_string(
        index=False,
        float_format=lambda value: f"{value:.6f}"
    )
)


# ============================================================
# 12. COMBINE CLASS-WISE PERFORMANCE
# ============================================================

print_section("[8/10] CLASS-WISE MODEL COMPARISON")

class_reports = []

for model_name, class_report in [
    ("Baseline XGBoost", baseline_class_report),
    ("Class Weighted XGBoost", weighted_class_report),
    ("Targeted Oversampling XGBoost", oversampled_class_report)
]:

    temp = class_report.copy()
    temp["Model"] = model_name

    class_reports.append(temp)

combined_class_report = pd.concat(
    class_reports,
    ignore_index=True
)

save_dataframe(
    combined_class_report,
    "all_models_class_wise_comparison.csv"
)


# ============================================================
# 13. WEB ATTACK COMPARISON
# ============================================================

web_attack_rows = combined_class_report[
    combined_class_report["Attack_Class"].isin([
        XSS_CLASS,
        BRUTE_FORCE_CLASS
    ])
].copy()

save_dataframe(
    web_attack_rows,
    "web_attack_model_comparison.csv"
)

print("\nWeb attack performance comparison:")

print(
    web_attack_rows[
        [
            "Model",
            "Attack_Class",
            "Precision",
            "Recall",
            "F1_Score",
            "Support"
        ]
    ].to_string(index=False)
)


# ============================================================
# 14. COMBINE CONFUSION PAIRS
# ============================================================

print_section("GENERATING CONFUSION PAIR COMPARISON")

confusion_pairs = []

for model_name, confusion_df in [
    ("Baseline XGBoost", baseline_confusion),
    ("Class Weighted XGBoost", weighted_confusion),
    ("Targeted Oversampling XGBoost", oversampled_confusion)
]:

    pairs = create_confusion_pairs(
        confusion_df,
        model_name
    )

    if not pairs.empty:
        confusion_pairs.append(pairs)

if confusion_pairs:

    combined_pairs = pd.concat(
        confusion_pairs,
        ignore_index=True
    )

    save_dataframe(
        combined_pairs,
        "all_models_confusion_pairs.csv"
    )

    print("\nTop confusion pairs:")

    print(
        combined_pairs.groupby(
            ["Model", "Actual_Class", "Predicted_Class"]
        )["Misclassified_Count"].sum().sort_values(
            ascending=False
        ).head(20).to_string()
    )


# ============================================================
# 15. VISUALIZATION: MACRO F1
# ============================================================

print_section("[9/10] GENERATING COMPARISON GRAPHS")

plt.figure(figsize=(10, 6))

plt.bar(
    all_metrics["Model"],
    all_metrics["Macro_F1"]
)

plt.ylabel("Macro F1-score")
plt.title("Multiclass Model Comparison - Macro F1")

plt.xticks(rotation=15, ha="right")
plt.ylim(0, 1)

plt.tight_layout()

plt.savefig(
    REPORT_OUTPUT_DIR / "model_comparison_macro_f1.png",
    dpi=300
)

plt.close()


# ============================================================
# 16. VISUALIZATION: WEIGHTED F1
# ============================================================

plt.figure(figsize=(10, 6))

plt.bar(
    all_metrics["Model"],
    all_metrics["Weighted_F1"]
)

plt.ylabel("Weighted F1-score")
plt.title("Multiclass Model Comparison - Weighted F1")

plt.xticks(rotation=15, ha="right")
plt.ylim(0, 1)

plt.tight_layout()

plt.savefig(
    REPORT_OUTPUT_DIR / "model_comparison_weighted_f1.png",
    dpi=300
)

plt.close()


# ============================================================
# 17. VISUALIZATION: XSS AND BRUTE FORCE F1
# ============================================================

pivot_web = web_attack_rows.pivot(
    index="Model",
    columns="Attack_Class",
    values="F1_Score"
)

pivot_web.plot(
    kind="bar",
    figsize=(11, 6)
)

plt.ylabel("F1-score")
plt.title("XSS and Brute Force F1 Comparison")
plt.ylim(0, 1)
plt.xticks(rotation=15, ha="right")
plt.tight_layout()

plt.savefig(
    REPORT_OUTPUT_DIR / "web_attack_f1_comparison.png",
    dpi=300
)

plt.close()


# ============================================================
# 18. SELECT BEST CANDIDATE
# ============================================================

print_section("[10/10] SELECTING BEST CANDIDATE")

# Selection uses validation Macro F1.
# Baseline remains available and is not overwritten.

candidate_metrics = all_metrics[
    all_metrics["Model"] != "Existing Baseline XGBoost"
]

best_candidate = candidate_metrics.sort_values(
    "Macro_F1",
    ascending=False
).iloc[0]

best_model_name = best_candidate["Model"]

if best_model_name == "Class Weighted XGBoost":

    best_model_path = weighted_model_path

elif best_model_name == "Targeted Oversampling XGBoost":

    best_model_path = oversampled_model_path

else:

    best_model_path = BASELINE_MODEL_PATH

selection_summary = {
    "selection_metric": "Validation Macro F1",
    "best_candidate": str(best_model_name),
    "best_candidate_model_path": str(best_model_path),
    "baseline_model_path": str(BASELINE_MODEL_PATH),
    "baseline_macro_f1": float(
        baseline_metrics["Macro_F1"]
    ),
    "best_candidate_macro_f1": float(
        best_candidate["Macro_F1"]
    ),
    "test_dataset_accessed": False,
    "baseline_overwritten": False,
    "candidate_models": [
        str(weighted_model_path),
        str(oversampled_model_path)
    ]
}

save_json(
    selection_summary,
    "improved_model_selection_summary.json"
)

print(f"\nBest candidate: {best_model_name}")

print(
    f"Validation Macro F1: "
    f"{best_candidate['Macro_F1']:.6f}"
)

print(f"Candidate model: {best_model_path}")

print(
    "\nIMPORTANT: This is a validation-selected candidate, "
    "not yet a final test-validated model."
)


# ============================================================
# 19. FINAL OUTPUT
# ============================================================

print_section("TRACEX IMPROVED MULTICLASS TRAINING COMPLETED")

print("\nModels generated:")

print(f"- {weighted_model_path}")
print(f"- {oversampled_model_path}")

print("\nMain comparison reports:")

print(
    "- improved_multiclass_model_comparison.csv"
)

print(
    "- all_models_class_wise_comparison.csv"
)

print(
    "- web_attack_model_comparison.csv"
)

print(
    "- all_models_confusion_pairs.csv"
)

print("\nGraphs:")

for path in sorted(REPORT_OUTPUT_DIR.glob("*.png")):
    print(f"- {path.name}")

print("\nReport directory:")
print(REPORT_OUTPUT_DIR)

print("\nIMPORTANT:")
print("- Existing baseline model was not overwritten.")
print("- New models were saved separately.")
print("- Training data was used for model development.")
print("- Validation data was used for model selection.")
print("- Test dataset was NOT accessed.")
print("- Oversampling used duplicated existing records.")
print("- No synthetic records were created.")
print("- Final generalization must be evaluated on untouched test data.")

print_section("TRACEX TRAINING EXPERIMENT FINISHED")
