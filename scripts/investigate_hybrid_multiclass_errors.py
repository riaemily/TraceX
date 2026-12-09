
"""
TRACEX - HYBRID MULTICLASS ERROR INVESTIGATION

Purpose:
Investigate why Hybrid XGBoost has lower XSS F1 than
Targeted Oversampling XGBoost.

Models compared:
1. Hybrid XGBoost
2. Targeted Oversampling XGBoost

Analysis:
1. Overall validation performance
2. Class-wise performance
3. XSS and Brute Force confusion analysis
4. Prediction confidence analysis
5. Correct vs incorrect XSS feature analysis
6. Feature importance
7. Misclassified record investigation
8. Comparative visualizations

IMPORTANT:
- Validation data only.
- Test data is NOT accessed.
- Models are NOT retrained or overwritten.
"""

from pathlib import Path
import json
import warnings

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
    balanced_accuracy_score,
    log_loss
)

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

ENCODER_PATH = (
    PROJECT_ROOT
    / "models/multiclass/label_encoder.joblib"
)

HYBRID_MODEL_PATH = (
    PROJECT_ROOT
    / "models/multiclass_hybrid/xgboost_hybrid.joblib"
)

OVERSAMPLING_MODEL_PATH = (
    PROJECT_ROOT
    / "models/multiclass_improved/"
    / "xgboost_targeted_oversampling.joblib"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "dataset/reports/hybrid_error_investigation"
)

GRAPH_DIR = OUTPUT_DIR / "graphs"
TABLE_DIR = OUTPUT_DIR / "tables"

GRAPH_DIR.mkdir(parents=True, exist_ok=True)
TABLE_DIR.mkdir(parents=True, exist_ok=True)


# Target classes
XSS_CLASS = "Web Attack XSS"
BRUTE_FORCE_CLASS = "Web Attack Brute Force"

# Confidence categories
CONFIDENCE_BINS = [0, 0.50, 0.70, 0.90, 1.000001]

CONFIDENCE_LABELS = [
    "Low (<=0.50)",
    "Moderate (0.50-0.70)",
    "High (0.70-0.90)",
    "Very High (>0.90)"
]


# ============================================================
# 2. HELPER FUNCTIONS
# ============================================================

def section(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def calculate_metrics(y_true, y_pred, y_prob, encoder):
    """Calculate overall and class-wise performance."""

    class_names = list(encoder.classes_)
    labels = np.arange(len(class_names))

    metrics = {
        "Accuracy": accuracy_score(y_true, y_pred),
        "Macro_Precision": precision_score(
            y_true, y_pred,
            average="macro",
            zero_division=0
        ),
        "Macro_Recall": recall_score(
            y_true, y_pred,
            average="macro",
            zero_division=0
        ),
        "Macro_F1": f1_score(
            y_true, y_pred,
            average="macro",
            zero_division=0
        ),
        "Weighted_F1": f1_score(
            y_true, y_pred,
            average="weighted",
            zero_division=0
        ),
        "Balanced_Accuracy": balanced_accuracy_score(
            y_true, y_pred
        ),
        "Log_Loss": log_loss(
            y_true,
            y_prob,
            labels=labels
        )
    }

    return metrics


def make_prediction_dataframe(
    model_name,
    y_true,
    y_pred,
    y_prob,
    encoder
):
    """Create detailed prediction records."""

    class_names = list(encoder.classes_)

    actual_labels = encoder.inverse_transform(y_true)
    predicted_labels = encoder.inverse_transform(y_pred)

    confidence = np.max(y_prob, axis=1)

    true_class_probability = y_prob[
        np.arange(len(y_true)),
        y_true
    ]

    result = pd.DataFrame({
        "Model": model_name,
        "Actual_Label": actual_labels,
        "Predicted_Label": predicted_labels,
        "Prediction_Confidence": confidence,
        "True_Class_Probability": true_class_probability,
        "Correct": y_true == y_pred
    })

    result["Error_Type"] = np.where(
        result["Correct"],
        "Correct",
        "Incorrect"
    )

    return result


def save_confusion_matrix(
    y_true,
    y_pred,
    class_names,
    model_name,
    filename
):
    """Save a confusion matrix heatmap."""

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=np.arange(len(class_names))
    )

    fig, ax = plt.subplots(figsize=(15, 12))

    image = ax.imshow(cm, interpolation="nearest")

    ax.set_title(
        f"{model_name} - Confusion Matrix",
        fontsize=14
    )

    fig.colorbar(image, ax=ax)

    positions = np.arange(len(class_names))

    ax.set_xticks(positions)
    ax.set_yticks(positions)

    ax.set_xticklabels(
        class_names,
        rotation=90,
        fontsize=8
    )

    ax.set_yticklabels(
        class_names,
        fontsize=8
    )

    ax.set_xlabel("Predicted Class")
    ax.set_ylabel("Actual Class")

    plt.tight_layout()

    plt.savefig(
        GRAPH_DIR / filename,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()


# ============================================================
# 3. VERIFY INPUT FILES
# ============================================================

section("TRACEX - HYBRID ERROR INVESTIGATION")

required_files = [
    TRAIN_PATH,
    VALIDATION_PATH,
    ENCODER_PATH,
    HYBRID_MODEL_PATH,
    OVERSAMPLING_MODEL_PATH
]

for path in required_files:
    if not path.exists():
        raise FileNotFoundError(
            f"Required file not found: {path}"
        )

print("All required input files verified.")
print("Test dataset will NOT be accessed.")


# ============================================================
# 4. LOAD DATA AND MODELS
# ============================================================

section("[1/10] LOADING DATA AND MODELS")

train_df = pd.read_csv(TRAIN_PATH)
val_df = pd.read_csv(VALIDATION_PATH)

encoder = joblib.load(ENCODER_PATH)

hybrid_model = joblib.load(HYBRID_MODEL_PATH)

oversampling_model = joblib.load(
    OVERSAMPLING_MODEL_PATH
)

print("Training records:", len(train_df))
print("Validation records:", len(val_df))

print("Hybrid model loaded.")
print("Targeted oversampling model loaded.")

class_names = list(encoder.classes_)

if XSS_CLASS not in class_names:
    raise ValueError("XSS class not found in label encoder.")

if BRUTE_FORCE_CLASS not in class_names:
    raise ValueError(
        "Brute Force class not found in label encoder."
    )

xss_id = class_names.index(XSS_CLASS)
brute_force_id = class_names.index(BRUTE_FORCE_CLASS)

print("\nXSS encoded ID:", xss_id)
print("Brute Force encoded ID:", brute_force_id)


# ============================================================
# 5. PREPARE VALIDATION FEATURES
# ============================================================

section("[2/10] PREPARING VALIDATION DATA")

excluded_columns = [
    "Label",
    "Binary_Label"
]

feature_columns = [
    col for col in train_df.columns
    if col not in excluded_columns
]

X_val = val_df[feature_columns]

y_val = encoder.transform(
    val_df["Label"]
)

print("Validation shape:", X_val.shape)
print("Number of features:", len(feature_columns))
print("Number of classes:", len(class_names))


# ============================================================
# 6. GENERATE MODEL PREDICTIONS
# ============================================================

section("[3/10] GENERATING MODEL PREDICTIONS")

print("\nGenerating Hybrid predictions...")

hybrid_pred = hybrid_model.predict(X_val)
hybrid_prob = hybrid_model.predict_proba(X_val)

print("Hybrid predictions completed.")

print("\nGenerating Targeted Oversampling predictions...")

oversampling_pred = oversampling_model.predict(X_val)
oversampling_prob = oversampling_model.predict_proba(X_val)

print("Oversampling predictions completed.")

hybrid_results = make_prediction_dataframe(
    "Hybrid XGBoost",
    y_val,
    hybrid_pred,
    hybrid_prob,
    encoder
)

oversampling_results = make_prediction_dataframe(
    "Targeted Oversampling XGBoost",
    y_val,
    oversampling_pred,
    oversampling_prob,
    encoder
)

hybrid_results.to_csv(
    TABLE_DIR / "hybrid_all_predictions.csv",
    index=False
)

oversampling_results.to_csv(
    TABLE_DIR / "oversampling_all_predictions.csv",
    index=False
)


# ============================================================
# 7. OVERALL MODEL COMPARISON
# ============================================================

section("[4/10] OVERALL PERFORMANCE COMPARISON")

hybrid_metrics = calculate_metrics(
    y_val,
    hybrid_pred,
    hybrid_prob,
    encoder
)

oversampling_metrics = calculate_metrics(
    y_val,
    oversampling_pred,
    oversampling_prob,
    encoder
)

overall_comparison = pd.DataFrame([
    {
        "Model": "Hybrid XGBoost",
        **hybrid_metrics
    },
    {
        "Model": "Targeted Oversampling XGBoost",
        **oversampling_metrics
    }
])

print(overall_comparison.to_string(index=False))

overall_comparison.to_csv(
    TABLE_DIR / "overall_model_comparison.csv",
    index=False
)


# ============================================================
# 8. CLASS-WISE PERFORMANCE
# ============================================================

section("[5/10] CLASS-WISE PERFORMANCE")

hybrid_report = classification_report(
    y_val,
    hybrid_pred,
    labels=np.arange(len(class_names)),
    target_names=class_names,
    output_dict=True,
    zero_division=0
)

oversampling_report = classification_report(
    y_val,
    oversampling_pred,
    labels=np.arange(len(class_names)),
    target_names=class_names,
    output_dict=True,
    zero_division=0
)

class_comparison_rows = []

for class_name in class_names:

    class_comparison_rows.append({
        "Class": class_name,

        "Hybrid_Precision":
            hybrid_report[class_name]["precision"],

        "Hybrid_Recall":
            hybrid_report[class_name]["recall"],

        "Hybrid_F1":
            hybrid_report[class_name]["f1-score"],

        "Oversampling_Precision":
            oversampling_report[class_name]["precision"],

        "Oversampling_Recall":
            oversampling_report[class_name]["recall"],

        "Oversampling_F1":
            oversampling_report[class_name]["f1-score"],

        "Support":
            hybrid_report[class_name]["support"]
    })

class_comparison = pd.DataFrame(
    class_comparison_rows
)

class_comparison["Hybrid_F1_Change"] = (
    class_comparison["Hybrid_F1"]
    - class_comparison["Oversampling_F1"]
)

print("\nXSS and Brute Force comparison:")

print(
    class_comparison[
        class_comparison["Class"].isin([
            XSS_CLASS,
            BRUTE_FORCE_CLASS
        ])
    ].to_string(index=False)
)

class_comparison.to_csv(
    TABLE_DIR / "class_wise_model_comparison.csv",
    index=False
)


# ============================================================
# 9. XSS AND BRUTE FORCE CONFUSION ANALYSIS
# ============================================================

section("[6/10] XSS AND BRUTE FORCE CONFUSION ANALYSIS")


def analyze_target_class(
    model_name,
    y_true,
    y_pred,
    target_id,
    target_name
):

    actual_mask = y_true == target_id

    correct_mask = (
        actual_mask
        & (y_pred == target_id)
    )

    incorrect_mask = (
        actual_mask
        & (y_pred != target_id)
    )

    total = int(actual_mask.sum())
    correct = int(correct_mask.sum())
    incorrect = int(incorrect_mask.sum())

    print(f"\n{model_name} - {target_name}")

    print("Total actual records:", total)
    print("Correct predictions:", correct)
    print("Incorrect predictions:", incorrect)

    if total:
        print(
            "Recall:",
            round(correct / total, 6)
        )

    confusion_counts = (
        pd.Series(
            y_pred[incorrect_mask]
        )
        .value_counts()
        .to_dict()
    )

    rows = []

    for predicted_id, count in confusion_counts.items():

        rows.append({
            "Model": model_name,
            "Actual_Class": target_name,
            "Predicted_Class": class_names[predicted_id],
            "Count": int(count)
        })

    return rows


confusion_rows = []

for model_name, predictions in [
    ("Hybrid XGBoost", hybrid_pred),
    ("Targeted Oversampling XGBoost", oversampling_pred)
]:

    confusion_rows.extend(
        analyze_target_class(
            model_name,
            y_val,
            predictions,
            xss_id,
            XSS_CLASS
        )
    )

    confusion_rows.extend(
        analyze_target_class(
            model_name,
            y_val,
            predictions,
            brute_force_id,
            BRUTE_FORCE_CLASS
        )
    )


confusion_details = pd.DataFrame(confusion_rows)

confusion_details.to_csv(
    TABLE_DIR / "xss_bruteforce_confusion_details.csv",
    index=False
)

print("\nDetailed confusion counts:")

if not confusion_details.empty:
    print(
        confusion_details.sort_values(
            ["Actual_Class", "Count"],
            ascending=[True, False]
        ).to_string(index=False)
    )


# ============================================================
# 10. XSS PREDICTION CONFIDENCE
# ============================================================

section("[7/10] XSS PREDICTION CONFIDENCE ANALYSIS")


def confidence_analysis(
    model_name,
    results
):

    xss_records = results[
        results["Actual_Label"] == XSS_CLASS
    ].copy()

    xss_records["Confidence_Category"] = pd.cut(
        xss_records["Prediction_Confidence"],
        bins=CONFIDENCE_BINS,
        labels=CONFIDENCE_LABELS,
        right=True,
        include_lowest=True
    )

    summary = (
        xss_records
        .groupby(
            ["Error_Type", "Confidence_Category"],
            observed=False
        )
        .size()
        .reset_index(name="Count")
    )

    summary["Model"] = model_name

    incorrect = xss_records[
        ~xss_records["Correct"]
    ]

    correct = xss_records[
        xss_records["Correct"]
    ]

    print(f"\n{model_name}")

    print("Total XSS records:", len(xss_records))
    print("Correct XSS records:", len(correct))
    print("Incorrect XSS records:", len(incorrect))

    if len(incorrect):
        print(
            "Mean confidence of incorrect XSS predictions:",
            round(
                incorrect["Prediction_Confidence"].mean(),
                6
            )
        )

    if len(correct):
        print(
            "Mean confidence of correct XSS predictions:",
            round(
                correct["Prediction_Confidence"].mean(),
                6
            )
        )

    return summary, xss_records


hybrid_confidence, hybrid_xss = confidence_analysis(
    "Hybrid XGBoost",
    hybrid_results
)

oversampling_confidence, oversampling_xss = confidence_analysis(
    "Targeted Oversampling XGBoost",
    oversampling_results
)

confidence_comparison = pd.concat(
    [
        hybrid_confidence,
        oversampling_confidence
    ],
    ignore_index=True
)

confidence_comparison.to_csv(
    TABLE_DIR / "xss_confidence_analysis.csv",
    index=False
)


# ============================================================
# 11. FEATURE ANALYSIS: CORRECT VS INCORRECT XSS
# ============================================================

section("[8/10] XSS FEATURE DIFFERENCE ANALYSIS")

# Work only with actual XSS validation records.
xss_mask = y_val == xss_id

X_xss = X_val.loc[xss_mask].reset_index(drop=True)

hybrid_xss_correct = (
    hybrid_pred[xss_mask] == xss_id
)

oversampling_xss_correct = (
    oversampling_pred[xss_mask] == xss_id
)


def compare_xss_features(
    X,
    correct_mask,
    model_name
):

    correct_data = X.loc[correct_mask]
    incorrect_data = X.loc[~correct_mask]

    rows = []

    for feature in X.columns:

        correct_values = pd.to_numeric(
            correct_data[feature],
            errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        incorrect_values = pd.to_numeric(
            incorrect_data[feature],
            errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        if len(correct_values) == 0 or len(incorrect_values) == 0:
            continue

        correct_mean = correct_values.mean()
        incorrect_mean = incorrect_values.mean()

        correct_median = correct_values.median()
        incorrect_median = incorrect_values.median()

        correct_std = correct_values.std()
        incorrect_std = incorrect_values.std()

        pooled_std = np.sqrt(
            (
                correct_std ** 2
                + incorrect_std ** 2
            ) / 2
        )

        if pooled_std > 0:
            standardized_difference = (
                correct_mean - incorrect_mean
            ) / pooled_std
        else:
            standardized_difference = 0.0

        rows.append({
            "Model": model_name,
            "Feature": feature,
            "Correct_Mean": correct_mean,
            "Incorrect_Mean": incorrect_mean,
            "Correct_Median": correct_median,
            "Incorrect_Median": incorrect_median,
            "Standardized_Mean_Difference":
                standardized_difference,
            "Absolute_Difference":
                abs(standardized_difference)
        })

    return pd.DataFrame(rows)


hybrid_feature_analysis = compare_xss_features(
    X_xss,
    hybrid_xss_correct,
    "Hybrid XGBoost"
)

oversampling_feature_analysis = compare_xss_features(
    X_xss,
    oversampling_xss_correct,
    "Targeted Oversampling XGBoost"
)

feature_analysis = pd.concat(
    [
        hybrid_feature_analysis,
        oversampling_feature_analysis
    ],
    ignore_index=True
)

feature_analysis.to_csv(
    TABLE_DIR / "xss_correct_incorrect_feature_analysis.csv",
    index=False
)

print("\nTop 15 Hybrid XSS feature differences:")

print(
    hybrid_feature_analysis.sort_values(
        "Absolute_Difference",
        ascending=False
    ).head(15).to_string(index=False)
)


# ============================================================
# 12. MODEL FEATURE IMPORTANCE
# ============================================================

section("[9/10] MODEL FEATURE IMPORTANCE")

def extract_feature_importance(model, model_name):

    importance_values = model.feature_importances_

    importance_df = pd.DataFrame({
        "Feature": feature_columns,
        "Importance": importance_values
    })

    importance_df["Model"] = model_name

    importance_df = importance_df.sort_values(
        "Importance",
        ascending=False
    )

    return importance_df


hybrid_importance = extract_feature_importance(
    hybrid_model,
    "Hybrid XGBoost"
)

oversampling_importance = extract_feature_importance(
    oversampling_model,
    "Targeted Oversampling XGBoost"
)

hybrid_importance.to_csv(
    TABLE_DIR / "hybrid_feature_importance.csv",
    index=False
)

oversampling_importance.to_csv(
    TABLE_DIR / "oversampling_feature_importance.csv",
    index=False
)

print("\nTop 15 Hybrid model features:")

print(
    hybrid_importance.head(15).to_string(index=False)
)

print("\nTop 15 Targeted Oversampling model features:")

print(
    oversampling_importance.head(15).to_string(index=False)
)


# ============================================================
# 13. CREATE VISUALIZATIONS
# ============================================================

section("[10/10] GENERATING INVESTIGATION GRAPHS")


# 13.1 Macro F1 comparison
plt.figure(figsize=(9, 5))

plt.bar(
    overall_comparison["Model"],
    overall_comparison["Macro_F1"]
)

plt.title("Macro F1 - Hybrid vs Targeted Oversampling")
plt.ylabel("Macro F1")
plt.ylim(0, 1)
plt.xticks(rotation=10)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "macro_f1_comparison.png",
    dpi=300
)

plt.close()


# 13.2 XSS and Brute Force F1 comparison
target_comparison = class_comparison[
    class_comparison["Class"].isin([
        XSS_CLASS,
        BRUTE_FORCE_CLASS
    ])
]

plot_data = target_comparison.set_index("Class")[
    [
        "Hybrid_F1",
        "Oversampling_F1"
    ]
]

plot_data.plot(
    kind="bar",
    figsize=(10, 6)
)

plt.title("XSS and Brute Force F1 Comparison")
plt.ylabel("F1 Score")
plt.ylim(0, 1)
plt.xticks(rotation=15)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "web_attack_f1_comparison.png",
    dpi=300
)

plt.close()


# 13.3 Confidence distribution for incorrect XSS records
plt.figure(figsize=(9, 5))

for model_name, results in [
    ("Hybrid XGBoost", hybrid_xss),
    ("Targeted Oversampling XGBoost", oversampling_xss)
]:

    incorrect = results[
        ~results["Correct"]
    ]

    if len(incorrect):
        plt.hist(
            incorrect["Prediction_Confidence"],
            bins=20,
            alpha=0.5,
            label=model_name
        )

plt.title("Confidence of Incorrect XSS Predictions")
plt.xlabel("Prediction Confidence")
plt.ylabel("Number of Records")
plt.legend()

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "incorrect_xss_confidence.png",
    dpi=300
)

plt.close()


# 13.4 Hybrid confusion matrix
save_confusion_matrix(
    y_val,
    hybrid_pred,
    class_names,
    "Hybrid XGBoost",
    "hybrid_confusion_matrix.png"
)


# 13.5 Oversampling confusion matrix
save_confusion_matrix(
    y_val,
    oversampling_pred,
    class_names,
    "Targeted Oversampling XGBoost",
    "oversampling_confusion_matrix.png"
)


# 13.6 Top hybrid feature importance
top_features = hybrid_importance.head(15).sort_values(
    "Importance"
)

plt.figure(figsize=(10, 7))

plt.barh(
    top_features["Feature"],
    top_features["Importance"]
)

plt.title("Top 15 Hybrid XGBoost Features")
plt.xlabel("Feature Importance")

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "hybrid_top_feature_importance.png",
    dpi=300
)

plt.close()


# ============================================================
# 14. SAVE MISCLASSIFIED XSS RECORDS
# ============================================================

print("\nSaving misclassified XSS records...")

# Original validation row positions are preserved by the masks.
xss_validation_indices = np.where(xss_mask)[0]

hybrid_xss_errors = hybrid_xss[
    ~hybrid_xss["Correct"]
].copy()

oversampling_xss_errors = oversampling_xss[
    ~oversampling_xss["Correct"]
].copy()

hybrid_error_positions = xss_validation_indices[
    ~hybrid_xss_correct
]

oversampling_error_positions = xss_validation_indices[
    ~oversampling_xss_correct
]

hybrid_xss_errors.insert(
    0,
    "Validation_Row_Index",
    hybrid_error_positions
)

oversampling_xss_errors.insert(
    0,
    "Validation_Row_Index",
    oversampling_error_positions
)

hybrid_xss_errors.to_csv(
    TABLE_DIR / "hybrid_misclassified_xss_records.csv",
    index=False
)

oversampling_xss_errors.to_csv(
    TABLE_DIR / "oversampling_misclassified_xss_records.csv",
    index=False
)


# ============================================================
# 15. GENERATE FINAL SUMMARY
# ============================================================

section("FINAL INVESTIGATION SUMMARY")

hybrid_xss_metrics = class_comparison[
    class_comparison["Class"] == XSS_CLASS
].iloc[0]

oversampling_xss_metrics = hybrid_xss_metrics

hybrid_bf_metrics = class_comparison[
    class_comparison["Class"] == BRUTE_FORCE_CLASS
].iloc[0]

summary = {
    "experiment": "Hybrid Multiclass Error Investigation",
    "validation_records": int(len(val_df)),
    "test_dataset_accessed": False,

    "hybrid": {
        "macro_f1": float(hybrid_metrics["Macro_F1"]),
        "macro_recall": float(hybrid_metrics["Macro_Recall"]),
        "xss_f1": float(hybrid_xss_metrics["Hybrid_F1"]),
        "xss_recall": float(hybrid_xss_metrics["Hybrid_Recall"]),
        "brute_force_f1": float(hybrid_bf_metrics["Hybrid_F1"]),
        "xss_errors": int(
            (~hybrid_xss_correct).sum()
        )
    },

    "targeted_oversampling": {
        "macro_f1": float(oversampling_metrics["Macro_F1"]),
        "macro_recall": float(oversampling_metrics["Macro_Recall"]),
        "xss_f1": float(hybrid_xss_metrics["Oversampling_F1"]),
        "xss_recall": float(hybrid_xss_metrics["Oversampling_Recall"]),
        "brute_force_f1": float(hybrid_bf_metrics["Oversampling_F1"]),
        "xss_errors": int(
            (~oversampling_xss_correct).sum()
        )
    },

    "hybrid_xss_correct": int(hybrid_xss_correct.sum()),
    "hybrid_xss_incorrect": int((~hybrid_xss_correct).sum()),

    "oversampling_xss_correct": int(
        oversampling_xss_correct.sum()
    ),

    "oversampling_xss_incorrect": int(
        (~oversampling_xss_correct).sum()
    )
}

summary_path = OUTPUT_DIR / "hybrid_error_investigation_summary.json"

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

print("\nHYBRID MODEL")

print(
    "Macro F1:",
    round(hybrid_metrics["Macro_F1"], 6)
)

print(
    "XSS F1:",
    round(hybrid_xss_metrics["Hybrid_F1"], 6)
)

print(
    "XSS incorrect records:",
    summary["hybrid"]["xss_errors"]
)

print("\nTARGETED OVERSAMPLING MODEL")

print(
    "Macro F1:",
    round(oversampling_metrics["Macro_F1"], 6)
)

print(
    "XSS F1:",
    round(hybrid_xss_metrics["Oversampling_F1"], 6)
)

print(
    "XSS incorrect records:",
    summary["targeted_oversampling"]["xss_errors"]
)


# ============================================================
# 16. COMPLETION
# ============================================================

section("TRACEX HYBRID ERROR INVESTIGATION COMPLETED")

print("\nReport directory:")
print(OUTPUT_DIR)

print("\nTables:")
print(TABLE_DIR)

print("\nGraphs:")
print(GRAPH_DIR)

print("\nTest dataset was NOT accessed.")
print("No model was retrained or overwritten.")

print("\nInvestigation completed successfully.")
