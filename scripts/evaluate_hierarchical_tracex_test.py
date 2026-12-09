
"""
TRACEX - FINAL HIERARCHICAL MULTICLASS TEST EVALUATION

Primary model:
    Hybrid XGBoost - 15 classes

Specialist model:
    Logistic Regression - XSS vs Brute Force

Specialist threshold:
    0.50 (fixed using validation experiment)

Evaluation:
    Untouched test dataset

Comparisons:
    1. Original Hybrid XGBoost
    2. Hierarchical Hybrid XGBoost
    3. Original Targeted Oversampling XGBoost
    4. Hierarchical Targeted Oversampling XGBoost

IMPORTANT:
- No model training.
- No threshold tuning.
- No model selection using test results.
- No modification of saved models.
- Test dataset is used only for final evaluation.
"""

from pathlib import Path
import json
import time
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
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    log_loss
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. CONFIGURATION
# ============================================================

ROOT = Path(r"E:\tracex\project")

TEST_PATH = (
    ROOT
    / "dataset/interim/model_datasets/splits/test.csv"
)

ENCODER_PATH = (
    ROOT
    / "models/multiclass/label_encoder.joblib"
)

HYBRID_MODEL_PATH = (
    ROOT
    / "models/multiclass_hybrid/xgboost_hybrid.joblib"
)

OVERSAMPLING_MODEL_PATH = (
    ROOT
    / "models/multiclass_improved/"
    / "xgboost_targeted_oversampling.joblib"
)

SPECIALIST_MODEL_PATH = (
    ROOT
    / "models/pairwise_xss_bruteforce/"
    / "best_pairwise_model.joblib"
)

OUTPUT_DIR = (
    ROOT
    / "dataset/reports/final_hierarchical_test_evaluation"
)

TABLE_DIR = OUTPUT_DIR / "tables"
GRAPH_DIR = OUTPUT_DIR / "graphs"

TABLE_DIR.mkdir(parents=True, exist_ok=True)
GRAPH_DIR.mkdir(parents=True, exist_ok=True)


# Fixed threshold from the validation experiment
SPECIALIST_THRESHOLD = 0.50

XSS_CLASS = "Web Attack XSS"
BRUTE_FORCE_CLASS = "Web Attack Brute Force"

RANDOM_STATE = 42


# ============================================================
# 2. HELPER FUNCTIONS
# ============================================================

def section(title):

    print("\n" + "=" * 85)
    print(title)
    print("=" * 85)


def calculate_metrics(y_true, y_pred, class_count):

    labels = np.arange(class_count)

    return {

        "Accuracy": accuracy_score(
            y_true, y_pred
        ),

        "Macro_Precision": precision_score(
            y_true,
            y_pred,
            labels=labels,
            average="macro",
            zero_division=0
        ),

        "Macro_Recall": recall_score(
            y_true,
            y_pred,
            labels=labels,
            average="macro",
            zero_division=0
        ),

        "Macro_F1": f1_score(
            y_true,
            y_pred,
            labels=labels,
            average="macro",
            zero_division=0
        ),

        "Weighted_F1": f1_score(
            y_true,
            y_pred,
            labels=labels,
            average="weighted",
            zero_division=0
        ),

        "Balanced_Accuracy": balanced_accuracy_score(
            y_true,
            y_pred
        )
    }


def calculate_class_report(y_true, y_pred, class_names):

    return classification_report(
        y_true,
        y_pred,
        labels=np.arange(len(class_names)),
        target_names=class_names,
        output_dict=True,
        zero_division=0
    )


def save_confusion_matrix(
    y_true,
    y_pred,
    class_names,
    filename,
    title
):

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=np.arange(len(class_names))
    )

    fig, ax = plt.subplots(figsize=(16, 13))

    image = ax.imshow(cm, interpolation="nearest")

    ax.set_title(title, fontsize=14)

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


def calculate_attack_metrics(
    y_true,
    y_pred,
    class_id,
    class_name
):

    actual = y_true == class_id
    predicted = y_pred == class_id

    tp = int(np.sum(actual & predicted))
    fp = int(np.sum(~actual & predicted))
    fn = int(np.sum(actual & ~predicted))
    tn = int(np.sum(~actual & ~predicted))

    precision = (
        tp / (tp + fp)
        if tp + fp else 0.0
    )

    recall = (
        tp / (tp + fn)
        if tp + fn else 0.0
    )

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0.0
    )

    return {

        "Class": class_name,

        "Support": int(actual.sum()),

        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,

        "Precision": precision,
        "Recall": recall,
        "F1": f1
    }


def hierarchical_correct(
    parent_predictions,
    X,
    specialist_model,
    xss_id,
    brute_force_id,
    threshold
):

    """
    Only records predicted as XSS or Brute Force
    by the parent classifier are passed to the specialist.
    """

    corrected = parent_predictions.copy()

    routing_mask = np.isin(
        parent_predictions,
        [xss_id, brute_force_id]
    )

    routed_indices = np.where(routing_mask)[0]

    if len(routed_indices) > 0:

        specialist_probabilities = (
            specialist_model.predict_proba(
                X.iloc[routed_indices]
            )[:, 1]
        )

        specialist_predictions = (
            specialist_probabilities >= threshold
        ).astype(int)

        corrected[routed_indices] = np.where(
            specialist_predictions == 1,
            xss_id,
            brute_force_id
        )

    return corrected, routing_mask


def get_specialist_probabilities(
    parent_predictions,
    X,
    specialist_model,
    xss_id,
    brute_force_id
):

    probabilities = np.full(
        len(parent_predictions),
        np.nan
    )

    routing_mask = np.isin(
        parent_predictions,
        [xss_id, brute_force_id]
    )

    routed_indices = np.where(routing_mask)[0]

    if len(routed_indices):

        probabilities[routed_indices] = (
            specialist_model.predict_proba(
                X.iloc[routed_indices]
            )[:, 1]
        )

    return probabilities, routing_mask


# ============================================================
# 3. VERIFY FILES
# ============================================================

section("TRACEX - FINAL HIERARCHICAL TEST EVALUATION")

required_files = [
    TEST_PATH,
    ENCODER_PATH,
    HYBRID_MODEL_PATH,
    OVERSAMPLING_MODEL_PATH,
    SPECIALIST_MODEL_PATH
]

for path in required_files:

    if not path.exists():

        raise FileNotFoundError(
            f"Required file not found: {path}"
        )

print("All required model and dataset files verified.")

print("\nModels will not be retrained.")
print("Specialist threshold:", SPECIALIST_THRESHOLD)


# ============================================================
# 4. LOAD MODELS AND TEST DATA
# ============================================================

section("[1/10] LOADING FINAL MODELS AND TEST DATA")

encoder = joblib.load(ENCODER_PATH)

hybrid_model = joblib.load(
    HYBRID_MODEL_PATH
)

oversampling_model = joblib.load(
    OVERSAMPLING_MODEL_PATH
)

specialist_model = joblib.load(
    SPECIALIST_MODEL_PATH
)

test_df = pd.read_csv(TEST_PATH)

print("Test records:", len(test_df))
print("Test columns:", len(test_df.columns))

class_names = list(encoder.classes_)

num_classes = len(class_names)

xss_id = class_names.index(XSS_CLASS)

brute_force_id = class_names.index(
    BRUTE_FORCE_CLASS
)

print("Number of classes:", num_classes)

print("XSS class ID:", xss_id)

print("Brute Force class ID:", brute_force_id)


# ============================================================
# 5. PREPARE TEST FEATURES
# ============================================================

section("[2/10] PREPARING TEST DATA")

excluded_columns = [
    "Label",
    "Binary_Label"
]

feature_columns = [
    col for col in test_df.columns
    if col not in excluded_columns
]

if len(feature_columns) != 65:

    raise ValueError(
        f"Expected 65 features, got {len(feature_columns)}"
    )

X_test = test_df[feature_columns]

y_test = encoder.transform(
    test_df["Label"]
)

print("Test feature shape:", X_test.shape)

print("Test target shape:", y_test.shape)

print("\nTest class distribution:")

test_distribution = pd.Series(
    encoder.inverse_transform(y_test)
).value_counts()

print(test_distribution.to_string())


# ============================================================
# 6. ORIGINAL HYBRID PREDICTIONS
# ============================================================

section("[3/10] ORIGINAL HYBRID XGBOOST")

start = time.time()

hybrid_predictions = hybrid_model.predict(
    X_test
)

hybrid_probabilities = hybrid_model.predict_proba(
    X_test
)

hybrid_time = time.time() - start

hybrid_metrics = calculate_metrics(
    y_test,
    hybrid_predictions,
    num_classes
)

print("\nOriginal Hybrid metrics:")

for metric, value in hybrid_metrics.items():

    print(f"{metric}: {value:.6f}")


# ============================================================
# 7. HIERARCHICAL HYBRID
# ============================================================

section("[4/10] HIERARCHICAL HYBRID XGBOOST")

hierarchical_predictions, hybrid_routing_mask = (
    hierarchical_correct(
        hybrid_predictions,
        X_test,
        specialist_model,
        xss_id,
        brute_force_id,
        SPECIALIST_THRESHOLD
    )
)

hierarchical_hybrid_metrics = calculate_metrics(
    y_test,
    hierarchical_predictions,
    num_classes
)

print("\nHierarchical Hybrid metrics:")

for metric, value in hierarchical_hybrid_metrics.items():

    print(f"{metric}: {value:.6f}")

print(
    "\nRecords routed to specialist:",
    int(hybrid_routing_mask.sum())
)

print(
    "Predictions changed:",
    int(
        np.sum(
            hybrid_predictions != hierarchical_predictions
        )
    )
)


# ============================================================
# 8. TARGETED OVERSAMPLING REFERENCE
# ============================================================

section("[5/10] ORIGINAL TARGETED OVERSAMPLING XGBOOST")

oversampling_predictions = oversampling_model.predict(
    X_test
)

oversampling_metrics = calculate_metrics(
    y_test,
    oversampling_predictions,
    num_classes
)

print("\nOriginal Oversampling metrics:")

for metric, value in oversampling_metrics.items():

    print(f"{metric}: {value:.6f}")


# ============================================================
# 9. HIERARCHICAL OVERSAMPLING REFERENCE
# ============================================================

section("[6/10] HIERARCHICAL TARGETED OVERSAMPLING")

hierarchical_oversampling_predictions, oversampling_routing_mask = (
    hierarchical_correct(
        oversampling_predictions,
        X_test,
        specialist_model,
        xss_id,
        brute_force_id,
        SPECIALIST_THRESHOLD
    )
)

hierarchical_oversampling_metrics = calculate_metrics(
    y_test,
    hierarchical_oversampling_predictions,
    num_classes
)

print("\nHierarchical Oversampling metrics:")

for metric, value in hierarchical_oversampling_metrics.items():

    print(f"{metric}: {value:.6f}")

print(
    "\nRecords routed to specialist:",
    int(oversampling_routing_mask.sum())
)

print(
    "Predictions changed:",
    int(
        np.sum(
            oversampling_predictions
            != hierarchical_oversampling_predictions
        )
    )
)


# ============================================================
# 10. COMPARE FOUR APPROACHES
# ============================================================

section("[7/10] FINAL FOUR-MODEL COMPARISON")

comparison_rows = [

    {
        "Model": "Original Hybrid XGBoost",
        **hybrid_metrics
    },

    {
        "Model": "Hierarchical Hybrid XGBoost",
        **hierarchical_hybrid_metrics
    },

    {
        "Model": "Original Targeted Oversampling",
        **oversampling_metrics
    },

    {
        "Model": "Hierarchical Targeted Oversampling",
        **hierarchical_oversampling_metrics
    }

]

comparison_df = pd.DataFrame(comparison_rows)

print(
    comparison_df.to_string(index=False)
)

comparison_df.to_csv(
    TABLE_DIR / "final_four_model_comparison.csv",
    index=False
)


# ============================================================
# 11. CLASS-WISE PERFORMANCE
# ============================================================

section("[8/10] CLASS-WISE PERFORMANCE")

predictions_by_model = {

    "Original Hybrid": hybrid_predictions,

    "Hierarchical Hybrid": hierarchical_predictions,

    "Original Oversampling": oversampling_predictions,

    "Hierarchical Oversampling":
        hierarchical_oversampling_predictions
}

class_rows = []

for model_name, predictions in predictions_by_model.items():

    report = calculate_class_report(
        y_test,
        predictions,
        class_names
    )

    for class_name in class_names:

        class_rows.append({

            "Model": model_name,

            "Class": class_name,

            "Precision": report[class_name]["precision"],

            "Recall": report[class_name]["recall"],

            "F1": report[class_name]["f1-score"],

            "Support": report[class_name]["support"]
        })


class_comparison = pd.DataFrame(class_rows)

class_comparison.to_csv(
    TABLE_DIR / "final_class_wise_comparison.csv",
    index=False
)

print("\nXSS and Brute Force performance:")

print(
    class_comparison[
        class_comparison["Class"].isin([
            XSS_CLASS,
            BRUTE_FORCE_CLASS
        ])
    ].to_string(index=False)
)


# ============================================================
# 12. XSS AND BRUTE FORCE CONFUSION
# ============================================================

section("XSS AND BRUTE FORCE ERROR COUNTS")

attack_rows = []

for model_name, predictions in predictions_by_model.items():

    attack_rows.append({

        "Model": model_name,

        "XSS": calculate_attack_metrics(
            y_test,
            predictions,
            xss_id,
            XSS_CLASS
        ),

        "Brute_Force": calculate_attack_metrics(
            y_test,
            predictions,
            brute_force_id,
            BRUTE_FORCE_CLASS
        )

    })


attack_metrics_rows = []

for row in attack_rows:

    for key in ["XSS", "Brute_Force"]:

        values = row[key].copy()

        values["Model"] = row["Model"]

        attack_metrics_rows.append(values)


attack_metrics_df = pd.DataFrame(
    attack_metrics_rows
)

attack_metrics_df.to_csv(
    TABLE_DIR / "final_attack_confusion_metrics.csv",
    index=False
)

print(
    attack_metrics_df.to_string(index=False)
)


# ============================================================
# 13. SAVE CONFUSION MATRICES
# ============================================================

for model_name, predictions in predictions_by_model.items():

    filename = (
        model_name.lower().replace(" ", "_")
        + "_confusion_matrix.png"
    )

    save_confusion_matrix(
        y_test,
        predictions,
        class_names,
        filename,
        model_name
    )


# ============================================================
# 14. SAVE HIERARCHICAL PREDICTIONS
# ============================================================

section("SAVING TEST PREDICTIONS")

hybrid_specialist_probabilities, _ = (
    get_specialist_probabilities(
        hybrid_predictions,
        X_test,
        specialist_model,
        xss_id,
        brute_force_id
    )
)

oversampling_specialist_probabilities, _ = (
    get_specialist_probabilities(
        oversampling_predictions,
        X_test,
        specialist_model,
        xss_id,
        brute_force_id
    )
)


prediction_df = pd.DataFrame({

    "Actual_Label": encoder.inverse_transform(y_test),

    "Original_Hybrid_Prediction":
        encoder.inverse_transform(hybrid_predictions),

    "Hierarchical_Hybrid_Prediction":
        encoder.inverse_transform(hierarchical_predictions),

    "Hybrid_Specialist_Probability_XSS":
        hybrid_specialist_probabilities,

    "Original_Oversampling_Prediction":
        encoder.inverse_transform(oversampling_predictions),

    "Hierarchical_Oversampling_Prediction":
        encoder.inverse_transform(
            hierarchical_oversampling_predictions
        ),

    "Oversampling_Specialist_Probability_XSS":
        oversampling_specialist_probabilities,

    "Hybrid_Routed":
        hybrid_routing_mask,

    "Oversampling_Routed":
        oversampling_routing_mask

})

prediction_df.to_csv(
    TABLE_DIR / "final_test_predictions.csv",
    index=False
)


# ============================================================
# 15. LOG LOSS FOR ORIGINAL MODELS
# ============================================================

section("ORIGINAL MODEL PROBABILITY METRICS")

hybrid_log_loss = log_loss(
    y_test,
    hybrid_probabilities,
    labels=np.arange(num_classes)
)

oversampling_probabilities = (
    oversampling_model.predict_proba(X_test)
)

oversampling_log_loss = log_loss(
    y_test,
    oversampling_probabilities,
    labels=np.arange(num_classes)
)

print(
    "Original Hybrid Log Loss:",
    round(hybrid_log_loss, 6)
)

print(
    "Original Oversampling Log Loss:",
    round(oversampling_log_loss, 6)
)

print(
    "\nNote: These are original model probability metrics. "
    "The specialist changes hard class predictions, not "
    "the complete 15-class probability distribution."
)


# ============================================================
# 16. COMPARISON GRAPHS
# ============================================================

section("GENERATING FINAL GRAPHS")

# Macro F1 comparison
plt.figure(figsize=(11, 6))

plt.bar(
    comparison_df["Model"],
    comparison_df["Macro_F1"]
)

plt.title("Final Test - Macro F1 Comparison")
plt.ylabel("Macro F1")
plt.ylim(0, 1)
plt.xticks(rotation=20)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "final_macro_f1_comparison.png",
    dpi=300
)

plt.close()


# XSS F1 comparison
xss_plot = class_comparison[
    class_comparison["Class"] == XSS_CLASS
]

plt.figure(figsize=(11, 6))

plt.bar(
    xss_plot["Model"],
    xss_plot["F1"]
)

plt.title("Final Test - XSS F1 Comparison")
plt.ylabel("XSS F1")
plt.ylim(0, 1)
plt.xticks(rotation=20)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "final_xss_f1_comparison.png",
    dpi=300
)

plt.close()


# Brute Force F1 comparison
bf_plot = class_comparison[
    class_comparison["Class"] == BRUTE_FORCE_CLASS
]

plt.figure(figsize=(11, 6))

plt.bar(
    bf_plot["Model"],
    bf_plot["F1"]
)

plt.title("Final Test - Brute Force F1 Comparison")
plt.ylabel("Brute Force F1")
plt.ylim(0, 1)
plt.xticks(rotation=20)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "final_bruteforce_f1_comparison.png",
    dpi=300
)

plt.close()


# Accuracy comparison
plt.figure(figsize=(11, 6))

plt.bar(
    comparison_df["Model"],
    comparison_df["Accuracy"]
)

plt.title("Final Test - Accuracy Comparison")
plt.ylabel("Accuracy")
plt.ylim(0, 1)
plt.xticks(rotation=20)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "final_accuracy_comparison.png",
    dpi=300
)

plt.close()


# ============================================================
# 17. SAVE FINAL SUMMARY
# ============================================================

section("SAVING FINAL TEST SUMMARY")

summary = {

    "experiment": "TraceX Final Hierarchical Test Evaluation",

    "test_records": int(len(test_df)),

    "number_of_features": int(len(feature_columns)),

    "number_of_classes": int(num_classes),

    "specialist_model": "Logistic Regression",

    "specialist_threshold": SPECIALIST_THRESHOLD,

    "test_data_used_for_training": False,

    "test_data_used_for_threshold_selection": False,

    "models": {},

    "hybrid_specialist_routed_records": int(
        hybrid_routing_mask.sum()
    ),

    "hybrid_predictions_changed": int(
        np.sum(
            hybrid_predictions != hierarchical_predictions
        )
    ),

    "oversampling_specialist_routed_records": int(
        oversampling_routing_mask.sum()
    ),

    "oversampling_predictions_changed": int(
        np.sum(
            oversampling_predictions
            != hierarchical_oversampling_predictions
        )
    )
}


for _, row in comparison_df.iterrows():

    summary["models"][row["Model"]] = {

        metric: float(row[metric])

        for metric in [
            "Accuracy",
            "Macro_Precision",
            "Macro_Recall",
            "Macro_F1",
            "Weighted_F1",
            "Balanced_Accuracy"
        ]
    }


with open(
    OUTPUT_DIR / "final_test_evaluation_summary.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        summary,
        file,
        indent=4
    )


# ============================================================
# 18. COMPLETION
# ============================================================

section("TRACEX FINAL HIERARCHICAL TEST EVALUATION COMPLETED")

print("\nFinal report directory:")
print(OUTPUT_DIR)

print("\nTables:")
print(TABLE_DIR)

print("\nGraphs:")
print(GRAPH_DIR)

print("\nTest dataset was used only for final evaluation.")

print("No model was trained or modified.")

print("No threshold was changed.")

print("\nFINAL TEST EVALUATION COMPLETED.")
