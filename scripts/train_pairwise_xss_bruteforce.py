
"""
TRACEX - PAIRWISE XSS VS BRUTE FORCE CLASSIFICATION

Objective:
Build a specialist classifier to distinguish:
1. Web Attack XSS
2. Web Attack Brute Force

Models:
1. Logistic Regression
2. Random Forest
3. XGBoost

Additional evaluation:
- Binary classification metrics
- Confusion matrix
- XSS recall and precision
- ROC-AUC and PR-AUC
- Threshold analysis
- Feature importance
- Hierarchical correction of existing multiclass predictions

IMPORTANT:
- Uses original training split for specialist training.
- Uses validation split for evaluation and model selection.
- Does NOT access test.csv.
- Does NOT overwrite existing models.
"""

from pathlib import Path
import json
import warnings
import time

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from xgboost import XGBClassifier

from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
    average_precision_score,
    balanced_accuracy_score,
    precision_recall_curve,
    roc_curve
)

warnings.filterwarnings("ignore")


# ============================================================
# 1. CONFIGURATION
# ============================================================

ROOT = Path(r"E:\tracex\project")

TRAIN_PATH = (
    ROOT / "dataset/interim/model_datasets/splits/train.csv"
)

VALIDATION_PATH = (
    ROOT / "dataset/interim/model_datasets/splits/validation.csv"
)

ENCODER_PATH = (
    ROOT / "models/multiclass/label_encoder.joblib"
)

HYBRID_MODEL_PATH = (
    ROOT / "models/multiclass_hybrid/xgboost_hybrid.joblib"
)

OVERSAMPLING_MODEL_PATH = (
    ROOT / "models/multiclass_improved/"
    / "xgboost_targeted_oversampling.joblib"
)

OUTPUT_MODEL_DIR = ROOT / "models/pairwise_xss_bruteforce"

OUTPUT_REPORT_DIR = (
    ROOT / "dataset/reports/pairwise_xss_bruteforce"
)

GRAPH_DIR = OUTPUT_REPORT_DIR / "graphs"
TABLE_DIR = OUTPUT_REPORT_DIR / "tables"

for folder in [
    OUTPUT_MODEL_DIR,
    OUTPUT_REPORT_DIR,
    GRAPH_DIR,
    TABLE_DIR
]:
    folder.mkdir(parents=True, exist_ok=True)


RANDOM_STATE = 42

XSS_CLASS = "Web Attack XSS"
BRUTE_FORCE_CLASS = "Web Attack Brute Force"

# Positive class = XSS (1)
# Negative class = Brute Force (0)


# ============================================================
# 2. HELPER FUNCTIONS
# ============================================================

def section(title):
    print("\n" + "=" * 80)
    print(title)
    print("=" * 80)


def evaluate_binary_model(name, y_true, y_pred, probabilities):

    return {
        "Model": name,
        "Accuracy": accuracy_score(y_true, y_pred),
        "Precision_XSS": precision_score(
            y_true, y_pred, zero_division=0
        ),
        "Recall_XSS": recall_score(
            y_true, y_pred, zero_division=0
        ),
        "F1_XSS": f1_score(
            y_true, y_pred, zero_division=0
        ),
        "Macro_F1": f1_score(
            y_true,
            y_pred,
            average="macro",
            zero_division=0
        ),
        "Balanced_Accuracy": balanced_accuracy_score(
            y_true, y_pred
        ),
        "ROC_AUC": roc_auc_score(
            y_true, probabilities
        ),
        "PR_AUC_XSS": average_precision_score(
            y_true, probabilities
        )
    }


def save_confusion_matrix(y_true, y_pred, name):

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    )

    fig, ax = plt.subplots(figsize=(7, 6))

    image = ax.imshow(cm)

    ax.set_title(f"{name} Confusion Matrix")
    ax.set_xlabel("Predicted Class")
    ax.set_ylabel("Actual Class")

    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])

    ax.set_xticklabels([
        "Brute Force",
        "XSS"
    ])

    ax.set_yticklabels([
        "Brute Force",
        "XSS"
    ])

    for i in range(2):
        for j in range(2):
            ax.text(
                j,
                i,
                str(cm[i, j]),
                ha="center",
                va="center"
            )

    fig.colorbar(image, ax=ax)

    plt.tight_layout()

    plt.savefig(
        GRAPH_DIR / f"{name}_confusion_matrix.png",
        dpi=300
    )

    plt.close()


# ============================================================
# 3. VERIFY INPUT FILES
# ============================================================

section("TRACEX - PAIRWISE XSS VS BRUTE FORCE")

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

print("All required files verified.")
print("Test dataset will NOT be accessed.")


# ============================================================
# 4. LOAD DATA
# ============================================================

section("[1/9] LOADING DATA")

train_df = pd.read_csv(TRAIN_PATH)
val_df = pd.read_csv(VALIDATION_PATH)

encoder = joblib.load(ENCODER_PATH)

hybrid_model = joblib.load(HYBRID_MODEL_PATH)

oversampling_model = joblib.load(
    OVERSAMPLING_MODEL_PATH
)

print("Training records:", len(train_df))
print("Validation records:", len(val_df))


# ============================================================
# 5. IDENTIFY FEATURES AND ATTACK CLASSES
# ============================================================

section("[2/9] IDENTIFYING XSS AND BRUTE FORCE RECORDS")

feature_columns = [
    col for col in train_df.columns
    if col not in ["Label", "Binary_Label"]
]

if len(feature_columns) != 65:
    raise ValueError(
        f"Expected 65 features, found {len(feature_columns)}"
    )

# Retain only XSS and Brute Force records.
train_pair = train_df[
    train_df["Label"].isin([
        XSS_CLASS,
        BRUTE_FORCE_CLASS
    ])
].copy()

val_pair = val_df[
    val_df["Label"].isin([
        XSS_CLASS,
        BRUTE_FORCE_CLASS
    ])
].copy()

# Binary target:
# XSS = 1
# Brute Force = 0

y_train = (
    train_pair["Label"] == XSS_CLASS
).astype(int).values

y_val = (
    val_pair["Label"] == XSS_CLASS
).astype(int).values

X_train = train_pair[feature_columns]
X_val = val_pair[feature_columns]

print("\nPairwise training distribution:")

print(train_pair["Label"].value_counts())

print("\nPairwise validation distribution:")

print(val_pair["Label"].value_counts())

print("\nTraining pairwise records:", len(X_train))
print("Validation pairwise records:", len(X_val))

if len(np.unique(y_train)) != 2:
    raise ValueError("Training data must contain both classes.")

if len(np.unique(y_val)) != 2:
    raise ValueError("Validation data must contain both classes.")


# ============================================================
# 6. TRAIN SPECIALIST CLASSIFIERS
# ============================================================

section("[3/9] TRAINING SPECIALIST CLASSIFIERS")

models = {

    "Logistic Regression": Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            random_state=RANDOM_STATE
        ))
    ]),

    "Random Forest": RandomForestClassifier(
        n_estimators=400,
        max_depth=12,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=RANDOM_STATE,
        n_jobs=-1
    ),

    "XGBoost": XGBClassifier(
        objective="binary:logistic",
        n_estimators=400,
        max_depth=3,
        learning_rate=0.03,
        min_child_weight=2,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=2,
        eval_metric="logloss",
        tree_method="hist",
        random_state=RANDOM_STATE,
        n_jobs=-1
    )
}


trained_models = {}
prediction_results = {}
comparison_rows = []

for model_name, model in models.items():

    print(f"\nTraining {model_name}...")

    start = time.time()

    model.fit(X_train, y_train)

    training_time = time.time() - start

    probabilities = model.predict_proba(X_val)[:, 1]

    predictions = (
        probabilities >= 0.50
    ).astype(int)

    metrics = evaluate_binary_model(
        model_name,
        y_val,
        predictions,
        probabilities
    )

    metrics["Training_Time_Seconds"] = training_time

    trained_models[model_name] = model

    prediction_results[model_name] = {
        "predictions": predictions,
        "probabilities": probabilities
    }

    comparison_rows.append(metrics)

    print(f"{model_name} completed in {training_time:.2f}s")

    print(
        "Accuracy:",
        round(metrics["Accuracy"], 6)
    )

    print(
        "XSS Precision:",
        round(metrics["Precision_XSS"], 6)
    )

    print(
        "XSS Recall:",
        round(metrics["Recall_XSS"], 6)
    )

    print(
        "XSS F1:",
        round(metrics["F1_XSS"], 6)
    )

    print(
        "Macro F1:",
        round(metrics["Macro_F1"], 6)
    )


# ============================================================
# 7. COMPARE SPECIALIST MODELS
# ============================================================

section("[4/9] SPECIALIST MODEL COMPARISON")

comparison_df = pd.DataFrame(comparison_rows)

comparison_df = comparison_df.sort_values(
    "Macro_F1",
    ascending=False
)

print(comparison_df.to_string(index=False))

comparison_df.to_csv(
    TABLE_DIR / "pairwise_model_comparison.csv",
    index=False
)

# Select by validation Macro F1.
best_model_name = comparison_df.iloc[0]["Model"]

best_model = trained_models[best_model_name]

best_predictions = prediction_results[
    best_model_name
]["predictions"]

best_probabilities = prediction_results[
    best_model_name
]["probabilities"]

print("\nBest specialist model:", best_model_name)

print(
    "Validation Macro F1:",
    round(
        comparison_df.iloc[0]["Macro_F1"],
        6
    )
)


# ============================================================
# 8. SAVE MODELS AND CLASSIFICATION REPORTS
# ============================================================

section("[5/9] SAVING SPECIALIST MODELS")

for model_name, model in trained_models.items():

    filename = (
        model_name.lower()
        .replace(" ", "_")
        + ".joblib"
    )

    joblib.dump(
        model,
        OUTPUT_MODEL_DIR / filename
    )

    print("Saved:", filename)


joblib.dump(
    best_model,
    OUTPUT_MODEL_DIR / "best_pairwise_model.joblib"
)

report = classification_report(
    y_val,
    best_predictions,
    labels=[0, 1],
    target_names=[
        BRUTE_FORCE_CLASS,
        XSS_CLASS
    ],
    output_dict=True,
    zero_division=0
)

report_df = pd.DataFrame(report).transpose()

print("\nBest specialist classification report:")
print(report_df.to_string())

report_df.to_csv(
    TABLE_DIR / "best_specialist_classification_report.csv"
)

save_confusion_matrix(
    y_val,
    best_predictions,
    "best_specialist"
)


# ============================================================
# 9. THRESHOLD ANALYSIS
# ============================================================

section("[6/9] XSS THRESHOLD ANALYSIS")

threshold_rows = []

for threshold in np.arange(0.10, 0.91, 0.05):

    predictions = (
        best_probabilities >= threshold
    ).astype(int)

    threshold_rows.append({

        "Threshold": round(float(threshold), 2),

        "Precision_XSS": precision_score(
            y_val,
            predictions,
            zero_division=0
        ),

        "Recall_XSS": recall_score(
            y_val,
            predictions,
            zero_division=0
        ),

        "F1_XSS": f1_score(
            y_val,
            predictions,
            zero_division=0
        ),

        "Macro_F1": f1_score(
            y_val,
            predictions,
            average="macro",
            zero_division=0
        ),

        "Predicted_XSS_Count": int(
            predictions.sum()
        )
    })


threshold_df = pd.DataFrame(threshold_rows)

print(threshold_df.to_string(index=False))

threshold_df.to_csv(
    TABLE_DIR / "specialist_threshold_analysis.csv",
    index=False
)


# ============================================================
# 10. HIERARCHICAL CORRECTION
# ============================================================

section("[7/9] HIERARCHICAL MULTICLASS CORRECTION")

print(
    "\nThe specialist will only be applied when the existing "
    "multiclass model predicts XSS or Brute Force."
)

# Use the same best specialist model.
# Only the predictions for these two classes can change.

full_y_val = encoder.transform(val_df["Label"])

X_full_val = val_df[feature_columns]

xss_id = list(encoder.classes_).index(XSS_CLASS)

brute_force_id = list(encoder.classes_).index(
    BRUTE_FORCE_CLASS
)

specialist_model = best_model

routing_rows = []

for parent_name, parent_model in [
    ("Hybrid XGBoost", hybrid_model),
    ("Targeted Oversampling XGBoost", oversampling_model)
]:

    parent_predictions = parent_model.predict(
        X_full_val
    )

    corrected_predictions = parent_predictions.copy()

    # Only route records originally predicted as XSS or BF.
    routing_mask = np.isin(
        parent_predictions,
        [xss_id, brute_force_id]
    )

    routed_indices = np.where(routing_mask)[0]

    if len(routed_indices) > 0:

        specialist_probabilities = (
            specialist_model.predict_proba(
                X_full_val.iloc[routed_indices]
            )[:, 1]
        )

        specialist_predictions = (
            specialist_probabilities >= 0.50
        ).astype(int)

        corrected_predictions[routed_indices] = np.where(
            specialist_predictions == 1,
            xss_id,
            brute_force_id
        )

    original_macro_f1 = f1_score(
        full_y_val,
        parent_predictions,
        average="macro",
        zero_division=0
    )

    corrected_macro_f1 = f1_score(
        full_y_val,
        corrected_predictions,
        average="macro",
        zero_division=0
    )

    original_xss_f1 = f1_score(
        full_y_val == xss_id,
        parent_predictions == xss_id,
        zero_division=0
    )

    corrected_xss_f1 = f1_score(
        full_y_val == xss_id,
        corrected_predictions == xss_id,
        zero_division=0
    )

    original_accuracy = accuracy_score(
        full_y_val,
        parent_predictions
    )

    corrected_accuracy = accuracy_score(
        full_y_val,
        corrected_predictions
    )

    routing_rows.append({

        "Parent_Model": parent_name,

        "Records_Routed": len(routed_indices),

        "Original_Accuracy": original_accuracy,

        "Corrected_Accuracy": corrected_accuracy,

        "Original_Macro_F1": original_macro_f1,

        "Corrected_Macro_F1": corrected_macro_f1,

        "Original_XSS_F1": original_xss_f1,

        "Corrected_XSS_F1": corrected_xss_f1
    })

    routing_df = pd.DataFrame({

        "Actual_Label": encoder.inverse_transform(full_y_val),

        "Original_Prediction": encoder.inverse_transform(
            parent_predictions
        ),

        "Corrected_Prediction": encoder.inverse_transform(
            corrected_predictions
        ),

        "Was_Routed": routing_mask,

        "Correction_Changed_Prediction": (
            parent_predictions != corrected_predictions
        )
    })

    routing_df.to_csv(
        TABLE_DIR
        / (
            parent_name.lower().replace(" ", "_")
            + "_hierarchical_predictions.csv"
        ),
        index=False
    )

routing_comparison = pd.DataFrame(routing_rows)

print("\nHierarchical comparison:")

print(routing_comparison.to_string(index=False))

routing_comparison.to_csv(
    TABLE_DIR / "hierarchical_correction_comparison.csv",
    index=False
)


# ============================================================
# 11. FEATURE IMPORTANCE
# ============================================================

section("[8/9] SPECIALIST FEATURE IMPORTANCE")

if hasattr(best_model, "feature_importances_"):

    importance_values = best_model.feature_importances_

elif hasattr(best_model, "named_steps"):

    classifier = best_model.named_steps["classifier"]

    if hasattr(classifier, "coef_"):

        importance_values = np.abs(
            classifier.coef_[0]
        )

    else:
        importance_values = np.zeros(
            len(feature_columns)
        )

else:
    importance_values = np.zeros(
        len(feature_columns)
    )


importance_df = pd.DataFrame({

    "Feature": feature_columns,

    "Importance": importance_values

}).sort_values(
    "Importance",
    ascending=False
)

print("\nTop 20 specialist features:")

print(
    importance_df.head(20).to_string(index=False)
)

importance_df.to_csv(
    TABLE_DIR / "specialist_feature_importance.csv",
    index=False
)


# ============================================================
# 12. VISUALIZATIONS
# ============================================================

section("[9/9] GENERATING GRAPHS")

# Model comparison
plt.figure(figsize=(9, 5))

plt.bar(
    comparison_df["Model"],
    comparison_df["Macro_F1"]
)

plt.title("Pairwise XSS vs Brute Force - Macro F1")
plt.ylabel("Macro F1")
plt.ylim(0, 1)
plt.xticks(rotation=15)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "pairwise_macro_f1.png",
    dpi=300
)

plt.close()


# XSS recall comparison
plt.figure(figsize=(9, 5))

plt.bar(
    comparison_df["Model"],
    comparison_df["Recall_XSS"]
)

plt.title("Pairwise XSS Detection Recall")
plt.ylabel("XSS Recall")
plt.ylim(0, 1)
plt.xticks(rotation=15)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "pairwise_xss_recall.png",
    dpi=300
)

plt.close()


# Threshold analysis
plt.figure(figsize=(9, 5))

plt.plot(
    threshold_df["Threshold"],
    threshold_df["Precision_XSS"],
    label="Precision"
)

plt.plot(
    threshold_df["Threshold"],
    threshold_df["Recall_XSS"],
    label="Recall"
)

plt.plot(
    threshold_df["Threshold"],
    threshold_df["F1_XSS"],
    label="XSS F1"
)

plt.xlabel("Probability Threshold")
plt.ylabel("Score")
plt.title("XSS Threshold Analysis")
plt.legend()

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "xss_threshold_analysis.png",
    dpi=300
)

plt.close()


# Feature importance
top_features = importance_df.head(15).sort_values(
    "Importance"
)

plt.figure(figsize=(10, 7))

plt.barh(
    top_features["Feature"],
    top_features["Importance"]
)

plt.title("Top Specialist Model Features")
plt.xlabel("Feature Importance")

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "specialist_feature_importance.png",
    dpi=300
)

plt.close()


# ROC curve
fpr, tpr, _ = roc_curve(
    y_val,
    best_probabilities
)

plt.figure(figsize=(7, 6))

plt.plot(
    fpr,
    tpr,
    label=f"{best_model_name}"
)

plt.plot(
    [0, 1],
    [0, 1],
    linestyle="--"
)

plt.xlabel("False Positive Rate")
plt.ylabel("True Positive Rate")
plt.title("Pairwise ROC Curve")
plt.legend()

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "pairwise_roc_curve.png",
    dpi=300
)

plt.close()


# ============================================================
# 13. SAVE EXPERIMENT SUMMARY
# ============================================================

summary = {

    "experiment": "Pairwise XSS vs Brute Force",

    "training_records": int(len(X_train)),

    "validation_records": int(len(X_val)),

    "training_xss": int((y_train == 1).sum()),

    "training_brute_force": int((y_train == 0).sum()),

    "validation_xss": int((y_val == 1).sum()),

    "validation_brute_force": int((y_val == 0).sum()),

    "best_specialist_model": best_model_name,

    "best_validation_macro_f1": float(
        comparison_df.iloc[0]["Macro_F1"]
    ),

    "best_validation_xss_f1": float(
        comparison_df.iloc[0]["F1_XSS"]
    ),

    "best_validation_xss_recall": float(
        comparison_df.iloc[0]["Recall_XSS"]
    ),

    "test_dataset_accessed": False,

    "models": list(models.keys())
}

with open(
    OUTPUT_REPORT_DIR / "pairwise_experiment_summary.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        summary,
        file,
        indent=4
    )


# ============================================================
# 14. COMPLETION
# ============================================================

section("PAIRWISE XSS VS BRUTE FORCE EXPERIMENT COMPLETED")

print("\nBest specialist model:", best_model_name)

print("\nModel directory:")
print(OUTPUT_MODEL_DIR)

print("\nReport directory:")
print(OUTPUT_REPORT_DIR)

print("\nTest dataset was NOT accessed.")

print("Existing multiclass models were NOT overwritten.")

print("\nExperiment completed successfully.")
