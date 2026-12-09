
"""
TRACEX - WEB ATTACK FEATURE INVESTIGATION

Purpose:
1. Compare BENIGN, Web Attack XSS and Web Attack Brute Force.
2. Investigate differences in network-flow features.
3. Perform statistical feature comparisons.
4. Identify discriminating features for each class pair.
5. Calculate class-specific permutation importance.
6. Generate visualizations and CSV reports.

IMPORTANT:
- Uses training data for class-distribution context.
- Uses validation data for feature analysis and permutation importance.
- Does not retrain the model.
- Does not access the test dataset.
- Does not modify the saved model.
"""

from pathlib import Path
import json
import warnings

import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from scipy.stats import mannwhitneyu
from sklearn.metrics import roc_auc_score

warnings.filterwarnings("ignore")


# ============================================================
# 1. PATH CONFIGURATION
# ============================================================

BASE_DIR = Path(r"E:\tracex\project")

MODEL_PATH = BASE_DIR / "models" / "multiclass" / "xgboost.joblib"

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

OUTPUT_DIR = (
    BASE_DIR / "dataset" / "reports" /
    "web_attack_feature_investigation"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 2. CONFIGURATION
# ============================================================

RANDOM_STATE = 42

# Maximum records sampled from each class for distribution analysis.
MAX_CLASS_SAMPLE = 10000

# Maximum positive and negative records used for permutation analysis.
PERMUTATION_SAMPLE_PER_GROUP = 1500

# Number of repetitions for each feature permutation.
PERMUTATION_REPEATS = 2

TOP_FEATURES = 15

TARGET_COLUMNS = ["Label", "Binary_Label"]

BENIGN = "BENIGN"
XSS = "Web Attack XSS"
BRUTE_FORCE = "Web Attack Brute Force"

CLASS_NAMES = [BENIGN, XSS, BRUTE_FORCE]

PAIR_COMPARISONS = [
    (BENIGN, XSS),
    (BENIGN, BRUTE_FORCE),
    (XSS, BRUTE_FORCE)
]


# ============================================================
# 3. HELPER FUNCTIONS
# ============================================================

def print_section(message):
    print("\n" + "=" * 78)
    print(message)
    print("=" * 78)


def save_dataframe(dataframe, filename):
    path = OUTPUT_DIR / filename
    dataframe.to_csv(path, index=False)
    print(f"Saved: {path}")


def sample_class(dataframe, class_name, max_records):
    subset = dataframe[
        dataframe["Label"].astype(str) == class_name
    ]

    if len(subset) > max_records:
        subset = subset.sample(
            n=max_records,
            random_state=RANDOM_STATE
        )

    return subset.copy()


def benjamini_hochberg(p_values):
    """
    Benjamini-Hochberg false discovery rate correction.
    Returns adjusted p-values in the original order.
    """

    p_values = np.asarray(p_values, dtype=float)

    count = len(p_values)

    if count == 0:
        return np.array([])

    order = np.argsort(p_values)
    sorted_p = p_values[order]

    adjusted = sorted_p * count / np.arange(1, count + 1)

    # Ensure adjusted p-values are monotonically non-decreasing.
    adjusted = np.minimum.accumulate(adjusted[::-1])[::-1]

    adjusted = np.clip(adjusted, 0, 1)

    result = np.empty(count)
    result[order] = adjusted

    return result


def cliffs_delta_from_u(u_statistic, n1, n2):
    """
    Calculate Cliff's delta from the Mann-Whitney U statistic.

    Positive values indicate that group 1 tends to have larger values.
    Negative values indicate that group 2 tends to have larger values.
    """

    if n1 == 0 or n2 == 0:
        return np.nan

    return (2 * u_statistic / (n1 * n2)) - 1


def get_numeric_feature_columns(dataframe):
    columns = [
        col for col in dataframe.columns
        if col not in TARGET_COLUMNS
    ]

    return columns


# ============================================================
# 4. VERIFY INPUT FILES
# ============================================================

print_section("TRACEX - WEB ATTACK FEATURE INVESTIGATION")

print(f"Model: {MODEL_PATH}")
print(f"Encoder: {ENCODER_PATH}")
print(f"Training data: {TRAIN_PATH}")
print(f"Validation data: {VALIDATION_PATH}")
print(f"Output directory: {OUTPUT_DIR}")

required_files = [
    MODEL_PATH,
    ENCODER_PATH,
    TRAIN_PATH,
    VALIDATION_PATH
]

for path in required_files:
    if not path.exists():
        raise FileNotFoundError(
            f"Required input file not found: {path}"
        )

print("\nAll input files verified.")


# ============================================================
# 5. LOAD MODEL AND ENCODER
# ============================================================

print_section("[1/9] LOADING EXISTING MODEL AND ENCODER")

model = joblib.load(MODEL_PATH)
encoder = joblib.load(ENCODER_PATH)

encoded_classes = list(encoder.classes_)

print("XGBoost model loaded successfully.")
print("Label encoder loaded successfully.")
print(f"Total model classes: {len(encoded_classes)}")

for class_name in CLASS_NAMES:
    if class_name not in encoded_classes:
        raise ValueError(
            f"Required class not found in label encoder: {class_name}"
        )

# Verify the model's encoded class order.
if not np.array_equal(
    np.asarray(model.classes_),
    np.arange(len(encoded_classes))
):
    raise ValueError(
        "Model classes do not match the label encoder."
    )

print("\nTarget classes:")
for name in CLASS_NAMES:
    print(f"- {name}")


# ============================================================
# 6. LOAD TRAINING AND VALIDATION DATA
# ============================================================

print_section("[2/9] LOADING DATASETS")

train_df = pd.read_csv(TRAIN_PATH)
validation_df = pd.read_csv(VALIDATION_PATH)

print(f"Training records: {len(train_df):,}")
print(f"Validation records: {len(validation_df):,}")

if "Label" not in train_df.columns:
    raise ValueError("Training data does not contain Label.")

if "Label" not in validation_df.columns:
    raise ValueError("Validation data does not contain Label.")

feature_columns = get_numeric_feature_columns(validation_df)

train_features = get_numeric_feature_columns(train_df)

if feature_columns != train_features:
    raise ValueError(
        "Training and validation feature columns or their order differ."
    )

print(f"Number of features: {len(feature_columns)}")

# Convert the feature values to numeric.
for feature in feature_columns:
    validation_df[feature] = pd.to_numeric(
        validation_df[feature],
        errors="coerce"
    )

    train_df[feature] = pd.to_numeric(
        train_df[feature],
        errors="coerce"
    )

if validation_df[feature_columns].isna().any().any():
    raise ValueError("Missing values found in validation features.")

if train_df[feature_columns].isna().any().any():
    raise ValueError("Missing values found in training features.")

if not np.isfinite(
    validation_df[feature_columns].to_numpy()
).all():
    raise ValueError("Infinite values found in validation features.")

if not np.isfinite(
    train_df[feature_columns].to_numpy()
).all():
    raise ValueError("Infinite values found in training features.")

if hasattr(model, "n_features_in_"):
    if model.n_features_in_ != len(feature_columns):
        raise ValueError("Model and dataset feature counts do not match.")


# ============================================================
# 7. CLASS DISTRIBUTION ANALYSIS
# ============================================================

print_section("[3/9] ANALYSING WEB ATTACK CLASS DISTRIBUTION")

distribution_rows = []

for class_name in CLASS_NAMES:

    train_count = int(
        (train_df["Label"].astype(str) == class_name).sum()
    )

    validation_count = int(
        (validation_df["Label"].astype(str) == class_name).sum()
    )

    distribution_rows.append({
        "Attack_Class": class_name,
        "Training_Count": train_count,
        "Validation_Count": validation_count
    })

distribution_df = pd.DataFrame(distribution_rows)

distribution_df["Training_Percentage"] = (
    distribution_df["Training_Count"] /
    len(train_df) * 100
)

distribution_df["Validation_Percentage"] = (
    distribution_df["Validation_Count"] /
    len(validation_df) * 100
)

print(distribution_df.to_string(index=False))

save_dataframe(
    distribution_df,
    "web_attack_class_distribution.csv"
)


# ============================================================
# 8. CREATE BALANCED CLASS SAMPLES
# ============================================================

print_section("[4/9] CREATING CLASS SAMPLES")

class_samples = {}

for class_name in CLASS_NAMES:

    sampled = sample_class(
        validation_df,
        class_name,
        MAX_CLASS_SAMPLE
    )

    class_samples[class_name] = sampled

    print(
        f"{class_name}: "
        f"{len(sampled):,} validation records sampled"
    )

for class_name in CLASS_NAMES:
    if len(class_samples[class_name]) < 2:
        raise ValueError(
            f"Insufficient validation records for {class_name}."
        )


# ============================================================
# 9. PAIRWISE STATISTICAL FEATURE ANALYSIS
# ============================================================

print_section("[5/9] PAIRWISE FEATURE STATISTICAL ANALYSIS")

statistical_results = []

for class_a, class_b in PAIR_COMPARISONS:

    print(f"\nComparing: {class_a} VS {class_b}")

    data_a = class_samples[class_a]
    data_b = class_samples[class_b]

    for feature in feature_columns:

        values_a = data_a[feature].to_numpy(dtype=float)
        values_b = data_b[feature].to_numpy(dtype=float)

        # Skip features with no variation in either group.
        if (
            np.unique(values_a).size < 2 and
            np.unique(values_b).size < 2
        ):
            continue

        try:
            test_result = mannwhitneyu(
                values_a,
                values_b,
                alternative="two-sided",
                method="auto"
            )

            u_statistic = float(test_result.statistic)
            p_value = float(test_result.pvalue)

        except Exception:
            u_statistic = np.nan
            p_value = np.nan

        delta = cliffs_delta_from_u(
            u_statistic,
            len(values_a),
            len(values_b)
        )

        mean_a = float(np.mean(values_a))
        mean_b = float(np.mean(values_b))

        median_a = float(np.median(values_a))
        median_b = float(np.median(values_b))

        std_a = float(np.std(values_a))
        std_b = float(np.std(values_b))

        pooled_std = np.sqrt(
            (std_a ** 2 + std_b ** 2) / 2
        )

        if pooled_std > 0:
            standardized_difference = (
                mean_a - mean_b
            ) / pooled_std
        else:
            standardized_difference = 0.0

        statistical_results.append({
            "Class_A": class_a,
            "Class_B": class_b,
            "Feature": feature,
            "Class_A_Mean": mean_a,
            "Class_B_Mean": mean_b,
            "Class_A_Median": median_a,
            "Class_B_Median": median_b,
            "Mann_Whitney_U": u_statistic,
            "P_Value": p_value,
            "Cliffs_Delta": delta,
            "Standardized_Mean_Difference": standardized_difference,
            "Absolute_Standardized_Difference": abs(
                standardized_difference
            )
        })


statistics_df = pd.DataFrame(statistical_results)

# Apply multiple-testing correction separately for each class pair.
statistics_df["Adjusted_P_Value"] = np.nan

for class_a, class_b in PAIR_COMPARISONS:

    pair_mask = (
        (statistics_df["Class_A"] == class_a) &
        (statistics_df["Class_B"] == class_b)
    )

    valid_mask = pair_mask & statistics_df["P_Value"].notna()

    adjusted_values = benjamini_hochberg(
        statistics_df.loc[valid_mask, "P_Value"].values
    )

    statistics_df.loc[
        valid_mask,
        "Adjusted_P_Value"
    ] = adjusted_values

statistics_df["Significant_After_Correction"] = (
    statistics_df["Adjusted_P_Value"] < 0.05
)

statistics_df = statistics_df.sort_values(
    ["Class_A", "Class_B", "Absolute_Standardized_Difference"],
    ascending=[True, True, False]
)

save_dataframe(
    statistics_df,
    "pairwise_feature_statistical_analysis.csv"
)

for class_a, class_b in PAIR_COMPARISONS:

    pair_result = statistics_df[
        (statistics_df["Class_A"] == class_a) &
        (statistics_df["Class_B"] == class_b)
    ]

    print(f"\nTop 10 separating features: {class_a} VS {class_b}")

    print(
        pair_result.head(10)[
            [
                "Feature",
                "Class_A_Median",
                "Class_B_Median",
                "Cliffs_Delta",
                "Adjusted_P_Value",
                "Absolute_Standardized_Difference"
            ]
        ].to_string(index=False)
    )


# ============================================================
# 10. CLASS-SPECIFIC PERMUTATION IMPORTANCE
# ============================================================

print_section("[6/9] CLASS-SPECIFIC PERMUTATION IMPORTANCE")

print(
    "Calculating one-vs-rest ROC-AUC permutation importance "
    "for each target class."
)

X_validation = validation_df[feature_columns]
y_validation = validation_df["Label"].astype(str).to_numpy()

rng = np.random.default_rng(RANDOM_STATE)

permutation_results = []

for target_class in CLASS_NAMES:

    print(f"\nTarget class: {target_class}")

    positive_indices = np.where(
        y_validation == target_class
    )[0]

    negative_indices = np.where(
        y_validation != target_class
    )[0]

    n_positive = min(
        PERMUTATION_SAMPLE_PER_GROUP,
        len(positive_indices)
    )

    n_negative = min(
        PERMUTATION_SAMPLE_PER_GROUP,
        len(negative_indices)
    )

    if n_positive < 2 or n_negative < 2:
        print("Insufficient positive or negative records. Skipping.")
        continue

    selected_positive = rng.choice(
        positive_indices,
        size=n_positive,
        replace=False
    )

    selected_negative = rng.choice(
        negative_indices,
        size=n_negative,
        replace=False
    )

    selected_indices = np.concatenate([
        selected_positive,
        selected_negative
    ])

    rng.shuffle(selected_indices)

    X_sample = X_validation.iloc[
        selected_indices
    ].copy().reset_index(drop=True)

    y_binary = (
        y_validation[selected_indices] == target_class
    ).astype(int)

    baseline_probabilities = model.predict_proba(X_sample)

    class_index = encoded_classes.index(target_class)

    baseline_scores = baseline_probabilities[:, class_index]

    baseline_auc = roc_auc_score(
        y_binary,
        baseline_scores
    )

    print(f"Balanced sample size: {len(X_sample):,}")
    print(f"Baseline one-vs-rest ROC-AUC: {baseline_auc:.6f}")

    for feature in feature_columns:

        auc_drops = []

        for repeat in range(PERMUTATION_REPEATS):

            shuffled_X = X_sample.copy()

            shuffled_X[feature] = rng.permutation(
                shuffled_X[feature].to_numpy()
            )

            shuffled_probabilities = model.predict_proba(
                shuffled_X
            )

            shuffled_scores = shuffled_probabilities[
                :, class_index
            ]

            shuffled_auc = roc_auc_score(
                y_binary,
                shuffled_scores
            )

            auc_drop = baseline_auc - shuffled_auc

            auc_drops.append(auc_drop)

        permutation_results.append({
            "Target_Class": target_class,
            "Feature": feature,
            "Baseline_ROC_AUC": baseline_auc,
            "Mean_ROC_AUC_Drop": float(np.mean(auc_drops)),
            "Std_ROC_AUC_Drop": float(np.std(auc_drops)),
            "Permutation_Repeats": PERMUTATION_REPEATS
        })

    print(f"Completed permutation analysis for {target_class}.")


permutation_df = pd.DataFrame(permutation_results)

if not permutation_df.empty:

    permutation_df = permutation_df.sort_values(
        ["Target_Class", "Mean_ROC_AUC_Drop"],
        ascending=[True, False]
    )

    save_dataframe(
        permutation_df,
        "class_specific_permutation_importance.csv"
    )

    for target_class in CLASS_NAMES:

        result = permutation_df[
            permutation_df["Target_Class"] == target_class
        ]

        print(f"\nTop 10 permutation features for {target_class}:")

        print(
            result.head(10)[
                ["Feature", "Mean_ROC_AUC_Drop"]
            ].to_string(index=False)
        )

else:
    print("No permutation importance results were generated.")


# ============================================================
# 11. FEATURE DISTRIBUTION SUMMARY
# ============================================================

print_section("[7/9] FEATURE DISTRIBUTION SUMMARY")

distribution_rows = []

for class_name in CLASS_NAMES:

    sample = class_samples[class_name]

    for feature in feature_columns:

        values = sample[feature].to_numpy(dtype=float)

        distribution_rows.append({
            "Attack_Class": class_name,
            "Feature": feature,
            "Count": len(values),
            "Mean": float(np.mean(values)),
            "Std": float(np.std(values)),
            "Minimum": float(np.min(values)),
            "Q25": float(np.percentile(values, 25)),
            "Median": float(np.median(values)),
            "Q75": float(np.percentile(values, 75)),
            "Maximum": float(np.max(values))
        })

feature_distribution_df = pd.DataFrame(distribution_rows)

save_dataframe(
    feature_distribution_df,
    "web_attack_feature_distributions.csv"
)


# ============================================================
# 12. VISUALIZATION 1: CLASS DISTRIBUTION
# ============================================================

print_section("[8/9] GENERATING VISUALIZATIONS")

plt.figure(figsize=(10, 6))

plt.bar(
    distribution_df["Attack_Class"],
    distribution_df["Validation_Count"]
)

plt.ylabel("Number of Validation Records")
plt.title("Validation Distribution of Selected Classes")
plt.xticks(rotation=15, ha="right")
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "selected_class_distribution.png",
    dpi=300
)

plt.close()


# ============================================================
# 13. VISUALIZATION 2: PAIRWISE FEATURE COMPARISONS
# ============================================================

for class_a, class_b in PAIR_COMPARISONS:

    pair_result = statistics_df[
        (statistics_df["Class_A"] == class_a) &
        (statistics_df["Class_B"] == class_b)
    ].head(6)

    if pair_result.empty:
        continue

    selected_features = pair_result["Feature"].tolist()

    fig, axes = plt.subplots(
        2,
        3,
        figsize=(16, 9)
    )

    axes = axes.flatten()

    for index, feature in enumerate(selected_features):

        values_a = class_samples[class_a][feature].to_numpy()
        values_b = class_samples[class_b][feature].to_numpy()

        # Log transform only when all values are non-negative.
        if np.min(values_a) >= 0 and np.min(values_b) >= 0:

            plot_a = np.log1p(values_a)
            plot_b = np.log1p(values_b)

            ylabel = "log(1 + feature value)"

        else:

            plot_a = values_a
            plot_b = values_b

            ylabel = "Feature value"

        axes[index].boxplot(
            [plot_a, plot_b],
            tick_labels=[class_a, class_b],
            showfliers=False
        )

        axes[index].set_title(feature)
        axes[index].set_ylabel(ylabel)
        axes[index].tick_params(
            axis="x",
            labelrotation=15
        )

    for index in range(len(selected_features), 6):
        axes[index].set_visible(False)

    fig.suptitle(
        f"Feature Distribution: {class_a} vs {class_b}",
        fontsize=14
    )

    fig.tight_layout()

    filename = (
        class_a.replace(" ", "_").lower()
        + "_vs_"
        + class_b.replace(" ", "_").lower()
        + "_feature_comparison.png"
    )

    fig.savefig(
        OUTPUT_DIR / filename,
        dpi=300
    )

    plt.close(fig)


# ============================================================
# 14. VISUALIZATION 3: PERMUTATION IMPORTANCE
# ============================================================

if not permutation_df.empty:

    for target_class in CLASS_NAMES:

        result = permutation_df[
            permutation_df["Target_Class"] == target_class
        ].head(TOP_FEATURES)

        if result.empty:
            continue

        result = result.sort_values(
            "Mean_ROC_AUC_Drop",
            ascending=True
        )

        plt.figure(figsize=(11, 8))

        plt.barh(
            result["Feature"],
            result["Mean_ROC_AUC_Drop"],
            xerr=result["Std_ROC_AUC_Drop"]
        )

        plt.xlabel("Decrease in One-vs-Rest ROC-AUC")
        plt.ylabel("Feature")
        plt.title(
            f"Permutation Importance: {target_class}"
        )

        plt.tight_layout()

        filename = (
            "permutation_importance_"
            + target_class.replace(" ", "_").lower()
            + ".png"
        )

        plt.savefig(
            OUTPUT_DIR / filename,
            dpi=300
        )

        plt.close()


# ============================================================
# 15. VISUALIZATION 4: TOP STATISTICAL FEATURES
# ============================================================

for class_a, class_b in PAIR_COMPARISONS:

    result = statistics_df[
        (statistics_df["Class_A"] == class_a) &
        (statistics_df["Class_B"] == class_b)
    ].head(TOP_FEATURES)

    if result.empty:
        continue

    result = result.sort_values(
        "Absolute_Standardized_Difference",
        ascending=True
    )

    plt.figure(figsize=(11, 8))

    plt.barh(
        result["Feature"],
        result["Absolute_Standardized_Difference"]
    )

    plt.xlabel("Absolute Standardized Mean Difference")
    plt.ylabel("Feature")
    plt.title(
        f"Most Differentiating Features: {class_a} vs {class_b}"
    )

    plt.tight_layout()

    filename = (
        "statistical_features_"
        + class_a.replace(" ", "_").lower()
        + "_vs_"
        + class_b.replace(" ", "_").lower()
        + ".png"
    )

    plt.savefig(
        OUTPUT_DIR / filename,
        dpi=300
    )

    plt.close()


# ============================================================
# 16. GENERATE SUMMARY
# ============================================================

print_section("[9/9] GENERATING INVESTIGATION SUMMARY")

summary = {
    "project": "TraceX",
    "analysis": "Web Attack Feature Investigation",
    "model": "Existing XGBoost multiclass model",
    "classes_investigated": CLASS_NAMES,

    "training_records": int(len(train_df)),
    "validation_records": int(len(validation_df)),
    "number_of_features": int(len(feature_columns)),

    "model_retrained": False,
    "test_dataset_accessed": False,

    "class_distribution": distribution_df.to_dict(
        orient="records"
    ),

    "pairwise_comparisons": [
        f"{a} vs {b}"
        for a, b in PAIR_COMPARISONS
    ],

    "top_features_by_pair": {},

    "permutation_importance_available": (
        not permutation_df.empty
    )
}

for class_a, class_b in PAIR_COMPARISONS:

    result = statistics_df[
        (statistics_df["Class_A"] == class_a) &
        (statistics_df["Class_B"] == class_b)
    ].head(10)

    summary["top_features_by_pair"][
        f"{class_a} vs {class_b}"
    ] = result["Feature"].tolist()

summary_path = (
    OUTPUT_DIR / "web_attack_feature_investigation_summary.json"
)

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        summary,
        file,
        indent=4,
        default=str
    )

print(f"Summary saved: {summary_path}")


# ============================================================
# 17. FINAL OUTPUT
# ============================================================

print_section("WEB ATTACK FEATURE INVESTIGATION COMPLETED")

print(f"Training records: {len(train_df):,}")
print(f"Validation records: {len(validation_df):,}")
print(f"Features investigated: {len(feature_columns)}")

print("\nClasses investigated:")

for class_name in CLASS_NAMES:
    print(f"- {class_name}")

print("\nGenerated reports:")

for path in sorted(OUTPUT_DIR.glob("*.csv")):
    print(f"- {path.name}")

for path in sorted(OUTPUT_DIR.glob("*.json")):
    print(f"- {path.name}")

print("\nGenerated graphs:")

for path in sorted(OUTPUT_DIR.glob("*.png")):
    print(f"- {path.name}")

print("\nOutput directory:")
print(OUTPUT_DIR)

print("\nIMPORTANT:")
print("- Existing model was not retrained.")
print("- Training data was used only for class distribution.")
print("- Validation data was used for feature investigation.")
print("- Test dataset was NOT accessed.")
print("- Statistical differences do not prove causation.")
print("- Permutation importance measures model dependence,")
print("  not causal importance.")

print_section("TRACEX WEB ATTACK INVESTIGATION FINISHED")
