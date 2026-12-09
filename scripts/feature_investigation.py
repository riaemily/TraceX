
# ================================================================
# TRACEX - FEATURE INVESTIGATION
# Dataset: CIC-IDS2017
# Purpose: Investigate feature redundancy and relationships
# ================================================================

import pandas as pd
import numpy as np
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import seaborn as sns

from pathlib import Path
import gc
import warnings

warnings.filterwarnings("ignore")

# ================================================================
# 1. PATH CONFIGURATION
# ================================================================

BASE_DIR = Path(r"E:\tracex\project")

DATA_FILE = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "tracex_final_model_ready.csv"
)

EDA_DIR = (
    BASE_DIR
    / "dataset"
    / "reports"
    / "EDA"
)

INVESTIGATION_DIR = EDA_DIR / "feature_investigation"
GRAPH_DIR = INVESTIGATION_DIR / "graphs"
TABLE_DIR = INVESTIGATION_DIR / "tables"

GRAPH_DIR.mkdir(parents=True, exist_ok=True)
TABLE_DIR.mkdir(parents=True, exist_ok=True)

LABEL_COL = "Label"
RANDOM_STATE = 42
SAMPLE_SIZE = 200_000

sns.set_theme(style="whitegrid")

# ================================================================
# 2. LOAD DATASET
# ================================================================

print("\n" + "=" * 75)
print("TRACEX - FEATURE INVESTIGATION")
print("=" * 75)

print("\nLoading final dataset...")

df = pd.read_csv(DATA_FILE, low_memory=False)

features = df.drop(columns=[LABEL_COL])
feature_columns = features.columns.tolist()

print("\nDataset loaded successfully.")
print("Records:", len(df))
print("Features:", len(feature_columns))
print("Classes:", df[LABEL_COL].nunique())

# ================================================================
# 3. INVESTIGATION 1 - CONSTANT FEATURES
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 1 - CONSTANT FEATURES")
print("=" * 75)

constant_features = [
    col for col in feature_columns
    if features[col].nunique(dropna=False) <= 1
]

constant_report = pd.DataFrame({
    "Feature": constant_features,
    "Unique_Values": [
        features[col].nunique(dropna=False)
        for col in constant_features
    ],
    "Constant_Value": [
        features[col].iloc[0]
        for col in constant_features
    ]
})

constant_report.to_csv(
    TABLE_DIR / "constant_features.csv",
    index=False
)

print("Number of constant features:", len(constant_features))
print(constant_report.to_string(index=False))

# ================================================================
# 4. INVESTIGATION 2 - CORRELATION ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 2 - HIGHLY CORRELATED FEATURES")
print("=" * 75)

sample = df.sample(
    n=min(SAMPLE_SIZE, len(df)),
    random_state=RANDOM_STATE
)

correlation_matrix = sample[
    feature_columns
].corr(method="pearson")

correlation_matrix.to_csv(
    TABLE_DIR / "feature_correlation_matrix.csv"
)

# Extract upper triangle to avoid duplicate pairs
upper_triangle = correlation_matrix.where(
    np.triu(
        np.ones(correlation_matrix.shape),
        k=1
    ).astype(bool)
)

correlation_pairs = (
    upper_triangle.stack()
    .reset_index()
)

correlation_pairs.columns = [
    "Feature_1",
    "Feature_2",
    "Correlation"
]

correlation_pairs["Absolute_Correlation"] = (
    correlation_pairs["Correlation"].abs()
)

high_corr = correlation_pairs[
    correlation_pairs["Absolute_Correlation"] >= 0.90
].sort_values(
    "Absolute_Correlation",
    ascending=False
)

high_corr.to_csv(
    TABLE_DIR / "highly_correlated_feature_pairs.csv",
    index=False
)

print("\nHighly correlated pairs:", len(high_corr))
print("\nTop 20 correlated pairs:")
print(high_corr.head(20).to_string(index=False))

# Correlation distribution
plt.figure(figsize=(10, 6))

sns.histplot(
    correlation_pairs["Correlation"],
    bins=50,
    kde=True
)

plt.title("Distribution of Feature Correlations")
plt.xlabel("Pearson Correlation")
plt.ylabel("Number of Feature Pairs")

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "01_correlation_distribution.png",
    dpi=250
)

plt.close()

# Plot the strongest correlated pairs
top_pairs = high_corr.head(20).copy()

if not top_pairs.empty:

    top_pairs["Pair"] = (
        top_pairs["Feature_1"]
        + " | "
        + top_pairs["Feature_2"]
    )

    plt.figure(figsize=(13, 9))

    sns.barplot(
        data=top_pairs,
        x="Absolute_Correlation",
        y="Pair"
    )

    plt.title("Top 20 Highly Correlated Feature Pairs")
    plt.xlabel("Absolute Pearson Correlation")
    plt.ylabel("Feature Pair")

    plt.tight_layout()

    plt.savefig(
        GRAPH_DIR / "02_top_correlated_pairs.png",
        dpi=250
    )

    plt.close()

# ================================================================
# 5. INVESTIGATION 3 - EXACT DUPLICATE FEATURES
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 3 - EXACT DUPLICATE FEATURES")
print("=" * 75)

# Compare feature columns using exact values.
# Hashing helps avoid expensive repeated full-column comparisons.

feature_hashes = pd.util.hash_pandas_object(
    features,
    index=False
)

# Group columns by their hash of values.
column_hashes = {}

for col in feature_columns:

    column_hashes[col] = pd.util.hash_pandas_object(
        features[col],
        index=False
    ).sum()

hash_groups = {}

for col, hash_value in column_hashes.items():

    hash_groups.setdefault(hash_value, []).append(col)

duplicate_candidates = [
    cols for cols in hash_groups.values()
    if len(cols) > 1
]

duplicate_feature_groups = []

for group in duplicate_candidates:

    # Verify exact equality to avoid relying on hash alone.
    reference = group[0]

    for other in group[1:]:

        if features[reference].equals(features[other]):

            duplicate_feature_groups.append({
                "Feature_1": reference,
                "Feature_2": other
            })

duplicate_feature_report = pd.DataFrame(
    duplicate_feature_groups,
    columns=["Feature_1", "Feature_2"]
)

duplicate_feature_report.to_csv(
    TABLE_DIR / "exact_duplicate_features.csv",
    index=False
)

print(
    "Exact duplicate feature pairs:",
    len(duplicate_feature_report)
)

if len(duplicate_feature_report) > 0:
    print(duplicate_feature_report.to_string(index=False))
else:
    print("No exact duplicate feature columns found.")

# ================================================================
# 6. INVESTIGATION 4 - CLASS-WISE FEATURE ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 4 - BENIGN VS ATTACK FEATURES")
print("=" * 75)

# Select a representative sample.
# Retain the actual class labels.
class_sample = df.sample(
    n=min(SAMPLE_SIZE, len(df)),
    random_state=RANDOM_STATE
).copy()

class_sample["Traffic_Type"] = np.where(
    class_sample[LABEL_COL] == "BENIGN",
    "BENIGN",
    "ATTACK"
)

# Calculate median feature values by traffic type.
class_medians = class_sample.groupby(
    "Traffic_Type"
)[feature_columns].median().T

class_medians.to_csv(
    TABLE_DIR / "benign_attack_feature_medians.csv"
)

# Calculate median differences.
median_comparison = class_medians.copy()

median_comparison["Median_Difference"] = (
    median_comparison["ATTACK"]
    - median_comparison["BENIGN"]
)

median_comparison["Absolute_Difference"] = (
    median_comparison["Median_Difference"].abs()
)

# Ratio is only meaningful when benign median is nonzero.
median_comparison["Median_Ratio"] = np.where(
    median_comparison["BENIGN"] != 0,
    median_comparison["ATTACK"] /
    median_comparison["BENIGN"],
    np.nan
)

median_comparison = median_comparison.sort_values(
    "Absolute_Difference",
    ascending=False
)

median_comparison.to_csv(
    TABLE_DIR / "benign_attack_feature_comparison.csv"
)

print("\nTop 15 features by absolute median difference:")
print(median_comparison.head(15).to_string())

# ================================================================
# 7. INVESTIGATION 5 - CLASS-WISE VARIATION
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 5 - FEATURE VARIATION ACROSS ATTACK CLASSES")
print("=" * 75)

# Select features based on variance for initial investigation.
variances = features.var()

selected_features = (
    variances.sort_values(ascending=False)
    .head(10)
    .index.tolist()
)

class_medians_all = (
    df.groupby(LABEL_COL)[selected_features]
    .median()
)

class_medians_all.to_csv(
    TABLE_DIR / "selected_feature_class_medians.csv"
)

# Heatmap with normalized median values.
# This is for visual comparison, not model training.

normalized = (
    class_medians_all - class_medians_all.min()
) / (
    class_medians_all.max() - class_medians_all.min()
).replace(0, np.nan)

normalized = normalized.fillna(0)

plt.figure(figsize=(15, 9))

sns.heatmap(
    normalized,
    cmap="viridis",
    annot=False
)

plt.title("Selected Feature Median Comparison Across Classes")
plt.xlabel("Features")
plt.ylabel("Traffic Class")

plt.xticks(rotation=65, fontsize=8)
plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "03_class_feature_median_heatmap.png",
    dpi=250
)

plt.close()

# ================================================================
# 8. INVESTIGATION 6 - FEATURE VARIANCE
# ================================================================

print("\n" + "=" * 75)
print("INVESTIGATION 6 - FEATURE VARIANCE")
print("=" * 75)

variance_report = pd.DataFrame({
    "Feature": feature_columns,
    "Variance": features.var().values,
    "Standard_Deviation": features.std().values,
    "Unique_Values": [
        features[col].nunique()
        for col in feature_columns
    ]
})

variance_report = variance_report.sort_values(
    "Variance",
    ascending=False
)

variance_report.to_csv(
    TABLE_DIR / "feature_variance_report.csv",
    index=False
)

print("\nTop 15 highest variance features:")
print(variance_report.head(15).to_string(index=False))

# ================================================================
# 9. INVESTIGATION SUMMARY
# ================================================================

print("\n" + "=" * 75)
print("GENERATING FEATURE INVESTIGATION REPORT")
print("=" * 75)

summary = []

summary.append("TRACEX - FEATURE INVESTIGATION REPORT")
summary.append("=" * 70)

summary.append(f"\nTotal records: {len(df):,}")
summary.append(f"Total features: {len(feature_columns)}")

summary.append(
    f"\nConstant features: {len(constant_features)}"
)

summary.append(
    f"Highly correlated feature pairs (>= 0.90): {len(high_corr)}"
)

summary.append(
    f"Exact duplicate feature pairs: {len(duplicate_feature_report)}"
)

summary.append("\nCONSTANT FEATURES")
summary.append(
    constant_report.to_string(index=False)
    if not constant_report.empty
    else "None"
)

summary.append("\nTOP 20 CORRELATED FEATURE PAIRS")
summary.append(
    high_corr.head(20).to_string(index=False)
    if not high_corr.empty
    else "None"
)

summary.append("\nEXACT DUPLICATE FEATURES")
summary.append(
    duplicate_feature_report.to_string(index=False)
    if not duplicate_feature_report.empty
    else "None"
)

summary.append("\nTOP 15 BENIGN VS ATTACK FEATURE DIFFERENCES")
summary.append(
    median_comparison.head(15).to_string()
)

summary_path = (
    INVESTIGATION_DIR
    / "feature_investigation_summary.txt"
)

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    file.write("\n".join(summary))

# ================================================================
# 10. COMPLETION
# ================================================================

del sample
del class_sample
gc.collect()

print("\n" + "=" * 75)
print("TRACEX - FEATURE INVESTIGATION COMPLETED")
print("=" * 75)

print("\nReports:", INVESTIGATION_DIR)
print("\nGraphs:", GRAPH_DIR)
print("\nTables:", TABLE_DIR)
print("\nSummary:", summary_path)

print("\nNo features were deleted or modified.")
print("=" * 75)
