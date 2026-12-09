
# ================================================================
# TRACEX - EXPLORATORY DATA ANALYSIS (EDA)
# Dataset: CIC-IDS2017
# ================================================================

import pandas as pd
import numpy as np
import matplotlib

# Non-interactive backend for saving plots
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import seaborn as sns

from pathlib import Path
import warnings
import gc
import json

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

GRAPH_DIR = EDA_DIR / "graphs"
TABLE_DIR = EDA_DIR / "tables"

GRAPH_DIR.mkdir(parents=True, exist_ok=True)
TABLE_DIR.mkdir(parents=True, exist_ok=True)

LABEL_COL = "Label"

RANDOM_STATE = 42
SAMPLE_SIZE = 100_000

sns.set_theme(style="whitegrid")

# ================================================================
# 2. LOAD DATASET
# ================================================================

print("\n" + "=" * 75)
print("TRACEX - EXPLORATORY DATA ANALYSIS")
print("=" * 75)

print("\nLoading final model-ready dataset...")

df = pd.read_csv(DATA_FILE, low_memory=False)

features = df.drop(columns=[LABEL_COL])
feature_columns = features.columns.tolist()

print("\nDataset successfully loaded.")

print("Records:", len(df))
print("Columns:", len(df.columns))
print("Features:", len(feature_columns))
print("Classes:", df[LABEL_COL].nunique())

# ================================================================
# 3. DATASET OVERVIEW
# ================================================================

print("\n" + "=" * 75)
print("SECTION 1 - DATASET OVERVIEW")
print("=" * 75)

overview = {
    "Total_Records": len(df),
    "Total_Columns": len(df.columns),
    "Feature_Columns": len(feature_columns),
    "Unique_Classes": df[LABEL_COL].nunique(),
    "Missing_Values": int(df.isna().sum().sum()),
    "Duplicate_Rows": int(df.duplicated().sum()),
    "Memory_Usage_MB": round(
        df.memory_usage(deep=True).sum() / (1024 ** 2), 2
    )
}

overview_df = pd.DataFrame(
    overview.items(),
    columns=["Metric", "Value"]
)

overview_df.to_csv(
    TABLE_DIR / "dataset_overview.csv",
    index=False
)

print(overview_df.to_string(index=False))

# Data type report
dtype_report = pd.DataFrame({
    "Feature": df.columns,
    "Data_Type": df.dtypes.astype(str).values,
    "Unique_Values": [
        df[col].nunique() for col in df.columns
    ]
})

dtype_report.to_csv(
    TABLE_DIR / "feature_data_types.csv",
    index=False
)

# ================================================================
# 4. CLASS DISTRIBUTION ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 2 - CLASS DISTRIBUTION")
print("=" * 75)

class_counts = df[LABEL_COL].value_counts()

class_percentages = (
    df[LABEL_COL].value_counts(normalize=True) * 100
)

class_distribution = pd.DataFrame({
    "Class": class_counts.index,
    "Record_Count": class_counts.values,
    "Percentage": class_percentages.values
})

class_distribution.to_csv(
    TABLE_DIR / "class_distribution.csv",
    index=False
)

print(class_distribution.to_string(index=False))

# Class distribution bar chart
plt.figure(figsize=(14, 7))

sns.barplot(
    data=class_distribution,
    x="Class",
    y="Record_Count"
)

plt.title("CIC-IDS2017 - Class Distribution")
plt.xlabel("Traffic Class")
plt.ylabel("Number of Records")
plt.xticks(rotation=65, ha="right")
plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "01_class_distribution.png",
    dpi=300
)

plt.close()

# Class distribution percentage chart
plt.figure(figsize=(12, 7))

plt.pie(
    class_distribution["Record_Count"],
    labels=class_distribution["Class"],
    autopct="%1.1f%%",
    startangle=90
)

plt.title("CIC-IDS2017 - Class Percentage Distribution")
plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "02_class_percentage.png",
    dpi=300
)

plt.close()

# Imbalance ratio
largest_class = class_counts.max()
smallest_class = class_counts.min()

imbalance_ratio = largest_class / smallest_class

print("\nClass imbalance ratio:", round(imbalance_ratio, 2))

# ================================================================
# 5. DESCRIPTIVE STATISTICS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 3 - DESCRIPTIVE STATISTICS")
print("=" * 75)

descriptive_stats = features.describe(
    percentiles=[0.25, 0.50, 0.75]
).T

descriptive_stats.to_csv(
    TABLE_DIR / "descriptive_statistics.csv"
)

print("\nDescriptive statistics saved.")

# Additional statistics
additional_stats = pd.DataFrame({
    "Mean": features.mean(),
    "Median": features.median(),
    "Standard_Deviation": features.std(),
    "Skewness": features.skew(),
    "Kurtosis": features.kurt()
})

additional_stats.to_csv(
    TABLE_DIR / "additional_feature_statistics.csv"
)

# Identify highly skewed features
high_skew_features = additional_stats[
    additional_stats["Skewness"].abs() > 10
].sort_values(
    "Skewness",
    key=abs,
    ascending=False
)

high_skew_features.to_csv(
    TABLE_DIR / "highly_skewed_features.csv"
)

print("Highly skewed features:", len(high_skew_features))

# ================================================================
# 6. FEATURE DISTRIBUTION ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 4 - FEATURE DISTRIBUTIONS")
print("=" * 75)

# Exclude constant features from visualization
non_constant_features = [
    col for col in feature_columns
    if df[col].nunique() > 1
]

# Select representative features using variance ranking
variances = df[non_constant_features].var()

selected_features = (
    variances.sort_values(ascending=False)
    .head(12)
    .index.tolist()
)

print("\nSelected features for distribution analysis:")

for feature in selected_features:
    print("-", feature)

# Use a reproducible sample for plotting
plot_sample = df.sample(
    n=min(SAMPLE_SIZE, len(df)),
    random_state=RANDOM_STATE
)

# Histograms
for i, feature in enumerate(selected_features, start=1):

    plt.figure(figsize=(9, 5))

    sns.histplot(
        data=plot_sample,
        x=feature,
        bins=50,
        kde=False
    )

    plt.title(f"Distribution of {feature}")
    plt.xlabel(feature)
    plt.ylabel("Frequency")
    plt.tight_layout()

    plt.savefig(
        GRAPH_DIR / f"03_feature_distribution_{i:02d}.png",
        dpi=200
    )

    plt.close()

print("Feature distribution graphs saved.")

# ================================================================
# 7. CORRELATION ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 5 - CORRELATION ANALYSIS")
print("=" * 75)

# Sample observations to reduce memory consumption
correlation_sample = df.sample(
    n=min(200_000, len(df)),
    random_state=RANDOM_STATE
)

correlation_matrix = correlation_sample[
    feature_columns
].corr(method="pearson")

correlation_matrix.to_csv(
    TABLE_DIR / "correlation_matrix.csv"
)

# Heatmap
plt.figure(figsize=(24, 20))

sns.heatmap(
    correlation_matrix,
    cmap="coolwarm",
    center=0,
    linewidths=0,
    xticklabels=True,
    yticklabels=True
)

plt.title("Feature Correlation Heatmap")
plt.xticks(rotation=90, fontsize=6)
plt.yticks(fontsize=6)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "04_correlation_heatmap.png",
    dpi=300
)

plt.close()

# Identify highly correlated feature pairs
upper_triangle = correlation_matrix.where(
    np.triu(
        np.ones(correlation_matrix.shape),
        k=1
    ).astype(bool)
)

high_correlations = (
    upper_triangle.stack()
    .reset_index()
)

high_correlations.columns = [
    "Feature_1",
    "Feature_2",
    "Correlation"
]

high_correlations = high_correlations[
    high_correlations["Correlation"].abs() >= 0.90
].sort_values(
    "Correlation",
    key=abs,
    ascending=False
)

high_correlations.to_csv(
    TABLE_DIR / "highly_correlated_features.csv",
    index=False
)

print(
    "Highly correlated feature pairs:",
    len(high_correlations)
)

# ================================================================
# 8. OUTLIER ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 6 - OUTLIER ANALYSIS")
print("=" * 75)

# IQR method
Q1 = features.quantile(0.25)
Q3 = features.quantile(0.75)

IQR = Q3 - Q1

lower_bound = Q1 - 1.5 * IQR
upper_bound = Q3 + 1.5 * IQR

# Count outliers feature by feature
outlier_counts = (
    (features.lt(lower_bound)) |
    (features.gt(upper_bound))
).sum()

outlier_report = pd.DataFrame({
    "Feature": feature_columns,
    "Outlier_Count": outlier_counts.values,
    "Outlier_Percentage": (
        outlier_counts.values / len(df)
    ) * 100
})

outlier_report = outlier_report.sort_values(
    "Outlier_Percentage",
    ascending=False
)

outlier_report.to_csv(
    TABLE_DIR / "outlier_analysis.csv",
    index=False
)

print(
    outlier_report.head(15).to_string(index=False)
)

# Box plots for selected features
for i, feature in enumerate(selected_features[:8], start=1):

    plt.figure(figsize=(9, 5))

    sns.boxplot(
        x=plot_sample[feature]
    )

    plt.title(f"Outlier Distribution - {feature}")
    plt.tight_layout()

    plt.savefig(
        GRAPH_DIR / f"05_outlier_boxplot_{i:02d}.png",
        dpi=200
    )

    plt.close()

print("Outlier reports and box plots saved.")

# ================================================================
# 9. ATTACK CLASS FEATURE COMPARISON
# ================================================================

print("\n" + "=" * 75)
print("SECTION 7 - ATTACK PATTERN ANALYSIS")
print("=" * 75)

# Median values are less sensitive to extreme observations.
# Calculate class medians for selected features.

class_feature_medians = (
    df.groupby(LABEL_COL)[selected_features]
    .median()
)

class_feature_medians.to_csv(
    TABLE_DIR / "class_feature_medians.csv"
)

print("\nClass feature median table saved.")

# Normalize feature values for comparison heatmap
normalized_medians = (
    class_feature_medians -
    class_feature_medians.min()
) / (
    class_feature_medians.max() -
    class_feature_medians.min()
).replace(0, np.nan)

normalized_medians = normalized_medians.fillna(0)

plt.figure(figsize=(16, 10))

sns.heatmap(
    normalized_medians,
    cmap="viridis",
    annot=False
)

plt.title("Normalized Feature Medians Across Traffic Classes")
plt.xlabel("Network Features")
plt.ylabel("Traffic Class")
plt.xticks(rotation=70, fontsize=8)

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "06_class_feature_comparison.png",
    dpi=300
)

plt.close()

# ================================================================
# 10. BINARY TRAFFIC ANALYSIS
# ================================================================

print("\n" + "=" * 75)
print("SECTION 8 - BENIGN VS ATTACK ANALYSIS")
print("=" * 75)

binary_labels = np.where(
    df[LABEL_COL] == "BENIGN",
    "BENIGN",
    "ATTACK"
)

binary_counts = pd.Series(
    binary_labels
).value_counts()

binary_report = pd.DataFrame({
    "Traffic_Type": binary_counts.index,
    "Record_Count": binary_counts.values,
    "Percentage": (
        binary_counts.values / len(df)
    ) * 100
})

binary_report.to_csv(
    TABLE_DIR / "binary_traffic_distribution.csv",
    index=False
)

print(binary_report.to_string(index=False))

plt.figure(figsize=(8, 6))

sns.barplot(
    data=binary_report,
    x="Traffic_Type",
    y="Record_Count"
)

plt.title("BENIGN vs ATTACK Traffic")
plt.xlabel("Traffic Type")
plt.ylabel("Number of Records")

plt.tight_layout()

plt.savefig(
    GRAPH_DIR / "07_benign_vs_attack.png",
    dpi=300
)

plt.close()

# ================================================================
# 11. GENERATE EDA SUMMARY REPORT
# ================================================================

print("\n" + "=" * 75)
print("SECTION 9 - GENERATING EDA SUMMARY")
print("=" * 75)

summary = []

summary.append("TRACEX - EXPLORATORY DATA ANALYSIS REPORT")
summary.append("=" * 65)

summary.append(f"\nTotal records: {len(df):,}")
summary.append(f"Total columns: {len(df.columns)}")
summary.append(f"Numeric features: {len(feature_columns)}")
summary.append(f"Unique classes: {df[LABEL_COL].nunique()}")

summary.append(
    f"\nBENIGN records: {class_counts.get('BENIGN', 0):,}"
)

summary.append(
    f"ATTACK records: {len(df) - class_counts.get('BENIGN', 0):,}"
)

summary.append(
    f"Class imbalance ratio: {imbalance_ratio:.2f}"
)

summary.append(
    f"\nHighly skewed features: {len(high_skew_features)}"
)

summary.append(
    f"Highly correlated feature pairs: {len(high_correlations)}"
)

summary.append("\nCLASS DISTRIBUTION")
summary.append(class_distribution.to_string(index=False))

summary.append("\nTOP 10 HIGHLY SKEWED FEATURES")
summary.append(high_skew_features.head(10).to_string())

summary.append("\nTOP 10 OUTLIER FEATURES")
summary.append(outlier_report.head(10).to_string(index=False))

summary.append("\nTOP 10 HIGHLY CORRELATED FEATURE PAIRS")
summary.append(high_correlations.head(10).to_string(index=False))

summary.append("\nEDA OUTPUT LOCATION")
summary.append(str(EDA_DIR))

summary_path = EDA_DIR / "EDA_summary.txt"

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    file.write("\n".join(summary))

# ================================================================
# 12. COMPLETION
# ================================================================

del plot_sample
del correlation_sample
gc.collect()

print("\n" + "=" * 75)
print("TRACEX - EDA COMPLETED SUCCESSFULLY")
print("=" * 75)

print("\nReports saved in:")
print(EDA_DIR)

print("\nGraphs saved in:")
print(GRAPH_DIR)

print("\nTables saved in:")
print(TABLE_DIR)

print("\nSummary report:")
print(summary_path)

print("\nAll EDA operations completed.")
print("=" * 75)
