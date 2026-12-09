
import os
import pandas as pd
import numpy as np

# ============================================================
# TRACEX - FINAL NORMALIZED DATASET VALIDATION
# ============================================================

PROJECT_ROOT = r"E:\tracex\project"

INPUT_FILE = os.path.join(
    PROJECT_ROOT,
    "dataset",
    "interim",
    "tracex_normalized.csv"
)

REPORT_DIR = os.path.join(
    PROJECT_ROOT,
    "dataset",
    "reports"
)

os.makedirs(REPORT_DIR, exist_ok=True)

# Report files
CLASS_REPORT = os.path.join(
    REPORT_DIR,
    "final_class_distribution.csv"
)

MISSING_REPORT = os.path.join(
    REPORT_DIR,
    "final_missing_values.csv"
)

INFINITE_REPORT = os.path.join(
    REPORT_DIR,
    "final_infinite_values.csv"
)

DUPLICATE_REPORT = os.path.join(
    REPORT_DIR,
    "final_duplicate_analysis.csv"
)

DTYPE_REPORT = os.path.join(
    REPORT_DIR,
    "final_data_types.csv"
)

SUMMARY_REPORT = os.path.join(
    REPORT_DIR,
    "final_dataset_validation_summary.txt"
)


# ============================================================
# STEP 1: LOAD DATASET
# ============================================================

print("=" * 70)
print("TRACEX - FINAL DATASET VALIDATION")
print("=" * 70)

if not os.path.exists(INPUT_FILE):
    raise FileNotFoundError(
        f"Dataset not found: {INPUT_FILE}"
    )

print("\nLoading normalized dataset...")

df = pd.read_csv(
    INPUT_FILE,
    encoding="utf-8",
    low_memory=False
)

total_rows = len(df)
total_columns = len(df.columns)

print(f"Total records : {total_rows:,}")
print(f"Total columns : {total_columns}")


# ============================================================
# STEP 2: BASIC STRUCTURE VALIDATION
# ============================================================

print("\n" + "=" * 70)
print("1. DATASET STRUCTURE")
print("=" * 70)

print("Shape:", df.shape)

print("\nColumn names:")
print(df.columns.tolist())

print("\nDuplicate column names:")
duplicate_columns = df.columns[df.columns.duplicated()].tolist()
print(duplicate_columns)

has_label = "Label" in df.columns

print("\nLabel column exists:", has_label)

if not has_label:
    raise ValueError("The required Label column is missing.")

# CIC-IDS2017 is expected to contain 78 features + Label.
expected_columns = 79

print(
    "Expected columns:",
    expected_columns,
    "| Actual columns:",
    total_columns
)


# ============================================================
# STEP 3: MISSING VALUE ANALYSIS
# ============================================================

print("\n" + "=" * 70)
print("2. MISSING VALUE ANALYSIS")
print("=" * 70)

missing_counts = df.isna().sum()

missing_report = pd.DataFrame({
    "Column": missing_counts.index,
    "Missing_Count": missing_counts.values,
    "Missing_Percentage": (
        missing_counts.values / total_rows
    ) * 100
})

missing_report = missing_report[
    missing_report["Missing_Count"] > 0
].sort_values(
    by="Missing_Count",
    ascending=False
)

missing_report.to_csv(MISSING_REPORT, index=False)

total_missing = int(missing_counts.sum())

print("Total missing cells:", f"{total_missing:,}")

if total_missing == 0:
    print("Missing value check: PASSED")
else:
    print("Columns containing missing values:")
    print(missing_report.to_string(index=False))


# ============================================================
# STEP 4: INFINITE VALUE ANALYSIS
# ============================================================

print("\n" + "=" * 70)
print("3. INFINITE VALUE ANALYSIS")
print("=" * 70)

numeric_columns = df.select_dtypes(
    include=[np.number]
).columns

infinite_counts = {}

for column in numeric_columns:
    count = int(
        np.isinf(df[column].to_numpy()).sum()
    )

    if count > 0:
        infinite_counts[column] = count

infinite_report = pd.DataFrame(
    list(infinite_counts.items()),
    columns=["Column", "Infinite_Count"]
)

infinite_report.to_csv(INFINITE_REPORT, index=False)

total_infinite = sum(infinite_counts.values())

print("Numeric columns:", len(numeric_columns))
print("Total infinite cells:", f"{total_infinite:,}")

if total_infinite == 0:
    print("Infinite value check: PASSED")
else:
    print(infinite_report.to_string(index=False))


# ============================================================
# STEP 5: DUPLICATE RECORD ANALYSIS
# ============================================================

print("\n" + "=" * 70)
print("4. DUPLICATE RECORD ANALYSIS")
print("=" * 70)

# Check exact duplicate rows, including the Label column.
duplicate_all = int(df.duplicated().sum())

# Check duplicate feature vectors, excluding the Label column.
feature_columns = [
    column for column in df.columns
    if column != "Label"
]

duplicate_features = int(
    df.duplicated(subset=feature_columns).sum()
)

duplicate_report = pd.DataFrame({
    "Duplicate_Type": [
        "Exact duplicate records (features + label)",
        "Duplicate feature vectors (excluding label)"
    ],
    "Duplicate_Count": [
        duplicate_all,
        duplicate_features
    ]
})

duplicate_report.to_csv(
    DUPLICATE_REPORT,
    index=False
)

print(
    "Exact duplicate records:",
    f"{duplicate_all:,}"
)

print(
    "Duplicate feature vectors:",
    f"{duplicate_features:,}"
)


# ============================================================
# STEP 6: LABEL VALIDATION
# ============================================================

print("\n" + "=" * 70)
print("5. LABEL VALIDATION")
print("=" * 70)

missing_labels = int(df["Label"].isna().sum())

unique_classes = df["Label"].nunique()

class_distribution = (
    df["Label"]
    .value_counts(dropna=False)
    .rename_axis("Label")
    .reset_index(name="Record_Count")
)

class_distribution["Percentage"] = (
    class_distribution["Record_Count"] / total_rows
) * 100

class_distribution.to_csv(
    CLASS_REPORT,
    index=False
)

print("Number of classes:", unique_classes)
print("Missing labels:", missing_labels)

print("\nClass distribution:")
print(class_distribution.to_string(index=False))

# Look for labels that still contain the previously observed
# encoding artefact.
suspicious_labels = [
    label for label in df["Label"].dropna().unique()
    if "Ã" in str(label) or "ï¿½" in str(label) or "�" in str(label)
]

print("\nPotentially malformed labels:")
if suspicious_labels:
    for label in suspicious_labels:
        print(repr(label))
else:
    print("None detected.")


# ============================================================
# STEP 7: DATA TYPE VALIDATION
# ============================================================

print("\n" + "=" * 70)
print("6. DATA TYPE VALIDATION")
print("=" * 70)

dtype_report = pd.DataFrame({
    "Column": df.columns,
    "Data_Type": [
        str(dtype) for dtype in df.dtypes
    ]
})

dtype_report.to_csv(
    DTYPE_REPORT,
    index=False
)

non_numeric_features = [
    column for column in feature_columns
    if not pd.api.types.is_numeric_dtype(df[column])
]

print("Total numeric columns:", len(numeric_columns))
print("Total non-numeric feature columns:", len(non_numeric_features))

if non_numeric_features:
    print("Non-numeric features:")
    print(non_numeric_features)
else:
    print("All feature columns are numeric.")


# ============================================================
# STEP 8: FEATURE VALUE VALIDATION
# ============================================================

print("\n" + "=" * 70)
print("7. FEATURE VALUE VALIDATION")
print("=" * 70)

# Check whether numeric features contain constant values.
constant_features = [
    column for column in numeric_columns
    if df[column].nunique(dropna=False) <= 1
]

print("Constant numeric features:", len(constant_features))

if constant_features:
    print(constant_features)

# Check whether the dataset contains negative values.
negative_counts = {}

for column in numeric_columns:
    count = int((df[column] < 0).sum())

    if count > 0:
        negative_counts[column] = count

print("Numeric features containing negative values:",
      len(negative_counts))

if negative_counts:
    print(negative_counts)


# ============================================================
# STEP 9: FINAL VALIDATION STATUS
# ============================================================

print("\n" + "=" * 70)
print("8. FINAL VALIDATION STATUS")
print("=" * 70)

checks = {
    "Correct column count": total_columns == expected_columns,
    "Label column exists": has_label,
    "No duplicate column names": len(duplicate_columns) == 0,
    "No missing values": total_missing == 0,
    "No infinite values": total_infinite == 0,
    "No exact duplicate records": duplicate_all == 0,
    "No missing labels": missing_labels == 0,
    "No suspicious label encoding": len(suspicious_labels) == 0,
    "All feature columns numeric": len(non_numeric_features) == 0
}

for check, passed in checks.items():
    status = "PASSED" if passed else "NEEDS ATTENTION"
    print(f"{check:<35}: {status}")

# ============================================================
# STEP 10: SAVE VALIDATION SUMMARY
# ============================================================

summary = f"""
TRACEX - FINAL DATASET VALIDATION REPORT
========================================

DATASET INFORMATION
-------------------
File: {INPUT_FILE}
Total records: {total_rows:,}
Total columns: {total_columns}
Total numeric columns: {len(numeric_columns)}
Total classes: {unique_classes}

DATA QUALITY
------------
Missing cells: {total_missing:,}
Infinite cells: {total_infinite:,}
Exact duplicate records: {duplicate_all:,}
Duplicate feature vectors: {duplicate_features:,}
Missing labels: {missing_labels:,}
Suspicious labels: {len(suspicious_labels)}
Non-numeric feature columns: {len(non_numeric_features)}
Constant numeric features: {len(constant_features)}

VALIDATION CHECKS
-----------------
"""

for check, passed in checks.items():
    summary += (
        f"{check}: "
        f"{'PASSED' if passed else 'NEEDS ATTENTION'}\n"
    )

summary += """

IMPORTANT:
This script only validates the dataset.
It does not modify or clean the input dataset.
"""

with open(
    SUMMARY_REPORT,
    "w",
    encoding="utf-8"
) as file:
    file.write(summary)

print("\n" + "=" * 70)
print("VALIDATION REPORTS SAVED")
print("=" * 70)

print("Class distribution :", CLASS_REPORT)
print("Missing values     :", MISSING_REPORT)
print("Infinite values    :", INFINITE_REPORT)
print("Duplicate analysis :", DUPLICATE_REPORT)
print("Data types         :", DTYPE_REPORT)
print("Summary            :", SUMMARY_REPORT)

if all(checks.values()):
    print("\nALL VALIDATION CHECKS PASSED.")
else:
    print("\nVALIDATION COMPLETED WITH ISSUES.")
    print("Review the reports before proceeding to EDA.")
