
import pandas as pd
import numpy as np
from pathlib import Path

# --------------------------------------------------
# PATHS
# --------------------------------------------------

BASE_DIR = Path(r"E:\tracex\project")

DATA_FILE = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "tracex_final_model_ready.csv"
)

REPORT_DIR = BASE_DIR / "dataset" / "reports"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 75)
print("TRACEX - FINAL DATASET VALIDATION")
print("=" * 75)

# --------------------------------------------------
# LOAD DATASET
# --------------------------------------------------

df = pd.read_csv(DATA_FILE, low_memory=False)

print("\n1. DATASET STRUCTURE")
print("-" * 50)

print("Rows:", len(df))
print("Columns:", len(df.columns))
print("Feature columns:", len(df.columns) - 1)

# --------------------------------------------------
# CHECK LABEL COLUMN
# --------------------------------------------------

print("\n2. LABEL VALIDATION")
print("-" * 50)

label_col = "Label"

if label_col not in df.columns:
    raise ValueError("Label column is missing!")

print("Unique classes:", df[label_col].nunique())
print("\nClass distribution:")
print(df[label_col].value_counts())

# --------------------------------------------------
# MISSING VALUES
# --------------------------------------------------

print("\n3. MISSING VALUE CHECK")
print("-" * 50)

missing = int(df.isna().sum().sum())
print("Total missing values:", missing)

# --------------------------------------------------
# INFINITE VALUES
# --------------------------------------------------

print("\n4. INFINITE VALUE CHECK")
print("-" * 50)

numeric_df = df.select_dtypes(include=[np.number])

infinite = int(
    np.isinf(numeric_df.to_numpy()).sum()
)

print("Infinite values:", infinite)

# --------------------------------------------------
# DUPLICATE ROWS
# --------------------------------------------------

print("\n5. EXACT DUPLICATE CHECK")
print("-" * 50)

duplicate_rows = int(df.duplicated().sum())

print("Duplicate rows:", duplicate_rows)

# --------------------------------------------------
# DUPLICATE FEATURE VECTORS
# --------------------------------------------------

print("\n6. DUPLICATE FEATURE VECTOR CHECK")
print("-" * 50)

features = df.drop(columns=[label_col])

duplicate_features = int(
    features.duplicated().sum()
)

print("Duplicate feature vectors:", duplicate_features)

# Check whether any identical feature vectors have
# different labels.

conflict_check = df.groupby(
    list(features.columns),
    dropna=False
)[label_col].nunique()

conflicting_vectors = int(
    (conflict_check > 1).sum()
)

print(
    "Feature vectors with conflicting labels:",
    conflicting_vectors
)

# --------------------------------------------------
# CONSTANT FEATURES
# --------------------------------------------------

print("\n7. CONSTANT FEATURE CHECK")
print("-" * 50)

constant_features = [
    col for col in features.columns
    if features[col].nunique(dropna=False) <= 1
]

print("Constant features:", len(constant_features))
print(constant_features)

# --------------------------------------------------
# DATA TYPES
# --------------------------------------------------

print("\n8. DATA TYPE CHECK")
print("-" * 50)

non_numeric = [
    col for col in features.columns
    if not pd.api.types.is_numeric_dtype(features[col])
]

print("Non-numeric feature columns:", len(non_numeric))
print(non_numeric)

# --------------------------------------------------
# SAVE REPORTS
# --------------------------------------------------

df[label_col].value_counts().to_csv(
    REPORT_DIR / "final_validation_class_distribution.csv"
)

summary = {
    "Total_Records": len(df),
    "Total_Columns": len(df.columns),
    "Feature_Columns": len(features.columns),
    "Unique_Classes": df[label_col].nunique(),
    "Missing_Values": missing,
    "Infinite_Values": infinite,
    "Duplicate_Rows": duplicate_rows,
    "Duplicate_Feature_Vectors": duplicate_features,
    "Conflicting_Feature_Vectors": conflicting_vectors,
    "Constant_Features": len(constant_features),
    "Non_Numeric_Features": len(non_numeric)
}

summary_df = pd.DataFrame(
    summary.items(),
    columns=["Validation_Check", "Result"]
)

summary_df.to_csv(
    REPORT_DIR / "final_validation_summary.csv",
    index=False
)

print("\n9. FINAL VALIDATION SUMMARY")
print("-" * 50)

print(summary_df.to_string(index=False))

# --------------------------------------------------
# FINAL STATUS
# --------------------------------------------------

checks = [
    len(df.columns) == 79,
    df[label_col].nunique() == 15,
    missing == 0,
    infinite == 0,
    duplicate_rows == 0,
    conflicting_vectors == 0,
    len(non_numeric) == 0
]

print("\n" + "=" * 75)

if all(checks):
    print("ALL REQUIRED VALIDATION CHECKS PASSED")
else:
    print("VALIDATION ISSUES FOUND - REVIEW THE RESULTS")

print("=" * 75)
