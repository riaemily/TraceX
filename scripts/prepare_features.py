
# ================================================================
# TRACEX - FEATURE PREPARATION
# Dataset: CIC-IDS2017
#
# Operations:
# 1. Remove constant features
# 2. Identify exact duplicate feature columns
# 3. Retain one representative from duplicate groups
# 4. Preserve all 15 class labels
# 5. Generate feature removal audit
#
# Original dataset is NEVER modified.
# ================================================================

import pandas as pd
import numpy as np

from pathlib import Path
from itertools import combinations
import gc
import hashlib
import json

# ================================================================
# 1. PATH CONFIGURATION
# ================================================================

BASE_DIR = Path(r"E:\tracex\project")

INPUT_FILE = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "tracex_final_model_ready.csv"
)

OUTPUT_DIR = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "feature_preparation"
)

REPORT_DIR = (
    BASE_DIR
    / "dataset"
    / "reports"
    / "feature_preparation"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = OUTPUT_DIR / "tracex_feature_prepared.csv"

REMOVAL_REPORT = REPORT_DIR / "feature_removal_audit.csv"
DUPLICATE_REPORT = REPORT_DIR / "exact_duplicate_feature_groups.csv"
FEATURE_REPORT = REPORT_DIR / "final_feature_list.csv"
SUMMARY_FILE = REPORT_DIR / "feature_preparation_summary.txt"

LABEL_COL = "Label"

# Deterministic preference for retaining the first feature
# in original dataset column order.

# ================================================================
# 2. SAFETY CHECK
# ================================================================

print("\n" + "=" * 75)
print("TRACEX - FEATURE PREPARATION")
print("=" * 75)

existing_outputs = [
    OUTPUT_FILE,
    REMOVAL_REPORT,
    DUPLICATE_REPORT,
    FEATURE_REPORT,
    SUMMARY_FILE
]

existing = [
    str(path)
    for path in existing_outputs
    if path.exists()
]

if existing:
    raise FileExistsError(
        "Previous feature preparation outputs already exist.\n"
        "Inspect or back them up before running this script again:\n"
        + "\n".join(existing)
    )

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"Input dataset not found: {INPUT_FILE}"
    )

# ================================================================
# 3. LOAD DATASET
# ================================================================

print("\nLoading validated dataset...")

df = pd.read_csv(
    INPUT_FILE,
    low_memory=False
)

if LABEL_COL not in df.columns:
    raise ValueError("Label column is missing.")

original_rows = len(df)
original_features = [
    col for col in df.columns
    if col != LABEL_COL
]

print("\nDataset loaded successfully.")
print("Records:", original_rows)
print("Original features:", len(original_features))
print("Classes:", df[LABEL_COL].nunique())

# ================================================================
# 4. IDENTIFY CONSTANT FEATURES
# ================================================================

print("\n" + "=" * 75)
print("STEP 1 - CONSTANT FEATURE IDENTIFICATION")
print("=" * 75)

constant_features = []

for col in original_features:

    unique_count = df[col].nunique(dropna=False)

    if unique_count <= 1:
        constant_features.append(col)

print("Constant features:", len(constant_features))

for col in constant_features:
    print("-", col)

# ================================================================
# 5. REMOVE CONSTANT FEATURES FROM WORKING COPY
# ================================================================

working_features = [
    col for col in original_features
    if col not in constant_features
]

print("\nFeatures after constant removal:", len(working_features))

# ================================================================
# 6. EXACT DUPLICATE COLUMN DETECTION
# ================================================================

print("\n" + "=" * 75)
print("STEP 2 - EXACT DUPLICATE FEATURE DETECTION")
print("=" * 75)

# We use SHA256 fingerprints only to find candidate columns.
# Every candidate pair is then checked using full exact
# pandas Series equality. A hash match alone never removes
# a feature.

def calculate_column_fingerprint(series):

    digest = hashlib.sha256()

    # Process values in chunks to limit temporary memory use.
    chunk_size = 100_000

    for start in range(0, len(series), chunk_size):

        chunk = series.iloc[start:start + chunk_size]

        hashed = pd.util.hash_pandas_object(
            chunk,
            index=False
        )

        digest.update(
            hashed.to_numpy(dtype=np.uint64).tobytes()
        )

    return digest.hexdigest()


fingerprint_groups = {}

print("\nCalculating feature fingerprints...")

for col in working_features:

    fingerprint = calculate_column_fingerprint(df[col])

    fingerprint_groups.setdefault(
        fingerprint,
        []
    ).append(col)

# ================================================================
# 7. VERIFY EXACT DUPLICATE GROUPS
# ================================================================

duplicate_groups = []
duplicate_features_to_remove = set()

for candidate_columns in fingerprint_groups.values():

    if len(candidate_columns) < 2:
        continue

    verified_groups = []

    for col in candidate_columns:

        placed = False

        for group in verified_groups:

            reference = group[0]

            if df[reference].equals(df[col]):
                group.append(col)
                placed = True
                break

        if not placed:
            verified_groups.append([col])

    for group in verified_groups:

        if len(group) > 1:

            # Retain the first column in original order.
            retained = group[0]

            removed = group[1:]

            duplicate_features_to_remove.update(removed)

            duplicate_groups.append({
                "Retained_Feature": retained,
                "Duplicate_Features": " | ".join(removed),
                "Group_Size": len(group),
                "Verification": "Exact full-column equality"
            })

duplicate_groups_df = pd.DataFrame(
    duplicate_groups,
    columns=[
        "Retained_Feature",
        "Duplicate_Features",
        "Group_Size",
        "Verification"
    ]
)

duplicate_groups_df.to_csv(
    DUPLICATE_REPORT,
    index=False
)

print("\nVerified exact duplicate groups:", len(duplicate_groups_df))
print(
    "Duplicate features selected for removal:",
    len(duplicate_features_to_remove)
)

if not duplicate_groups_df.empty:
    print("\nVerified duplicate groups:")
    print(duplicate_groups_df.to_string(index=False))

# ================================================================
# 8. FINAL FEATURE SELECTION
# ================================================================

print("\n" + "=" * 75)
print("STEP 3 - FINAL FEATURE SELECTION")
print("=" * 75)

removed_features = set(constant_features) | duplicate_features_to_remove

final_features = [
    col for col in original_features
    if col not in removed_features
]

print("Original features:", len(original_features))
print("Constant features removed:", len(constant_features))
print(
    "Exact duplicate features removed:",
    len(duplicate_features_to_remove)
)
print("Final features:", len(final_features))

# ================================================================
# 9. FEATURE REMOVAL AUDIT
# ================================================================

audit_rows = []

for col in constant_features:

    audit_rows.append({
        "Feature": col,
        "Removal_Reason": "Constant feature",
        "Retained_Representative": None
    })

for group in duplicate_groups:

    for col in group["Duplicate_Features"].split(" | "):

        audit_rows.append({
            "Feature": col,
            "Removal_Reason": "Exact duplicate feature",
            "Retained_Representative": group["Retained_Feature"]
        })

audit_df = pd.DataFrame(
    audit_rows,
    columns=[
        "Feature",
        "Removal_Reason",
        "Retained_Representative"
    ]
)

audit_df.to_csv(
    REMOVAL_REPORT,
    index=False
)

# ================================================================
# 10. CREATE FEATURE-PREPARED DATASET
# ================================================================

print("\n" + "=" * 75)
print("STEP 4 - CREATING FEATURE-PREPARED DATASET")
print("=" * 75)

final_columns = final_features + [LABEL_COL]

prepared_df = df[final_columns].copy()

prepared_df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("\nPrepared dataset saved:")
print(OUTPUT_FILE)

# ================================================================
# 11. FINAL FEATURE LIST
# ================================================================

feature_list_df = pd.DataFrame({
    "Feature_Number": range(1, len(final_features) + 1),
    "Feature": final_features,
    "Data_Type": [
        str(prepared_df[col].dtype)
        for col in final_features
    ],
    "Unique_Values": [
        prepared_df[col].nunique()
        for col in final_features
    ]
})

feature_list_df.to_csv(
    FEATURE_REPORT,
    index=False
)

# ================================================================
# 12. OUTPUT VALIDATION
# ================================================================

print("\n" + "=" * 75)
print("STEP 5 - OUTPUT VALIDATION")
print("=" * 75)

missing_values = int(
    prepared_df.isna().sum().sum()
)

numeric_features = prepared_df[final_features].select_dtypes(
    include=[np.number]
)

infinite_values = int(
    np.isinf(numeric_features.to_numpy()).sum()
)

duplicate_rows = int(
    prepared_df.duplicated().sum()
)

output_class_count = prepared_df[LABEL_COL].nunique()

output_rows = len(prepared_df)

validation_results = {
    "Record_Count_Preserved": output_rows == original_rows,
    "Feature_Count_Correct": len(final_features) > 0,
    "All_Classes_Preserved": (
        output_class_count == df[LABEL_COL].nunique()
    ),
    "No_Missing_Values": missing_values == 0,
    "No_Infinite_Values": infinite_values == 0,
    "No_Duplicate_Rows": duplicate_rows == 0
}

for check, result in validation_results.items():
    print(
        f"{check}:",
        "PASSED" if result else "FAILED"
    )

# ================================================================
# 13. SUMMARY REPORT
# ================================================================

summary = []

summary.append("TRACEX - FEATURE PREPARATION SUMMARY")
summary.append("=" * 65)

summary.append(f"\nOriginal records: {original_rows:,}")
summary.append(f"Prepared records: {output_rows:,}")

summary.append(
    f"\nOriginal features: {len(original_features)}"
)

summary.append(
    f"Constant features removed: {len(constant_features)}"
)

summary.append(
    f"Exact duplicate features removed: "
    f"{len(duplicate_features_to_remove)}"
)

summary.append(
    f"Final features: {len(final_features)}"
)

summary.append(
    f"\nOriginal classes: {df[LABEL_COL].nunique()}"
)

summary.append(
    f"Prepared classes: {output_class_count}"
)

summary.append(
    f"\nMissing values: {missing_values}"
)

summary.append(
    f"Infinite values: {infinite_values}"
)

summary.append(
    f"Duplicate rows: {duplicate_rows}"
)

summary.append("\nVALIDATION RESULTS")

for check, result in validation_results.items():
    summary.append(
        f"{check}: {'PASSED' if result else 'FAILED'}"
    )

summary.append("\nFINAL FEATURE LIST")

summary.extend(final_features)

summary_path = SUMMARY_FILE

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    file.write("\n".join(summary))

# ================================================================
# 14. FINAL STATUS
# ================================================================

print("\n" + "=" * 75)

if all(validation_results.values()):

    print("TRACEX FEATURE PREPARATION COMPLETED SUCCESSFULLY")

else:

    print("FEATURE PREPARATION COMPLETED WITH VALIDATION ISSUES")

print("=" * 75)

print("\nOriginal features:", len(original_features))
print("Final features:", len(final_features))
print("Records preserved:", output_rows)
print("Classes preserved:", output_class_count)

print("\nPrepared dataset:")
print(OUTPUT_FILE)

print("\nAudit reports:")
print(REPORT_DIR)

print("\nOriginal dataset was not modified.")

print("=" * 75)

# ================================================================
# 15. CLEANUP
# ================================================================

del df
del prepared_df
gc.collect()
