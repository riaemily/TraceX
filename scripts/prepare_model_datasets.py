
# ================================================================
# TRACEX - MACHINE LEARNING DATASET PREPARATION
# Dataset: CIC-IDS2017
#
# Tasks:
# 1. Binary classification
# 2. Multiclass classification
#
# Split:
# Training   : 70%
# Validation : 15%
# Testing    : 15%
#
# Stratified splitting preserves class proportions as closely
# as possible.
#
# Original dataset is NEVER modified.
# No SMOTE, scaling or feature transformation is performed here.
# ================================================================

import pandas as pd
import numpy as np

from pathlib import Path
from sklearn.model_selection import train_test_split
import gc
import json

# ================================================================
# 1. PATH CONFIGURATION
# ================================================================

BASE_DIR = Path(r"E:\tracex\project")

INPUT_FILE = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "feature_preparation"
    / "tracex_feature_prepared.csv"
)

OUTPUT_DIR = (
    BASE_DIR
    / "dataset"
    / "interim"
    / "model_datasets"
)

SPLIT_DIR = OUTPUT_DIR / "splits"

REPORT_DIR = (
    BASE_DIR
    / "dataset"
    / "reports"
    / "model_datasets"
)

SPLIT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

LABEL_COL = "Label"
BINARY_LABEL_COL = "Binary_Label"

RANDOM_STATE = 42

TEST_SIZE = 0.15
VALIDATION_SIZE = 0.15

# ================================================================
# 2. SAFETY CHECK
# ================================================================

print("\n" + "=" * 75)
print("TRACEX - MODEL DATASET PREPARATION")
print("=" * 75)

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"Input dataset not found: {INPUT_FILE}"
    )

output_files = [
    SPLIT_DIR / "train.csv",
    SPLIT_DIR / "validation.csv",
    SPLIT_DIR / "test.csv",
    REPORT_DIR / "split_summary.csv",
    REPORT_DIR / "class_distribution_by_split.csv",
    REPORT_DIR / "class_mapping.json",
    REPORT_DIR / "model_dataset_summary.txt"
]

existing_files = [
    str(path)
    for path in output_files
    if path.exists()
]

if existing_files:
    raise FileExistsError(
        "Previous model dataset outputs already exist.\n"
        "Inspect or back them up before running again:\n"
        + "\n".join(existing_files)
    )

# ================================================================
# 3. LOAD FEATURE-PREPARED DATASET
# ================================================================

print("\nLoading feature-prepared dataset...")

df = pd.read_csv(
    INPUT_FILE,
    low_memory=False
)

if LABEL_COL not in df.columns:
    raise ValueError("Original Label column is missing.")

if BINARY_LABEL_COL in df.columns:
    raise ValueError(
        "Binary_Label already exists. Check the input dataset."
    )

original_records = len(df)

feature_columns = [
    col for col in df.columns
    if col != LABEL_COL
]

original_classes = sorted(
    df[LABEL_COL].unique().tolist()
)

print("\nDataset loaded successfully.")

print("Records:", original_records)
print("Features:", len(feature_columns))
print("Original classes:", len(original_classes))

# ================================================================
# 4. CREATE BINARY CLASSIFICATION LABEL
# ================================================================

print("\n" + "=" * 75)
print("STEP 1 - BINARY CLASSIFICATION LABEL CREATION")
print("=" * 75)

# BENIGN = 0
# All attack classes = 1

df[BINARY_LABEL_COL] = np.where(
    df[LABEL_COL] == "BENIGN",
    0,
    1
).astype("int8")

binary_distribution = (
    df[BINARY_LABEL_COL]
    .value_counts()
    .sort_index()
)

print("\nBinary label mapping:")
print("0 = BENIGN")
print("1 = ATTACK")

print("\nBinary class distribution:")

for label, count in binary_distribution.items():

    name = "BENIGN" if label == 0 else "ATTACK"

    percentage = count / original_records * 100

    print(
        f"{name}: {count:,} ({percentage:.4f}%)"
    )

# ================================================================
# 5. PREPARE STRATIFICATION LABELS
# ================================================================

print("\n" + "=" * 75)
print("STEP 2 - CLASS FREQUENCY CHECK")
print("=" * 75)

class_counts = df[LABEL_COL].value_counts()

print("\nOriginal class frequencies:")

print(class_counts.to_string())

# A class must have at least 3 records for this particular
# three-way stratified split: at least one in each partition.
#
# Our current dataset has 11 records in its rarest class.

if class_counts.min() < 3:

    raise ValueError(
        "At least one class has fewer than 3 records. "
        "A three-way stratified split needs a different strategy."
    )

print("\nAll classes have enough records for the split operation.")

# ================================================================
# 6. CREATE STRATIFIED TRAIN / VALIDATION / TEST SPLITS
# ================================================================

print("\n" + "=" * 75)
print("STEP 3 - STRATIFIED DATASET SPLITTING")
print("=" * 75)

indices = np.arange(original_records)

# First separate the test set.
train_validation_indices, test_indices = train_test_split(
    indices,
    test_size=TEST_SIZE,
    random_state=RANDOM_STATE,
    stratify=df[LABEL_COL].to_numpy()
)

# Calculate validation fraction relative to the remaining
# training + validation records.

validation_fraction = (
    VALIDATION_SIZE / (1 - TEST_SIZE)
)

train_indices, validation_indices = train_test_split(
    train_validation_indices,
    test_size=validation_fraction,
    random_state=RANDOM_STATE,
    stratify=df[LABEL_COL].iloc[
        train_validation_indices
    ].to_numpy()
)

print("\nSplitting completed.")

print("Training records:", len(train_indices))
print("Validation records:", len(validation_indices))
print("Testing records:", len(test_indices))

# ================================================================
# 7. VERIFY SPLIT INTEGRITY
# ================================================================

print("\n" + "=" * 75)
print("STEP 4 - SPLIT INTEGRITY VALIDATION")
print("=" * 75)

# Check that the three index arrays contain no overlap.

train_set = set(train_indices)
validation_set = set(validation_indices)
test_set = set(test_indices)

no_overlap = (
    train_set.isdisjoint(validation_set)
    and train_set.isdisjoint(test_set)
    and validation_set.isdisjoint(test_set)
)

all_records_preserved = (
    len(train_indices)
    + len(validation_indices)
    + len(test_indices)
    == original_records
)

all_classes_in_splits = True

for split_name, split_indices in [
    ("Training", train_indices),
    ("Validation", validation_indices),
    ("Testing", test_indices)
]:

    split_classes = set(
        df[LABEL_COL].iloc[split_indices].unique()
    )

    missing_classes = (
        set(original_classes) - split_classes
    )

    if missing_classes:

        all_classes_in_splits = False

        print(
            f"{split_name} is missing classes:",
            missing_classes
        )

print(
    "No overlapping records:",
    "PASSED" if no_overlap else "FAILED"
)

print(
    "All records accounted for:",
    "PASSED" if all_records_preserved else "FAILED"
)

print(
    "All classes represented in every split:",
    "PASSED" if all_classes_in_splits else "FAILED"
)

if not (
    no_overlap
    and all_records_preserved
    and all_classes_in_splits
):
    raise RuntimeError(
        "Dataset split integrity validation failed."
    )

# ================================================================
# 8. SAVE THE THREE DATASETS
# ================================================================

print("\n" + "=" * 75)
print("STEP 5 - SAVING MODEL DATASETS")
print("=" * 75)

# Both classification tasks use these same split files:
#
# Binary classification target: Binary_Label
# Multiclass classification target: Label
#
# Keeping both targets in each split avoids unnecessary
# duplicate storage.

split_definitions = {
    "train": train_indices,
    "validation": validation_indices,
    "test": test_indices
}

for split_name, split_indices in split_definitions.items():

    output_path = SPLIT_DIR / f"{split_name}.csv"

    print(f"\nSaving {split_name} dataset...")

    df.iloc[split_indices].to_csv(
        output_path,
        index=False
    )

    print("Saved:", output_path)
    print("Records:", len(split_indices))

# ================================================================
# 9. GENERATE CLASS DISTRIBUTION REPORT
# ================================================================

print("\n" + "=" * 75)
print("STEP 6 - CLASS DISTRIBUTION REPORT")
print("=" * 75)

distribution_rows = []

for split_name, split_indices in split_definitions.items():

    split_df = df.iloc[split_indices]

    counts = split_df[LABEL_COL].value_counts()

    for class_name in original_classes:

        count = int(counts.get(class_name, 0))

        percentage = (
            count / len(split_df) * 100
        )

        distribution_rows.append({
            "Split": split_name,
            "Class": class_name,
            "Record_Count": count,
            "Percentage": percentage
        })

distribution_df = pd.DataFrame(
    distribution_rows
)

distribution_df.to_csv(
    REPORT_DIR / "class_distribution_by_split.csv",
    index=False
)

print("\nMulticlass distribution:")

print(
    distribution_df.pivot(
        index="Class",
        columns="Split",
        values="Record_Count"
    ).to_string()
)

# Binary distribution
binary_rows = []

for split_name, split_indices in split_definitions.items():

    split_labels = df[BINARY_LABEL_COL].iloc[split_indices]

    counts = split_labels.value_counts()

    for label in [0, 1]:

        count = int(counts.get(label, 0))

        binary_rows.append({
            "Split": split_name,
            "Binary_Label": label,
            "Traffic_Type": (
                "BENIGN" if label == 0 else "ATTACK"
            ),
            "Record_Count": count,
            "Percentage": count / len(split_indices) * 100
        })

binary_distribution_df = pd.DataFrame(
    binary_rows
)

binary_distribution_df.to_csv(
    REPORT_DIR / "binary_class_distribution_by_split.csv",
    index=False
)

print("\nBinary classification distribution:")

print(binary_distribution_df.to_string(index=False))

# ================================================================
# 10. GENERATE SPLIT SUMMARY
# ================================================================

print("\n" + "=" * 75)
print("STEP 7 - SPLIT SUMMARY")
print("=" * 75)

summary_df = pd.DataFrame([
    {
        "Split": "Training",
        "Records": len(train_indices),
        "Percentage": len(train_indices) / original_records * 100
    },
    {
        "Split": "Validation",
        "Records": len(validation_indices),
        "Percentage": len(validation_indices) / original_records * 100
    },
    {
        "Split": "Testing",
        "Records": len(test_indices),
        "Percentage": len(test_indices) / original_records * 100
    }
])

summary_df.to_csv(
    REPORT_DIR / "split_summary.csv",
    index=False
)

print(summary_df.to_string(index=False))

# ================================================================
# 11. SAVE CLASS MAPPING
# ================================================================

class_mapping = {
    "binary_classification": {
        "0": "BENIGN",
        "1": "ATTACK"
    },
    "multiclass_classification": {
        str(index): class_name
        for index, class_name in enumerate(original_classes)
    },
    "multiclass_original_labels": original_classes,
    "note": (
        "Multiclass numeric mapping is provided for reference. "
        "Use a fitted encoder inside the training pipeline "
        "if numeric labels are required."
    )
}

with open(
    REPORT_DIR / "class_mapping.json",
    "w",
    encoding="utf-8"
) as file:

    json.dump(
        class_mapping,
        file,
        indent=4,
        ensure_ascii=False
    )

# ================================================================
# 12. GENERATE SUMMARY REPORT
# ================================================================

summary = []

summary.append("TRACEX - MODEL DATASET PREPARATION REPORT")
summary.append("=" * 70)

summary.append(f"\nOriginal records: {original_records:,}")
summary.append(f"Features: {len(feature_columns)}")
summary.append(f"Original classes: {len(original_classes)}")

summary.append("\nDATASET SPLITS")
summary.append(summary_df.to_string(index=False))

summary.append("\nBINARY CLASSIFICATION")
summary.append("0 = BENIGN")
summary.append("1 = ATTACK")

summary.append("\nMULTICLASS CLASSIFICATION")
summary.extend([
    f"{index} = {class_name}"
    for index, class_name in enumerate(original_classes)
])

summary.append("\nSPLIT VALIDATION")
summary.append(f"No overlap: {no_overlap}")
summary.append(f"All records preserved: {all_records_preserved}")
summary.append(f"All classes represented: {all_classes_in_splits}")

summary.append("\nOUTPUT LOCATION")
summary.append(str(SPLIT_DIR))

summary_path = REPORT_DIR / "model_dataset_summary.txt"

with open(
    summary_path,
    "w",
    encoding="utf-8"
) as file:

    file.write("\n".join(summary))

# ================================================================
# 13. FINAL STATUS
# ================================================================

print("\n" + "=" * 75)
print("TRACEX - MODEL DATASET PREPARATION COMPLETED")
print("=" * 75)

print("\nBinary classification target:")
print("Binary_Label")

print("\nMulticlass classification target:")
print("Label")

print("\nTraining dataset:")
print(SPLIT_DIR / "train.csv")

print("\nValidation dataset:")
print(SPLIT_DIR / "validation.csv")

print("\nTesting dataset:")
print(SPLIT_DIR / "test.csv")

print("\nReports:")
print(REPORT_DIR)

print("\nOriginal feature-prepared dataset was not modified.")

print("=" * 75)

# ================================================================
# 14. MEMORY CLEANUP
# ================================================================

del df
gc.collect()
