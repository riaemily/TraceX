
from pathlib import Path
from collections import Counter
import pandas as pd
import numpy as np

# ==========================================================
# 1. PATH CONFIGURATION
# ==========================================================

BASE_DIR = Path(r"E:\tracex\project")

DATASET_FILE = (
    BASE_DIR / "dataset" / "interim" / "tracex_cleaned.csv"
)

INTERIM_DIR = BASE_DIR / "dataset" / "interim"
REPORT_DIR = BASE_DIR / "dataset" / "reports"

INTERIM_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Output datasets
MODEL_READY_FILE = (
    INTERIM_DIR / "tracex_model_ready.csv"
)

EXCLUDED_FILE = (
    INTERIM_DIR / "tracex_invalid_records.csv"
)

# Output reports
CLASS_BEFORE_FILE = (
    REPORT_DIR / "class_distribution_before_invalid_removal.csv"
)

CLASS_AFTER_FILE = (
    REPORT_DIR / "class_distribution_after_invalid_removal.csv"
)

CLEANING_REPORT = (
    REPORT_DIR / "invalid_value_cleaning_summary.txt"
)

CHUNK_SIZE = 100_000

# ==========================================================
# 2. CHECK INPUT FILE
# ==========================================================

if not DATASET_FILE.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATASET_FILE}"
    )

print("=" * 75)
print("TRACEX - INVALID VALUE HANDLING")
print("=" * 75)

# ==========================================================
# 3. INITIALIZE COUNTERS
# ==========================================================

total_rows = 0
valid_rows = 0
excluded_rows = 0

missing_cells = 0
infinite_cells = 0

before_counts = Counter()
after_counts = Counter()
excluded_counts = Counter()

feature_columns = None
label_column = None

# ==========================================================
# 4. REMOVE OLD OUTPUT FILES
# ==========================================================

for output_file in [
    MODEL_READY_FILE,
    EXCLUDED_FILE
]:
    if output_file.exists():
        output_file.unlink()

# ==========================================================
# 5. PROCESS DATASET IN CHUNKS
# ==========================================================

for chunk_number, chunk in enumerate(
    pd.read_csv(
        DATASET_FILE,
        encoding="cp1252",
        chunksize=CHUNK_SIZE,
        low_memory=False
    ),
    start=1
):

    chunk.columns = chunk.columns.str.strip()

    if label_column is None:

        label_column = next(
            col for col in chunk.columns
            if col.lower() == "label"
        )

        feature_columns = [
            col for col in chunk.columns
            if col != label_column
        ]

    total_rows += len(chunk)

    # ------------------------------------------------------
    # 6. ORIGINAL CLASS DISTRIBUTION
    # ------------------------------------------------------

    chunk[label_column] = (
        chunk[label_column]
        .astype(str)
        .str.strip()
    )

    before_counts.update(
        chunk[label_column].value_counts().to_dict()
    )

    # ------------------------------------------------------
    # 7. CONVERT FEATURES TO NUMERIC FOR VALIDATION
    # ------------------------------------------------------

    numeric_data = chunk[feature_columns].apply(
        pd.to_numeric,
        errors="coerce"
    )

    # ------------------------------------------------------
    # 8. IDENTIFY MISSING AND INFINITE VALUES
    # ------------------------------------------------------

    missing_mask = numeric_data.isna()

    infinite_mask = pd.DataFrame(
        np.isinf(
            numeric_data.to_numpy(dtype=np.float64)
        ),
        columns=feature_columns,
        index=chunk.index
    )

    missing_cells += int(
        missing_mask.sum().sum()
    )

    infinite_cells += int(
        infinite_mask.sum().sum()
    )

    # A row is invalid if at least one feature
    # contains NaN, positive infinity or negative infinity.

    invalid_mask = (
        missing_mask.any(axis=1)
        | infinite_mask.any(axis=1)
    )

    # ------------------------------------------------------
    # 9. SEPARATE VALID AND INVALID RECORDS
    # ------------------------------------------------------

    invalid_data = chunk.loc[invalid_mask].copy()

    valid_data = chunk.loc[~invalid_mask].copy()

    # ------------------------------------------------------
    # 10. SAVE EXCLUDED RECORDS
    # ------------------------------------------------------

    if not invalid_data.empty:

        invalid_data.to_csv(
            EXCLUDED_FILE,
            mode="a",
            index=False,
            header=not EXCLUDED_FILE.exists()
        )

        excluded_rows += len(invalid_data)

        excluded_counts.update(
            invalid_data[label_column].value_counts().to_dict()
        )

    # ------------------------------------------------------
    # 11. SAVE MODEL-READY RECORDS
    # ------------------------------------------------------

    if not valid_data.empty:

        valid_data.to_csv(
            MODEL_READY_FILE,
            mode="a",
            index=False,
            header=not MODEL_READY_FILE.exists()
        )

        valid_rows += len(valid_data)

        after_counts.update(
            valid_data[label_column].value_counts().to_dict()
        )

    if chunk_number % 5 == 0:

        print(
            f"Processed {total_rows:,} records..."
        )

# ==========================================================
# 12. GENERATE CLASS DISTRIBUTION REPORTS
# ==========================================================

before_df = pd.DataFrame(
    [
        {
            "Label": label,
            "Original_Count": count
        }
        for label, count in before_counts.items()
    ]
).sort_values(
    "Original_Count",
    ascending=False
)

before_df.to_csv(
    CLASS_BEFORE_FILE,
    index=False
)

after_df = pd.DataFrame(
    [
        {
            "Label": label,
            "Original_Count": before_counts.get(label, 0),
            "Excluded_Count": excluded_counts.get(label, 0),
            "Final_Count": after_counts.get(label, 0)
        }
        for label in sorted(before_counts)
    ]
).sort_values(
    "Final_Count",
    ascending=False
)

after_df.to_csv(
    CLASS_AFTER_FILE,
    index=False
)

# ==========================================================
# 13. CALCULATE FINAL STATISTICS
# ==========================================================

retention_percentage = (
    valid_rows / total_rows * 100
)

exclusion_percentage = (
    excluded_rows / total_rows * 100
)

# ==========================================================
# 14. SAVE CLEANING SUMMARY
# ==========================================================

summary = f"""
TRACEX - INVALID VALUE CLEANING SUMMARY

Original dataset:
{DATASET_FILE}

Total original records:
{total_rows:,}

Missing numerical cells:
{missing_cells:,}

Infinite numerical cells:
{infinite_cells:,}

Records excluded:
{excluded_rows:,}

Records retained:
{valid_rows:,}

Retention percentage:
{retention_percentage:.6f}%

Exclusion percentage:
{exclusion_percentage:.6f}%

Validation:
Original records = retained records + excluded records

{total_rows:,} = {valid_rows:,} + {excluded_rows:,}

Output datasets:

Model-ready dataset:
{MODEL_READY_FILE}

Excluded records:
{EXCLUDED_FILE}

Class distribution before:
{CLASS_BEFORE_FILE}

Class distribution after:
{CLASS_AFTER_FILE}

Original dataset was not modified.
"""

CLEANING_REPORT.write_text(
    summary,
    encoding="utf-8"
)

# ==========================================================
# 15. DISPLAY FINAL RESULTS
# ==========================================================

print("\n" + "=" * 75)
print("TRACEX - FINAL INVALID VALUE CLEANING RESULTS")
print("=" * 75)

print("Original records:", f"{total_rows:,}")
print("Missing numerical cells:", f"{missing_cells:,}")
print("Infinite numerical cells:", f"{infinite_cells:,}")

print("Excluded records:", f"{excluded_rows:,}")
print("Retained records:", f"{valid_rows:,}")

print(
    "Retention percentage:",
    f"{retention_percentage:.4f}%"
)

print("\nCLASS DISTRIBUTION AFTER CLEANING")

print(
    after_df[
        ["Label", "Final_Count"]
    ].to_string(index=False)
)

print("\nOUTPUT FILES")

print(MODEL_READY_FILE)
print(EXCLUDED_FILE)
print(CLASS_BEFORE_FILE)
print(CLASS_AFTER_FILE)
print(CLEANING_REPORT)

print("\nInvalid value handling completed.")
print("Original dataset remains unchanged.")
