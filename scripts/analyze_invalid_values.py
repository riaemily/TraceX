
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

REPORT_DIR = BASE_DIR / "dataset" / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 100_000

# Output files
FEATURE_REPORT = REPORT_DIR / "invalid_values_by_feature.csv"
LABEL_REPORT = REPORT_DIR / "invalid_values_by_label.csv"
ROW_REPORT = REPORT_DIR / "invalid_rows_summary.csv"
SAMPLE_REPORT = REPORT_DIR / "invalid_values_samples.csv"
SUMMARY_REPORT = REPORT_DIR / "invalid_values_analysis_summary.txt"

# ==========================================================
# 2. CHECK INPUT DATASET
# ==========================================================

if not DATASET_FILE.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATASET_FILE}"
    )

print("=" * 75)
print("TRACEX - INVALID NUMERICAL VALUE ANALYSIS")
print("=" * 75)

# ==========================================================
# 3. INITIALIZE COUNTERS
# ==========================================================

feature_missing = Counter()
feature_infinite = Counter()

label_missing = Counter()
label_infinite = Counter()

invalid_row_counts = Counter()

total_rows = 0
total_missing = 0
total_infinite = 0
total_invalid_rows = 0

sample_records = []

feature_columns = None
label_column = None

# ==========================================================
# 4. READ DATASET IN CHUNKS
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

    # Convert features to numeric for analysis.
    # Original CSV remains unchanged.
    numeric_data = chunk[feature_columns].apply(
        pd.to_numeric,
        errors="coerce"
    )

    # ------------------------------------------------------
    # 5. IDENTIFY MISSING VALUES
    # ------------------------------------------------------

    missing_mask = numeric_data.isna()

    missing_counts = missing_mask.sum()

    feature_missing.update(
        missing_counts.to_dict()
    )

    chunk_missing = int(missing_mask.sum().sum())

    total_missing += chunk_missing

    # ------------------------------------------------------
    # 6. IDENTIFY INFINITE VALUES
    # ------------------------------------------------------

    infinite_mask = pd.DataFrame(
        np.isinf(
            numeric_data.to_numpy(dtype=np.float64)
        ),
        columns=feature_columns,
        index=chunk.index
    )

    infinite_counts = infinite_mask.sum()

    feature_infinite.update(
        infinite_counts.to_dict()
    )

    chunk_infinite = int(infinite_mask.sum().sum())

    total_infinite += chunk_infinite

    # ------------------------------------------------------
    # 7. IDENTIFY AFFECTED ROWS
    # ------------------------------------------------------

    invalid_mask = (
        missing_mask.any(axis=1)
        | infinite_mask.any(axis=1)
    )

    affected_rows = chunk.loc[invalid_mask].copy()

    total_invalid_rows += len(affected_rows)

    # Count invalid rows by attack label
    labels = (
        affected_rows[label_column]
        .astype(str)
        .str.strip()
    )

    label_row_counts = labels.value_counts()

    invalid_row_counts.update(
        label_row_counts.to_dict()
    )

    # ------------------------------------------------------
    # 8. INVALID VALUES BY ATTACK LABEL
    # ------------------------------------------------------

    for label in labels.unique():

        label_mask = (
            affected_rows[label_column]
            .astype(str)
            .str.strip() == label
        )

        selected_indices = affected_rows.index[label_mask]

        corresponding_missing = missing_mask.loc[
            selected_indices
        ]

        corresponding_infinite = infinite_mask.loc[
            selected_indices
        ]

        label_missing[label] += int(
            corresponding_missing.sum().sum()
        )

        label_infinite[label] += int(
            corresponding_infinite.sum().sum()
        )

    # ------------------------------------------------------
    # 9. COLLECT EXAMPLE RECORDS
    # ------------------------------------------------------

    if len(sample_records) < 100:

        for index in affected_rows.index:

            if len(sample_records) >= 100:
                break

            record = {
                "Chunk_Number": chunk_number,
                "Label": str(chunk.loc[index, label_column]),
                "Missing_Features": [],
                "Infinite_Features": []
            }

            for col in feature_columns:

                if missing_mask.loc[index, col]:
                    record["Missing_Features"].append(col)

                if infinite_mask.loc[index, col]:
                    record["Infinite_Features"].append(col)

            record["Missing_Features"] = ", ".join(
                record["Missing_Features"]
            )

            record["Infinite_Features"] = ", ".join(
                record["Infinite_Features"]
            )

            sample_records.append(record)

    if chunk_number % 5 == 0:
        print(
            f"Processed {total_rows:,} records..."
        )

# ==========================================================
# 10. FEATURE-LEVEL REPORT
# ==========================================================

feature_report = pd.DataFrame([
    {
        "Feature": col,
        "Missing_Values": feature_missing[col],
        "Infinite_Values": feature_infinite[col],
        "Total_Invalid_Values": (
            feature_missing[col] + feature_infinite[col]
        )
    }
    for col in feature_columns
])

feature_report = feature_report.sort_values(
    "Total_Invalid_Values",
    ascending=False
)

feature_report.to_csv(
    FEATURE_REPORT,
    index=False
)

# ==========================================================
# 11. LABEL-LEVEL REPORT
# ==========================================================

all_labels = set(label_missing) | set(label_infinite)

label_report = pd.DataFrame([
    {
        "Label": label,
        "Missing_Values": label_missing[label],
        "Infinite_Values": label_infinite[label],
        "Affected_Rows": invalid_row_counts[label]
    }
    for label in sorted(all_labels)
])

label_report = label_report.sort_values(
    "Affected_Rows",
    ascending=False
)

label_report.to_csv(
    LABEL_REPORT,
    index=False
)

# ==========================================================
# 12. INVALID ROW SUMMARY
# ==========================================================

row_report = pd.DataFrame(
    invalid_row_counts.items(),
    columns=["Label", "Affected_Rows"]
)

row_report = row_report.sort_values(
    "Affected_Rows",
    ascending=False
)

row_report.to_csv(
    ROW_REPORT,
    index=False
)

# ==========================================================
# 13. SAVE SAMPLE RECORDS
# ==========================================================

sample_df = pd.DataFrame(sample_records)

sample_df.to_csv(
    SAMPLE_REPORT,
    index=False
)

# ==========================================================
# 14. FINAL SUMMARY
# ==========================================================

missing_percentage = (
    total_missing / (total_rows * len(feature_columns)) * 100
)

infinite_percentage = (
    total_infinite / (total_rows * len(feature_columns)) * 100
)

affected_percentage = (
    total_invalid_rows / total_rows * 100
)

summary = f"""
TRACEX - INVALID VALUE ANALYSIS REPORT

Dataset: {DATASET_FILE}

Total records: {total_rows:,}
Total features: {len(feature_columns)}

Total missing values: {total_missing:,}
Missing value percentage: {missing_percentage:.6f}%

Total infinite values: {total_infinite:,}
Infinite value percentage: {infinite_percentage:.6f}%

Rows containing at least one invalid value:
{total_invalid_rows:,}

Percentage of affected rows:
{affected_percentage:.6f}%

NOTE:
Missing and infinite counts are feature-cell counts.
Affected row counts count each row only once.

FEATURE REPORT:
{FEATURE_REPORT}

LABEL REPORT:
{LABEL_REPORT}

ROW REPORT:
{ROW_REPORT}

SAMPLE REPORT:
{SAMPLE_REPORT}
"""

SUMMARY_REPORT.write_text(
    summary,
    encoding="utf-8"
)

# ==========================================================
# 15. DISPLAY FINAL RESULTS
# ==========================================================

print("\n" + "=" * 75)
print("FINAL INVALID VALUE ANALYSIS")
print("=" * 75)

print("Total records:", f"{total_rows:,}")
print("Total features:", len(feature_columns))

print("Missing values:", f"{total_missing:,}")
print("Infinite values:", f"{total_infinite:,}")

print(
    "Rows containing invalid values:",
    f"{total_invalid_rows:,}"
)

print(
    "Affected row percentage:",
    f"{affected_percentage:.6f}%"
)

print("\nFEATURES WITH INVALID VALUES")

print(
    feature_report[
        feature_report["Total_Invalid_Values"] > 0
    ].to_string(index=False)
)

print("\nINVALID VALUES BY ATTACK LABEL")

print(label_report.to_string(index=False))

print("\nReports saved in:", REPORT_DIR)

print("\nInvalid value analysis completed.")
print("Original dataset was not modified.")
