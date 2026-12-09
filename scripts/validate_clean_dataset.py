
from pathlib import Path
from collections import Counter
import pandas as pd
import numpy as np

# =====================================================
# 1. PATH CONFIGURATION
# =====================================================

BASE_DIR = Path(r"E:\tracex\project")

DATASET_FILE = (
    BASE_DIR / "dataset" / "interim" / "tracex_cleaned.csv"
)

REPORT_DIR = BASE_DIR / "dataset" / "reports"

REPORT_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 100_000

# =====================================================
# 2. CHECK DATASET
# =====================================================

if not DATASET_FILE.exists():
    raise FileNotFoundError(
        f"Cleaned dataset not found: {DATASET_FILE}"
    )

print("=" * 75)
print("TRACEX - CLEANED DATASET VALIDATION")
print("=" * 75)

# =====================================================
# 3. READ DATASET IN CHUNKS
# =====================================================

total_rows = 0
missing_counts = Counter()
infinite_counts = Counter()
label_counts = Counter()
data_types = None

duplicate_count = 0
seen_hashes = set()

feature_columns = None
label_column = None
schema_columns = None

numeric_rows = 0
non_numeric_counts = Counter()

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

    if schema_columns is None:
        schema_columns = list(chunk.columns)

        label_column = next(
            c for c in schema_columns
            if c.lower() == "label"
        )

        feature_columns = [
            c for c in schema_columns
            if c != label_column
        ]

        data_types = chunk.dtypes.astype(str).to_dict()

    elif list(chunk.columns) != schema_columns:
        raise ValueError(
            f"Column mismatch in chunk {chunk_number}"
        )

    total_rows += len(chunk)

    # ---------------------------------------------
    # Missing values
    # ---------------------------------------------

    missing_counts.update(
        chunk.isna().sum().to_dict()
    )

    # ---------------------------------------------
    # Label distribution
    # ---------------------------------------------

    chunk[label_column] = (
        chunk[label_column]
        .astype(str)
        .str.strip()
    )

    label_counts.update(
        chunk[label_column].value_counts().to_dict()
    )

    # ---------------------------------------------
    # Numeric feature validation
    # ---------------------------------------------

    numeric_data = chunk[feature_columns].apply(
        pd.to_numeric,
        errors="coerce"
    )

    numeric_rows += len(numeric_data)

    for col in feature_columns:

        invalid = (
            numeric_data[col].isna()
            & chunk[col].notna()
        ).sum()

        if invalid:
            non_numeric_counts[col] += int(invalid)

        infinite = np.isinf(
            numeric_data[col].to_numpy(
                dtype=np.float64,
                na_value=np.nan
            )
        ).sum()

        if infinite:
            infinite_counts[col] += int(infinite)

    # ---------------------------------------------
    # Exact duplicate validation
    # ---------------------------------------------

    # Hash all feature columns + label.
    # Deduplication is global across chunks.

    duplicate_data = numeric_data.copy()

    duplicate_data["Label"] = (
        chunk[label_column].values
    )

    hashes = pd.util.hash_pandas_object(
        duplicate_data,
        index=False
    )

    for value in hashes:

        value = int(value)

        if value in seen_hashes:
            duplicate_count += 1
        else:
            seen_hashes.add(value)

    if chunk_number % 5 == 0:
        print(
            f"Processed {total_rows:,} records..."
        )

# =====================================================
# 4. SAVE REPORTS
# =====================================================

class_df = pd.DataFrame(
    label_counts.items(),
    columns=["Label", "Count"]
).sort_values(
    "Count",
    ascending=False
)

class_df["Percentage"] = (
    class_df["Count"] / total_rows * 100
)

class_df.to_csv(
    REPORT_DIR / "validation_class_distribution.csv",
    index=False
)

missing_df = pd.DataFrame(
    missing_counts.items(),
    columns=["Column", "Missing_Count"]
)

missing_df.to_csv(
    REPORT_DIR / "validation_missing_values.csv",
    index=False
)

infinite_df = pd.DataFrame(
    infinite_counts.items(),
    columns=["Column", "Infinite_Count"]
)

infinite_df.to_csv(
    REPORT_DIR / "validation_infinite_values.csv",
    index=False
)

non_numeric_df = pd.DataFrame(
    non_numeric_counts.items(),
    columns=["Column", "Non_Numeric_Count"]
)

non_numeric_df.to_csv(
    REPORT_DIR / "validation_non_numeric_values.csv",
    index=False
)

# =====================================================
# 5. FINAL SUMMARY
# =====================================================

total_missing = sum(missing_counts.values())
total_infinite = sum(infinite_counts.values())
total_non_numeric = sum(non_numeric_counts.values())

summary = f"""
TRACEX - DATASET VALIDATION REPORT

Dataset: {DATASET_FILE}

Total records: {total_rows:,}

Total columns: {len(schema_columns)}
Feature columns: {len(feature_columns)}
Label column: {label_column}

Unique classes: {len(label_counts)}

Exact duplicate feature-label records:
{duplicate_count:,}

Missing values:
{total_missing:,}

Infinite values:
{total_infinite:,}

Non-numeric feature values:
{total_non_numeric:,}

Class distribution:
{class_df.to_string(index=False)}

Column data types:
{data_types}
"""

summary_path = (
    REPORT_DIR / "dataset_validation_summary.txt"
)

summary_path.write_text(
    summary,
    encoding="utf-8"
)

# =====================================================
# 6. DISPLAY RESULTS
# =====================================================

print("\n" + "=" * 75)
print("FINAL DATASET VALIDATION RESULTS")
print("=" * 75)

print("Total records:", f"{total_rows:,}")
print("Total columns:", len(schema_columns))
print("Feature columns:", len(feature_columns))
print("Unique classes:", len(label_counts))

print("Exact duplicate records:", f"{duplicate_count:,}")
print("Missing values:", f"{total_missing:,}")
print("Infinite values:", f"{total_infinite:,}")
print("Non-numeric feature values:", f"{total_non_numeric:,}")

print("\nCLASS DISTRIBUTION")
print(class_df.to_string(index=False))

print("\nReports saved in:", REPORT_DIR)

print("\nDataset validation completed.")
