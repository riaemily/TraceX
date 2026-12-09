
from pathlib import Path
from collections import Counter
import pandas as pd

# ==========================================================
# 1. PATH CONFIGURATION
# ==========================================================

BASE_DIR = Path(r"E:\tracex\project")

DATASET_DIR = BASE_DIR / "dataset" / "raw" / "CIC-IDS2017"

REPORT_DIR = BASE_DIR / "dataset" / "reports"

INTERIM_DIR = BASE_DIR / "dataset" / "interim"

VERIFIED_FILE = REPORT_DIR / "verified_conflicting_records.csv"

INTERIM_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

CONFLICT_FREE_FILE = INTERIM_DIR / "tracex_conflict_free.csv"
CLEANED_FILE = INTERIM_DIR / "tracex_cleaned.csv"
CONFLICT_FILE = INTERIM_DIR / "tracex_conflict_records.csv"

BEFORE_REPORT = REPORT_DIR / "class_distribution_before.csv"
AFTER_REPORT = REPORT_DIR / "class_distribution_after.csv"
SUMMARY_FILE = REPORT_DIR / "cleaning_summary.txt"

CHUNK_SIZE = 100_000

# ==========================================================
# 2. CHECK INPUT FILES
# ==========================================================

if not DATASET_DIR.exists():
    raise FileNotFoundError(f"Dataset folder not found: {DATASET_DIR}")

if not VERIFIED_FILE.exists():
    raise FileNotFoundError(
        f"Verified conflict report not found: {VERIFIED_FILE}"
    )

files = sorted(DATASET_DIR.glob("*.csv"))

if not files:
    raise FileNotFoundError("No original CSV files found.")

print("=" * 75)
print("TRACEX - DATASET CLEANING AND PREPARATION")
print("=" * 75)

print("\nOriginal dataset files:", len(files))

# Read original column names
header = pd.read_csv(
    files[0],
    encoding="cp1252",
    nrows=0,
    skipinitialspace=True
)

feature_columns = [
    col.strip()
    for col in header.columns
    if col.strip().lower() != "label"
]

label_column = next(
    col.strip()
    for col in header.columns
    if col.strip().lower() == "label"
)

# ==========================================================
# 3. LOAD VERIFIED CONFLICT GROUPS
# ==========================================================

print("\nLoading verified conflicting records...")

verified = pd.read_csv(
    VERIFIED_FILE,
    encoding="cp1252",
    low_memory=False
)

required_columns = (
    feature_columns + ["Conflict_Group_ID"]
)

missing_columns = [
    col for col in required_columns
    if col not in verified.columns
]

if missing_columns:
    raise ValueError(
        f"Missing columns in verification report: {missing_columns}"
    )

# Convert features to numeric values consistently.
# CIC-IDS2017 flow features are numeric.
verified_features = verified[feature_columns].apply(
    pd.to_numeric,
    errors="coerce"
)

# Hashes identify the verified conflicting feature vectors.
conflict_hashes = set(
    pd.util.hash_pandas_object(
        verified_features,
        index=False
    ).astype("uint64")
)

print("Verified conflict groups:",
      verified["Conflict_Group_ID"].nunique())

print("Unique conflict feature hashes:",
      len(conflict_hashes))

# ==========================================================
# 4. INITIALIZE COUNTERS
# ==========================================================

original_counts = Counter()
conflict_counts = Counter()
conflict_free_counts = Counter()
cleaned_counts = Counter()

total_original = 0
total_conflict = 0
total_conflict_free = 0
total_duplicates = 0

# Global hash set for deduplication.
# Same feature values + same label = duplicate.
seen_records = set()

# ==========================================================
# 5. REMOVE OLD OUTPUT FILES
# ==========================================================

for output_file in [
    CONFLICT_FREE_FILE,
    CLEANED_FILE,
    CONFLICT_FILE
]:
    if output_file.exists():
        output_file.unlink()

# ==========================================================
# 6. PROCESS ORIGINAL DATASET FILES
# ==========================================================

for file in files:

    print("\nProcessing:", file.name)

    for chunk in pd.read_csv(
        file,
        encoding="cp1252",
        skipinitialspace=True,
        low_memory=False,
        chunksize=CHUNK_SIZE
    ):

        chunk.columns = chunk.columns.str.strip()

        # Normalize label text
        chunk[label_column] = (
            chunk[label_column]
            .astype(str)
            .str.strip()
        )

        total_original += len(chunk)

        original_counts.update(
            chunk[label_column].value_counts().to_dict()
        )

        # Convert features to numeric consistently
        numeric_features = chunk[feature_columns].apply(
            pd.to_numeric,
            errors="coerce"
        )

        # Identify verified conflicting feature groups
        row_hashes = pd.util.hash_pandas_object(
            numeric_features,
            index=False
        ).astype("uint64")

        conflict_mask = row_hashes.isin(conflict_hashes)

        conflict_rows = chunk.loc[conflict_mask].copy()

        valid_rows = chunk.loc[~conflict_mask].copy()

        # Save conflict records separately
        if not conflict_rows.empty:

            conflict_rows.to_csv(
                CONFLICT_FILE,
                mode="a",
                index=False,
                header=not CONFLICT_FILE.exists()
            )

            total_conflict += len(conflict_rows)

            conflict_counts.update(
                conflict_rows[label_column].value_counts().to_dict()
            )

        # Save conflict-free dataset before deduplication
        if not valid_rows.empty:

            valid_rows.to_csv(
                CONFLICT_FREE_FILE,
                mode="a",
                index=False,
                header=not CONFLICT_FREE_FILE.exists()
            )

            total_conflict_free += len(valid_rows)

            conflict_free_counts.update(
                valid_rows[label_column].value_counts().to_dict()
            )

            # Prepare the exact feature + label record hash
            valid_numeric_features = valid_rows[
                feature_columns
            ].apply(
                pd.to_numeric,
                errors="coerce"
            )

            dedup_data = valid_numeric_features.copy()

            dedup_data["Label"] = (
                valid_rows[label_column].astype(str).values
            )

            duplicate_hashes = pd.util.hash_pandas_object(
                dedup_data,
                index=False
            ).astype("uint64")

            keep_positions = []

            for position, record_hash in enumerate(duplicate_hashes):

                record_hash = int(record_hash)

                if record_hash not in seen_records:

                    seen_records.add(record_hash)
                    keep_positions.append(position)

            # Retain only first occurrence of each
            # feature + label combination
            cleaned_rows = valid_rows.iloc[keep_positions].copy()

            removed = len(valid_rows) - len(cleaned_rows)

            total_duplicates += removed

            if not cleaned_rows.empty:

                cleaned_rows.to_csv(
                    CLEANED_FILE,
                    mode="a",
                    index=False,
                    header=not CLEANED_FILE.exists()
                )

                cleaned_counts.update(
                    cleaned_rows[label_column].value_counts().to_dict()
                )

    print("Completed:", file.name)

# ==========================================================
# 7. SAVE CLASS DISTRIBUTION REPORTS
# ==========================================================

before_df = pd.DataFrame(
    original_counts.items(),
    columns=["Label", "Original_Count"]
)

before_df = before_df.sort_values(
    "Original_Count",
    ascending=False
)

before_df.to_csv(BEFORE_REPORT, index=False)

after_df = pd.DataFrame(
    [
        {
            "Label": label,
            "Original_Count": original_counts.get(label, 0),
            "Conflict_Records": conflict_counts.get(label, 0),
            "Conflict_Free_Count": conflict_free_counts.get(label, 0),
            "Final_Cleaned_Count": cleaned_counts.get(label, 0)
        }
        for label in sorted(original_counts)
    ]
)

after_df = after_df.sort_values(
    "Final_Cleaned_Count",
    ascending=False
)

after_df.to_csv(AFTER_REPORT, index=False)

# ==========================================================
# 8. FINAL STATISTICS
# ==========================================================

summary = f"""
TRACEX - DATASET CLEANING SUMMARY

Original files processed: {len(files)}

Original total records: {total_original:,}

Records belonging to verified conflicting groups:
{total_conflict:,}

Conflict-free records before deduplication:
{total_conflict_free:,}

Duplicate feature-label records removed:
{total_duplicates:,}

Final cleaned records:
{sum(cleaned_counts.values()):,}

Verification:
Original records = conflict records + conflict-free records

{total_original:,} = {total_conflict:,} + {total_conflict_free:,}

Conflict-free records = final cleaned records + duplicates removed

{total_conflict_free:,} = {sum(cleaned_counts.values()):,} + {total_duplicates:,}

OUTPUT FILES:

{CONFLICT_FREE_FILE}
{CLEANED_FILE}
{CONFLICT_FILE}
{BEFORE_REPORT}
{AFTER_REPORT}

Original raw files were not modified.
"""

SUMMARY_FILE.write_text(summary, encoding="utf-8")

# ==========================================================
# 9. DISPLAY FINAL RESULTS
# ==========================================================

print("\n" + "=" * 75)
print("TRACEX - FINAL CLEANING RESULTS")
print("=" * 75)

print("Original records:", f"{total_original:,}")
print("Conflict records:", f"{total_conflict:,}")
print("Conflict-free records:", f"{total_conflict_free:,}")
print("Duplicate records removed:", f"{total_duplicates:,}")
print("Final cleaned records:", f"{sum(cleaned_counts.values()):,}")

print("\nOutput files:")
print(CONFLICT_FREE_FILE)
print(CLEANED_FILE)
print(CONFLICT_FILE)
print(BEFORE_REPORT)
print(AFTER_REPORT)
print(SUMMARY_FILE)

print("\nDataset cleaning completed.")
print("Original raw dataset remains unchanged.")
