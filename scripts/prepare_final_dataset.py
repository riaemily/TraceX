
import os
import hashlib
import sqlite3
import pandas as pd
import numpy as np

from pathlib import Path
from collections import Counter

# ============================================================
# TRACEX - FINAL DATASET PREPARATION
# ============================================================

ROOT = Path(r"E:\tracex\project")

RAW_DIR = ROOT / "dataset" / "raw" / "CIC-IDS2017"
REPORT_DIR = ROOT / "dataset" / "reports"
INTERIM_DIR = ROOT / "dataset" / "interim"

# Complete second-pass audit
CONFLICT_GROUP_FILE = (
    REPORT_DIR / "complete_conflict_groups.csv"
)

# Final outputs
FINAL_FILE = INTERIM_DIR / "tracex_final_model_ready.csv"

CONFLICT_FILE = (
    INTERIM_DIR / "tracex_final_conflict_records.csv"
)

INVALID_FILE = (
    INTERIM_DIR / "tracex_final_invalid_records.csv"
)

# Reports
ORIGINAL_DIST_REPORT = (
    REPORT_DIR / "final_original_class_distribution.csv"
)

CONFLICT_DIST_REPORT = (
    REPORT_DIR / "final_conflict_class_distribution.csv"
)

INVALID_DIST_REPORT = (
    REPORT_DIR / "final_invalid_class_distribution.csv"
)

FINAL_DIST_REPORT = (
    REPORT_DIR / "final_class_distribution.csv"
)

SUMMARY_FILE = (
    REPORT_DIR / "final_dataset_preparation_summary.txt"
)

# SQLite database for exact deduplication
DB_FILE = REPORT_DIR / "final_dataset_deduplication.sqlite"

CHUNK_SIZE = 50000


# ============================================================
# STEP 1: CREATE DIRECTORIES AND CHECK INPUTS
# ============================================================

INTERIM_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 75)
print("TRACEX - FINAL DATASET PREPARATION")
print("=" * 75)

if not RAW_DIR.exists():
    raise FileNotFoundError(
        f"Raw dataset folder not found: {RAW_DIR}"
    )

if not CONFLICT_GROUP_FILE.exists():
    raise FileNotFoundError(
        f"Complete conflict report not found: {CONFLICT_GROUP_FILE}"
    )

files = sorted(RAW_DIR.glob("*.csv"))

if len(files) != 8:
    raise ValueError(
        f"Expected 8 original CSV files, found {len(files)}"
    )

# Avoid accidentally appending to outputs from an earlier run.
output_files = [
    FINAL_FILE,
    CONFLICT_FILE,
    INVALID_FILE,
    DB_FILE
]

existing = [
    str(path) for path in output_files
    if path.exists()
]

if existing:
    raise FileExistsError(
        "Previous final-preparation outputs already exist. "
        "Move or rename them before running again:\n"
        + "\n".join(existing)
    )

print("\nOriginal files found:", len(files))


# ============================================================
# STEP 2: READ ORIGINAL DATASET SCHEMA
# ============================================================

header = pd.read_csv(
    files[0],
    encoding="cp1252",
    nrows=0,
    skipinitialspace=True
)

header.columns = header.columns.str.strip()

label_matches = [
    col for col in header.columns
    if col.lower() == "label"
]

if len(label_matches) != 1:
    raise ValueError("Could not identify exactly one Label column.")

label_column = label_matches[0]

feature_columns = [
    col for col in header.columns
    if col.lower() != "label"
]

if len(feature_columns) != 78:
    raise ValueError(
        f"Expected 78 features, found {len(feature_columns)}"
    )

print("Feature columns:", len(feature_columns))
print("Label column:", label_column)


# ============================================================
# STEP 3: LOAD COMPLETE CONFLICT FEATURE KEYS
# ============================================================

print("\nLoading verified conflict groups...")

conflict_groups = pd.read_csv(
    CONFLICT_GROUP_FILE,
    dtype={"Feature_Key": str}
)

if "Feature_Key" not in conflict_groups.columns:
    raise ValueError(
        "Feature_Key column missing from conflict report."
    )

conflict_keys = set(
    conflict_groups["Feature_Key"].dropna().astype(str)
)

if len(conflict_keys) != 697:
    raise ValueError(
        f"Expected 697 unique conflict groups, found {len(conflict_keys)}. "
        "Check the complete conflict audit report."
    )

print("Verified conflict groups loaded:", len(conflict_keys))


# ============================================================
# STEP 4: LABEL NORMALIZATION
# ============================================================

def normalize_label(value):
    """
    Normalize the three Web Attack labels.

    Other labels remain unchanged.
    """

    label = str(value).strip()

    lower_label = label.lower()

    if lower_label.startswith("web attack"):

        if "brute force" in lower_label:
            return "Web Attack Brute Force"

        if "xss" in lower_label:
            return "Web Attack XSS"

        if "sql injection" in lower_label:
            return "Web Attack Sql Injection"

    return label


# ============================================================
# STEP 5: CANONICAL FEATURE REPRESENTATION
# ============================================================

def canonicalize_features(frame):
    """
    Convert numeric features to a consistent float64 format.

    Invalid rows are identified but not imputed.
    """

    numeric = frame[feature_columns].apply(
        pd.to_numeric,
        errors="coerce"
    )

    array = numeric.to_numpy(dtype=np.float64)

    valid_mask = np.isfinite(array).all(axis=1)

    canonical_rows = [None] * len(frame)

    valid_array = array[valid_mask].copy()

    # Normalize negative zero.
    valid_array[valid_array == 0] = 0.0

    for position, row in zip(
        np.flatnonzero(valid_mask),
        valid_array
    ):

        canonical_rows[position] = "|".join(
            float(value).hex()
            for value in row
        )

    return canonical_rows, valid_mask


# ============================================================
# STEP 6: CREATE FEATURE HASH
# ============================================================

def create_feature_key(canonical):
    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


# ============================================================
# STEP 7: INITIALIZE SQLITE DEDUPLICATION DATABASE
# ============================================================

connection = sqlite3.connect(DB_FILE)

connection.execute("""
CREATE TABLE seen_records (
    record_key TEXT PRIMARY KEY,
    feature_key TEXT NOT NULL,
    label TEXT NOT NULL,
    canonical_features TEXT NOT NULL
)
""")

connection.commit()

print("\nSQLite deduplication database initialized.")


# ============================================================
# STEP 8: INITIALIZE COUNTERS
# ============================================================

total_original = 0

total_conflict = 0
total_invalid = 0
total_duplicates = 0
total_final = 0

original_counts = Counter()
conflict_counts = Counter()
invalid_counts = Counter()
final_counts = Counter()

source_row_offsets = Counter()

# These counters distinguish conflict exclusion from invalid
# record exclusion. Conflict matching is performed first.


# ============================================================
# STEP 9: PROCESS ORIGINAL FILES
# ============================================================

print("\nStarting final dataset preparation...")

for file in files:

    print("\n" + "-" * 70)
    print("Processing:", file.name)
    print("-" * 70)

    source_row_offsets[file.name] = 0

    for chunk in pd.read_csv(
        file,
        encoding="cp1252",
        skipinitialspace=True,
        low_memory=False,
        chunksize=CHUNK_SIZE
    ):

        chunk.columns = chunk.columns.str.strip()

        # Normalize labels before counting and saving.
        chunk[label_column] = (
            chunk[label_column]
            .apply(normalize_label)
        )

        total_original += len(chunk)

        original_counts.update(
            chunk[label_column].value_counts().to_dict()
        )

        # Canonicalize all 78 features.
        canonical_rows, valid_mask = canonicalize_features(
            chunk
        )

        conflict_positions = []
        invalid_positions = []
        final_positions = []

        chunk_conflict_counts = Counter()
        chunk_invalid_counts = Counter()

        # ----------------------------------------------------
        # PROCESS EACH RECORD
        # ----------------------------------------------------

        for position in range(len(chunk)):

            row = chunk.iloc[position]

            label = row[label_column]

            # ------------------------------------------------
            # A. INVALID FEATURE RECORD
            # ------------------------------------------------

            if not valid_mask[position]:

                invalid_positions.append(position)
                chunk_invalid_counts[label] += 1

                continue

            # ------------------------------------------------
            # B. CONFLICTING FEATURE VECTOR
            # ------------------------------------------------

            canonical = canonical_rows[position]

            feature_key = create_feature_key(canonical)

            if feature_key in conflict_keys:

                conflict_positions.append(position)
                chunk_conflict_counts[label] += 1

                continue

            # ------------------------------------------------
            # C. EXACT FEATURE + LABEL DEDUPLICATION
            # ------------------------------------------------

            # Hash the canonical feature representation and
            # normalized label together.

            record_content = canonical + "\n" + label

            record_key = hashlib.sha256(
                record_content.encode("utf-8")
            ).hexdigest()

            cursor = connection.execute(
                """
                SELECT canonical_features, label
                FROM seen_records
                WHERE record_key = ?
                """,
                (record_key,)
            )

            existing = cursor.fetchone()

            if existing is not None:

                # Verify the actual values rather than assuming
                # that a matching SHA-256 key proves equality.
                existing_canonical, existing_label = existing

                if (
                    existing_canonical != canonical
                    or existing_label != label
                ):
                    raise RuntimeError(
                        "Hash collision detected during deduplication."
                    )

                total_duplicates += 1

                continue

            connection.execute(
                """
                INSERT INTO seen_records (
                    record_key,
                    feature_key,
                    label,
                    canonical_features
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    record_key,
                    feature_key,
                    label,
                    canonical
                )
            )

            final_positions.append(position)

            final_counts[label] += 1

            total_final += 1

        connection.commit()

        # ----------------------------------------------------
        # D. SAVE CONFLICT RECORDS
        # ----------------------------------------------------

        if conflict_positions:

            conflict_chunk = chunk.iloc[
                conflict_positions
            ].copy()

            conflict_chunk.insert(
                0,
                "Source_Row",
                [
                    source_row_offsets[file.name] + p
                    for p in conflict_positions
                ]
            )

            conflict_chunk.insert(
                0,
                "Source_File",
                file.name
            )

            conflict_chunk.to_csv(
                CONFLICT_FILE,
                mode="a",
                index=False,
                header=not CONFLICT_FILE.exists(),
                encoding="utf-8"
            )

            total_conflict += len(conflict_positions)

            conflict_counts.update(
                chunk_conflict_counts
            )

        # ----------------------------------------------------
        # E. SAVE INVALID RECORDS
        # ----------------------------------------------------

        if invalid_positions:

            invalid_chunk = chunk.iloc[
                invalid_positions
            ].copy()

            invalid_chunk.insert(
                0,
                "Source_Row",
                [
                    source_row_offsets[file.name] + p
                    for p in invalid_positions
                ]
            )

            invalid_chunk.insert(
                0,
                "Source_File",
                file.name
            )

            invalid_chunk.to_csv(
                INVALID_FILE,
                mode="a",
                index=False,
                header=not INVALID_FILE.exists(),
                encoding="utf-8"
            )

            total_invalid += len(invalid_positions)

            invalid_counts.update(
                chunk_invalid_counts
            )

        # ----------------------------------------------------
        # F. SAVE FINAL CLEANED RECORDS
        # ----------------------------------------------------

        if final_positions:

            final_chunk = chunk.iloc[
                final_positions
            ].copy()

            final_chunk.to_csv(
                FINAL_FILE,
                mode="a",
                index=False,
                header=not FINAL_FILE.exists(),
                encoding="utf-8"
            )

        source_row_offsets[file.name] += len(chunk)

    print("Completed:", file.name)


# ============================================================
# STEP 10: VERIFY RECORD COUNT RECONCILIATION
# ============================================================

print("\nChecking record reconciliation...")

accounted_records = (
    total_conflict
    + total_invalid
    + total_duplicates
    + total_final
)

if total_original != accounted_records:

    connection.close()

    raise RuntimeError(
        "Record reconciliation failed!\n"
        f"Original: {total_original}\n"
        f"Accounted: {accounted_records}"
    )


# ============================================================
# STEP 11: VERIFY DEDUPLICATION
# ============================================================

print("\nVerifying final deduplication...")

database_count = connection.execute(
    "SELECT COUNT(*) FROM seen_records"
).fetchone()[0]

if database_count != total_final:

    connection.close()

    raise RuntimeError(
        "Final record count does not match SQLite deduplication count."
    )

connection.close()


# ============================================================
# STEP 12: SAVE CLASS DISTRIBUTION REPORTS
# ============================================================

def save_distribution(counter, output_file, count_name):
    report = pd.DataFrame(
        counter.items(),
        columns=["Label", count_name]
    )

    if not report.empty:

        report["Percentage"] = (
            report[count_name] / report[count_name].sum()
        ) * 100

        report = report.sort_values(
            count_name,
            ascending=False
        )

    report.to_csv(
        output_file,
        index=False
    )


save_distribution(
    original_counts,
    ORIGINAL_DIST_REPORT,
    "Original_Count"
)

save_distribution(
    conflict_counts,
    CONFLICT_DIST_REPORT,
    "Conflict_Records"
)

save_distribution(
    invalid_counts,
    INVALID_DIST_REPORT,
    "Invalid_Records"
)

save_distribution(
    final_counts,
    FINAL_DIST_REPORT,
    "Final_Count"
)


# ============================================================
# STEP 13: FINAL DATASET SUMMARY
# ============================================================

retention_percentage = (
    total_final / total_original * 100
    if total_original else 0
)

summary = f"""
TRACEX - FINAL DATASET PREPARATION SUMMARY
==========================================

SOURCE DATASET
--------------
Original files processed: {len(files)}
Original records: {total_original:,}
Feature columns: {len(feature_columns)}
Classes before processing: {len(original_counts)}

CONFLICT REMOVAL
----------------
Verified conflict groups: {len(conflict_keys):,}
Records excluded as conflicting: {total_conflict:,}

INVALID VALUE HANDLING
----------------------
Records excluded as invalid: {total_invalid:,}

DEDUPLICATION
-------------
Duplicate feature-label records removed: {total_duplicates:,}

FINAL DATASET
-------------
Final records: {total_final:,}
Final classes: {len(final_counts)}
Retention percentage: {retention_percentage:.4f}%

RECORD RECONCILIATION
---------------------
Original records = Conflict records
                 + Invalid records
                 + Duplicate records
                 + Final records

{total_original:,} = {total_conflict:,}
                 + {total_invalid:,}
                 + {total_duplicates:,}
                 + {total_final:,}

Reconciliation passed: YES

DEDUPLICATION VERIFICATION
--------------------------
SQLite unique records: {database_count:,}
Final output records: {total_final:,}

Deduplication verification: PASSED

OUTPUT DATASETS
---------------
{FINAL_FILE}
{CONFLICT_FILE}
{INVALID_FILE}

REPORTS
-------
{ORIGINAL_DIST_REPORT}
{CONFLICT_DIST_REPORT}
{INVALID_DIST_REPORT}
{FINAL_DIST_REPORT}

Original raw datasets were not modified.
Previous intermediate datasets were not modified.
"""

with open(
    SUMMARY_FILE,
    "w",
    encoding="utf-8"
) as file:

    file.write(summary)


# ============================================================
# STEP 14: DISPLAY FINAL RESULTS
# ============================================================

print("\n" + "=" * 75)
print("TRACEX - FINAL DATASET PREPARATION COMPLETED")
print("=" * 75)

print(f"Original records       : {total_original:,}")
print(f"Conflict records       : {total_conflict:,}")
print(f"Invalid records        : {total_invalid:,}")
print(f"Duplicate records      : {total_duplicates:,}")
print(f"Final records          : {total_final:,}")

print(f"\nFinal classes          : {len(final_counts)}")
print(f"Retention percentage  : {retention_percentage:.4f}%")

print("\nRecord reconciliation: PASSED")
print("Deduplication verification: PASSED")

print("\nFinal dataset:")
print(FINAL_FILE)

print("\nReports:")
print(SUMMARY_FILE)
print(FINAL_DIST_REPORT)

print("\nOriginal CIC-IDS2017 files remain unchanged.")
print("Previous datasets remain unchanged.")
