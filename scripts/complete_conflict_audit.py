
import sqlite3
import hashlib
import pandas as pd
import numpy as np

from pathlib import Path
from collections import Counter

# ============================================================
# TRACEX - COMPLETE SECOND-PASS CONFLICT AUDIT
# ============================================================

ROOT = Path(r"E:\tracex\project")

RAW_DIR = ROOT / "dataset" / "raw" / "CIC-IDS2017"
REPORT_DIR = ROOT / "dataset" / "reports"

VERIFIED_FILE = REPORT_DIR / "verified_conflicting_records.csv"

DB_FILE = REPORT_DIR / "complete_conflict_audit.sqlite"

GROUP_REPORT = REPORT_DIR / "complete_conflict_groups.csv"
RECORD_REPORT = REPORT_DIR / "complete_conflict_records.csv"
SUMMARY_REPORT = REPORT_DIR / "complete_conflict_audit_summary.txt"
COMPARISON_REPORT = REPORT_DIR / "previous_vs_new_conflicts.csv"
PAIR_REPORT = REPORT_DIR / "conflict_label_pair_distribution.csv"

CHUNK_SIZE = 50000

REPORT_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# STEP 1: CHECK ORIGINAL FILES
# ============================================================

print("=" * 75)
print("TRACEX - COMPLETE SECOND-PASS CONFLICT AUDIT")
print("=" * 75)

if not RAW_DIR.exists():
    raise FileNotFoundError(
        f"Raw dataset folder not found: {RAW_DIR}"
    )

files = sorted(RAW_DIR.glob("*.csv"))

if len(files) != 8:
    raise ValueError(
        f"Expected 8 original CSV files, found {len(files)}"
    )

print("\nOriginal files found:", len(files))


# ============================================================
# STEP 2: READ DATASET SCHEMA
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


# ============================================================
# STEP 3: INITIALIZE SQLITE DATABASE
# ============================================================

# Remove only the previous audit database.
# This does not affect the original dataset or other reports.

if DB_FILE.exists():
    DB_FILE.unlink()

connection = sqlite3.connect(DB_FILE)

connection.execute("""
CREATE TABLE traffic_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    feature_key TEXT NOT NULL,
    label TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_row INTEGER NOT NULL,
    feature_values TEXT NOT NULL
)
""")

connection.execute("""
CREATE INDEX idx_feature_key
ON traffic_records(feature_key)
""")

connection.commit()


# ============================================================
# STEP 4: CANONICALIZE FEATURE VALUES
# ============================================================

def canonicalize_features(frame):
    """
    Convert all feature values into a consistent float64 format.

    Rows containing missing or infinite feature values are
    excluded from exact numeric comparison.

    They are not imputed or replaced.
    """

    numeric = frame[feature_columns].apply(
        pd.to_numeric,
        errors="coerce"
    )

    array = numeric.to_numpy(dtype=np.float64)

    valid_mask = np.isfinite(array).all(axis=1)

    canonical_rows = [None] * len(frame)

    valid_array = array[valid_mask].copy()

    # Normalize -0.0 and +0.0 to the same representation.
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
# STEP 5: CREATE FEATURE HASH
# ============================================================

def create_feature_key(canonical):
    """
    Generate SHA-256 key from canonical feature values.

    Hashes are used for grouping candidates.
    Actual feature values are verified separately.
    """

    return hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


# ============================================================
# STEP 6: PROCESS ALL ORIGINAL FILES
# ============================================================

total_rows = 0
total_valid_rows = 0
total_invalid_rows = 0

source_row_offsets = Counter()

print("\nLoading original records into SQLite...")

for file in files:

    print("\nProcessing:", file.name)

    source_row_offsets[file.name] = 0

    for chunk in pd.read_csv(
        file,
        encoding="cp1252",
        skipinitialspace=True,
        low_memory=False,
        chunksize=CHUNK_SIZE
    ):

        chunk.columns = chunk.columns.str.strip()

        # Normalize labels without changing their meaning.
        chunk[label_column] = (
            chunk[label_column]
            .astype(str)
            .str.strip()
        )

        canonical_rows, valid_mask = canonicalize_features(
            chunk
        )

        invalid_count = int((~valid_mask).sum())

        total_invalid_rows += invalid_count

        records = []

        for position, canonical in enumerate(canonical_rows):

            # Invalid records are not used in numeric
            # feature-vector conflict comparison.
            if canonical is None:
                continue

            label = chunk.iloc[position][label_column]

            feature_key = create_feature_key(canonical)

            original_row = (
                source_row_offsets[file.name] + position
            )

            records.append((
                feature_key,
                label,
                file.name,
                original_row,
                canonical
            ))

        if records:

            connection.executemany(
                """
                INSERT INTO traffic_records (
                    feature_key,
                    label,
                    source_file,
                    source_row,
                    feature_values
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                records
            )

        connection.commit()

        source_row_offsets[file.name] += len(chunk)

        total_rows += len(chunk)
        total_valid_rows += int(valid_mask.sum())

    print("Completed:", file.name)

print("\nOriginal records scanned:", f"{total_rows:,}")
print("Valid records indexed:", f"{total_valid_rows:,}")
print("Invalid records excluded from comparison:",
      f"{total_invalid_rows:,}")


# ============================================================
# STEP 7: IDENTIFY CONFLICTING FEATURE VECTORS
# ============================================================

print("\nIdentifying feature vectors with multiple labels...")

conflict_query = """
SELECT
    feature_key,
    COUNT(*) AS record_count,
    COUNT(DISTINCT label) AS label_count
FROM traffic_records
GROUP BY feature_key
HAVING COUNT(DISTINCT label) > 1
"""

conflict_candidates = pd.read_sql_query(
    conflict_query,
    connection
)

print(
    "Candidate conflicting feature groups:",
    len(conflict_candidates)
)


# ============================================================
# STEP 8: VERIFY ACTUAL FEATURE EQUALITY
# ============================================================

print("\nVerifying actual feature values...")

group_results = []
record_results = []

verification_failures = 0

verified_group_id = 0

for _, candidate in conflict_candidates.iterrows():

    feature_key = candidate["feature_key"]

    group = pd.read_sql_query(
        """
        SELECT
            label,
            source_file,
            source_row,
            feature_values
        FROM traffic_records
        WHERE feature_key = ?
        """,
        connection,
        params=(feature_key,)
    )

    # Verify the complete canonical representation.
    if group["feature_values"].nunique() != 1:

        verification_failures += 1
        continue

    verified_group_id += 1

    labels = sorted(
        group["label"].astype(str).unique().tolist()
    )

    record_count = len(group)

    group_results.append({
        "Conflict_Group_ID": verified_group_id,
        "Feature_Key": feature_key,
        "Record_Count": record_count,
        "Number_of_Labels": len(labels),
        "Labels": " | ".join(labels),
        "Extra_Occurrences": record_count - 1
    })

    for _, row in group.iterrows():

        record_results.append({
            "Conflict_Group_ID": verified_group_id,
            "Feature_Key": feature_key,
            "Label": row["label"],
            "Source_File": row["source_file"],
            "Source_Row": row["source_row"]
        })


# ============================================================
# STEP 9: SAVE GROUP AND RECORD REPORTS
# ============================================================

group_report = pd.DataFrame(
    group_results,
    columns=[
        "Conflict_Group_ID",
        "Feature_Key",
        "Record_Count",
        "Number_of_Labels",
        "Labels",
        "Extra_Occurrences"
    ]
)

record_report = pd.DataFrame(
    record_results,
    columns=[
        "Conflict_Group_ID",
        "Feature_Key",
        "Label",
        "Source_File",
        "Source_Row"
    ]
)

group_report.to_csv(
    GROUP_REPORT,
    index=False
)

record_report.to_csv(
    RECORD_REPORT,
    index=False
)


# ============================================================
# STEP 10: LABEL-PAIR ANALYSIS
# ============================================================

print("\nAnalyzing conflicting label combinations...")

pair_counts = Counter()

for _, group in group_report.iterrows():

    labels = sorted(group["Labels"].split(" | "))

    for i in range(len(labels)):

        for j in range(i + 1, len(labels)):

            pair_counts[(labels[i], labels[j])] += 1

pair_results = []

for (label1, label2), count in pair_counts.items():

    pair_results.append({
        "Label_1": label1,
        "Label_2": label2,
        "Conflicting_Groups": count
    })

pair_report = pd.DataFrame(
    pair_results,
    columns=[
        "Label_1",
        "Label_2",
        "Conflicting_Groups"
    ]
)

pair_report.to_csv(
    PAIR_REPORT,
    index=False
)

print("\nLabel pair distribution:")

if not pair_report.empty:
    print(pair_report.to_string(index=False))
else:
    print("No conflicting label pairs found.")


# ============================================================
# STEP 11: COMPARE WITH PREVIOUS VERIFIED REPORT
# ============================================================

print("\nComparing with earlier verified conflict report...")

comparison_rows = []

previous_groups = 0
previous_keys = set()

if VERIFIED_FILE.exists():

    previous = pd.read_csv(
        VERIFIED_FILE,
        encoding="cp1252",
        low_memory=False
    )

    previous.columns = previous.columns.str.strip()

    missing_columns = [
        col for col in feature_columns
        if col not in previous.columns
    ]

    if missing_columns:
        raise ValueError(
            "Earlier verification report is missing features: "
            + str(missing_columns)
        )

    previous_numeric = previous[
        feature_columns
    ].apply(
        pd.to_numeric,
        errors="coerce"
    )

    previous_array = previous_numeric.to_numpy(
        dtype=np.float64
    )

    previous_valid_mask = np.isfinite(
        previous_array
    ).all(axis=1)

    previous_array = previous_array[
        previous_valid_mask
    ].copy()

    previous_array[previous_array == 0] = 0.0

    previous_canonical = [
        "|".join(float(value).hex() for value in row)
        for row in previous_array
    ]

    previous_keys = {
        create_feature_key(value)
        for value in previous_canonical
    }

    previous_groups = len(previous_keys)

    new_keys = set(
        group_report["Feature_Key"].tolist()
    )

    for key in sorted(previous_keys | new_keys):

        in_previous = key in previous_keys
        in_new = key in new_keys

        if in_previous and in_new:
            status = "IN_BOTH"

        elif in_previous:
            status = "PREVIOUS_ONLY"

        else:
            status = "NEWLY_IDENTIFIED"

        comparison_rows.append({
            "Feature_Key": key,
            "Present_In_Previous_Report": in_previous,
            "Present_In_New_Audit": in_new,
            "Status": status
        })

    pd.DataFrame(
        comparison_rows
    ).to_csv(
        COMPARISON_REPORT,
        index=False
    )

    print("Previous unique feature vectors:", previous_groups)

else:

    print(
        "Previous verified report not found. "
        "Comparison skipped."
    )


# ============================================================
# STEP 12: CALCULATE FINAL STATISTICS
# ============================================================

total_conflict_records = len(record_report)

extra_occurrences = sum(
    group["Extra_Occurrences"]
    for group in group_results
)

new_group_count = len(group_report)

if comparison_rows:

    comparison_df = pd.DataFrame(comparison_rows)

    both_count = int(
        (comparison_df["Status"] == "IN_BOTH").sum()
    )

    previous_only_count = int(
        (comparison_df["Status"] == "PREVIOUS_ONLY").sum()
    )

    newly_identified_count = int(
        (comparison_df["Status"] == "NEWLY_IDENTIFIED").sum()
    )

else:

    both_count = 0
    previous_only_count = 0
    newly_identified_count = 0


# ============================================================
# STEP 13: SAVE SUMMARY REPORT
# ============================================================

summary = f"""
TRACEX - COMPLETE SECOND-PASS CONFLICT AUDIT
=============================================

SOURCE DATASET
--------------
Original files: {len(files)}
Original records scanned: {total_rows:,}
Feature columns: {len(feature_columns)}

INVALID RECORD ANALYSIS
-----------------------
Valid records indexed: {total_valid_rows:,}
Invalid records excluded from exact comparison:
{total_invalid_rows:,}

CONFLICT INVESTIGATION
----------------------
Candidate conflicting groups:
{len(conflict_candidates):,}

Verified conflicting groups:
{verified_group_id:,}

Records in verified conflicting groups:
{total_conflict_records:,}

Extra occurrences:
{extra_occurrences:,}

Feature verification failures:
{verification_failures:,}

PREVIOUS REPORT COMPARISON
--------------------------
Previous unique feature vectors:
{previous_groups:,}

Groups present in both:
{both_count:,}

Previous-only groups:
{previous_only_count:,}

Newly identified groups:
{newly_identified_count:,}

OUTPUT REPORTS
--------------
{GROUP_REPORT}
{RECORD_REPORT}
{PAIR_REPORT}
{COMPARISON_REPORT}

AUDIT DATABASE
--------------
{DB_FILE}

IMPORTANT
---------
Original raw files were not modified.
No records were deleted.
Invalid records were excluded only from exact numeric comparison.
All reported conflicting groups passed canonical feature verification.
"""

with open(
    SUMMARY_REPORT,
    "w",
    encoding="utf-8"
) as file:

    file.write(summary)


# ============================================================
# STEP 14: CLOSE DATABASE
# ============================================================

connection.close()


# ============================================================
# STEP 15: DISPLAY FINAL RESULTS
# ============================================================

print("\n" + "=" * 75)
print("COMPLETE CONFLICT AUDIT FINISHED")
print("=" * 75)

print("Original records scanned:",
      f"{total_rows:,}")

print("Invalid records excluded:",
      f"{total_invalid_rows:,}")

print("Valid records indexed:",
      f"{total_valid_rows:,}")

print("Verified conflicting groups:",
      f"{verified_group_id:,}")

print("Records in conflicting groups:",
      f"{total_conflict_records:,}")

print("Extra occurrences:",
      f"{extra_occurrences:,}")

print("Verification failures:",
      verification_failures)

print("\nPrevious vs new audit:")

print("Groups in both:", both_count)
print("Previous only:", previous_only_count)
print("Newly identified:", newly_identified_count)

print("\nGenerated reports:")

print(GROUP_REPORT)
print(RECORD_REPORT)
print(PAIR_REPORT)
print(COMPARISON_REPORT)
print(SUMMARY_REPORT)

print("\nAudit database:")
print(DB_FILE)

print("\nOriginal CIC-IDS2017 files remain unchanged.")
print("No records were removed.")
