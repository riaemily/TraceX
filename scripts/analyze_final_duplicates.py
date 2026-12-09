
import os
import pandas as pd
import numpy as np

# ============================================================
# TRACEX - FINAL DUPLICATE FEATURE VECTOR INVESTIGATION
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

GROUP_REPORT = os.path.join(
    REPORT_DIR,
    "duplicate_feature_groups.csv"
)

RECORD_REPORT = os.path.join(
    REPORT_DIR,
    "duplicate_feature_records.csv"
)

CONFLICT_REPORT = os.path.join(
    REPORT_DIR,
    "duplicate_label_conflicts.csv"
)

SUMMARY_REPORT = os.path.join(
    REPORT_DIR,
    "duplicate_investigation_summary.txt"
)


# ============================================================
# STEP 1: LOAD DATASET
# ============================================================

print("=" * 70)
print("TRACEX - DUPLICATE FEATURE VECTOR INVESTIGATION")
print("=" * 70)

print("\nLoading normalized dataset...")

df = pd.read_csv(
    INPUT_FILE,
    encoding="utf-8",
    low_memory=False
)

total_rows = len(df)

if "Label" not in df.columns:
    raise ValueError("Label column not found.")

feature_columns = [
    col for col in df.columns
    if col != "Label"
]

print(f"Total records: {total_rows:,}")
print(f"Total features: {len(feature_columns)}")


# ============================================================
# STEP 2: GENERATE FEATURE VECTOR HASHES
# ============================================================

print("\nGenerating feature vector hashes...")

# Hash only the 78 feature columns.
# The Label column is deliberately excluded.
#
# Identical feature vectors should receive the same hash,
# regardless of their labels.

feature_hashes = pd.util.hash_pandas_object(
    df[feature_columns],
    index=False
)

df["_Feature_Hash"] = feature_hashes

print("Feature hashes generated.")


# ============================================================
# STEP 3: IDENTIFY DUPLICATE HASH GROUPS
# ============================================================

print("\nIdentifying duplicate feature vectors...")

hash_counts = df["_Feature_Hash"].value_counts()

duplicate_hashes = hash_counts[
    hash_counts > 1
].index

duplicate_df = df[
    df["_Feature_Hash"].isin(duplicate_hashes)
].copy()

print(
    "Duplicate feature groups (hash candidates):",
    len(duplicate_hashes)
)

print(
    "Records belonging to duplicate groups:",
    f"{len(duplicate_df):,}"
)

# Preserve original zero-based row positions.
duplicate_df["_Original_Row_Index"] = duplicate_df.index


# ============================================================
# STEP 4: VERIFY FEATURE EQUALITY WITHIN EACH HASH GROUP
# ============================================================

print("\nVerifying actual feature values...")

group_results = []
record_results = []
conflict_results = []

verified_group_count = 0
same_label_group_count = 0
conflicting_group_count = 0
collision_group_count = 0

for group_number, (feature_hash, group) in enumerate(
    duplicate_df.groupby("_Feature_Hash", sort=False),
    start=1
):

    # Verify actual feature equality instead of relying
    # only on the hash value.
    reference = group.iloc[0][feature_columns]

    matches = group[feature_columns].eq(reference, axis="columns").all(axis=1)

    if not matches.all():
        collision_group_count += 1
        continue

    verified_group_count += 1

    labels = sorted(
        group["Label"].astype(str).unique().tolist()
    )

    record_count = len(group)
    label_count = len(labels)

    if label_count == 1:
        same_label_group_count += 1
        label_status = "SAME_LABEL"
    else:
        conflicting_group_count += 1
        label_status = "CONFLICTING_LABEL"

    # --------------------------------------------------------
    # Group-level report
    # --------------------------------------------------------

    group_results.append({
        "Duplicate_Group_ID": group_number,
        "Feature_Hash": str(feature_hash),
        "Record_Count": record_count,
        "Duplicate_Extra_Count": record_count - 1,
        "Number_of_Labels": label_count,
        "Labels": " | ".join(labels),
        "Label_Status": label_status
    })

    # --------------------------------------------------------
    # Record-level report
    # --------------------------------------------------------

    for _, row in group.iterrows():

        record_info = {
            "Duplicate_Group_ID": group_number,
            "Original_Row_Index": int(
                row["_Original_Row_Index"]
            ),
            "Label": row["Label"],
            "Feature_Hash": str(feature_hash),
            "Label_Status": label_status
        }

        record_results.append(record_info)

        # ----------------------------------------------------
        # Conflicting-label report
        # ----------------------------------------------------

        if label_status == "CONFLICTING_LABEL":

            conflict_info = {
                "Duplicate_Group_ID": group_number,
                "Original_Row_Index": int(
                    row["_Original_Row_Index"]
                ),
                "Label": row["Label"],
                "Feature_Hash": str(feature_hash)
            }

            conflict_results.append(conflict_info)


# ============================================================
# STEP 5: CREATE REPORT DATAFRAMES
# ============================================================

print("\nPreparing investigation reports...")

group_report = pd.DataFrame(group_results)

record_report = pd.DataFrame(record_results)

conflict_report = pd.DataFrame(conflict_results)


# ============================================================
# STEP 6: SAVE REPORTS
# ============================================================

group_report.to_csv(
    GROUP_REPORT,
    index=False
)

record_report.to_csv(
    RECORD_REPORT,
    index=False
)

conflict_report.to_csv(
    CONFLICT_REPORT,
    index=False
)


# ============================================================
# STEP 7: LABEL CONFLICT ANALYSIS
# ============================================================

print("\n" + "=" * 70)
print("LABEL CONFLICT ANALYSIS")
print("=" * 70)

if not conflict_report.empty:

    conflict_distribution = (
        conflict_report
        .groupby("Label")
        .size()
        .sort_values(ascending=False)
    )

    print("\nRecords in conflicting groups by label:")
    print(conflict_distribution.to_string())

else:
    print("No conflicting-label groups found.")


# ============================================================
# STEP 8: FINAL SUMMARY
# ============================================================

duplicate_records = len(duplicate_df)

duplicate_extra_count = int(
    duplicate_records - verified_group_count
)

summary = f"""
TRACEX - DUPLICATE FEATURE VECTOR INVESTIGATION
================================================

DATASET
-------
Input: {INPUT_FILE}
Total dataset records: {total_rows:,}
Total features: {len(feature_columns)}

DUPLICATE INVESTIGATION
-----------------------
Duplicate hash candidates: {len(duplicate_hashes):,}
Records in candidate groups: {duplicate_records:,}

Verified identical-feature groups: {verified_group_count:,}
Records in verified groups: {
    sum(group["Record_Count"] for group in group_results):,}

Duplicate extra occurrences: {duplicate_extra_count:,}

Same-label groups: {same_label_group_count:,}
Conflicting-label groups: {conflicting_group_count:,}

Hash groups failing exact feature verification: {
    collision_group_count:,}

INTERPRETATION
--------------
SAME_LABEL:
All records in a group have identical feature values
and the same target label.

CONFLICTING_LABEL:
All records in a group have identical feature values
but have different target labels.

No records were removed.
The original normalized dataset was not modified.

REPORTS
-------
{GROUP_REPORT}
{RECORD_REPORT}
{CONFLICT_REPORT}
"""

with open(
    SUMMARY_REPORT,
    "w",
    encoding="utf-8"
) as file:
    file.write(summary)


# ============================================================
# STEP 9: DISPLAY RESULTS
# ============================================================

print("\n" + "=" * 70)
print("DUPLICATE INVESTIGATION COMPLETED")
print("=" * 70)

print(f"Duplicate hash candidates : {len(duplicate_hashes):,}")
print(f"Verified duplicate groups : {verified_group_count:,}")
print(f"Records in verified groups: {sum(g['Record_Count'] for g in group_results):,}")
print(f"Extra duplicate occurrences: {duplicate_extra_count:,}")
print(f"Same-label groups          : {same_label_group_count:,}")
print(f"Conflicting-label groups   : {conflicting_group_count:,}")
print(f"Hash verification failures: {collision_group_count:,}")

print("\nReports saved:")
print(GROUP_REPORT)
print(RECORD_REPORT)
print(CONFLICT_REPORT)
print(SUMMARY_REPORT)

print("\nOriginal dataset remains unchanged.")
