
import os
import pandas as pd

# ============================================================
# TRACEX - INSPECT CONFLICTING DUPLICATE RECORDS
# ============================================================

ROOT = r"E:\tracex\project"

DATA_FILE = os.path.join(
    ROOT, "dataset", "interim", "tracex_normalized.csv"
)

CONFLICT_FILE = os.path.join(
    ROOT, "dataset", "reports", "duplicate_label_conflicts.csv"
)

REPORT_DIR = os.path.join(
    ROOT, "dataset", "reports"
)

OUTPUT_FILE = os.path.join(
    REPORT_DIR, "conflicting_duplicate_full_details.csv"
)

SUMMARY_FILE = os.path.join(
    REPORT_DIR, "conflicting_duplicate_feature_summary.csv"
)

print("=" * 70)
print("TRACEX - CONFLICTING DUPLICATE DETAIL ANALYSIS")
print("=" * 70)

# ------------------------------------------------------------
# STEP 1: LOAD CONFLICT INFORMATION
# ------------------------------------------------------------

conflicts = pd.read_csv(CONFLICT_FILE)

print("Conflict records:", len(conflicts))

# ------------------------------------------------------------
# STEP 2: LOAD REQUIRED DATASET ROWS
# ------------------------------------------------------------

required_indices = sorted(
    conflicts["Original_Row_Index"].unique()
)

data = pd.read_csv(
    DATA_FILE,
    encoding="utf-8",
    low_memory=False
)

# Select the exact rows using the recorded zero-based indices.
selected = data.iloc[required_indices].copy()

selected.insert(
    0,
    "Original_Row_Index",
    required_indices
)

# ------------------------------------------------------------
# STEP 3: ATTACH DUPLICATE GROUP IDS
# ------------------------------------------------------------

selected = selected.merge(
    conflicts[
        ["Original_Row_Index", "Duplicate_Group_ID"]
    ],
    on="Original_Row_Index",
    how="left",
    validate="one_to_one"
)

selected = selected.sort_values(
    ["Duplicate_Group_ID", "Label"]
)

selected.to_csv(
    OUTPUT_FILE,
    index=False
)

print("\nFull feature records exported.")
print("Records:", len(selected))
print("Features:", len(data.columns) - 1)

# ------------------------------------------------------------
# STEP 4: CREATE GROUP-LEVEL FEATURE SUMMARY
# ------------------------------------------------------------

feature_columns = [
    c for c in data.columns if c != "Label"
]

summary_rows = []

for group_id, group in selected.groupby(
    "Duplicate_Group_ID"
):

    labels = sorted(group["Label"].astype(str).unique())

    if len(group) != 2 or len(labels) != 2:
        print(
            "WARNING: Unexpected group structure:",
            group_id
        )
        continue

    row = {
        "Duplicate_Group_ID": group_id,
        "Label_1": labels[0],
        "Label_2": labels[1],
        "Record_Count": len(group)
    }

    # Confirm that all feature values are identical.
    row["Features_Identical"] = all(
        group[col].nunique(dropna=False) == 1
        for col in feature_columns
    )

    summary_rows.append(row)

group_summary = pd.DataFrame(summary_rows)

group_summary.to_csv(
    SUMMARY_FILE,
    index=False
)

print("\n" + "=" * 70)
print("INSPECTION COMPLETED")
print("=" * 70)

print("Groups inspected:", len(group_summary))
print(
    "Groups with identical features:",
    int(group_summary["Features_Identical"].sum())
)

print("\nGenerated files:")
print(OUTPUT_FILE)
print(SUMMARY_FILE)

print("\nOriginal normalized dataset was not modified.")

