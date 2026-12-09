
import os
import pandas as pd

# ============================================================
# TRACEX - CORRECTED LABEL NORMALIZATION
# ============================================================

PROJECT_ROOT = r"E:\tracex\project"

INPUT_FILE = os.path.join(
    PROJECT_ROOT, "dataset", "interim",
    "tracex_model_ready.csv"
)

OUTPUT_FILE = os.path.join(
    PROJECT_ROOT, "dataset", "interim",
    "tracex_normalized.csv"
)

REPORT_DIR = os.path.join(
    PROJECT_ROOT, "dataset", "reports"
)

os.makedirs(REPORT_DIR, exist_ok=True)

# ============================================================
# STEP 1: LOAD DATASET
# ============================================================

print("=" * 65)
print("TRACEX - CORRECTED LABEL NORMALIZATION")
print("=" * 65)

df = pd.read_csv(
    INPUT_FILE,
    encoding="cp1252",
    low_memory=False
)

original_rows = len(df)
original_columns = len(df.columns)

print(f"Original records: {original_rows:,}")
print(f"Original columns: {original_columns}")

if "Label" not in df.columns:
    raise ValueError("Label column not found.")

# ============================================================
# STEP 2: DISPLAY EXISTING WEB ATTACK LABELS
# ============================================================

print("\nWeb Attack labels before correction:")

for label in sorted(
    df.loc[
        df["Label"].astype(str).str.contains(
            "Web Attack", na=False
        ),
        "Label"
    ].unique()
):
    print(repr(label))

# ============================================================
# STEP 3: DEFINE CORRECTED LABEL MAPPING
# ============================================================

label_mapping = {
    "Web Attack ÃƒÂ¯Ã‚Â¿Ã‚Â½ Brute Force":
        "Web Attack Brute Force",

    "Web Attack ÃƒÂ¯Ã‚Â¿Ã‚Â½ XSS":
        "Web Attack XSS",

    "Web Attack ÃƒÂ¯Ã‚Â¿Ã‚Â½ Sql Injection":
        "Web Attack Sql Injection"
}

# ============================================================
# STEP 4: APPLY NORMALIZATION
# ============================================================

df["Label"] = df["Label"].replace(label_mapping)

print("\nLabel normalization applied.")

# ============================================================
# STEP 5: VERIFY CORRECTION
# ============================================================

print("\nWeb Attack labels after correction:")

for label in sorted(
    df.loc[
        df["Label"].astype(str).str.contains(
            "Web Attack", na=False
        ),
        "Label"
    ].unique()
):
    print(repr(label))

# Ensure none of the original malformed labels remain.
remaining_labels = set(df["Label"].unique())

unresolved = [
    old_label
    for old_label in label_mapping
    if old_label in remaining_labels
]

if unresolved:
    raise ValueError(
        "Some malformed labels remain. "
        "Check their exact representations: "
        + str(unresolved)
    )

# ============================================================
# STEP 6: VERIFY ROWS AND CLASSES
# ============================================================

final_rows = len(df)

if final_rows != original_rows:
    raise RuntimeError("Record count changed unexpectedly.")

if df["Label"].isna().any():
    raise ValueError("Missing labels detected.")

print("\nRow count verification: PASSED")
print(f"Records: {final_rows:,}")
print(f"Classes: {df['Label'].nunique()}")

# ============================================================
# STEP 7: SAVE NORMALIZED DATASET
# ============================================================

df.to_csv(
    OUTPUT_FILE,
    index=False,
    encoding="utf-8"
)

# ============================================================
# STEP 8: SAVE CLASS DISTRIBUTION
# ============================================================

distribution = (
    df["Label"]
    .value_counts()
    .rename_axis("Label")
    .reset_index(name="Record_Count")
)

distribution.to_csv(
    os.path.join(
        REPORT_DIR,
        "class_distribution_after_normalization.csv"
    ),
    index=False
)

# ============================================================
# STEP 9: SAVE SUMMARY
# ============================================================

summary = f"""
TRACEX - CORRECTED LABEL NORMALIZATION
======================================

Original records: {original_rows:,}
Final records: {final_rows:,}
Columns: {original_columns}

Classes after normalization: {df['Label'].nunique()}

Rows preserved: YES
Missing labels: {df['Label'].isna().sum()}
Malformed labels remaining: {len(unresolved)}

Output:
{OUTPUT_FILE}

Normalization completed successfully.
"""

with open(
    os.path.join(REPORT_DIR, "label_normalization_summary.txt"),
    "w",
    encoding="utf-8"
) as file:
    file.write(summary)

print("\n" + "=" * 65)
print("NORMALIZATION COMPLETED SUCCESSFULLY")
print("=" * 65)
print(f"Output: {OUTPUT_FILE}")
