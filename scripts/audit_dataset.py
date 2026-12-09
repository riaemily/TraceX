
from pathlib import Path
import pandas as pd

# Dataset directory
DATASET_DIR = Path(
    r"E:\tracex\project\dataset\raw\CIC-IDS2017"
)

print("=" * 70)
print("          TRACEX - DUPLICATE AND SCHEMA AUDIT")
print("=" * 70)

files = sorted(DATASET_DIR.glob("*.csv"))

if not files:
    raise FileNotFoundError(
        f"No CSV files found in {DATASET_DIR}"
    )

reference_columns = None
total_rows = 0
total_duplicates = 0
schema_errors = []

for i, file in enumerate(files, start=1):

    print("\n" + "-" * 70)
    print(f"FILE {i}: {file.name}")

    try:
        df = pd.read_csv(
            file,
            encoding="cp1252",
            skipinitialspace=True,
            low_memory=False
        )

        # Normalize column names for comparison
        df.columns = df.columns.str.strip()

        rows, columns = df.shape

        total_rows += rows

        # Check schema consistency
        current_columns = list(df.columns)

        if reference_columns is None:
            reference_columns = current_columns

        elif current_columns != reference_columns:
            schema_errors.append(file.name)

            print("WARNING: Schema mismatch detected.")

            print(
                "Missing columns:",
                set(reference_columns) - set(current_columns)
            )

            print(
                "Additional columns:",
                set(current_columns) - set(reference_columns)
            )

        else:
            print("Schema: Consistent")

        # Check exact duplicate rows within this file
        duplicates = int(df.duplicated().sum())

        total_duplicates += duplicates

        print("Rows:", rows)
        print("Columns:", columns)
        print("Exact duplicate rows:", duplicates)

        # Check label formatting
        label_col = next(
            (
                col for col in df.columns
                if col.strip().lower() == "label"
            ),
            None
        )

        if label_col:

            labels = df[label_col].astype("string")

            whitespace_count = int(
                labels.str.strip().ne(labels).fillna(False).sum()
            )

            print("Unique labels:", labels.nunique())
            print("Labels with surrounding whitespace:",
                  whitespace_count)

        else:
            print("WARNING: Label column missing")

        del df

    except Exception as error:
        print("ERROR:", error)

print("\n" + "=" * 70)
print("                 FINAL AUDIT SUMMARY")
print("=" * 70)

print("Files inspected:", len(files))
print("Total rows inspected:", f"{total_rows:,}")
print("Total within-file duplicate rows:", f"{total_duplicates:,}")

if schema_errors:
    print("Files with schema mismatches:", schema_errors)
else:
    print("Schema validation: PASSED")

print("\nAudit completed.")
