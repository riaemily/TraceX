
from pathlib import Path
import pandas as pd
import numpy as np

# Dataset directory
DATASET_DIR = Path(
    r"E:\tracex\project\dataset\raw\CIC-IDS2017"
)

# Report directory
REPORT_DIR = Path(
    r"E:\tracex\project\dataset\reports"
)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 100_000

print("=" * 65)
print("          TRACEX - CIC-IDS2017 DATASET INSPECTION")
print("=" * 65)

csv_files = sorted(DATASET_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError("No CSV files found in dataset directory!")

print(f"\nFound {len(csv_files)} CSV files.")

if len(csv_files) != 8:
    print("WARNING: Expected 8 CSV files.")

all_reports = []
all_label_counts = []

for file_number, file_path in enumerate(csv_files, start=1):

    print("\n" + "=" * 65)
    print(f"FILE {file_number}: {file_path.name}")
    print("=" * 65)

    file_size = file_path.stat().st_size / (1024 * 1024)

    print(f"File size: {file_size:.2f} MB")

    # Read header
    header = pd.read_csv(
        file_path,
        nrows=0,
        encoding="utf-8",
        encoding_errors="replace",
        skipinitialspace=True
    )

    columns = [str(c).strip() for c in header.columns]

    print(f"Number of columns: {len(columns)}")
    print("Column names:")
    print(columns)

    total_rows = 0
    missing_counts = {}
    infinite_counts = {}
    label_counts = {}

    # Read in chunks to save RAM
    for chunk in pd.read_csv(
        file_path,
        chunksize=CHUNK_SIZE,
        encoding="utf-8",
        encoding_errors="replace",
        skipinitialspace=True,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()
        total_rows += len(chunk)

        # Missing values
        missing = chunk.isna().sum()

        for col, count in missing.items():
            missing_counts[col] = (
                missing_counts.get(col, 0) + int(count)
            )

        # Infinite values in numeric columns
        numeric_data = chunk.select_dtypes(
            include=[np.number]
        )

        if not numeric_data.empty:
            inf_counts = np.isinf(numeric_data).sum()

            for col, count in inf_counts.items():
                infinite_counts[col] = (
                    infinite_counts.get(col, 0) + int(count)
                )

        # Attack label distribution
        label_col = next(
            (c for c in chunk.columns if c.lower() == "label"),
            None
        )

        if label_col:
            labels = (
                chunk[label_col]
                .astype("string")
                .str.strip()
                .fillna("MISSING")
            )

            counts = labels.value_counts()

            for label, count in counts.items():
                label_counts[label] = (
                    label_counts.get(label, 0) + int(count)
                )

    print(f"\nTotal records: {total_rows:,}")

    print("\nAttack labels:")
    if label_counts:
        for label, count in sorted(label_counts.items()):
            print(f"  {label}: {count:,}")
            all_label_counts.append({
                "File": file_path.name,
                "Label": label,
                "Count": count
            })
    else:
        print("  Label column not found!")

    total_missing = sum(missing_counts.values())
    total_infinite = sum(infinite_counts.values())

    print(f"\nTotal missing values: {total_missing:,}")
    print(f"Total infinite values: {total_infinite:,}")

    print("\nColumns containing missing values:")
    for col, count in missing_counts.items():
        if count > 0:
            print(f"  {col}: {count:,}")

    print("\nColumns containing infinite values:")
    for col, count in infinite_counts.items():
        if count > 0:
            print(f"  {col}: {count:,}")

    all_reports.append({
        "File": file_path.name,
        "Size_MB": round(file_size, 2),
        "Rows": total_rows,
        "Columns": len(columns),
        "Missing_Values": total_missing,
        "Infinite_Values": total_infinite,
        "Unique_Labels": len(label_counts)
    })

# Save reports
summary = pd.DataFrame(all_reports)
summary.to_csv(
    REPORT_DIR / "dataset_summary.csv",
    index=False
)

labels_df = pd.DataFrame(all_label_counts)
labels_df.to_csv(
    REPORT_DIR / "attack_label_distribution.csv",
    index=False
)

print("\n" + "=" * 65)
print("                 INSPECTION COMPLETED")
print("=" * 65)

print(summary.to_string(index=False))

print("\nReports saved in:")
print(REPORT_DIR)
