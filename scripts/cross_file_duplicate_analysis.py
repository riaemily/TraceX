
from pathlib import Path
import pandas as pd

DATASET_DIR = Path(
    r"E:\tracex\project\dataset\raw\CIC-IDS2017"
)

REPORT_DIR = Path(
    r"E:\tracex\project\dataset\reports"
)

REPORT_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 100_000

# Feature hash -> first file and first label
seen = {}

total_cross_file_duplicates = 0
same_label_duplicates = 0
conflicting_label_duplicates = 0

file_summary = []

print("=" * 70)
print("TRACEX - CORRECTED CROSS-FILE DUPLICATE AUDIT")
print("=" * 70)

files = sorted(DATASET_DIR.glob("*.csv"))

for file in files:

    print(f"\nProcessing: {file.name}")

    file_rows = 0
    file_cross_duplicates = 0
    file_same_label = 0
    file_conflicts = 0

    for chunk in pd.read_csv(
        file,
        encoding="cp1252",
        skipinitialspace=True,
        low_memory=False,
        chunksize=CHUNK_SIZE
    ):

        chunk.columns = chunk.columns.str.strip()

        label_col = next(
            c for c in chunk.columns
            if c.lower() == "label"
        )

        # Exclude Label while hashing features
        feature_cols = [
            c for c in chunk.columns
            if c != label_col
        ]

        feature_data = chunk[feature_cols]

        hashes = pd.util.hash_pandas_object(
            feature_data,
            index=False
        )

        labels = chunk[label_col].astype(str)

        for row_hash, label in zip(hashes, labels):

            row_hash = int(row_hash)

            if row_hash in seen:

                first_file, first_label = seen[row_hash]

                if first_file != file.name:

                    file_cross_duplicates += 1
                    total_cross_file_duplicates += 1

                    if first_label == label:
                        file_same_label += 1
                        same_label_duplicates += 1
                    else:
                        file_conflicts += 1
                        conflicting_label_duplicates += 1

            else:
                seen[row_hash] = (file.name, label)

        file_rows += len(chunk)

    file_summary.append({
        "File": file.name,
        "Rows_Processed": file_rows,
        "Cross_File_Duplicates": file_cross_duplicates,
        "Same_Label_Duplicates": file_same_label,
        "Conflicting_Label_Duplicates": file_conflicts
    })

    print("Rows processed:", f"{file_rows:,}")
    print("Cross-file duplicates:", f"{file_cross_duplicates:,}")
    print("Same-label duplicates:", f"{file_same_label:,}")
    print("Conflicting-label duplicates:", file_conflicts)

report = pd.DataFrame(file_summary)

output = REPORT_DIR / "corrected_cross_file_duplicate_report.csv"

report.to_csv(output, index=False)

print("\n" + "=" * 70)
print("FINAL CORRECTED AUDIT")
print("=" * 70)

print("Files inspected:", len(files))
print(
    "Cross-file duplicate occurrences:",
    f"{total_cross_file_duplicates:,}"
)
print(
    "Same-label duplicates:",
    f"{same_label_duplicates:,}"
)
print(
    "Conflicting-label duplicates:",
    f"{conflicting_label_duplicates:,}"
)

print("\nReport saved:", output)
print("\nAudit completed.")
