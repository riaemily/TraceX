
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

# Stores the first file and label for each feature hash
seen = {}

conflicts = []

print("=" * 70)
print("TRACEX - CONFLICTING LABEL INVESTIGATION")
print("=" * 70)

files = sorted(DATASET_DIR.glob("*.csv"))

for file in files:

    print(f"\nProcessing: {file.name}")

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

        feature_cols = [
            c for c in chunk.columns
            if c != label_col
        ]

        hashes = pd.util.hash_pandas_object(
            chunk[feature_cols],
            index=False
        )

        labels = chunk[label_col].astype(str)

        for row_hash, label in zip(hashes, labels):

            row_hash = int(row_hash)

            if row_hash not in seen:

                seen[row_hash] = (file.name, label)

            else:

                first_file, first_label = seen[row_hash]

                if first_label != label:

                    conflicts.append({
                        "Feature_Hash": row_hash,
                        "First_File": first_file,
                        "First_Label": first_label,
                        "Current_File": file.name,
                        "Current_Label": label
                    })

print("\n" + "=" * 70)
print("CONFLICT ANALYSIS RESULTS")
print("=" * 70)

conflict_df = pd.DataFrame(conflicts)

if not conflict_df.empty:

    # Summary of conflicting label combinations
    label_summary = (
        conflict_df.groupby(
            ["First_Label", "Current_Label"]
        )
        .size()
        .reset_index(name="Occurrences")
        .sort_values(
            "Occurrences",
            ascending=False
        )
    )

    print("\nConflicting label combinations:")
    print(label_summary.to_string(index=False))

    conflict_df.to_csv(
        REPORT_DIR / "conflicting_label_candidates.csv",
        index=False
    )

    label_summary.to_csv(
        REPORT_DIR / "conflicting_label_summary.csv",
        index=False
    )

    print("\nCandidate records saved:")
    print(REPORT_DIR / "conflicting_label_candidates.csv")

    print("\nLabel summary saved:")
    print(REPORT_DIR / "conflicting_label_summary.csv")

else:

    print("No conflicting labels found.")

print("\nTotal conflict occurrences:", len(conflicts))
print("\nInvestigation completed.")
