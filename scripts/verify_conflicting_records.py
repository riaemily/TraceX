
from pathlib import Path
from collections import defaultdict
import pandas as pd

# --------------------------------------------------
# 1. PATH CONFIGURATION
# --------------------------------------------------

DATASET_DIR = Path(
    r"E:\tracex\project\dataset\raw\CIC-IDS2017"
)

REPORT_DIR = Path(
    r"E:\tracex\project\dataset\reports"
)

CANDIDATE_FILE = (
    REPORT_DIR / "conflicting_label_candidates.csv"
)

REPORT_DIR.mkdir(parents=True, exist_ok=True)

CHUNK_SIZE = 100_000

# --------------------------------------------------
# 2. LOAD PREVIOUSLY IDENTIFIED CANDIDATE HASHES
# --------------------------------------------------

print("=" * 75)
print("TRACEX - ORIGINAL RECORD CONFLICT VERIFICATION")
print("=" * 75)

if not CANDIDATE_FILE.exists():
    raise FileNotFoundError(
        f"Candidate file not found: {CANDIDATE_FILE}"
    )

candidates = pd.read_csv(CANDIDATE_FILE)

if "Feature_Hash" not in candidates.columns:
    raise ValueError(
        "Feature_Hash column is missing from candidate CSV."
    )

candidate_hashes = set(
    pd.to_numeric(
        candidates["Feature_Hash"],
        errors="raise"
    ).astype("int64")
)

print("\nCandidate conflict occurrences:",
      f"{len(candidates):,}")

print("Unique candidate hashes:",
      f"{len(candidate_hashes):,}")

# --------------------------------------------------
# 3. STORAGE FOR ORIGINAL RECORDS
# --------------------------------------------------

# Exact feature tuple -> original records
verified_groups = defaultdict(list)

total_rows_scanned = 0
candidate_rows_found = 0

# --------------------------------------------------
# 4. NORMALIZE FEATURE VALUES FOR EXACT COMPARISON
# --------------------------------------------------

def normalize_feature_value(value):

    if pd.isna(value):
        return "<MISSING>"

    value = float(value)

    return value


# --------------------------------------------------
# 5. SCAN ORIGINAL DATASET FILES
# --------------------------------------------------

files = sorted(DATASET_DIR.glob("*.csv"))

if not files:
    raise FileNotFoundError(
        f"No CSV files found in {DATASET_DIR}"
    )

for file in files:

    print(f"\nProcessing: {file.name}")

    file_rows = 0
    file_candidates = 0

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

        # Use the same hashing procedure as the
        # earlier candidate-identification script.
        hashes = pd.util.hash_pandas_object(
            chunk[feature_cols],
            index=False
        )

        matching_positions = [
            position
            for position, row_hash in enumerate(hashes)
            if int(row_hash) in candidate_hashes
        ]

        # Only inspect previously identified candidates.
        for position in matching_positions:

            row = chunk.iloc[position]

            feature_values = tuple(
                normalize_feature_value(row[column])
                for column in feature_cols
            )

            record = {
                "Source_File": file.name,
                "Label": str(row[label_col])
            }

            for column in feature_cols:
                record[column] = row[column]

            verified_groups[feature_values].append(record)

        file_rows += len(chunk)
        file_candidates += len(matching_positions)

    total_rows_scanned += file_rows
    candidate_rows_found += file_candidates

    print("Rows scanned:", f"{file_rows:,}")
    print("Candidate rows found:", f"{file_candidates:,}")

# --------------------------------------------------
# 6. VERIFY ACTUAL FEATURE GROUPS
# --------------------------------------------------

verified_records = []
verified_summary = []

for group_number, (features, records) in enumerate(
    verified_groups.items(),
    start=1
):

    labels = sorted({
        record["Label"]
        for record in records
    })

    # Only retain groups with genuinely different labels.
    if len(labels) > 1:

        source_files = sorted({
            record["Source_File"]
            for record in records
        })

        verified_summary.append({
            "Conflict_Group_ID": group_number,
            "Number_of_Records": len(records),
            "Number_of_Labels": len(labels),
            "Labels": " | ".join(labels),
            "Number_of_Source_Files": len(source_files),
            "Source_Files": " | ".join(source_files)
        })

        for record in records:

            output_record = {
                "Conflict_Group_ID": group_number,
                "Source_File": record["Source_File"],
                "Label": record["Label"],
                "Labels_In_Group": " | ".join(labels)
            }

            output_record.update({
                key: value
                for key, value in record.items()
                if key not in ["Source_File", "Label"]
            })

            verified_records.append(output_record)

# --------------------------------------------------
# 7. SAVE VERIFICATION REPORTS
# --------------------------------------------------

records_path = (
    REPORT_DIR / "verified_conflicting_records.csv"
)

summary_path = (
    REPORT_DIR / "verified_conflict_summary.csv"
)

status_path = (
    REPORT_DIR / "conflict_verification_status.txt"
)

records_df = pd.DataFrame(verified_records)
summary_df = pd.DataFrame(verified_summary)

records_df.to_csv(records_path, index=False)
summary_df.to_csv(summary_path, index=False)

# --------------------------------------------------
# 8. FINAL STATISTICS
# --------------------------------------------------

verified_groups_count = len(verified_summary)

verified_record_count = len(verified_records)

cross_file_groups = 0
within_file_groups = 0

if not summary_df.empty:

    cross_file_groups = int(
        (summary_df["Number_of_Source_Files"] > 1).sum()
    )

    within_file_groups = int(
        (summary_df["Number_of_Source_Files"] == 1).sum()
    )

status = f"""
TRACEX - CONFLICT VERIFICATION STATUS

Dataset files scanned: {len(files)}
Total original rows scanned: {total_rows_scanned:,}

Candidate hash occurrences:
{len(candidates):,}

Unique candidate hashes:
{len(candidate_hashes):,}

Candidate rows located in original files:
{candidate_rows_found:,}

Verified conflicting feature groups:
{verified_groups_count:,}

Original records in verified conflicting groups:
{verified_record_count:,}

Groups appearing across multiple files:
{cross_file_groups:,}

Groups appearing within a single file:
{within_file_groups:,}

Verification method:
Exact comparison of all 78 feature values
after using candidate hashes to locate records.

Reports:
{records_path}
{summary_path}
"""

status_path.write_text(status, encoding="utf-8")

print("\n" + "=" * 75)
print("FINAL VERIFICATION RESULTS")
print("=" * 75)

print("Total rows scanned:", f"{total_rows_scanned:,}")
print("Candidate rows located:", f"{candidate_rows_found:,}")
print("Verified conflicting feature groups:",
      f"{verified_groups_count:,}")
print("Original records in conflicting groups:",
      f"{verified_record_count:,}")
print("Groups across multiple files:", cross_file_groups)
print("Groups within one file:", within_file_groups)

print("\nReports saved:")
print(records_path)
print(summary_path)
print(status_path)

print("\nVerification completed.")
