
import os
import sqlite3
import pandas as pd

from pathlib import Path

ROOT = Path(r"E:\tracex\project")

INTERIM = ROOT / "dataset" / "interim"
REPORTS = ROOT / "dataset" / "reports"

files = {
    "Final model-ready dataset":
        INTERIM / "tracex_final_model_ready.csv",

    "Conflict records":
        INTERIM / "tracex_final_conflict_records.csv",

    "Invalid records":
        INTERIM / "tracex_final_invalid_records.csv",

    "Deduplication database":
        REPORTS / "final_dataset_deduplication.sqlite"
}

print("=" * 70)
print("TRACEX - PREVIOUS EXECUTION INSPECTION")
print("=" * 70)

for name, path in files.items():

    print(f"\n{name}")
    print("-" * 50)

    if not path.exists():
        print("File does not exist.")
        continue

    print("Path:", path)
    print("Size (MB):", round(path.stat().st_size / (1024**2), 2))

    if path.suffix.lower() == ".csv":

        try:
            rows = 0

            for chunk in pd.read_csv(
                path,
                chunksize=100000,
                low_memory=False
            ):
                rows += len(chunk)

            print("Records:", f"{rows:,}")

        except Exception as error:
            print("CSV inspection error:", error)

    elif path.suffix.lower() == ".sqlite":

        try:
            connection = sqlite3.connect(
                f"file:{path.as_posix()}?mode=ro",
                uri=True
            )

            result = connection.execute(
                "SELECT COUNT(*) FROM seen_records"
            ).fetchone()

            print("SQLite unique records:", f"{result[0]:,}")

            connection.close()

        except Exception as error:
            print("SQLite inspection error:", error)

print("\n" + "=" * 70)
print("INSPECTION COMPLETED")
print("=" * 70)
