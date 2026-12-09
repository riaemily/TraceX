
from pathlib import Path
import pandas as pd

DATASET_DIR = Path(
    r"E:\tracex\project\dataset\raw\CIC-IDS2017"
)

REPORT_DIR = Path(
    r"E:\tracex\project\dataset\reports"
)

REPORT_DIR.mkdir(parents=True, exist_ok=True)

summary = []

print("=" * 70)
print("       TRACEX - LABEL-WISE DUPLICATE ANALYSIS")
print("=" * 70)

for file in sorted(DATASET_DIR.glob("*.csv")):

    print(f"\nProcessing: {file.name}")

    df = pd.read_csv(
        file,
        encoding="cp1252",
        skipinitialspace=True,
        low_memory=False
    )

    df.columns = df.columns.str.strip()

    label_col = next(
        c for c in df.columns
        if c.lower() == "label"
    )

    # Identify all rows that repeat an earlier exact row
    duplicate_mask = df.duplicated(keep="first")

    # Count duplicate rows for each attack category
    duplicate_counts = (
        df.loc[duplicate_mask, label_col]
        .value_counts()
    )

    total_duplicates = int(duplicate_mask.sum())

    for label in df[label_col].dropna().unique():

        label_mask = df[label_col] == label

        total_label = int(label_mask.sum())

        duplicate_label = int(
            (duplicate_mask & label_mask).sum()
        )

        unique_label = total_label - duplicate_label

        percentage = (
            duplicate_label / total_label * 100
            if total_label else 0
        )

        summary.append({
            "File": file.name,
            "Attack_Category": label,
            "Total_Records": total_label,
            "Duplicate_Records": duplicate_label,
            "Remaining_Records": unique_label,
            "Duplicate_Percentage": round(percentage, 2)
        })

        print(
            f"{label}: "
            f"Total={total_label:,}, "
            f"Duplicates={duplicate_label:,}, "
            f"Remaining={unique_label:,}, "
            f"Duplicate %={percentage:.2f}%"
        )

    print("Total duplicate rows:", f"{total_duplicates:,}")

    del df

# Save detailed report
result = pd.DataFrame(summary)

output_file = REPORT_DIR / "duplicate_analysis_by_label.csv"

result.to_csv(output_file, index=False)

print("\n" + "=" * 70)
print("DUPLICATE ANALYSIS COMPLETED")
print("=" * 70)

print("Report saved to:", output_file)

# Overall label-wise summary
overall = (
    result.groupby("Attack_Category", as_index=False)
    .agg({
        "Total_Records": "sum",
        "Duplicate_Records": "sum",
        "Remaining_Records": "sum"
    })
)

overall["Duplicate_Percentage"] = (
    overall["Duplicate_Records"] /
    overall["Total_Records"] * 100
).round(2)

print("\nOVERALL ATTACK-WISE DUPLICATE SUMMARY")
print(overall.to_string(index=False))
