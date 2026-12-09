
from pathlib import Path
from huggingface_hub import snapshot_download

print("=" * 60)
print("       TRACEX - CIC-IDS2017 DATASET DOWNLOADER")
print("=" * 60)

# Hugging Face repository
repo_id = "c01dsnap/CIC-IDS2017"

# Destination folder
output_dir = Path(
    "E:/tracex/project/dataset/raw/CIC-IDS2017"
)

output_dir.mkdir(parents=True, exist_ok=True)

print("\nDownloading original CIC-IDS2017 CSV files...")
print("Destination:", output_dir)

# Download only CSV files and documentation
snapshot_download(
    repo_id=repo_id,
    repo_type="dataset",
    local_dir=str(output_dir),
    allow_patterns=[
        "*.csv",
        "README.md",
        "LICENSE"
    ]
)

# Verify downloaded files
csv_files = sorted(output_dir.glob("*.csv"))

print("\n" + "=" * 60)
print("           DOWNLOAD VERIFICATION")
print("=" * 60)

for i, file in enumerate(csv_files, start=1):
    size_mb = file.stat().st_size / (1024 * 1024)

    print(f"{i}. {file.name}")
    print(f"   Size: {size_mb:.2f} MB")

print("\nTotal CSV files:", len(csv_files))

if len(csv_files) == 8:
    print("\nSUCCESS: All 8 CSV files downloaded!")
else:
    print("\nWARNING: Expected 8 CSV files.")
    print("Please check the download.")

print("\nDataset location:", output_dir)
