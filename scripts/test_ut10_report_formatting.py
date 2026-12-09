import os
import sys
from pathlib import Path
from datetime import datetime, timezone as dt_timezone

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tracex_backend.settings")

import django
django.setup()

from detection_api.reporting import format_datetime


def run_test():
    print("=" * 65)
    print("UT-10: REPORT FORMATTING FUNCTION")
    print("=" * 65)

    # Test 1: Missing timestamp
    assert format_datetime(None) == "Not recorded"
    print("[PASS] Missing timestamp returns 'Not recorded'.")

    # Test 2: Valid UTC timestamp
    timestamp = datetime(
        2026, 12, 9, 14, 30,
        tzinfo=dt_timezone.utc
    )
    assert format_datetime(timestamp) == "09 Dec 2026, 02:30 PM"
    print("[PASS] Valid timestamp is formatted correctly.")

    # Test 3: Empty timestamp
    assert format_datetime("") == "Not recorded"
    print("[PASS] Empty timestamp returns 'Not recorded'.")

    print("-" * 65)
    print("UT-10 RESULT: ALL CHECKS PASSED")
    print("=" * 65)


if __name__ == "__main__":
    run_test()