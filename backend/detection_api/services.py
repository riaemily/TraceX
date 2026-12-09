
from pathlib import Path
import sys

# Locate the main TraceX project directory.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Allow Django to import the existing src package.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.detection_engine import TraceXDetectionEngine


# Load the detection engine only once.
_detection_engine = None


def get_detection_engine():
    global _detection_engine

    if _detection_engine is None:
        print("[TraceX API] Initializing detection engine...")
        _detection_engine = TraceXDetectionEngine()
        print("[TraceX API] Detection engine ready.")

    return _detection_engine
