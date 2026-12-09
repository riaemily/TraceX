"""
TraceX Confidence Calibration
=============================

Uses the existing trained XGBoost model and the validation dataset
to learn a temperature-scaling parameter.

The XGBoost model itself is NOT retrained.

Raw probabilities:

    P

Calibrated probabilities:

    P_i^(1/T)
    ----------------
    sum_j P_j^(1/T)

T > 1 generally reduces overconfidence.
T < 1 generally makes probabilities sharper.

The learned temperature is saved to:

models/multiclass_hybrid/temperature_calibration.json
"""

from pathlib import Path
import json

import joblib
import numpy as np
import pandas as pd
from scipy.optimize import minimize_scalar


# ============================================================
# PATHS
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    ROOT
    / "models/multiclass_hybrid/xgboost_hybrid.joblib"
)

ENCODER_PATH = (
    ROOT
    / "models/multiclass/label_encoder.joblib"
)

VALIDATION_PATH = (
    ROOT
    / "dataset/interim/model_datasets/splits/validation.csv"
)

OUTPUT_PATH = (
    ROOT
    / "models/multiclass_hybrid/temperature_calibration.json"
)


# ============================================================
# SETTINGS
# ============================================================

MAX_CALIBRATION_ROWS = 100000

MIN_TEMPERATURE = 0.5
MAX_TEMPERATURE = 10.0


# ============================================================
# TEMPERATURE SCALING
# ============================================================

def apply_temperature(
    probabilities,
    temperature
):
    """
    Apply temperature scaling to probabilities.

    Lower temperature:
        sharper probabilities

    Higher temperature:
        softer probabilities
    """

    probabilities = np.asarray(
        probabilities,
        dtype=np.float64
    )

    probabilities = np.clip(
        probabilities,
        1e-12,
        1.0
    )

    logits = np.log(
        probabilities
    )

    scaled_logits = (
        logits / temperature
    )

    scaled_logits -= np.max(
        scaled_logits,
        axis=1,
        keepdims=True
    )

    exp_logits = np.exp(
        scaled_logits
    )

    calibrated = (
        exp_logits
        /
        np.sum(
            exp_logits,
            axis=1,
            keepdims=True
        )
    )

    return calibrated


# ============================================================
# NEGATIVE LOG LIKELIHOOD
# ============================================================

def negative_log_likelihood(
    temperature,
    probabilities,
    true_labels
):

    calibrated = apply_temperature(
        probabilities,
        temperature
    )

    row_indices = np.arange(
        len(true_labels)
    )

    true_probabilities = calibrated[
        row_indices,
        true_labels
    ]

    true_probabilities = np.clip(
        true_probabilities,
        1e-12,
        1.0
    )

    loss = -np.mean(
        np.log(true_probabilities)
    )

    return float(loss)


# ============================================================
# MAIN
# ============================================================

def main():

    print()
    print("=" * 70)
    print("TRACEX CONFIDENCE CALIBRATION")
    print("=" * 70)
    print()

    # --------------------------------------------------------
    # CHECK FILES
    # --------------------------------------------------------

    required_files = [
        MODEL_PATH,
        ENCODER_PATH,
        VALIDATION_PATH
    ]

    for path in required_files:

        if not path.exists():

            raise FileNotFoundError(
                f"Required file not found:\n{path}"
            )

    # --------------------------------------------------------
    # LOAD MODEL
    # --------------------------------------------------------

    print("[1/5] Loading XGBoost model...")

    model = joblib.load(
        MODEL_PATH
    )

    print("      Model loaded.")

    # --------------------------------------------------------
    # LOAD LABEL ENCODER
    # --------------------------------------------------------

    print("[2/5] Loading label encoder...")

    encoder = joblib.load(
        ENCODER_PATH
    )

    print(
        "      Classes:",
        list(encoder.classes_)
    )

    # --------------------------------------------------------
    # LOAD VALIDATION DATA
    # --------------------------------------------------------

    print("[3/5] Loading validation dataset...")

    validation = pd.read_csv(
        VALIDATION_PATH
    )

    print(
        "      Validation rows:",
        len(validation)
    )

    # --------------------------------------------------------
    # SELECT CALIBRATION SAMPLE
    # --------------------------------------------------------

    if len(validation) > MAX_CALIBRATION_ROWS:

        print(
            f"      Sampling "
            f"{MAX_CALIBRATION_ROWS} rows "
            f"for calibration..."
        )

        validation = validation.sample(
            n=MAX_CALIBRATION_ROWS,
            random_state=42
        )

    # --------------------------------------------------------
    # PREPARE FEATURES
    # --------------------------------------------------------

    feature_columns = [
        col
        for col in validation.columns
        if col not in [
            "Label",
            "Binary_Label"
        ]
    ]

    X = validation[
        feature_columns
    ].copy()

    y = validation[
        "Label"
    ].astype(str)

    y_encoded = encoder.transform(
        y
    )

    print(
        "      Calibration rows:",
        len(X)
    )

    print(
        "      Features:",
        len(feature_columns)
    )

    # --------------------------------------------------------
    # GET RAW PROBABILITIES
    # --------------------------------------------------------

    print("[4/5] Generating raw model probabilities...")

    raw_probabilities = model.predict_proba(
        X
    )

    raw_confidence = np.max(
        raw_probabilities,
        axis=1
    )

    raw_nll = negative_log_likelihood(
        1.0,
        raw_probabilities,
        y_encoded
    )

    print(
        "      Raw average confidence:",
        f"{raw_confidence.mean() * 100:.2f}%"
    )

    print(
        "      Raw log loss:",
        f"{raw_nll:.6f}"
    )

    # --------------------------------------------------------
    # OPTIMIZE TEMPERATURE
    # --------------------------------------------------------

    print("[5/5] Optimizing temperature...")

    result = minimize_scalar(

        lambda temperature:
            negative_log_likelihood(
                temperature,
                raw_probabilities,
                y_encoded
            ),

        bounds=(
            MIN_TEMPERATURE,
            MAX_TEMPERATURE
        ),

        method="bounded"
    )

    temperature = float(
        result.x
    )

    calibrated_probabilities = apply_temperature(
        raw_probabilities,
        temperature
    )

    calibrated_confidence = np.max(
        calibrated_probabilities,
        axis=1
    )

    calibrated_nll = negative_log_likelihood(
        temperature,
        raw_probabilities,
        y_encoded
    )

    # --------------------------------------------------------
    # SAVE CALIBRATION
    # --------------------------------------------------------

    calibration_data = {

        "method":
            "temperature_scaling",

        "temperature":
            temperature,

        "calibration_rows":
            int(len(X)),

        "raw_average_confidence":
            float(raw_confidence.mean()),

        "calibrated_average_confidence":
            float(calibrated_confidence.mean()),

        "raw_log_loss":
            float(raw_nll),

        "calibrated_log_loss":
            float(calibrated_nll),

        "random_state":
            42
    }

    with open(
        OUTPUT_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            calibration_data,
            file,
            indent=4
        )

    # --------------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------------

    print()
    print("=" * 70)
    print("CALIBRATION COMPLETED")
    print("=" * 70)

    print(
        f"Temperature: "
        f"{temperature:.6f}"
    )

    print(
        f"Raw average confidence: "
        f"{raw_confidence.mean() * 100:.2f}%"
    )

    print(
        f"Calibrated average confidence: "
        f"{calibrated_confidence.mean() * 100:.2f}%"
    )

    print(
        f"Raw log loss: "
        f"{raw_nll:.6f}"
    )

    print(
        f"Calibrated log loss: "
        f"{calibrated_nll:.6f}"
    )

    print()
    print(
        "Saved calibration file:"
    )

    print(
        OUTPUT_PATH
    )

    print()
    print("=" * 70)


if __name__ == "__main__":
    main()