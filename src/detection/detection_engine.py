"""
TRACEX - INTELLIGENT DETECTION ENGINE

Primary classifier:
    Hybrid XGBoost (15 classes)

Specialist classifier:
    Logistic Regression (XSS vs Brute Force)

Confidence calibration:
    Temperature scaling for the primary XGBoost classifier

Input:
    Network flow records containing 65 features.

Output:
    Predicted attack category
    Parent model prediction
    Final hierarchical prediction
    Calibrated confidence
    Specialist information
    Detection status
"""

from pathlib import Path
from datetime import datetime, timezone
import json

import joblib
import numpy as np
import pandas as pd


class TraceXDetectionEngine:

    def __init__(self):

        # -------------------------------------------------
        # PROJECT PATHS
        # -------------------------------------------------

        self.root = Path(__file__).resolve().parents[2]

        self.hybrid_path = (
            self.root
            / "models/multiclass_hybrid/xgboost_hybrid.joblib"
        )

        self.specialist_path = (
            self.root
            / "models/pairwise_xss_bruteforce/best_pairwise_model.joblib"
        )

        self.encoder_path = (
            self.root
            / "models/multiclass/label_encoder.joblib"
        )

        self.train_path = (
            self.root
            / "dataset/interim/model_datasets/splits/train.csv"
        )

        # Temperature calibration file
        self.calibration_path = (
            self.root
            / "models/multiclass_hybrid/temperature_calibration.json"
        )

        self.specialist_threshold = 0.50

        # Default temperature.
        # 1.0 means no calibration.
        self.temperature = 1.0

        self.models_loaded = False

        # -------------------------------------------------
        # LOAD MODELS
        # -------------------------------------------------

        self.load_models()

    # =====================================================
    # LOAD MODELS
    # =====================================================

    def load_models(self):

        required_files = [
            self.hybrid_path,
            self.specialist_path,
            self.encoder_path,
            self.train_path
        ]

        for path in required_files:

            if not path.exists():
                raise FileNotFoundError(
                    f"Required file not found: {path}"
                )

        print("[TraceX] Loading detection models...")

        # -------------------------------------------------
        # LOAD PRIMARY XGBOOST MODEL
        # -------------------------------------------------

        self.hybrid_model = joblib.load(
            self.hybrid_path
        )

        # -------------------------------------------------
        # LOAD SPECIALIST MODEL
        # -------------------------------------------------

        self.specialist_model = joblib.load(
            self.specialist_path
        )

        # -------------------------------------------------
        # LOAD LABEL ENCODER
        # -------------------------------------------------

        self.encoder = joblib.load(
            self.encoder_path
        )

        # -------------------------------------------------
        # LOAD TEMPERATURE CALIBRATION
        # -------------------------------------------------

        if self.calibration_path.exists():

            try:

                with open(
                    self.calibration_path,
                    "r",
                    encoding="utf-8"
                ) as f:

                    calibration_data = json.load(f)

                self.temperature = float(
                    calibration_data["temperature"]
                )

                if self.temperature <= 0:
                    raise ValueError(
                        "Temperature must be greater than zero."
                    )

                print(
                    "[TraceX] Temperature calibration loaded."
                )

                print(
                    "[TraceX] Calibration temperature:",
                    self.temperature
                )

            except Exception as error:

                raise RuntimeError(
                    "Failed to load temperature calibration file: "
                    f"{self.calibration_path}\n"
                    f"Error: {error}"
                )

        else:

            print(
                "[TraceX] WARNING: Temperature calibration file "
                "not found."
            )

            print(
                "[TraceX] Using raw model probabilities "
                "(temperature = 1.0)."
            )

        # -------------------------------------------------
        # READ TRAINING CSV HEADER
        # -------------------------------------------------

        # Read only the training CSV header.
        # The full training dataset is not loaded.

        header = pd.read_csv(
            self.train_path,
            nrows=0
        )

        # The deployed XGBoost model was trained on exactly 65 features.
        # Use the model's own feature_names_in_ as the authoritative schema
        # instead of assuming that every column in the 79-column CIC-IDS2017
        # source CSV is a model feature.
        if hasattr(self.hybrid_model, "feature_names_in_"):
            self.feature_columns = [
                str(col)
                for col in self.hybrid_model.feature_names_in_
            ]
        else:
            self.feature_columns = [
                str(col)
                for col in header.columns
                if col not in ["Label", "Binary_Label"]
            ]

        self.class_names = list(
            self.encoder.classes_
        )

        self.xss_id = self.class_names.index(
            "Web Attack XSS"
        )

        self.brute_force_id = self.class_names.index(
            "Web Attack Brute Force"
        )

        self.benign_name = "BENIGN"

        self.models_loaded = True

        print(
            "[TraceX] Models loaded successfully."
        )

        print(
            "[TraceX] Number of features:",
            len(self.feature_columns)
        )

        print(
            "[TraceX] Number of classes:",
            len(self.class_names)
        )

        print(
            "[TraceX] Specialist threshold:",
            self.specialist_threshold
        )

        print(
            "[TraceX] Confidence temperature:",
            self.temperature
        )

    # =====================================================
    # TEMPERATURE CALIBRATION
    # =====================================================

    def calibrate_probabilities(self, probabilities):

        """
        Apply temperature scaling to model probabilities.

        Temperature scaling works on the model's probability
        distribution without changing the predicted class.

        Formula:

            calibrated_probability =
                softmax(log(raw_probability) / T)

        where:

            T = learned calibration temperature

        T > 1:
            Softens the probabilities.

        T < 1:
            Makes the probabilities sharper.

        The calibrated probabilities are normalized again
        so that every row sums to 1.
        """

        if self.temperature == 1.0:

            return probabilities.copy()

        # Convert to numpy array
        probabilities = np.asarray(
            probabilities,
            dtype=np.float64
        )

        # Avoid log(0)
        probabilities = np.clip(
            probabilities,
            1e-12,
            1.0
        )

        # Convert probabilities to log probabilities
        log_probabilities = np.log(
            probabilities
        )

        # Apply temperature scaling
        scaled_logits = (
            log_probabilities
            / self.temperature
        )

        # Numerical stability
        scaled_logits = (
            scaled_logits
            - np.max(
                scaled_logits,
                axis=1,
                keepdims=True
            )
        )

        # Softmax
        exp_values = np.exp(
            scaled_logits
        )

        calibrated_probabilities = (
            exp_values
            / np.sum(
                exp_values,
                axis=1,
                keepdims=True
            )
        )

        return calibrated_probabilities

    # =====================================================
    # VALIDATE INCOMING NETWORK FLOWS
    # =====================================================

    def validate_flows(self, flows):

        if not isinstance(
            flows,
            pd.DataFrame
        ):

            raise TypeError(
                "Input must be a pandas DataFrame."
            )

        if flows.empty:

            raise ValueError(
                "No network flow records supplied."
            )

        # CIC-IDS2017 CSV files commonly contain leading/trailing spaces in
        # their headers. The deployed model stores the cleaned 65-feature
        # names, so normalize incoming headers before selecting features.
        normalized_columns = {}
        for column in flows.columns:
            normalized = str(column).strip()
            if normalized not in normalized_columns:
                normalized_columns[normalized] = column

        missing_features = [
            col
            for col in self.feature_columns
            if str(col).strip() not in normalized_columns
        ]

        if missing_features:

            raise ValueError(
                "Missing required features: "
                + ", ".join(missing_features)
            )

        # Select exactly the 65 features expected by the deployed model,
        # preserving the model's feature order.
        selected_columns = [
            normalized_columns[str(col).strip()]
            for col in self.feature_columns
        ]

        X = flows[selected_columns].copy()
        X.columns = self.feature_columns

        # Convert feature values to numeric.
        for col in X.columns:

            X[col] = pd.to_numeric(
                X[col],
                errors="coerce"
            )

        # Reject missing or infinite values.
        values = X.to_numpy(
            dtype=np.float64
        )

        if not np.isfinite(
            values
        ).all():

            raise ValueError(
                "Input contains missing, non-numeric "
                "or infinite feature values."
            )

        return X

    # =====================================================
    # PREDICT NETWORK FLOWS
    # =====================================================

    def predict_flows(self, flows):

        if not self.models_loaded:

            raise RuntimeError(
                "Detection models are not loaded."
            )

        X = self.validate_flows(
            flows
        )

        # -------------------------------------------------
        # STEP 1: PRIMARY CLASSIFIER
        # -------------------------------------------------

        parent_predictions = np.asarray(
            self.hybrid_model.predict(X)
        ).astype(int)

        # Raw XGBoost probabilities
        raw_parent_probabilities = (
            self.hybrid_model.predict_proba(X)
        )

        # -------------------------------------------------
        # STEP 1A: APPLY TEMPERATURE CALIBRATION
        # -------------------------------------------------

        parent_probabilities = (
            self.calibrate_probabilities(
                raw_parent_probabilities
            )
        )

        # Calibrated parent confidence
        parent_confidences = np.max(
            parent_probabilities,
            axis=1
        )

        # -------------------------------------------------
        # STEP 2: INITIALIZE FINAL RESULTS
        # -------------------------------------------------

        final_predictions = (
            parent_predictions.copy()
        )

        final_confidences = (
            parent_confidences.copy()
        )

        specialist_used = np.zeros(
            len(X),
            dtype=bool
        )

        specialist_probabilities = np.full(
            len(X),
            np.nan
        )

        # -------------------------------------------------
        # STEP 3: IDENTIFY SPECIALIST CANDIDATES
        # -------------------------------------------------

        routing_mask = np.isin(
            parent_predictions,
            [
                self.xss_id,
                self.brute_force_id
            ]
        )

        routed_indices = np.where(
            routing_mask
        )[0]

        # -------------------------------------------------
        # STEP 4: SPECIALIST CLASSIFICATION
        # -------------------------------------------------

        if len(routed_indices) > 0:

            specialist_X = X.iloc[
                routed_indices
            ]

            probabilities = (
                self.specialist_model.predict_proba(
                    specialist_X
                )[:, 1]
            )

            specialist_probabilities[
                routed_indices
            ] = probabilities

            specialist_predictions = (
                probabilities >= self.specialist_threshold
            ).astype(int)

            # Specialist class:
            #
            # 1 = XSS
            # 0 = Brute Force

            corrected_predictions = np.where(
                specialist_predictions == 1,
                self.xss_id,
                self.brute_force_id
            )

            final_predictions[
                routed_indices
            ] = corrected_predictions

            # -------------------------------------------------
            # SPECIALIST CONFIDENCE
            # -------------------------------------------------
            #
            # The temperature calibration file was trained
            # for the primary XGBoost classifier.
            #
            # Therefore, specialist confidence remains based
            # on the specialist model probability.
            #

            final_confidences[
                routed_indices
            ] = np.where(
                specialist_predictions == 1,
                probabilities,
                1.0 - probabilities
            )

            specialist_used[
                routed_indices
            ] = True

        # -------------------------------------------------
        # STEP 5: CONVERT CLASS IDS TO LABELS
        # -------------------------------------------------

        parent_labels = (
            self.encoder.inverse_transform(
                parent_predictions
            )
        )

        final_labels = (
            self.encoder.inverse_transform(
                final_predictions
            )
        )

        # -------------------------------------------------
        # STEP 6: CREATE DETECTION RESULTS
        # -------------------------------------------------

        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

        results = pd.DataFrame({

            "record_id": [
                str(index)
                for index in flows.index
            ],

            "detection_timestamp":
                timestamp,

            "parent_prediction":
                parent_labels,

            "final_prediction":
                final_labels,

            "parent_confidence":
                parent_confidences,

            "final_confidence":
                final_confidences,

            "specialist_used":
                specialist_used,

            "specialist_xss_probability":
                specialist_probabilities,

            "prediction_changed": (
                parent_predictions
                != final_predictions
            ),

            "detection_status": np.where(
                final_predictions
                == self.class_names.index(
                    self.benign_name
                ),
                "BENIGN",
                "ATTACK"
            )

        })

        return results

    # =====================================================
    # DETECTION SUMMARY
    # =====================================================

    def get_summary(self, results):

        total = len(results)

        attacks = int(
            (
                results["detection_status"]
                == "ATTACK"
            ).sum()
        )

        benign = int(
            (
                results["detection_status"]
                == "BENIGN"
            ).sum()
        )

        specialist_count = int(
            results["specialist_used"].sum()
        )

        changed = int(
            results["prediction_changed"].sum()
        )

        return {

            "total_records":
                total,

            "attack_records":
                attacks,

            "benign_records":
                benign,

            "specialist_records":
                specialist_count,

            "corrected_predictions":
                changed,

            "attack_percentage": (
                round(
                    attacks / total * 100,
                    2
                )
                if total
                else 0
            ),

            "benign_percentage": (
                round(
                    benign / total * 100,
                    2
                )
                if total
                else 0
            )
        }


# =========================================================
# DIRECT EXECUTION TEST
# =========================================================

if __name__ == "__main__":

    print(
        "\n========== TRACEX DETECTION ENGINE ==========\n"
    )

    engine = TraceXDetectionEngine()

    # Use a small validation sample for implementation testing.
    # Do not use the final test dataset for development.

    validation_path = (
        engine.root
        / "dataset/interim/model_datasets/splits/validation.csv"
    )

    sample = pd.read_csv(
        validation_path,
        nrows=10
    )

    results = engine.predict_flows(
        sample
    )

    print(
        "\nDETECTION RESULTS\n"
    )

    print(
        results.to_string(
            index=False
        )
    )

    print(
        "\nDETECTION SUMMARY\n"
    )

    summary = engine.get_summary(
        results
    )

    for key, value in summary.items():

        print(
            f"{key}: {value}"
        )

    print(
        "\n[TraceX] Detection engine test completed."
    )