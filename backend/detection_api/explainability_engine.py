"""
TRACEX - INVESTIGATION EXPLAINABILITY ENGINE

Purpose:
    Explain why the existing TraceX ML models produced
    a particular prediction.

Primary model:
    Hybrid XGBoost multiclass classifier

Specialist model:
    Logistic Regression
    Web Attack XSS vs Web Attack Brute Force

Important:
    This module does NOT change the prediction.
    It only explains an already existing prediction.
"""

from pathlib import Path

import numpy as np
import pandas as pd


class TraceXExplainabilityEngine:

    def __init__(self, detection_engine):

        self.detection_engine = detection_engine

        self.hybrid_model = (
            detection_engine.hybrid_model
        )

        self.specialist_model = (
            detection_engine.specialist_model
        )

        self.feature_columns = list(
            detection_engine.feature_columns
        )

        self.encoder = detection_engine.encoder

        self.class_names = list(
            detection_engine.class_names
        )

        self.xss_id = (
            detection_engine.xss_id
        )

        self.brute_force_id = (
            detection_engine.brute_force_id
        )

    # ==========================================================
    # PUBLIC METHOD
    # ==========================================================

    def explain_prediction(
        self,
        flow_features,
        final_prediction,
        parent_prediction=None,
        specialist_used=False,
        specialist_xss_probability=None,
        top_n=10
    ):
        """
        Generate an explanation for one TraceX prediction.

        Parameters
        ----------
        flow_features : dict
            Original stored network-flow features.

        final_prediction : str
            Final TraceX prediction.

        parent_prediction : str
            Prediction from the primary multiclass model.

        specialist_used : bool
            Whether the XSS/Brute Force specialist was used.

        specialist_xss_probability : float
            XSS probability produced by the specialist.

        top_n : int
            Number of important features to return.
        """

        if not isinstance(
            flow_features,
            dict
        ):
            raise TypeError(
                "flow_features must be a dictionary."
            )

        if not final_prediction:
            raise ValueError(
                "final_prediction is required."
            )

        # ------------------------------------------------------
        # Convert stored flow into model input
        # ------------------------------------------------------

        X = self._prepare_input(
            flow_features
        )

        # ------------------------------------------------------
        # Specialist explanation
        # ------------------------------------------------------

        if specialist_used:

            return self._explain_specialist(
                X=X,
                flow_features=flow_features,
                final_prediction=final_prediction,
                parent_prediction=parent_prediction,
                specialist_xss_probability=(
                    specialist_xss_probability
                ),
                top_n=top_n
            )

        # ------------------------------------------------------
        # Primary XGBoost explanation
        # ------------------------------------------------------

        return self._explain_primary_model(
            X=X,
            flow_features=flow_features,
            final_prediction=final_prediction,
            parent_prediction=parent_prediction,
            top_n=top_n
        )

    # ==========================================================
    # PREPARE MODEL INPUT
    # ==========================================================

    def _prepare_input(self, flow_features):

        missing_features = [
            feature
            for feature in self.feature_columns
            if feature not in flow_features
        ]

        if missing_features:

            raise ValueError(
                "Stored flow is missing required "
                f"model features: {missing_features[:10]}"
            )

        X = pd.DataFrame(
            [
                {
                    feature: flow_features[feature]
                    for feature in self.feature_columns
                }
            ]
        )

        for column in X.columns:

            X[column] = pd.to_numeric(
                X[column],
                errors="coerce"
            )

        values = X.to_numpy(
            dtype=np.float64
        )

        if not np.isfinite(values).all():

            raise ValueError(
                "Stored flow contains missing, "
                "non-numeric or infinite values."
            )

        return X

    # ==========================================================
    # PRIMARY XGBOOST EXPLANATION
    # ==========================================================

    def _explain_primary_model(
        self,
        X,
        flow_features,
        final_prediction,
        parent_prediction,
        top_n
    ):

        # ------------------------------------------------------
        # Convert final label to class ID
        # ------------------------------------------------------

        class_id = self._label_to_class_id(
            final_prediction
        )

        # ------------------------------------------------------
        # Obtain native XGBoost contributions
        # ------------------------------------------------------

        contributions = (
            self._get_xgboost_contributions(
                X=X,
                class_id=class_id
            )
        )

        if contributions is None:

            return self._fallback_prediction_explanation(
                X=X,
                flow_features=flow_features,
                final_prediction=final_prediction,
                parent_prediction=parent_prediction,
                top_n=top_n
            )

        # ------------------------------------------------------
        # Build feature explanation records
        # ------------------------------------------------------

        feature_explanations = []

        for index, feature in enumerate(
            self.feature_columns
        ):

            contribution = float(
                contributions[index]
            )

            value = flow_features.get(
                feature
            )

            feature_explanations.append({

                "feature": feature,

                "value": self._safe_value(
                    value
                ),

                "contribution": round(
                    contribution,
                    8
                ),

                "direction": (
                    "supports_prediction"
                    if contribution >= 0
                    else "opposes_prediction"
                ),

                "absolute_contribution": round(
                    abs(contribution),
                    8
                )
            })

        # ------------------------------------------------------
        # Sort by importance
        # ------------------------------------------------------

        feature_explanations.sort(
            key=lambda item:
                item["absolute_contribution"],
            reverse=True
        )

        top_features = (
            feature_explanations[:top_n]
        )

        # ------------------------------------------------------
        # Normalize contributions
        # ------------------------------------------------------

        total_absolute = sum(
            item["absolute_contribution"]
            for item in feature_explanations
        )

        for item in top_features:

            if total_absolute > 0:

                item["importance_percent"] = round(
                    (
                        item["absolute_contribution"]
                        / total_absolute
                    ) * 100,
                    2
                )

            else:

                item["importance_percent"] = 0.0

        # ------------------------------------------------------
        # Generate human-readable explanation
        # ------------------------------------------------------

        explanation_text = (
            self._build_primary_explanation(
                final_prediction=final_prediction,
                parent_prediction=parent_prediction,
                top_features=top_features
            )
        )

        return {

            "method": (
                "XGBoost native feature contributions"
            ),

            "model_type": (
                "Hybrid XGBoost multiclass classifier"
            ),

            "prediction": final_prediction,

            "parent_prediction": parent_prediction,

            "specialist_used": False,

            "top_features": top_features,

            "explanation": explanation_text
        }

    # ==========================================================
    # XGBOOST NATIVE CONTRIBUTIONS
    # ==========================================================

    def _get_xgboost_contributions(
        self,
        X,
        class_id
    ):
        """
        Obtain native XGBoost feature contributions.

        Uses:
            XGBoost Booster.predict(..., pred_contribs=True)

        For multiclass models, the returned matrix may contain
        one contribution vector per class.
        """

        try:

            import xgboost as xgb

        except ImportError:

            return None

        try:

            model = self.hybrid_model

            # --------------------------------------------------
            # sklearn XGBClassifier normally exposes get_booster()
            # --------------------------------------------------

            if hasattr(
                model,
                "get_booster"
            ):

                booster = (
                    model.get_booster()
                )

            else:

                booster = model

            dmatrix = xgb.DMatrix(
                X,
                feature_names=self.feature_columns
            )

            raw_contributions = booster.predict(
                dmatrix,
                pred_contribs=True
            )

            contributions = np.asarray(
                raw_contributions
            )

            # --------------------------------------------------
            # Multiclass format
            #
            # Typical shape:
            #     (rows, classes, features + 1)
            #
            # Last value is the bias/base contribution.
            # --------------------------------------------------

            if contributions.ndim == 3:

                class_contributions = (
                    contributions[
                        0,
                        class_id,
                        :
                    ]
                )

                # Remove bias term
                return class_contributions[
                    :-1
                ]

            # --------------------------------------------------
            # Binary/single-output fallback
            # --------------------------------------------------

            if contributions.ndim == 2:

                return contributions[
                    0,
                    :-1
                ]

        except Exception as error:

            print(
                "[TraceX Explainability] "
                "XGBoost contribution calculation "
                f"failed: {error}"
            )

        return None

    # ==========================================================
    # SPECIALIST MODEL EXPLANATION
    # ==========================================================

    def _explain_specialist(
        self,
        X,
        flow_features,
        final_prediction,
        parent_prediction,
        specialist_xss_probability,
        top_n
    ):

        model = self.specialist_model

        coefficients = np.asarray(
            model.coef_
        )

        # ------------------------------------------------------
        # Specialist coefficient selection
        # ------------------------------------------------------

        if coefficients.ndim == 2:

            coefficients = (
                coefficients[0]
            )

        # ------------------------------------------------------
        # Logistic regression contribution
        #
        # contribution =
        #       coefficient * feature value
        # ------------------------------------------------------

        values = X.iloc[0].to_numpy(
            dtype=np.float64
        )

        raw_contributions = (
            coefficients * values
        )

        # For XSS:
        # positive contribution -> XSS
        #
        # For Brute Force:
        # negative contribution -> Brute Force
        #
        # We orient the result toward the final class.

        if final_prediction == (
            "Web Attack XSS"
        ):

            oriented_contributions = (
                raw_contributions
            )

        else:

            oriented_contributions = (
                -raw_contributions
            )

        feature_explanations = []

        for index, feature in enumerate(
            self.feature_columns
        ):

            contribution = float(
                oriented_contributions[index]
            )

            value = flow_features.get(
                feature
            )

            feature_explanations.append({

                "feature": feature,

                "value": self._safe_value(
                    value
                ),

                "contribution": round(
                    contribution,
                    8
                ),

                "direction": (
                    "supports_prediction"
                    if contribution >= 0
                    else "opposes_prediction"
                ),

                "absolute_contribution": round(
                    abs(contribution),
                    8
                )
            })

        feature_explanations.sort(
            key=lambda item:
                item["absolute_contribution"],
            reverse=True
        )

        top_features = (
            feature_explanations[:top_n]
        )

        total_absolute = sum(
            item["absolute_contribution"]
            for item in feature_explanations
        )

        for item in top_features:

            if total_absolute > 0:

                item["importance_percent"] = round(
                    (
                        item["absolute_contribution"]
                        / total_absolute
                    ) * 100,
                    2
                )

            else:

                item["importance_percent"] = 0.0

        explanation_text = (
            self._build_specialist_explanation(
                final_prediction=final_prediction,
                parent_prediction=parent_prediction,
                specialist_xss_probability=(
                    specialist_xss_probability
                ),
                top_features=top_features
            )
        )

        return {

            "method": (
                "Logistic Regression coefficient "
                "contribution"
            ),

            "model_type": (
                "XSS vs Brute Force specialist"
            ),

            "prediction": final_prediction,

            "parent_prediction": parent_prediction,

            "specialist_used": True,

            "specialist_xss_probability": (
                self._safe_value(
                    specialist_xss_probability
                )
            ),

            "top_features": top_features,

            "explanation": explanation_text
        }

    # ==========================================================
    # FALLBACK EXPLANATION
    # ==========================================================

    def _fallback_prediction_explanation(
        self,
        X,
        flow_features,
        final_prediction,
        parent_prediction,
        top_n
    ):

        """
        Safe fallback when native XGBoost contributions
        are unavailable.

        This does NOT claim that a feature caused the
        prediction.

        It only reports the largest model-input values.
        """

        values = X.iloc[0].to_numpy(
            dtype=np.float64
        )

        feature_explanations = []

        for index, feature in enumerate(
            self.feature_columns
        ):

            value = values[index]

            feature_explanations.append({

                "feature": feature,

                "value": self._safe_value(
                    flow_features.get(feature)
                ),

                "contribution": None,

                "direction": "not_available",

                "absolute_contribution": None,

                "importance_percent": 0.0
            })

        # Sort using absolute input magnitude
        # only as a fallback display mechanism.

        feature_explanations.sort(
            key=lambda item:
                abs(
                    float(
                        values[
                            self.feature_columns.index(
                                item["feature"]
                            )
                        ]
                    )
                ),
            reverse=True
        )

        top_features = (
            feature_explanations[:top_n]
        )

        return {

            "method": (
                "Fallback feature inspection"
            ),

            "model_type": (
                "Hybrid XGBoost multiclass classifier"
            ),

            "prediction": final_prediction,

            "parent_prediction": parent_prediction,

            "specialist_used": False,

            "top_features": top_features,

            "explanation": (
                "Native model feature contributions "
                "were unavailable. The displayed values "
                "are input-feature information only and "
                "must not be interpreted as causal "
                "model contributions."
            )
        }

    # ==========================================================
    # BUILD PRIMARY EXPLANATION
    # ==========================================================

    def _build_primary_explanation(
        self,
        final_prediction,
        parent_prediction,
        top_features
    ):

        supporting = [
            item["feature"]
            for item in top_features
            if item["direction"]
            == "supports_prediction"
        ][:3]

        opposing = [
            item["feature"]
            for item in top_features
            if item["direction"]
            == "opposes_prediction"
        ][:3]

        text = (
            f"The primary model classified this flow as "
            f"'{final_prediction}'. "
        )

        if parent_prediction:

            text += (
                f"The parent prediction was "
                f"'{parent_prediction}'. "
            )

        if supporting:

            text += (
                "The strongest features supporting the "
                "prediction were "
                + ", ".join(supporting)
                + ". "
            )

        if opposing:

            text += (
                "The strongest features opposing the "
                "prediction were "
                + ", ".join(opposing)
                + "."
            )

        return text.strip()

    # ==========================================================
    # BUILD SPECIALIST EXPLANATION
    # ==========================================================

    def _build_specialist_explanation(
        self,
        final_prediction,
        parent_prediction,
        specialist_xss_probability,
        top_features
    ):

        supporting = [
            item["feature"]
            for item in top_features
            if item["direction"]
            == "supports_prediction"
        ][:3]

        opposing = [
            item["feature"]
            for item in top_features
            if item["direction"]
            == "opposes_prediction"
        ][:3]

        text = (
            f"The specialist model classified the flow as "
            f"'{final_prediction}'. "
        )

        if parent_prediction:

            text += (
                f"The primary model initially predicted "
                f"'{parent_prediction}'. "
            )

        if specialist_xss_probability is not None:

            text += (
                f"The specialist XSS probability was "
                f"{float(specialist_xss_probability) * 100:.2f}%. "
            )

        if supporting:

            text += (
                "The strongest features supporting the "
                "final specialist decision were "
                + ", ".join(supporting)
                + ". "
            )

        if opposing:

            text += (
                "The strongest opposing features were "
                + ", ".join(opposing)
                + "."
            )

        return text.strip()

    # ==========================================================
    # LABEL -> CLASS ID
    # ==========================================================

    def _label_to_class_id(
        self,
        label
    ):

        matches = np.where(
            self.encoder.classes_
            == label
        )[0]

        if len(matches) == 0:

            raise ValueError(
                f"Unknown prediction label: {label}"
            )

        return int(
            matches[0]
        )

    # ==========================================================
    # SAFE JSON VALUE
    # ==========================================================

    @staticmethod
    def _safe_value(value):

        if value is None:

            return None

        if isinstance(
            value,
            (np.integer,)
        ):

            return int(value)

        if isinstance(
            value,
            (np.floating,)
        ):

            return float(value)

        if isinstance(
            value,
            (np.bool_,)
        ):

            return bool(value)

        if isinstance(
            value,
            float
        ) and not np.isfinite(value):

            return None

        return value