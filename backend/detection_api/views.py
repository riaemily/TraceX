import re
import logging

import pandas as pd

from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils.dateparse import parse_datetime
from django.utils import timezone

from rest_framework import status
from rest_framework.decorators import (
    api_view,
    parser_classes,
    permission_classes,
)
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.response import Response

from .models import (
    DetectionRun,
    DetectionResult,
    Case,
    CaseEvidence,
    IncidentResponse,
    ResponseVerification,
)
from .services import get_detection_engine
from .risk_engine import calculate_risk
from .explainability_engine import TraceXExplainabilityEngine
from .auth_views import (
    IsTraceXAdminOrAnalyst,
    IsTraceXInvestigator,
    get_user_role,
)
from .correlation_engine import TraceXEventCorrelationEngine
from .incident_explanation_engine import TraceXIncidentExplanationEngine
from .ai_investigation_engine import TraceXAIInvestigationEngine


logger = logging.getLogger(__name__)


# ============================================================
# 1. DETECTION API
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXAdminOrAnalyst])
@parser_classes([MultiPartParser, FormParser])
def detect_network_flows(request):

    uploaded_file = request.FILES.get("file")

    # --------------------------------------------------------
    # Validate uploaded file
    # --------------------------------------------------------

    if uploaded_file is None:
        return Response(
            {
                "error": "Please upload a CSV file using the 'file' field."
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    if not uploaded_file.name.lower().endswith(".csv"):
        return Response(
            {
                "error": "Only CSV files are supported."
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    if uploaded_file.size > 50 * 1024 * 1024:
        return Response(
            {
                "error": "File size exceeds the 50 MB limit."
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    run = None

    try:

        # ====================================================
        # 1. READ CSV
        # ====================================================

        flows = pd.read_csv(uploaded_file)

        if flows.empty:
            return Response(
                {
                    "error": "The uploaded CSV contains no records."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        if len(flows) > 100000:
            return Response(
                {
                    "error": "Maximum 100,000 records allowed per upload."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        # ====================================================
        # 2. CREATE DETECTION RUN
        # ====================================================

        run = DetectionRun.objects.create(
            filename=uploaded_file.name,
            status="PROCESSING"
        )

        # ====================================================
        # 3. RUN EXISTING ML DETECTION ENGINE
        # ====================================================

        engine = get_detection_engine()

        results = engine.predict_flows(flows)

        # ====================================================
        # 4. GENERATE DETECTION SUMMARY
        # ====================================================

        summary = engine.get_summary(results)

        class_distribution = (
            results["final_prediction"]
            .value_counts()
            .to_dict()
        )

        # ====================================================
        # 5. PREPARE INDIVIDUAL PREDICTION RECORDS
        # ====================================================

        records = []

        for _, row in results.iterrows():

            # ------------------------------------------------
            # Match prediction to original CSV row
            # ------------------------------------------------

            original_flow = flows.loc[
                int(row["record_id"])
            ]

            # ------------------------------------------------
            # Convert original network-flow features
            # into JSON-compatible values
            # ------------------------------------------------

            flow_features = {}

            for feature, value in original_flow.items():

                if pd.isna(value):

                    flow_features[str(feature)] = None

                elif hasattr(value, "item"):

                    flow_features[str(feature)] = value.item()

                else:

                    flow_features[str(feature)] = value

            # ------------------------------------------------
            # Process detection timestamp
            # ------------------------------------------------

            timestamp = row.get(
                "detection_timestamp"
            )

            if pd.isna(timestamp):

                timestamp = None

            elif isinstance(
                timestamp,
                pd.Timestamp
            ):

                timestamp = timestamp.to_pydatetime()

            if isinstance(timestamp, str):

                timestamp = parse_datetime(
                    timestamp
                )

            # =================================================
            # CALCULATE TRACE X RISK
            # =================================================

            risk = calculate_risk(

                final_prediction=str(
                    row["final_prediction"]
                ),

                final_confidence=float(
                    row["final_confidence"]
                ),

                specialist_used=bool(
                    row["specialist_used"]
                ),

                prediction_changed=bool(
                    row["prediction_changed"]
                )
            )

            # =================================================
            # CREATE DATABASE RECORD
            # =================================================

            records.append(

                DetectionResult(

                    detection_run=run,

                    record_id=str(
                        row["record_id"]
                    ),

                    detection_timestamp=timestamp,

                    # ------------------------------------------------
                    # Original network-flow features
                    # ------------------------------------------------

                    flow_features=flow_features,

                    # ------------------------------------------------
                    # ML predictions
                    # ------------------------------------------------

                    parent_prediction=str(
                        row["parent_prediction"]
                    ),

                    final_prediction=str(
                        row["final_prediction"]
                    ),

                    parent_confidence=float(
                        row["parent_confidence"]
                    ),

                    final_confidence=float(
                        row["final_confidence"]
                    ),

                    # ------------------------------------------------
                    # Specialist information
                    # ------------------------------------------------

                    specialist_used=bool(
                        row["specialist_used"]
                    ),

                    specialist_xss_probability=(

                        None

                        if pd.isna(
                            row[
                                "specialist_xss_probability"
                            ]
                        )

                        else float(
                            row[
                                "specialist_xss_probability"
                            ]
                        )
                    ),

                    prediction_changed=bool(
                        row["prediction_changed"]
                    ),

                    # =================================================
                    # TRACE X RISK INFORMATION
                    # =================================================

                    risk_score=float(
                        risk["risk_score"]
                    ),

                    risk_level=str(
                        risk["risk_level"]
                    ),

                    attack_severity=float(
                        risk["attack_severity"]
                    ),

                    confidence_score=float(
                        risk["confidence_score"]
                    ),

                    evidence_score=float(
                        risk["evidence_score"]
                    ),

                    escalation_score=float(
                        risk["escalation_score"]
                    ),

                    # ------------------------------------------------
                    # Final detection status
                    # ------------------------------------------------

                    detection_status=str(
                        row["detection_status"]
                    )
                )
            )

        # ====================================================
        # 6. SAVE PREDICTIONS AND UPDATE RUN
        # ====================================================

        with transaction.atomic():

            DetectionResult.objects.bulk_create(
                records,
                batch_size=1000
            )

            # -----------------------------------------------
            # Detection run summary
            # -----------------------------------------------

            run.total_records = int(
                summary["total_records"]
            )

            run.attack_records = int(
                summary["attack_records"]
            )

            run.benign_records = int(
                summary["benign_records"]
            )

            run.specialist_records = int(
                summary["specialist_records"]
            )

            run.corrected_predictions = int(
                summary["corrected_predictions"]
            )

            run.attack_percentage = float(
                summary["attack_percentage"]
            )

            run.benign_percentage = float(
                summary["benign_percentage"]
            )

            run.class_distribution = {
                str(key): int(value)
                for key, value
                in class_distribution.items()
            }

            run.status = "COMPLETED"

            run.save()

        # ====================================================
        # 7. PREPARE RISK SUMMARY
        # ====================================================

        risk_summary = {

            "low": DetectionResult.objects.filter(
                detection_run=run,
                risk_level="LOW"
            ).count(),

            "medium": DetectionResult.objects.filter(
                detection_run=run,
                risk_level="MEDIUM"
            ).count(),

            "high": DetectionResult.objects.filter(
                detection_run=run,
                risk_level="HIGH"
            ).count(),

            "critical": DetectionResult.objects.filter(
                detection_run=run,
                risk_level="CRITICAL"
            ).count(),
        }

        # ====================================================
        # 8. PREPARE PREDICTION PREVIEW
        # ====================================================

        preview_results = (
            DetectionResult.objects
            .filter(detection_run=run)
            .order_by("id")[:100]
        )

        preview = []

        for result in preview_results:

            preview.append({

                "record_id":
                    result.record_id,

                "detection_timestamp": (
                    result.detection_timestamp.isoformat()
                    if result.detection_timestamp
                    else None
                ),

                # ------------------------------------------------
                # ML predictions
                # ------------------------------------------------

                "parent_prediction":
                    result.parent_prediction,

                "final_prediction":
                    result.final_prediction,

                "parent_confidence":
                    result.parent_confidence,

                "final_confidence":
                    result.final_confidence,

                # ------------------------------------------------
                # Specialist
                # ------------------------------------------------

                "specialist_used":
                    result.specialist_used,

                "specialist_xss_probability":
                    result.specialist_xss_probability,

                "prediction_changed":
                    result.prediction_changed,

                # ------------------------------------------------
                # Detection
                # ------------------------------------------------

                "detection_status":
                    result.detection_status,

                # =================================================
                # TRACE X RISK
                # =================================================

                "risk_score":
                    result.risk_score,

                "risk_level":
                    result.risk_level,

                "attack_severity":
                    result.attack_severity,

                "confidence_score":
                    result.confidence_score,

                "evidence_score":
                    result.evidence_score,

                "escalation_score":
                    result.escalation_score,
            })

        # ====================================================
        # 9. RETURN RESPONSE
        # ====================================================

        return Response(

            {
                "message":
                    "Detection completed and saved successfully.",

                "detection_run_id":
                    run.id,

                "filename":
                    uploaded_file.name,

                "summary":
                    summary,

                "class_distribution":
                    run.class_distribution,

                "risk_summary":
                    risk_summary,

                "preview":
                    preview,

                "preview_limit":
                    100,

                "total_predictions":
                    len(results)
            },

            status=status.HTTP_200_OK
        )

    # ========================================================
    # VALUE ERROR
    # ========================================================

    except ValueError as error:

        if run is not None:

            run.status = "FAILED"

            run.error_message = str(
                error
            )

            run.save()

        return Response(
            {
                "error":
                    str(error)
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    # ========================================================
    # GENERAL ERROR
    # ========================================================

    except Exception:

        logger.exception(
            "TraceX detection API failed."
        )

        if run is not None:

            try:

                run.status = "FAILED"

                run.error_message = (
                    "Detection processing failed."
                )

                run.save()

            except Exception:

                logger.exception(
                    "Could not update failed detection run."
                )

        return Response(

            {
                "error":
                    "Detection failed. "
                    "Check the Django server logs."
            },

            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


# ============================================================
# 2. DETECTION HISTORY API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def detection_history(request):

    """
    Return previous detection runs with pagination.
    """

    try:

        limit = int(
            request.query_params.get(
                "limit",
                20
            )
        )

        offset = int(
            request.query_params.get(
                "offset",
                0
            )
        )

        if limit < 1 or limit > 100:

            return Response(
                {
                    "error":
                        "Limit must be between 1 and 100."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        if offset < 0:

            return Response(
                {
                    "error":
                        "Offset cannot be negative."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        queryset = DetectionRun.objects.all()

        total_runs = queryset.count()

        runs = queryset[
            offset:offset + limit
        ]

        history = []

        for run in runs:

            history.append({

                "id":
                    run.id,

                "filename":
                    run.filename,

                "uploaded_at":
                    run.uploaded_at.isoformat(),

                "status":
                    run.status,

                "total_records":
                    run.total_records,

                "attack_records":
                    run.attack_records,

                "benign_records":
                    run.benign_records,

                "specialist_records":
                    run.specialist_records,

                "corrected_predictions":
                    run.corrected_predictions,

                "attack_percentage":
                    run.attack_percentage,

                "benign_percentage":
                    run.benign_percentage,

                "class_distribution":
                    run.class_distribution
            })

        return Response(

            {
                "total_runs":
                    total_runs,

                "limit":
                    limit,

                "offset":
                    offset,

                "history":
                    history
            },

            status=status.HTTP_200_OK
        )

    except (
        ValueError,
        TypeError
    ):

        return Response(

            {
                "error":
                    "Invalid pagination parameters."
            },

            status=status.HTTP_400_BAD_REQUEST
        )


# ============================================================
# 3. INDIVIDUAL DETECTION RUN DETAILS API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def detection_run_details(
    request,
    run_id
):

    """
    Return details and paginated predictions
    for one detection run.
    """

    run = get_object_or_404(
        DetectionRun,
        id=run_id
    )

    try:

        limit = int(
            request.query_params.get(
                "limit",
                50
            )
        )

        offset = int(
            request.query_params.get(
                "offset",
                0
            )
        )

        if limit < 1 or limit > 100:

            return Response(
                {
                    "error":
                        "Limit must be between 1 and 100."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        if offset < 0:

            return Response(
                {
                    "error":
                        "Offset cannot be negative."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        queryset = run.results.all()

        total_predictions = queryset.count()

        predictions = queryset[
            offset:offset + limit
        ]

        prediction_data = []

        for result in predictions:

            prediction_data.append({

                "record_id":
                    result.record_id,

                "detection_timestamp": (

                    result.detection_timestamp.isoformat()

                    if result.detection_timestamp

                    else None
                ),

                "parent_prediction":
                    result.parent_prediction,

                "final_prediction":
                    result.final_prediction,

                "parent_confidence":
                    result.parent_confidence,

                "final_confidence":
                    result.final_confidence,

                "specialist_used":
                    result.specialist_used,

                "specialist_xss_probability":
                    result.specialist_xss_probability,

                "prediction_changed":
                    result.prediction_changed,

                "detection_status":
                    result.detection_status,

                # =================================================
                # TRACE X RISK
                # =================================================

                "risk_score":
                    result.risk_score,

                "risk_level":
                    result.risk_level,

                "attack_severity":
                    result.attack_severity,

                "confidence_score":
                    result.confidence_score,

                "evidence_score":
                    result.evidence_score,

                "escalation_score":
                    result.escalation_score
            })

        return Response(

            {

                "run": {

                    "id":
                        run.id,

                    "filename":
                        run.filename,

                    "uploaded_at":
                        run.uploaded_at.isoformat(),

                    "status":
                        run.status,

                    "total_records":
                        run.total_records,

                    "attack_records":
                        run.attack_records,

                    "benign_records":
                        run.benign_records,

                    "specialist_records":
                        run.specialist_records,

                    "corrected_predictions":
                        run.corrected_predictions,

                    "attack_percentage":
                        run.attack_percentage,

                    "benign_percentage":
                        run.benign_percentage,

                    "class_distribution":
                        run.class_distribution
                },

                "total_predictions":
                    total_predictions,

                "limit":
                    limit,

                "offset":
                    offset,

                "predictions":
                    prediction_data
            },

            status=status.HTTP_200_OK
        )

    except (
        ValueError,
        TypeError
    ):

        return Response(

            {
                "error":
                    "Invalid pagination parameters."
            },

            status=status.HTTP_400_BAD_REQUEST
        )


# ============================================================
# 4. INVESTIGATION LIST API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def investigation_list(request):

    """
    Retrieve detected attacks with filtering
    and pagination.

    Supported filters:

    - attack_type
    - min_confidence
    - max_confidence
    - limit
    - offset
    """

    try:

        limit = int(
            request.query_params.get(
                "limit",
                20
            )
        )

        offset = int(
            request.query_params.get(
                "offset",
                0
            )
        )

        if limit < 1 or limit > 100:

            return Response(
                {
                    "error":
                        "Limit must be between 1 and 100."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        if offset < 0:

            return Response(
                {
                    "error":
                        "Offset cannot be negative."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        # ----------------------------------------------------
        # Retrieve only attack records
        # ----------------------------------------------------

        queryset = DetectionResult.objects.filter(

            detection_status="ATTACK"

        ).select_related(

            "detection_run"

        )

        # ----------------------------------------------------
        # Filter by attack type
        # ----------------------------------------------------

        attack_type = request.query_params.get(
            "attack_type"
        )

        if attack_type:

            queryset = queryset.filter(

                final_prediction__iexact=
                    attack_type.strip()

            )

        # ----------------------------------------------------
        # Minimum confidence
        # ----------------------------------------------------

        min_confidence = request.query_params.get(
            "min_confidence"
        )

        if min_confidence is not None:

            min_confidence = float(
                min_confidence
            )

            if not 0 <= min_confidence <= 1:

                raise ValueError

            queryset = queryset.filter(

                final_confidence__gte=
                    min_confidence

            )

        # ----------------------------------------------------
        # Maximum confidence
        # ----------------------------------------------------

        max_confidence = request.query_params.get(
            "max_confidence"
        )

        if max_confidence is not None:

            max_confidence = float(
                max_confidence
            )

            if not 0 <= max_confidence <= 1:

                raise ValueError

            queryset = queryset.filter(

                final_confidence__lte=
                    max_confidence

            )

        # ----------------------------------------------------
        # Validate confidence range
        # ----------------------------------------------------

        if (

            min_confidence is not None

            and max_confidence is not None

            and min_confidence > max_confidence

        ):

            raise ValueError

        # ----------------------------------------------------
        # Count filtered attacks
        # ----------------------------------------------------

        total_attacks = queryset.count()

        # ----------------------------------------------------
        # Pagination
        # ----------------------------------------------------

        attacks = queryset.order_by(
            "-id"
        )[offset:offset + limit]

        attack_data = []

        for result in attacks:

            attack_data.append({

                "id":
                    result.id,

                "detection_run_id":
                    result.detection_run_id,

                "filename":
                    result.detection_run.filename,

                "record_id":
                    result.record_id,

                "detection_timestamp": (

                    result.detection_timestamp.isoformat()

                    if result.detection_timestamp

                    else None
                ),

                # ------------------------------------------------
                # ML predictions
                # ------------------------------------------------

                "parent_prediction":
                    result.parent_prediction,

                "final_prediction":
                    result.final_prediction,

                "parent_confidence":
                    result.parent_confidence,

                "final_confidence":
                    result.final_confidence,

                # ------------------------------------------------
                # Specialist
                # ------------------------------------------------

                "specialist_used":
                    result.specialist_used,

                "specialist_xss_probability":
                    result.specialist_xss_probability,

                "prediction_changed":
                    result.prediction_changed,

                "detection_status":
                    result.detection_status,

                # =================================================
                # TRACE X RISK INFORMATION
                # =================================================

                "risk_score":
                    result.risk_score,

                "risk_level":
                    result.risk_level,

                "attack_severity":
                    result.attack_severity,

                "confidence_score":
                    result.confidence_score,

                "evidence_score":
                    result.evidence_score,

                "escalation_score":
                    result.escalation_score
            })

        return Response(

            {

                "total_attacks":
                    total_attacks,

                "limit":
                    limit,

                "offset":
                    offset,

                "attacks":
                    attack_data

            },

            status=status.HTTP_200_OK
        )

    except (
        ValueError,
        TypeError
    ):

        return Response(

            {
                "error":
                    "Invalid filter or pagination parameters."
            },

            status=status.HTTP_400_BAD_REQUEST
        )


# ============================================================
# 5. INDIVIDUAL INVESTIGATION DETAILS API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def investigation_details(
    request,
    result_id
):
    """
    Retrieve complete details of one attack,
    including original network-flow features
    and TraceX risk analysis.
    """

    result = get_object_or_404(

        DetectionResult.objects.select_related(
            "detection_run"
        ),

        id=result_id,

        detection_status="ATTACK"
    )

    return Response(

        {

            # =================================================
            # BASIC INFORMATION
            # =================================================

            "id":
                result.id,

            "detection_run_id":
                result.detection_run_id,

            "filename":
                result.detection_run.filename,

            "record_id":
                result.record_id,

            "detection_timestamp": (

                result.detection_timestamp.isoformat()

                if result.detection_timestamp

                else None
            ),

            # =================================================
            # ML PREDICTION
            # =================================================

            "parent_prediction":
                result.parent_prediction,

            "final_prediction":
                result.final_prediction,

            "parent_confidence":
                result.parent_confidence,

            "final_confidence":
                result.final_confidence,

            # =================================================
            # SPECIALIST MODEL
            # =================================================

            "specialist_used":
                result.specialist_used,

            "specialist_xss_probability":
                result.specialist_xss_probability,

            "prediction_changed":
                result.prediction_changed,

            "detection_status":
                result.detection_status,

            # =================================================
            # TRACE X RISK ANALYSIS
            # =================================================

            "risk_score":
                result.risk_score,

            "risk_level":
                result.risk_level,

            "attack_severity":
                result.attack_severity,

            "confidence_score":
                result.confidence_score,

            "evidence_score":
                result.evidence_score,

            "escalation_score":
                result.escalation_score,

            # =================================================
            # ORIGINAL NETWORK-FLOW INFORMATION
            # =================================================

            "flow_features":
                result.flow_features
        },

        status=status.HTTP_200_OK
    )

# ============================================================
# 6. INVESTIGATION EXPLAINABILITY API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def investigation_explainability(request, result_id):
    """
    Generate model explainability for one stored investigation.

    Returns:
    - prediction information
    - explainability method
    - model type
    - top contributing features
    - human-readable model explanation
    """

    result = get_object_or_404(
        DetectionResult.objects.select_related(
            "detection_run"
        ),
        id=result_id
    )

    try:
        # ----------------------------------------------------
        # Load the existing TraceX detection engine
        # ----------------------------------------------------

        detection_engine = get_detection_engine()

        # ----------------------------------------------------
        # Create explainability engine
        # ----------------------------------------------------

        explainability_engine = TraceXExplainabilityEngine(
            detection_engine
        )

        # ----------------------------------------------------
        # Generate explanation for this exact investigation
        # ----------------------------------------------------

        explanation = explainability_engine.explain_prediction(
            flow_features=result.flow_features,
            final_prediction=result.final_prediction,
            parent_prediction=result.parent_prediction,
            specialist_used=result.specialist_used,
            specialist_xss_probability=(
                result.specialist_xss_probability
            ),
            top_n=10
        )

        # ----------------------------------------------------
        # Return explainability response
        # ----------------------------------------------------

        return Response(
            {
                "investigation_id": result.id,
                "record_id": result.record_id,

                "prediction": explanation["prediction"],
                "parent_prediction": (
                    explanation["parent_prediction"]
                ),

                "specialist_used": (
                    explanation["specialist_used"]
                ),

                "model_type": explanation["model_type"],
                "method": explanation["method"],

                "top_features": explanation["top_features"],

                "explanation": explanation["explanation"],
            },
            status=status.HTTP_200_OK
        )

    except Exception:

        logger.exception(
            "TraceX investigation explainability failed "
            "for result_id=%s",
            result_id
        )

        return Response(
            {
                "error":
                    "Explainability generation failed. "
                    "Check the Django server logs."
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

# ============================================================
# 7. CASE MANAGEMENT API
# ============================================================


def _case_to_dict(case):
    """
    Convert a Case model instance into a JSON-safe dictionary.
    """

    return {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "severity": case.severity,
        "priority": case.priority,
        "attack_type": case.attack_type,
        "risk_score": case.risk_score,
        "status": case.status,

        "created_by": {
            "id": case.created_by.id,
            "username": case.created_by.username,
        },

        "assigned_to": (
            {
                "id": case.assigned_to.id,
                "username": case.assigned_to.username,
            }
            if case.assigned_to
            else None
        ),

        "detection_result_id": case.detection_result_id,

        "detection": (
            {
                "id": case.detection_result.id,
                "record_id": case.detection_result.record_id,
                "detection_timestamp": (
                    case.detection_result.detection_timestamp.isoformat()
                    if case.detection_result.detection_timestamp
                    else None
                ),
                "parent_prediction": case.detection_result.parent_prediction,
                "final_prediction": case.detection_result.final_prediction,
                "parent_confidence": case.detection_result.parent_confidence,
                "final_confidence": case.detection_result.final_confidence,
                "specialist_used": case.detection_result.specialist_used,
                "specialist_xss_probability": case.detection_result.specialist_xss_probability,
                "prediction_changed": case.detection_result.prediction_changed,
                "risk_score": case.detection_result.risk_score,
                "risk_level": case.detection_result.risk_level,
                "attack_severity": case.detection_result.attack_severity,
                "confidence_score": case.detection_result.confidence_score,
                "evidence_score": case.detection_result.evidence_score,
                "escalation_score": case.detection_result.escalation_score,
                "detection_status": case.detection_result.detection_status,
                "flow_features": case.detection_result.flow_features or {},
                "detection_run": (
                    {
                        "id": case.detection_result.detection_run.id,
                        "filename": case.detection_result.detection_run.filename,
                        "status": case.detection_result.detection_run.status,
                        "uploaded_at": case.detection_result.detection_run.uploaded_at.isoformat(),
                    }
                    if case.detection_result.detection_run_id
                    else None
                ),
            }
            if case.detection_result_id and case.detection_result
            else None
        ),

        "created_at": case.created_at.isoformat(),
        "updated_at": case.updated_at.isoformat(),
    }


def _generate_case_number():
    """
    Generate the next TraceX case number.

    Example:
        CASE-000001
        CASE-000002
        CASE-000003
    """

    latest_case = Case.objects.order_by("-id").first()

    if latest_case is None:
        next_number = 1
    else:
        next_number = latest_case.id + 1

    return f"CASE-{next_number:06d}"


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_list(request):
    """
    GET:
        Return TraceX cases.

    POST:
        Create a new case.

    POST is restricted to ADMIN and ANALYST roles.
    """

    # ========================================================
    # GET CASES
    # ========================================================

    if request.method == "GET":

        cases = (
            Case.objects
            .select_related(
                "created_by",
                "assigned_to",
                "detection_result",
            )
            .all()
        )

        status_filter = request.query_params.get("status")
        priority_filter = request.query_params.get("priority")
        severity_filter = request.query_params.get("severity")
        attack_type_filter = request.query_params.get("attack_type")

        if status_filter:
            cases = cases.filter(
                status__iexact=status_filter.strip()
            )

        if priority_filter:
            cases = cases.filter(
                priority__iexact=priority_filter.strip()
            )

        if severity_filter:
            cases = cases.filter(
                severity__iexact=severity_filter.strip()
            )

        if attack_type_filter:
            cases = cases.filter(
                attack_type__iexact=attack_type_filter.strip()
            )

        cases = cases.order_by("-created_at")

        case_data = [
            _case_to_dict(case)
            for case in cases
        ]

        return Response(
            {
                "total_cases": len(case_data),
                "cases": case_data,
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # POST CASE
    # ========================================================

    role = request.user.profile.role

    if role not in ["ADMIN", "ANALYST"]:
        return Response(
            {
                "error": (
                    "Administrator or Analyst access is "
                    "required to create cases."
                )
            },
            status=status.HTTP_403_FORBIDDEN,
        )

    title = str(
        request.data.get("title", "")
    ).strip()

    if not title:
        return Response(
            {
                "error": "Case title is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    description = str(
        request.data.get("description", "")
    ).strip()

    severity = str(
        request.data.get("severity", "MEDIUM")
    ).upper().strip()

    priority = str(
        request.data.get("priority", "MEDIUM")
    ).upper().strip()

    attack_type = str(
        request.data.get("attack_type", "")
    ).strip()

    try:
        risk_score = float(
            request.data.get("risk_score", 0.0)
        )
    except (TypeError, ValueError):
        return Response(
            {
                "error": "Risk score must be a valid number."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if severity not in dict(Case.PRIORITY_CHOICES):
        return Response(
            {
                "error": "Invalid severity."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if priority not in dict(Case.PRIORITY_CHOICES):
        return Response(
            {
                "error": "Invalid priority."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not 0 <= risk_score <= 100:
        return Response(
            {
                "error": "Risk score must be between 0 and 100."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    assigned_to = None
    assigned_to_id = request.data.get("assigned_to")

    if assigned_to_id not in [None, "", "null"]:

        try:
            from django.contrib.auth.models import User

            assigned_to = User.objects.get(
                id=int(assigned_to_id)
            )

        except (
            ValueError,
            TypeError,
            User.DoesNotExist,
        ):
            return Response(
                {
                    "error": "Assigned user was not found."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

    detection_result = None
    detection_result_id = request.data.get(
        "detection_result_id"
    )

    if detection_result_id not in [None, "", "null"]:

        try:
            detection_result = DetectionResult.objects.get(
                id=int(detection_result_id)
            )

        except (
            ValueError,
            TypeError,
            DetectionResult.DoesNotExist,
        ):
            return Response(
                {
                    "error": "Detection result was not found."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

    case = Case.objects.create(
        case_number=_generate_case_number(),
        title=title,
        description=description,
        severity=severity,
        priority=priority,
        attack_type=attack_type,
        risk_score=risk_score,
        status="OPEN",
        created_by=request.user,
        assigned_to=assigned_to,
        detection_result=detection_result,
    )

    return Response(
        {
            "message": "Case created successfully.",
            "case": _case_to_dict(case),
        },
        status=status.HTTP_201_CREATED,
    )


@api_view(["GET", "PATCH"])
@permission_classes([IsTraceXInvestigator])
def case_details(request, case_id):
    """
    GET:
        Return one case.

    PATCH:
        Update case information.

    ADMIN and ANALYST can update case information.

    ONLY ADMIN can assign/unassign an analyst.
    """

    case = get_object_or_404(
        Case.objects.select_related(
            "created_by",
            "assigned_to",
            "detection_result",
        ),
        id=case_id,
    )

    # ========================================================
    # GET CASE
    # ========================================================

    if request.method == "GET":

        return Response(
            {
                "case": _case_to_dict(case)
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # GET USER ROLE
    # ========================================================

    role = get_user_role(request.user)

    # ========================================================
    # PATCH ACCESS
    # ========================================================

    if role not in ["ADMIN", "ANALYST"]:

        return Response(
            {
                "error": (
                    "Administrator or Analyst access is "
                    "required to update cases."
                )
            },
            status=status.HTTP_403_FORBIDDEN,
        )

    # ========================================================
    # ALLOWED FIELDS
    # ========================================================

    allowed_fields = {
        "title",
        "description",
        "severity",
        "priority",
        "status",
        "attack_type",
        "risk_score",
        "assigned_to",
    }

    supplied_fields = set(request.data.keys())

    unsupported_fields = (
        supplied_fields - allowed_fields
    )

    if unsupported_fields:

        return Response(
            {
                "error": "Unsupported case fields.",
                "fields": sorted(
                    unsupported_fields
                ),
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # TITLE
    # ========================================================

    if "title" in request.data:

        title = str(
            request.data.get(
                "title",
                ""
            )
        ).strip()

        if not title:

            return Response(
                {
                    "error":
                        "Case title cannot be empty."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        case.title = title

    # ========================================================
    # DESCRIPTION
    # ========================================================

    if "description" in request.data:

        case.description = str(
            request.data.get(
                "description",
                ""
            )
        ).strip()

    # ========================================================
    # SEVERITY
    # ========================================================

    if "severity" in request.data:

        severity = str(
            request.data.get(
                "severity",
                ""
            )
        ).upper().strip()

        if severity not in dict(
            Case.PRIORITY_CHOICES
        ):

            return Response(
                {
                    "error":
                        "Invalid severity."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        case.severity = severity

    # ========================================================
    # PRIORITY
    # ========================================================

    if "priority" in request.data:

        priority = str(
            request.data.get(
                "priority",
                ""
            )
        ).upper().strip()

        if priority not in dict(
            Case.PRIORITY_CHOICES
        ):

            return Response(
                {
                    "error":
                        "Invalid priority."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        case.priority = priority

    # ========================================================
    # STATUS
    # ========================================================

    if "status" in request.data:

        new_status = str(
            request.data.get(
                "status",
                ""
            )
        ).upper().strip()

        if new_status not in dict(
            Case.STATUS_CHOICES
        ):

            return Response(
                {
                    "error":
                        "Invalid case status."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        case.status = new_status

    # ========================================================
    # ATTACK TYPE
    # ========================================================

    if "attack_type" in request.data:

        case.attack_type = str(
            request.data.get(
                "attack_type",
                ""
            )
        ).strip()

    # ========================================================
    # RISK SCORE
    # ========================================================

    if "risk_score" in request.data:

        try:

            risk_score = float(
                request.data.get(
                    "risk_score"
                )
            )

        except (
            TypeError,
            ValueError,
        ):

            return Response(
                {
                    "error":
                        "Risk score must be a valid number."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not 0 <= risk_score <= 100:

            return Response(
                {
                    "error":
                        "Risk score must be between 0 and 100."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        case.risk_score = risk_score

    # ========================================================
    # ASSIGN ANALYST
    # ADMIN ONLY
    # ========================================================

    if "assigned_to" in request.data:

        if role != "ADMIN":

            return Response(
                {
                    "error":
                        "Only administrators can assign investigators."
                },
                status=status.HTTP_403_FORBIDDEN,
            )

        assigned_to_id = request.data.get(
            "assigned_to"
        )

        if assigned_to_id in [
            None,
            "",
            "null",
        ]:

            case.assigned_to = None

        else:

            try:

                from django.contrib.auth.models import User

                assigned_user = (
                    User.objects
                    .select_related("profile")
                    .get(
                        id=int(
                            assigned_to_id
                        ),
                        is_active=True,
                    )
                )

                # Only ANALYST users can be assigned.
                if (
                    not hasattr(
                        assigned_user,
                        "profile"
                    )
                    or assigned_user.profile.role
                    != "ANALYST"
                ):

                    return Response(
                        {
                            "error":
                                "Only Analyst users can be assigned to cases."
                        },
                        status=status.HTTP_400_BAD_REQUEST,
                    )

                case.assigned_to = assigned_user

            except (
                ValueError,
                TypeError,
                User.DoesNotExist,
            ):

                return Response(
                    {
                        "error":
                            "Assigned analyst was not found."
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

    # ========================================================
    # SAVE
    # ========================================================

    case.save()

    # Refresh relationships
    case.refresh_from_db()

    case = (
        Case.objects
        .select_related(
            "created_by",
            "assigned_to",
            "detection_result",
        )
        .get(id=case.id)
    )

    return Response(
        {
            "message":
                "Case updated successfully.",
            "case":
                _case_to_dict(case),
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# 8. INCIDENT RESPONSE API
# ============================================================


def _response_to_dict(response):
    """
    Convert IncidentResponse to a JSON-safe dictionary.
    """

    return {
        "id": response.id,

        "case_id": response.case_id,

        "case_number": response.case.case_number,

        "action": response.action,

        "action_display":
            response.get_action_display(),

        "target": response.target,

        "reason": response.reason,

        "status": response.status,

        "status_display":
            response.get_status_display(),

        "proposed_by": {
            "id": response.proposed_by.id,
            "username": response.proposed_by.username,
        },

        "approved_by": (
            {
                "id": response.approved_by.id,
                "username": response.approved_by.username,
            }
            if response.approved_by
            else None
        ),

        "rejected_by": (
            {
                "id": response.rejected_by.id,
                "username": response.rejected_by.username,
            }
            if response.rejected_by
            else None
        ),

        "result": response.result,

        "proposed_at":
            response.proposed_at.isoformat(),

        "approved_at": (
            response.approved_at.isoformat()
            if response.approved_at
            else None
        ),

        "rejected_at": (
            response.rejected_at.isoformat()
            if response.rejected_at
            else None
        ),

        "completed_at": (
            response.completed_at.isoformat()
            if response.completed_at
            else None
        ),
    }


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_response(request, case_id):
    """
    GET:
        Return all response records for a case.

    POST:
        Create a proposed response.

    Creating a proposal does NOT execute any action.
    """

    case = get_object_or_404(
        Case.objects.select_related(
            "detection_result"
        ),
        id=case_id,
    )

    # ========================================================
    # GET RESPONSE HISTORY
    # ========================================================

    if request.method == "GET":

        responses = (
            IncidentResponse.objects
            .filter(case=case)
            .select_related(
                "case",
                "proposed_by",
                "approved_by",
                "rejected_by",
            )
            .order_by("-proposed_at")
        )

        return Response(
            {
                "case_id": case.id,

                "responses": [
                    _response_to_dict(response)
                    for response in responses
                ],
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # CREATE RESPONSE PROPOSAL
    # ========================================================

    action = str(
        request.data.get("action", "")
    ).upper().strip()

    target = str(
        request.data.get("target", "")
    ).strip()

    reason = str(
        request.data.get("reason", "")
    ).strip()

    valid_actions = dict(
        IncidentResponse.ACTION_CHOICES
    )

    if action not in valid_actions:

        return Response(
            {
                "error": (
                    "Invalid response action."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not target:

        return Response(
            {
                "error":
                    "Response target is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not reason:

        return Response(
            {
                "error":
                    "Response reason is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    response_record = IncidentResponse.objects.create(
        case=case,
        action=action,
        target=target,
        reason=reason,
        status="PROPOSED",
        proposed_by=request.user,
    )

    # Move case into active investigation state.
    if case.status == "OPEN":

        case.status = "IN_PROGRESS"
        case.save(update_fields=["status", "updated_at"])

    return Response(
        {
            "message":
                "Response proposal created successfully.",

            "response":
                _response_to_dict(response_record),
        },
        status=status.HTTP_201_CREATED,
    )


# ============================================================
# 9. RESPONSE VERIFICATION API
# ============================================================


def _verification_to_dict(
    verification
):
    """
    Convert ResponseVerification to JSON.
    """

    return {
        "id": verification.id,

        "response_id":
            verification.response_id,

        "case_id":
            verification.case_id,

        "pre_risk_score":
            verification.pre_risk_score,

        "post_risk_score":
            verification.post_risk_score,

        "risk_change":
            round(
                verification.post_risk_score
                - verification.pre_risk_score,
                2,
            ),

        "pre_activity_count":
            verification.pre_activity_count,

        "post_activity_count":
            verification.post_activity_count,

        "activity_change":
            verification.post_activity_count
            - verification.pre_activity_count,

        "evidence":
            verification.evidence,

        "analyst_conclusion":
            verification.analyst_conclusion,

        "verification_status":
            verification.verification_status,

        "verification_status_display":
            verification.get_verification_status_display(),

        "verified_by": {
            "id":
                verification.verified_by.id,

            "username":
                verification.verified_by.username,
        },

        "verified_at":
            verification.verified_at.isoformat(),
    }


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_verification(
    request,
    case_id,
):
    """
    GET:
        Return verification for a case.

    POST:
        Create post-response verification.
    """

    case = get_object_or_404(
        Case,
        id=case_id,
    )

    # ========================================================
    # GET
    # ========================================================

    if request.method == "GET":

        verification = (
            ResponseVerification.objects
            .filter(case=case)
            .select_related(
                "response",
                "verified_by",
            )
            .first()
        )

        if verification is None:

            return Response(
                {
                    "verification": None,
                },
                status=status.HTTP_200_OK,
            )

        return Response(
            {
                "verification":
                    _verification_to_dict(
                        verification
                    ),
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # FIND APPROVED/SIMULATED RESPONSE
    # ========================================================

    response_record = (
        IncidentResponse.objects
        .filter(
            case=case,
            status="SIMULATED",
        )
        .order_by("-completed_at")
        .first()
    )

    if response_record is None:

        return Response(
            {
                "error": (
                    "A simulated approved response "
                    "is required before verification."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # PREVIOUS VERIFICATION CHECK
    # ========================================================

    if ResponseVerification.objects.filter(
        response=response_record
    ).exists():

        return Response(
            {
                "error":
                    "This response has already been verified."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # READ VERIFICATION INPUT
    # ========================================================

    try:

        post_risk_score = float(
            request.data.get(
                "post_risk_score"
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "Post-response risk score "
                    "must be a valid number."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:

        post_activity_count = int(
            request.data.get(
                "post_activity_count"
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "Post-response activity count "
                    "must be a valid integer."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if (
        post_risk_score < 0
        or post_risk_score > 100
    ):

        return Response(
            {
                "error":
                    "Risk score must be between 0 and 100."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if post_activity_count < 0:

        return Response(
            {
                "error":
                    "Activity count cannot be negative."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    evidence = str(
        request.data.get(
            "evidence",
            "",
        )
    ).strip()

    analyst_conclusion = str(
        request.data.get(
            "analyst_conclusion",
            "",
        )
    ).strip()

    # ========================================================
    # PRE-RESPONSE VALUES
    # ========================================================

    pre_risk_score = (
        float(case.risk_score)
    )

    pre_activity_count = 1

    # ========================================================
    # DETERMINE VERIFICATION RESULT
    # ========================================================

    risk_reduced = (
        post_risk_score < pre_risk_score
    )

    activity_reduced = (
        post_activity_count
        < pre_activity_count
    )

    if (
        risk_reduced
        and activity_reduced
    ):

        verification_status = (
            "RESOLVED"
        )

    elif (
        post_risk_score
        <= pre_risk_score
    ):

        verification_status = (
            "RESOLVED"
        )

    else:

        verification_status = (
            "REQUIRES_ESCALATION"
        )

    # ========================================================
    # SAVE VERIFICATION
    # ========================================================

    verification = (
        ResponseVerification.objects.create(
            response=response_record,
            case=case,

            pre_risk_score=
                pre_risk_score,

            pre_activity_count=
                pre_activity_count,

            post_risk_score=
                post_risk_score,

            post_activity_count=
                post_activity_count,

            evidence=
                evidence,

            analyst_conclusion=
                analyst_conclusion,

            verification_status=
                verification_status,

            verified_by=
                request.user,
        )
    )

    # ========================================================
    # UPDATE CASE
    # ========================================================

    if verification_status == "RESOLVED":

        case.status = "RESOLVED"

    else:

        case.status = "IN_PROGRESS"

    case.save(
        update_fields=[
            "status",
            "updated_at",
        ]
    )

    return Response(
        {
            "message":
                "Response verification completed.",

            "verification":
                _verification_to_dict(
                    verification
                ),
        },
        status=status.HTTP_201_CREATED,
    )

# ============================================================
# APPROVE RESPONSE
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXAdminOrAnalyst])
def approve_case_response(
    request,
    case_id,
    response_id,
):
    """
    Approve a proposed response.

    TraceX records the action as a controlled/simulated
    response. No destructive external action is executed.
    """

    response_record = get_object_or_404(
        IncidentResponse.objects.select_related(
            "case",
            "proposed_by",
        ),
        id=response_id,
        case_id=case_id,
    )

    if response_record.status != "PROPOSED":

        return Response(
            {
                "error": (
                    "Only proposed responses "
                    "can be approved."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    response_record.status = "SIMULATED"

    response_record.approved_by = request.user

    response_record.approved_at = (
        timezone.now()
    )

    response_record.completed_at = (
        timezone.now()
    )

    response_record.result = (
        "Response approved by analyst and "
        "recorded as a controlled simulated "
        "action. No destructive external action "
        "was executed."
    )

    response_record.save(
        update_fields=[
            "status",
            "approved_by",
            "approved_at",
            "completed_at",
            "result",
        ]
    )

    # --------------------------------------------------------
    # Update case state
    # --------------------------------------------------------

    case = response_record.case

    case.status = "CONTAINED"

    case.save(
        update_fields=[
            "status",
            "updated_at",
        ]
    )

    return Response(
        {
            "message":
                "Response approved and simulated successfully.",

            "response":
                _response_to_dict(response_record),
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# REJECT RESPONSE
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXAdminOrAnalyst])
def reject_case_response(
    request,
    case_id,
    response_id,
):
    """
    Reject a proposed response.
    """

    response_record = get_object_or_404(
        IncidentResponse.objects.select_related(
            "case",
        ),
        id=response_id,
        case_id=case_id,
    )

    if response_record.status != "PROPOSED":

        return Response(
            {
                "error": (
                    "Only proposed responses "
                    "can be rejected."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    rejection_reason = str(
        request.data.get(
            "reason",
            "Response rejected by analyst.",
        )
    ).strip()

    response_record.status = "REJECTED"

    response_record.rejected_by = request.user

    response_record.rejected_at = (
        timezone.now()
    )

    response_record.completed_at = (
        timezone.now()
    )

    response_record.result = (
        rejection_reason
    )

    response_record.save(
        update_fields=[
            "status",
            "rejected_by",
            "rejected_at",
            "completed_at",
            "result",
        ]
    )

    return Response(
        {
            "message":
                "Response rejected successfully.",

            "response":
                _response_to_dict(response_record),
        },
        status=status.HTTP_200_OK,
    )

@api_view(["POST"])
@permission_classes([IsTraceXAdminOrAnalyst])
def create_case_from_investigation(
    request,
    result_id,
):
    """
    Create a TraceX case directly from an attack investigation.

    The investigation must be an ATTACK detection result.
    """

    detection_result = get_object_or_404(
        DetectionResult.objects.select_related(
            "detection_run"
        ),
        id=result_id,
        detection_status="ATTACK",
    )

    existing_case = (
        Case.objects
        .filter(detection_result=detection_result)
        .first()
    )

    if existing_case is not None:
        return Response(
            {
                "message": (
                    "A case already exists for this investigation."
                ),
                "case": _case_to_dict(existing_case),
            },
            status=status.HTTP_200_OK,
        )

    severity = detection_result.risk_level

    if severity not in dict(Case.PRIORITY_CHOICES):
        severity = "MEDIUM"

    case = Case.objects.create(
        case_number=_generate_case_number(),
        title=(
            f"{detection_result.final_prediction} "
            "investigation"
        ),
        description=(
            "Case automatically created from TraceX "
            "investigation "
            f"{detection_result.id}."
        ),
        severity=severity,
        priority=severity,
        attack_type=detection_result.final_prediction,
        risk_score=detection_result.risk_score,
        status="OPEN",
        created_by=request.user,
        detection_result=detection_result,
    )

    return Response(
        {
            "message": (
                "Case created from investigation successfully."
            ),
            "case": _case_to_dict(case),
        },
        status=status.HTTP_201_CREATED,
    )

# ============================================================
# 8. INCIDENT RESPONSE API
# ============================================================

def _response_to_dict(response):
    """
    Convert IncidentResponse model into a JSON-safe dictionary.
    """

    return {
        "id": response.id,
        "case_id": response.case_id,
        "case_number": response.case.case_number,

        "action": response.action,
        "action_display": response.get_action_display(),

        "target": response.target,
        "reason": response.reason,

        "status": response.status,
        "status_display": response.get_status_display(),

        "proposed_by": (
            response.proposed_by.username
            if response.proposed_by
            else None
        ),

        "approved_by": (
            response.approved_by.username
            if response.approved_by
            else None
        ),

        "rejected_by": (
            response.rejected_by.username
            if response.rejected_by
            else None
        ),

        "result": response.result,

        "proposed_at": response.proposed_at,
        "approved_at": response.approved_at,
        "rejected_at": response.rejected_at,
        "completed_at": response.completed_at,
    }


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_response(request, case_id):
    """
    GET:
        Return all response records for a case.

    POST:
        Create a proposed response.

    No real destructive security action is performed.
    Response approval only records/simulates the action.
    """

    case = get_object_or_404(
        Case.objects.select_related(
            "created_by",
            "assigned_to",
            "detection_result",
        ),
        id=case_id,
    )

    # ========================================================
    # GET RESPONSES
    # ========================================================

    if request.method == "GET":

        responses = (
            IncidentResponse.objects
            .filter(case=case)
            .select_related(
                "case",
                "proposed_by",
                "approved_by",
                "rejected_by",
            )
            .order_by("-proposed_at")
        )

        return Response(
            {
                "case_id": case.id,
                "case_number": case.case_number,
                "responses": [
                    _response_to_dict(response)
                    for response in responses
                ],
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # CREATE PROPOSED RESPONSE
    # ========================================================

    action = str(
        request.data.get("action", "")
    ).upper().strip()

    target = str(
        request.data.get("target", "")
    ).strip()

    reason = str(
        request.data.get("reason", "")
    ).strip()

    valid_actions = dict(
        IncidentResponse.ACTION_CHOICES
    )

    if action not in valid_actions:

        return Response(
            {
                "error": "Invalid response action.",
                "valid_actions": list(
                    valid_actions.keys()
                ),
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not target:

        return Response(
            {
                "error":
                    "Response target is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not reason:

        return Response(
            {
                "error":
                    "Response reason is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # --------------------------------------------------------
    # Prevent duplicate pending responses.
    # --------------------------------------------------------

    existing_response = (
        IncidentResponse.objects
        .filter(
            case=case,
            status="PROPOSED",
        )
        .first()
    )

    if existing_response:

        return Response(
            {
                "error":
                    "This case already has a proposed response.",
                "response":
                    _response_to_dict(
                        existing_response
                    ),
            },
            status=status.HTTP_409_CONFLICT,
        )

    # --------------------------------------------------------
    # Create proposed response.
    # --------------------------------------------------------

    response_record = IncidentResponse.objects.create(
        case=case,
        action=action,
        target=target,
        reason=reason,
        status="PROPOSED",
        proposed_by=request.user,
    )

    # Move case into investigation/response workflow.
    if case.status == "OPEN":

        case.status = "IN_PROGRESS"
        case.save(update_fields=[
            "status",
            "updated_at",
        ])

    logger.info(
        "Response proposed: case=%s response=%s user=%s",
        case.case_number,
        response_record.id,
        request.user.username,
    )

    return Response(
        {
            "message":
                "Response proposed successfully.",
            "response":
                _response_to_dict(
                    response_record
                ),
        },
        status=status.HTTP_201_CREATED,
    )


# ============================================================
# APPROVE / SIMULATE RESPONSE
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXInvestigator])
def approve_case_response(
    request,
    case_id,
    response_id,
):
    """
    Approve a proposed response and simulate its execution.

    IMPORTANT:
    This endpoint does NOT perform a real destructive action.
    It records the analyst approval and simulation result.
    """

    case = get_object_or_404(
        Case,
        id=case_id,
    )

    response_record = get_object_or_404(
        IncidentResponse.objects.select_related(
            "case",
            "proposed_by",
        ),
        id=response_id,
        case=case,
    )

    if response_record.status != "PROPOSED":

        return Response(
            {
                "error": (
                    "Only a PROPOSED response "
                    "can be approved."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    now = timezone.now()

    response_record.status = "SIMULATED"
    response_record.approved_by = request.user
    response_record.approved_at = now
    response_record.completed_at = now

    response_record.result = (
        "Response approved by analyst and "
        "successfully simulated by TraceX. "
        "No real-world destructive action was executed."
    )

    response_record.save()

    # --------------------------------------------------------
    # Move case to CONTAINED.
    # --------------------------------------------------------

    case.status = "CONTAINED"

    case.save(
        update_fields=[
            "status",
            "updated_at",
        ]
    )

    logger.info(
        "Response approved/simulated: "
        "case=%s response=%s analyst=%s",
        case.case_number,
        response_record.id,
        request.user.username,
    )

    return Response(
        {
            "message":
                "Response approved and simulated successfully.",

            "response":
                _response_to_dict(
                    response_record
                ),

            "case": {
                "id": case.id,
                "case_number": case.case_number,
                "status": case.status,
            },
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# REJECT RESPONSE
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXInvestigator])
def reject_case_response(
    request,
    case_id,
    response_id,
):
    """
    Reject a proposed response.

    The rejection reason is stored in the response record.
    """

    case = get_object_or_404(
        Case,
        id=case_id,
    )

    response_record = get_object_or_404(
        IncidentResponse.objects.select_related(
            "case",
            "proposed_by",
        ),
        id=response_id,
        case=case,
    )

    if response_record.status != "PROPOSED":

        return Response(
            {
                "error": (
                    "Only a PROPOSED response "
                    "can be rejected."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    rejection_reason = str(
        request.data.get(
            "reason",
            ""
        )
    ).strip()

    if not rejection_reason:

        return Response(
            {
                "error":
                    "A rejection reason is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    response_record.status = "REJECTED"
    response_record.rejected_by = request.user
    response_record.rejected_at = timezone.now()

    response_record.result = (
        f"Response rejected by analyst. "
        f"Reason: {rejection_reason}"
    )

    response_record.save()

    logger.info(
        "Response rejected: "
        "case=%s response=%s analyst=%s",
        case.case_number,
        response_record.id,
        request.user.username,
    )

    return Response(
        {
            "message":
                "Response rejected successfully.",

            "response":
                _response_to_dict(
                    response_record
                ),
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# 9. RESPONSE VERIFICATION API
# ============================================================

def _verification_to_dict(
    verification
):
    """
    Convert ResponseVerification model
    into a JSON-safe dictionary.
    """

    return {
        "id": verification.id,

        "response_id":
            verification.response_id,

        "case_id":
            verification.case_id,

        "pre_risk_score":
            verification.pre_risk_score,

        "pre_activity_count":
            verification.pre_activity_count,

        "post_risk_score":
            verification.post_risk_score,

        "post_activity_count":
            verification.post_activity_count,

        "risk_change":
            round(
                verification.post_risk_score
                - verification.pre_risk_score,
                2,
            ),

        "activity_change":
            verification.post_activity_count
            - verification.pre_activity_count,

        "evidence":
            verification.evidence,

        "analyst_conclusion":
            verification.analyst_conclusion,

        "verification_status":
            verification.verification_status,

        "verification_status_display":
            verification.get_verification_status_display(),

        "verified_by":
            (
                verification.verified_by.username
                if verification.verified_by
                else None
            ),

        "verified_at":
            verification.verified_at,
    }


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_verification(
    request,
    case_id,
):
    """
    GET:
        Return the latest verification.

    POST:
        Record post-response verification.

    Verification compares:
        - pre-response risk
        - post-response risk
        - pre-response activity
        - post-response activity

    The analyst provides the actual post-response evidence.
    """

    case = get_object_or_404(
        Case,
        id=case_id,
    )

    # ========================================================
    # GET VERIFICATION
    # ========================================================

    if request.method == "GET":

        verification = (
            ResponseVerification.objects
            .filter(case=case)
            .select_related(
                "response",
                "verified_by",
            )
            .order_by("-verified_at")
            .first()
        )

        if verification is None:

            return Response(
                {
                    "case_id": case.id,
                    "verification": None,
                },
                status=status.HTTP_200_OK,
            )

        return Response(
            {
                "case_id": case.id,
                "verification":
                    _verification_to_dict(
                        verification
                    ),
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # FIND SIMULATED RESPONSE
    # ========================================================

    response_record = (
        IncidentResponse.objects
        .filter(
            case=case,
            status="SIMULATED",
        )
        .order_by("-completed_at")
        .first()
    )

    if response_record is None:

        return Response(
            {
                "error": (
                    "Verification requires a "
                    "SIMULATED response."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # PRE-RESPONSE VALUES
    # ========================================================

    try:

        pre_risk_score = float(
            request.data.get(
                "pre_risk_score",
                case.risk_score,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "pre_risk_score must be numeric."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:

        pre_activity_count = int(
            request.data.get(
                "pre_activity_count",
                0,
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "pre_activity_count must be an integer."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # POST-RESPONSE VALUES
    # ========================================================

    try:

        post_risk_score = float(
            request.data.get(
                "post_risk_score"
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "post_risk_score must be numeric."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:

        post_activity_count = int(
            request.data.get(
                "post_activity_count"
            )
        )

    except (
        TypeError,
        ValueError,
    ):

        return Response(
            {
                "error":
                    "post_activity_count must be an integer."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not 0 <= pre_risk_score <= 100:

        return Response(
            {
                "error":
                    "pre_risk_score must be between 0 and 100."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not 0 <= post_risk_score <= 100:

        return Response(
            {
                "error":
                    "post_risk_score must be between 0 and 100."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if pre_activity_count < 0:

        return Response(
            {
                "error":
                    "pre_activity_count cannot be negative."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if post_activity_count < 0:

        return Response(
            {
                "error":
                    "post_activity_count cannot be negative."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    evidence = str(
        request.data.get(
            "evidence",
            ""
        )
    ).strip()

    analyst_conclusion = str(
        request.data.get(
            "analyst_conclusion",
            ""
        )
    ).strip()

    if not evidence:

        return Response(
            {
                "error":
                    "Verification evidence is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not analyst_conclusion:

        return Response(
            {
                "error":
                    "Analyst conclusion is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # DETERMINE VERIFICATION STATUS
    # ========================================================

    risk_reduced = (
        post_risk_score < pre_risk_score
    )

    activity_reduced = (
        post_activity_count
        <= pre_activity_count
    )

    if (
        risk_reduced
        and activity_reduced
    ):

        verification_status = (
            "RESOLVED"
        )

        case_status = "RESOLVED"

    else:

        verification_status = (
            "REQUIRES_ESCALATION"
        )

        case_status = "IN_PROGRESS"

    # ========================================================
    # CREATE VERIFICATION
    # ========================================================

    verification = (
        ResponseVerification.objects.create(
            response=response_record,
            case=case,

            pre_risk_score=
                pre_risk_score,

            pre_activity_count=
                pre_activity_count,

            post_risk_score=
                post_risk_score,

            post_activity_count=
                post_activity_count,

            evidence=evidence,

            analyst_conclusion=
                analyst_conclusion,

            verification_status=
                verification_status,

            verified_by=request.user,
        )
    )

    # ========================================================
    # UPDATE CASE
    # ========================================================

    case.status = case_status

    case.save(
        update_fields=[
            "status",
            "updated_at",
        ]
    )

    logger.info(
        "Response verification completed: "
        "case=%s response=%s verification=%s "
        "status=%s analyst=%s",
        case.case_number,
        response_record.id,
        verification.id,
        verification_status,
        request.user.username,
    )

    return Response(
        {
            "message":
                "Response verification completed.",

            "verification":
                _verification_to_dict(
                    verification
                ),

            "case": {
                "id": case.id,
                "case_number":
                    case.case_number,
                "status":
                    case.status,
            },
        },
        status=status.HTTP_201_CREATED,
    )

# ============================================================
# CASE EVIDENCE API
# ============================================================


def _evidence_to_dict(evidence):
    """
    Convert CaseEvidence model instance
    into a JSON-safe dictionary.
    """

    return {
        "id": evidence.id,

        "case_id": evidence.case_id,

        "case_number": (
            evidence.case.case_number
        ),

        "evidence_type": (
            evidence.evidence_type
        ),

        "evidence_type_display": (
            evidence.get_evidence_type_display()
        ),

        "source": evidence.source,

        "relevance": evidence.relevance,

        "relevance_display": (
            evidence.get_relevance_display()
        ),

        "related_event_id": (
            evidence.related_event_id
        ),

        "record_id": evidence.record_id,

        "correlation_id": (
            evidence.correlation_id
        ),

        "event_timestamp": (
            evidence.event_timestamp.isoformat()
            if evidence.event_timestamp
            else None
        ),

        "observed_evidence": (
            evidence.observed_evidence
        ),

        "analyst_interpretation": (
            evidence.analyst_interpretation
        ),

        "created_by": {
            "id": evidence.created_by.id,
            "username": evidence.created_by.username,
        },

        "created_at": (
            evidence.created_at.isoformat()
        ),

        "updated_at": (
            evidence.updated_at.isoformat()
        ),
    }


@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_evidence(
    request,
    case_id,
):
    """
    GET:
        Return all evidence associated
        with a case.

    POST:
        Add new evidence to a case.
    """

    case = get_object_or_404(
        Case,
        id=case_id,
    )

    # ========================================================
    # GET EVIDENCE
    # ========================================================

    if request.method == "GET":

        evidence_items = (
            CaseEvidence.objects
            .filter(case=case)
            .select_related(
                "case",
                "created_by",
            )
            .order_by("-created_at")
        )

        return Response(
            {
                "case_id": case.id,

                "evidence": [
                    _evidence_to_dict(item)
                    for item in evidence_items
                ],

                "total_evidence": (
                    evidence_items.count()
                ),
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # CREATE EVIDENCE
    # ========================================================

    evidence_type = str(
        request.data.get(
            "evidence_type",
            "OTHER",
        )
    ).upper().strip()

    source = str(
        request.data.get(
            "source",
            "",
        )
    ).strip()

    relevance = str(
        request.data.get(
            "relevance",
            "MEDIUM",
        )
    ).upper().strip()

    related_event_id = str(
        request.data.get(
            "related_event_id",
            "",
        )
    ).strip()

    record_id = str(
        request.data.get(
            "record_id",
            "",
        )
    ).strip()

    correlation_id = str(
        request.data.get(
            "correlation_id",
            "",
        )
    ).strip()

    event_timestamp_raw = str(
        request.data.get(
            "event_timestamp",
            "",
        )
    ).strip()

    observed_evidence = str(
        request.data.get(
            "observed_evidence",
            "",
        )
    ).strip()

    analyst_interpretation = str(
        request.data.get(
            "analyst_interpretation",
            "",
        )
    ).strip()

    # ========================================================
    # VALIDATE EVIDENCE TYPE
    # ========================================================

    valid_evidence_types = dict(
        CaseEvidence.EVIDENCE_TYPE_CHOICES
    )

    if evidence_type not in valid_evidence_types:

        return Response(
            {
                "error":
                    "Invalid evidence type."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # VALIDATE RELEVANCE
    # ========================================================

    valid_relevance = dict(
        CaseEvidence.RELEVANCE_CHOICES
    )

    if relevance not in valid_relevance:

        return Response(
            {
                "error":
                    "Invalid evidence relevance."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # VALIDATE REQUIRED FIELDS
    # ========================================================

    if not source:

        return Response(
            {
                "error":
                    "Evidence source is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not observed_evidence:

        return Response(
            {
                "error":
                    "Observed evidence is required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    # ========================================================
    # PARSE EVENT TIMESTAMP
    # ========================================================

    event_timestamp = None

    if event_timestamp_raw:

        event_timestamp = parse_datetime(
            event_timestamp_raw
        )

        if event_timestamp is None:

            return Response(
                {
                    "error":
                        "Invalid event timestamp."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

    # ========================================================
    # CREATE EVIDENCE
    # ========================================================

    evidence = CaseEvidence.objects.create(

        case=case,

        evidence_type=evidence_type,

        source=source,

        relevance=relevance,

        related_event_id=related_event_id,

        record_id=record_id,

        correlation_id=correlation_id,

        event_timestamp=event_timestamp,

        observed_evidence=observed_evidence,

        analyst_interpretation=(
            analyst_interpretation
        ),

        created_by=request.user,
    )

    # ========================================================
    # UPDATE CASE STATUS
    # ========================================================

    if case.status == "OPEN":

        case.status = "IN_PROGRESS"

        case.save(
            update_fields=[
                "status",
                "updated_at",
            ]
        )

    return Response(
        {
            "message":
                "Evidence added successfully.",

            "evidence":
                _evidence_to_dict(
                    evidence
                ),
        },
        status=status.HTTP_201_CREATED,
    )


@api_view(["PATCH", "DELETE"])
@permission_classes([IsTraceXInvestigator])
def case_evidence_detail(
    request,
    case_id,
    evidence_id,
):
    """
    PATCH:
        Update existing evidence.

    DELETE:
        Delete existing evidence.
    """

    evidence = get_object_or_404(
        CaseEvidence.objects.select_related(
            "case",
            "created_by",
        ),
        id=evidence_id,
        case_id=case_id,
    )

    # ========================================================
    # DELETE EVIDENCE
    # ========================================================

    if request.method == "DELETE":

        evidence.delete()

        return Response(
            {
                "message":
                    "Evidence deleted successfully."
            },
            status=status.HTTP_200_OK,
        )

    # ========================================================
    # UPDATE EVIDENCE TYPE
    # ========================================================

    if "evidence_type" in request.data:

        evidence_type = str(
            request.data.get(
                "evidence_type",
                "",
            )
        ).upper().strip()

        if (
            evidence_type
            not in dict(
                CaseEvidence.EVIDENCE_TYPE_CHOICES
            )
        ):

            return Response(
                {
                    "error":
                        "Invalid evidence type."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        evidence.evidence_type = (
            evidence_type
        )

    # ========================================================
    # UPDATE SOURCE
    # ========================================================

    if "source" in request.data:

        source = str(
            request.data.get(
                "source",
                "",
            )
        ).strip()

        if not source:

            return Response(
                {
                    "error":
                        "Evidence source is required."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        evidence.source = source

    # ========================================================
    # UPDATE RELEVANCE
    # ========================================================

    if "relevance" in request.data:

        relevance = str(
            request.data.get(
                "relevance",
                "",
            )
        ).upper().strip()

        if (
            relevance
            not in dict(
                CaseEvidence.RELEVANCE_CHOICES
            )
        ):

            return Response(
                {
                    "error":
                        "Invalid evidence relevance."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        evidence.relevance = relevance

    # ========================================================
    # UPDATE RELATED EVENT
    # ========================================================

    if "related_event_id" in request.data:

        evidence.related_event_id = str(
            request.data.get(
                "related_event_id",
                "",
            )
        ).strip()

    # ========================================================
    # UPDATE RECORD ID
    # ========================================================

    if "record_id" in request.data:

        evidence.record_id = str(
            request.data.get(
                "record_id",
                "",
            )
        ).strip()

    # ========================================================
    # UPDATE CORRELATION ID
    # ========================================================

    if "correlation_id" in request.data:

        evidence.correlation_id = str(
            request.data.get(
                "correlation_id",
                "",
            )
        ).strip()

    # ========================================================
    # UPDATE EVENT TIMESTAMP
    # ========================================================

    if "event_timestamp" in request.data:

        timestamp_raw = str(
            request.data.get(
                "event_timestamp",
                "",
            )
        ).strip()

        if timestamp_raw:

            parsed_timestamp = parse_datetime(
                timestamp_raw
            )

            if parsed_timestamp is None:

                return Response(
                    {
                        "error":
                            "Invalid event timestamp."
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

            evidence.event_timestamp = (
                parsed_timestamp
            )

        else:

            evidence.event_timestamp = None

    # ========================================================
    # UPDATE OBSERVED EVIDENCE
    # ========================================================

    if "observed_evidence" in request.data:

        observed_evidence = str(
            request.data.get(
                "observed_evidence",
                "",
            )
        ).strip()

        if not observed_evidence:

            return Response(
                {
                    "error":
                        "Observed evidence is required."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        evidence.observed_evidence = (
            observed_evidence
        )

    # ========================================================
    # UPDATE ANALYST INTERPRETATION
    # ========================================================

    if "analyst_interpretation" in request.data:

        evidence.analyst_interpretation = str(
            request.data.get(
                "analyst_interpretation",
                "",
            )
        ).strip()

    # ========================================================
    # SAVE
    # ========================================================

    evidence.save()

    evidence.refresh_from_db()

    return Response(
        {
            "message":
                "Evidence updated successfully.",

            "evidence":
                _evidence_to_dict(
                    evidence
                ),
        },
        status=status.HTTP_200_OK,
    )

# ============================================================
# 7. EVENT CORRELATION API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def correlation_list(request):

    try:

        limit = int(
            request.query_params.get(
                "limit",
                20
            )
        )

        offset = int(
            request.query_params.get(
                "offset",
                0
            )
        )

        if limit < 1 or limit > 100:

            return Response(
                {
                    "error":
                        "Limit must be between 1 and 100."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        if offset < 0:

            return Response(
                {
                    "error":
                        "Offset cannot be negative."
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        # --------------------------------------------------------
        # Retrieve only the latest attack events.
        # --------------------------------------------------------

        results = list(
            DetectionResult.objects
            .filter(
                detection_status="ATTACK"
            )
            .select_related(
                "detection_run"
            )
            .order_by("-id")[:100]
        )

        # --------------------------------------------------------
        # Run optimized correlation engine.
        # --------------------------------------------------------

        correlation_engine = (
            TraceXEventCorrelationEngine()
        )

        groups = (
            correlation_engine
            .correlate_results(results)
        )

        total_correlations = len(
            groups
        )

        paginated_groups = (
            groups[
                offset:
                offset + limit
            ]
        )

        return Response(
            {
                "total_correlations":
                    total_correlations,

                "limit":
                    limit,

                "offset":
                    offset,

                "correlations":
                    paginated_groups,
            },
            status=status.HTTP_200_OK
        )

    except (
        ValueError,
        TypeError
    ):

        return Response(
            {
                "error":
                    "Invalid pagination parameters."
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    except Exception:

        logger.exception(
            "TraceX event correlation failed."
        )

        return Response(
            {
                "error":
                    "Event correlation failed. "
                    "Check the Django server logs."
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

# ============================================================
# 8. INDIVIDUAL CORRELATION DETAILS API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def correlation_details(
    request,
    correlation_id
):

    try:

        results = list(
            DetectionResult.objects
            .filter(
                detection_status="ATTACK"
            )
            .select_related(
                "detection_run"
            )
            .order_by("-id")[:100]
        )

        correlation_engine = (
            TraceXEventCorrelationEngine()
        )

        groups = (
            correlation_engine
            .correlate_results(results)
        )

        for group in groups:

            if (
                group["correlation_id"]
                == correlation_id
            ):

                return Response(
                    group,
                    status=status.HTTP_200_OK
                )

        return Response(
            {
                "error":
                    "Correlation group not found."
            },
            status=status.HTTP_404_NOT_FOUND
        )

    except Exception:

        logger.exception(
            "TraceX correlation details failed "
            "for correlation_id=%s",
            correlation_id
        )

        return Response(
            {
                "error":
                    "Unable to retrieve correlation details."
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def correlation_explain(
    request,
    correlation_id
):

    try:

        # --------------------------------------------------------
        # Get the same attack events used by the correlation page
        # --------------------------------------------------------

        results = list(
            DetectionResult.objects
            .filter(
                detection_status="ATTACK"
            )
            .select_related(
                "detection_run"
            )
            .order_by("-id")[:100]
        )

        # --------------------------------------------------------
        # Generate correlation groups
        # --------------------------------------------------------

        correlation_engine = (
            TraceXEventCorrelationEngine()
        )

        groups = (
            correlation_engine
            .correlate_results(results)
        )

        correlation_group = None

        # --------------------------------------------------------
        # FIRST:
        # Try the current deterministic correlation ID.
        #
        # Example:
        # CORR-17444
        # --------------------------------------------------------

        for group in groups:

            if (
                group["correlation_id"]
                == correlation_id
            ):

                correlation_group = group

                break

        # --------------------------------------------------------
        # SECOND:
        # Support old/legacy correlation IDs.
        #
        # Example:
        # Old frontend may still request:
        #
        # CORR-17998
        #
        # 17998 is an event_id inside the DDoS group.
        #
        # We therefore find the group containing that event.
        # --------------------------------------------------------

        if correlation_group is None:

            if correlation_id.startswith(
                "CORR-"
            ):

                legacy_event_id_text = (
                    correlation_id[5:]
                )

                try:

                    legacy_event_id = int(
                        legacy_event_id_text
                    )

                    for group in groups:

                        if (
                            legacy_event_id
                            in group.get(
                                "event_ids",
                                []
                            )
                        ):

                            correlation_group = (
                                group
                            )

                            break

                except ValueError:

                    pass

        # --------------------------------------------------------
        # Still not found
        # --------------------------------------------------------

        if correlation_group is None:

            return Response(
                {
                    "error":
                        "Correlation group not found."
                },
                status=status.HTTP_404_NOT_FOUND
            )

        # --------------------------------------------------------
        # Generate incident explanation
        # --------------------------------------------------------

        incident_engine = (
            TraceXIncidentExplanationEngine()
        )

        explanation = (
            incident_engine
            .explain_correlation(
                correlation_group
            )
        )

        # --------------------------------------------------------
        # Return explanation
        # --------------------------------------------------------

        return Response(
            explanation,
            status=status.HTTP_200_OK
        )

    except Exception:

        logger.exception(
            "TraceX incident explanation failed "
            "for correlation_id=%s",
            correlation_id
        )

        return Response(
            {
                "error":
                    "Unable to generate incident explanation. "
                    "Check the Django server logs."
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

# ============================================================
# O10. AI INVESTIGATION API
# ============================================================

@api_view(["GET", "POST"])
@permission_classes([IsTraceXInvestigator])
def case_ai_investigation(request, case_id):
    """
    O10 AI Investigation endpoint.

    GET:
        Build a grounded investigation from the stored case, detection,
        evidence, correlation, explainability, and incident-reconstruction
        context.

    POST:
        Same investigation flow, with an optional analyst question supplied
        as JSON: {"question": "..."}

    The investigation is retrieval-grounded and uses the local Qwen3:8b
    model through Ollama when available. It does not execute response actions
    and does not invent unsupported incident facts.
    """

    case = get_object_or_404(
        Case.objects.select_related(
            "created_by",
            "assigned_to",
            "detection_result",
        ),
        id=case_id,
    )

    question = ""
    if request.method == "POST":
        question = str(request.data.get("question", "") or "").strip()

    detection = case.detection_result
    evidence_items = list(
        CaseEvidence.objects.filter(case=case).select_related("created_by").order_by("event_timestamp", "id")
    )

    context = {
        "case_id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "severity": case.severity,
        "priority": case.priority,
        "attack_type": case.attack_type,
        "risk_score": case.risk_score,
        "risk_level": getattr(detection, "risk_level", None) if detection else case.severity,
        "final_confidence": getattr(detection, "final_confidence", None) if detection else None,
        "evidence_count": len(evidence_items),
        "evidence": [
            {
                "id": item.id,
                "evidence_type": item.evidence_type,
                "source": item.source,
                "relevance": item.relevance,
                "related_event_id": item.related_event_id,
                "record_id": item.record_id,
                "correlation_id": item.correlation_id,
                "event_timestamp": item.event_timestamp.isoformat() if item.event_timestamp else None,
                "observed_evidence": item.observed_evidence,
                "analyst_interpretation": item.analyst_interpretation,
            }
            for item in evidence_items
        ],
        "flow_features": getattr(detection, "flow_features", {}) if detection else {},
        "attack_types": [],
        "evidence_keywords": [],
    }

    if detection:
        context["attack_type"] = detection.final_prediction or case.attack_type
        context["attack_types"] = [detection.final_prediction] if detection.final_prediction else []
        context["parent_prediction"] = detection.parent_prediction
        context["parent_confidence"] = detection.parent_confidence
        context["specialist_used"] = detection.specialist_used
        context["prediction_changed"] = detection.prediction_changed
        context["risk_score"] = detection.risk_score
        context["risk_level"] = detection.risk_level

        # Existing explainability engine: use the same stored prediction
        # inputs already used elsewhere in TraceX.
        try:
            # The explainability engine requires the same detection engine
            # used by the rest of TraceX. Do not instantiate it without the
            # required dependency.
            detection_engine = get_detection_engine()
            explainability_engine = TraceXExplainabilityEngine(
                detection_engine
            )

            explainability = explainability_engine.explain_prediction(
                detection.flow_features or {},
                detection.final_prediction,
                parent_prediction=detection.parent_prediction,
                specialist_used=detection.specialist_used,
                specialist_xss_probability=detection.specialist_xss_probability,
                top_n=10,
            )
        except Exception:
            logger.exception(
                "TraceX explainability generation failed for case %s",
                case_id,
            )
            explainability = None
        context["explainability"] = explainability

        # Build correlation context using the same correlation engine already
        # used by the correlation APIs. The case's detection is matched to
        # the event sequence by detection-result ID.
        try:
            attack_results = list(
                DetectionResult.objects.filter(
                    detection_status="ATTACK"
                ).select_related("detection_run").order_by("-id")[:100]
            )
            groups = TraceXEventCorrelationEngine().correlate_results(attack_results)
            matching_group = None
            for group in groups:
                sequence = group.get("attack_sequence", []) or []
                if any(
                    str(event.get("event_id")) == str(detection.id)
                    for event in sequence
                ):
                    matching_group = group
                    break

            if matching_group:
                context["correlation"] = {
                    "correlation_id": matching_group.get("correlation_id"),
                    "event_count": matching_group.get("event_count", 0),
                    "attack_types": matching_group.get("attack_types", []),
                    "highest_risk_level": matching_group.get("highest_risk_level"),
                    "maximum_risk_score": matching_group.get("maximum_risk_score"),
                    "average_risk_score": matching_group.get("average_risk_score"),
                    "destination_ports": matching_group.get("destination_ports", []),
                    "protocols": matching_group.get("protocols", []),
                    "first_seen": matching_group.get("first_seen"),
                    "last_seen": matching_group.get("last_seen"),
                    "correlation_reasons": matching_group.get("correlation_reasons", []),
                }

                try:
                    context["incident_explanation"] = TraceXIncidentExplanationEngine().explain_correlation(
                        matching_group
                    )
                except Exception:
                    logger.exception(
                        "Incident explanation generation failed for case %s",
                        case_id,
                    )
        except Exception:
            logger.exception(
                "Correlation context generation failed for case %s",
                case_id,
            )

    # Use case-evidence text as additional retrieval keywords.
    evidence_text = " ".join(
        str(item.get("observed_evidence") or "")
        for item in context["evidence"]
    )
    context["evidence_keywords"] = re.findall(
        r"[a-zA-Z0-9]+",
        evidence_text.lower(),
    )[:80]

    try:
        engine = TraceXAIInvestigationEngine()
        result = engine.investigate(
            context,
            question=question,
        )
    except Exception as exc:
        logger.exception(
            "TraceX AI investigation engine failed for case %s",
            case_id,
        )

        return Response(
            {
                "error": "AI investigation could not be generated.",
                "detail": str(exc),
                "context": {
                    "case_id": case.id,
                    "detection_result_id": detection.id if detection else None,
                    "question": question,
                },
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    result["context"] = {
        "detection_result_id": detection.id if detection else None,
        "record_id": detection.record_id if detection else None,
        "attack_type": context.get("attack_type"),
        "final_confidence": context.get("final_confidence"),
        "risk_score": context.get("risk_score"),
        "risk_level": context.get("risk_level"),
        "evidence_count": context.get("evidence_count", 0),
        "has_flow_features": bool(context.get("flow_features")),
        "has_explainability": bool(context.get("explainability")),
        "has_correlation": bool(context.get("correlation")),
        "has_incident_explanation": bool(context.get("incident_explanation")),
    }

    return Response(result, status=status.HTTP_200_OK)


# ============================================================
# GLOBAL DASHBOARD SUMMARY API
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def dashboard_summary(request):
    """Database-wide dashboard aggregates with 7/30/all time filters."""

    from datetime import timedelta
    from django.db.models import Sum, Count
    from django.utils import timezone

    try:
        period = str(
            request.query_params.get("days", "30")
        ).lower()

        if period not in {"7", "30", "all"}:
            return Response(
                {"error": "days must be 7, 30, or all."},
                status=status.HTTP_400_BAD_REQUEST
            )

        runs = DetectionRun.objects.all()

        if period != "all":
            runs = runs.filter(
                uploaded_at__gte=timezone.now() -
                timedelta(days=int(period))
            )

        totals = runs.aggregate(
            records=Sum("total_records"),
            attacks=Sum("attack_records"),
            benign=Sum("benign_records"),
            runs=Count("id"),
        )

        records = int(totals["records"] or 0)
        attacks_total = int(totals["attacks"] or 0)
        benign = int(totals["benign"] or 0)

        # ----------------------------------------------------
        # ATTACK DISTRIBUTION
        # ----------------------------------------------------

        distribution = {}

        for row in runs.values_list(
            "class_distribution",
            flat=True
        ).iterator():

            if isinstance(row, dict):
                for name, count in row.items():

                    if str(name).upper() != "BENIGN":
                        try:
                            distribution[str(name)] = (
                                distribution.get(str(name), 0)
                                + int(count or 0)
                            )
                        except (TypeError, ValueError):
                            pass

        # ----------------------------------------------------
        # RISK DISTRIBUTION
        # ----------------------------------------------------

        results = DetectionResult.objects.filter(
            detection_run__in=runs
        )

        risk = {
            level: results.filter(
                risk_level=level
            ).count()
            for level in (
                "LOW",
                "MEDIUM",
                "HIGH",
                "CRITICAL"
            )
        }

        # ----------------------------------------------------
        # CASE STATUS
        # ----------------------------------------------------

        case_status = {
            key: Case.objects.filter(
                status=key
            ).count()
            for key, _ in Case.STATUS_CHOICES
        }

        # ----------------------------------------------------
        # DETECTION TREND
        # ----------------------------------------------------

        trend_days = 7 if period == "7" else 30

        trend_cutoff = (
            timezone.now() -
            timedelta(days=trend_days - 1)
        )

        trend_rows = (
            runs.filter(
                uploaded_at__date__gte=trend_cutoff.date()
            )
            .values("uploaded_at__date")
            .annotate(
                runs=Count("id"),
                records=Sum("total_records"),
                attacks=Sum("attack_records")
            )
            .order_by("uploaded_at__date")
        )

        # ----------------------------------------------------
        # RECENT DETECTION RUNS
        # ----------------------------------------------------

        recent = [
            {
                "id": run.id,
                "filename": run.filename,
                "uploaded_at": (
                    run.uploaded_at.isoformat()
                    if run.uploaded_at else None
                ),
                "status": run.status,
                "total_records": run.total_records,
                "attack_records": run.attack_records,
                "benign_records": run.benign_records,
                "attack_percentage": run.attack_percentage,
            }
            for run in runs.order_by("-uploaded_at")[:10]
        ]

        # ----------------------------------------------------
        # RESPONSE
        # ----------------------------------------------------

        return Response(
            {
                "period": period,

                "metrics": {
                    "total_records": records,
                    "total_attacks": attacks_total,
                    "total_benign": benign,

                    "attack_percentage": (
                        round(
                            attacks_total / records * 100,
                            1
                        )
                        if records else 0
                    ),

                    "benign_percentage": (
                        round(
                            benign / records * 100,
                            1
                        )
                        if records else 0
                    ),

                    "total_runs": int(
                        totals["runs"] or 0
                    ),

                    "completed_runs": runs.filter(
                        status="COMPLETED"
                    ).count(),

                    "failed_runs": runs.filter(
                        status="FAILED"
                    ).count(),

                    "processing_runs": runs.filter(
                        status="PROCESSING"
                    ).count(),
                },

                "risk_distribution": risk,

                "attack_distribution": [
                    {
                        "attack_type": name,
                        "count": count
                    }
                    for name, count in sorted(
                        distribution.items(),
                        key=lambda x: x[1],
                        reverse=True
                    )[:8]
                ],

                "cases": {
                    "total": Case.objects.count(),

                    "open": Case.objects.filter(
                        status__in=(
                            "OPEN",
                            "IN_PROGRESS"
                        )
                    ).count(),

                    "critical": Case.objects.filter(
                        severity="CRITICAL"
                    ).exclude(
                        status__in=(
                            "RESOLVED",
                            "CLOSED",
                            "FALSE_POSITIVE"
                        )
                    ).count(),

                    "by_status": case_status,
                },

                "trend": [
                    {
                        "date": row[
                            "uploaded_at__date"
                        ].isoformat(),

                        "runs": row["runs"],
                        "records": row["records"] or 0,
                        "attacks": row["attacks"] or 0,
                    }
                    for row in trend_rows
                ],

                "recent_runs": recent,
            },
            status=status.HTTP_200_OK
        )

    except Exception:
        logger.exception(
            "TraceX dashboard summary API failed."
        )

        return Response(
            {
                "error": (
                    "Unable to load dashboard summary. "
                    "Check Django logs."
                )
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )