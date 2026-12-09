
import csv
import io
from datetime import date, datetime, time, timedelta

from django.db.models import Avg, Count
from django.http import HttpResponse, request
from django.utils import timezone
from django.utils.dateparse import parse_date

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)

from .models import (
    DetectionRun,
    DetectionResult,
    Case,
    IncidentResponse,
    ResponseVerification,
)
from .auth_views import IsTraceXInvestigator


def get_report_date_filters(request):
    """
    Validate optional start_date and end_date query parameters.
    Dates use YYYY-MM-DD format. The end date is inclusive.
    """
    start_value = request.query_params.get("start_date")
    end_value = request.query_params.get("end_date")

    start_date = parse_date(start_value) if start_value else None
    end_date = parse_date(end_value) if end_value else None

    if start_value and start_date is None:
        return None, Response(
            {"error": "Invalid start_date. Use YYYY-MM-DD format."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if end_value and end_date is None:
        return None, Response(
            {"error": "Invalid end_date. Use YYYY-MM-DD format."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if start_date and end_date and start_date > end_date:
        return None, Response(
            {"error": "start_date cannot be later than end_date."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    return (start_date, end_date), None


def apply_date_filter(queryset, field_name, start_date, end_date):
    """
    Apply inclusive date filters to a queryset.
    """
    if start_date:
        queryset = queryset.filter(
            **{f"{field_name}__date__gte": start_date}
        )

    if end_date:
        queryset = queryset.filter(
            **{f"{field_name}__date__lte": end_date}
        )

    return queryset


def build_report_data(start_date=None, end_date=None):
    """
    Build the aggregate report using existing TraceX database models.
    No additional database tables are required.
    """

    runs = DetectionRun.objects.all()
    runs = apply_date_filter(
        runs, "uploaded_at", start_date, end_date
    )

    results = DetectionResult.objects.filter(
        detection_run__in=runs
    )

    cases = Case.objects.all()
    cases = apply_date_filter(
        cases, "created_at", start_date, end_date
    )

    responses = IncidentResponse.objects.filter(case__in=cases)
    verifications = ResponseVerification.objects.filter(case__in=cases)

    run_totals = runs.aggregate(
        total_runs=Count("id"),
        total_records=Avg("total_records"),
    )

    total_records = sum(runs.values_list("total_records", flat=True))
    total_attacks = sum(runs.values_list("attack_records", flat=True))
    total_benign = sum(runs.values_list("benign_records", flat=True))
    total_specialist = sum(
        runs.values_list("specialist_records", flat=True)
    )
    total_corrected = sum(
        runs.values_list("corrected_predictions", flat=True)
    )

    risk_distribution = {
        row["risk_level"]: row["count"]
        for row in results.values("risk_level").annotate(
            count=Count("id")
        ).order_by("risk_level")
    }

    attack_distribution = {
        row["final_prediction"]: row["count"]
        for row in results.values("final_prediction").annotate(
            count=Count("id")
        ).order_by("-count")
    }

    case_status_distribution = {
        row["status"]: row["count"]
        for row in cases.values("status").annotate(
            count=Count("id")
        ).order_by("status")
    }

    case_severity_distribution = {
        row["severity"]: row["count"]
        for row in cases.values("severity").annotate(
            count=Count("id")
        ).order_by("severity")
    }

    response_status_distribution = {
        row["status"]: row["count"]
        for row in responses.values("status").annotate(
            count=Count("id")
        ).order_by("status")
    }

    verification_distribution = {
        row["verification_status"]: row["count"]
        for row in verifications.values("verification_status").annotate(
            count=Count("id")
        ).order_by("verification_status")
    }

    average_risk = results.aggregate(
        average_risk=Avg("risk_score")
    )["average_risk"] or 0

    average_confidence = results.aggregate(
        average_confidence=Avg("final_confidence")
    )["average_confidence"] or 0

    completed_runs = runs.filter(status="COMPLETED").count()
    failed_runs = runs.filter(status="FAILED").count()
    processing_runs = runs.filter(status="PROCESSING").count()

    return {
        "generated_at": timezone.localtime().isoformat(),
        "filters": {
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
        },
        "detection": {
            "total_runs": run_totals["total_runs"] or 0,
            "completed_runs": completed_runs,
            "failed_runs": failed_runs,
            "processing_runs": processing_runs,
            "total_records": total_records,
            "attack_records": total_attacks,
            "benign_records": total_benign,
            "specialist_records": total_specialist,
            "corrected_predictions": total_corrected,
            "average_risk_score": round(average_risk, 2),
            "average_confidence": round(average_confidence, 4),
            "attack_percentage": round(
                (total_attacks / total_records * 100), 2
            ) if total_records else 0,
            "benign_percentage": round(
                (total_benign / total_records * 100), 2
            ) if total_records else 0,
        },
        "attack_distribution": attack_distribution,
        "risk_distribution": risk_distribution,
        "cases": {
            "total": cases.count(),
            "status_distribution": case_status_distribution,
            "severity_distribution": case_severity_distribution,
        },
        "incident_responses": {
            "total": responses.count(),
            "status_distribution": response_status_distribution,
        },
        "response_verifications": {
            "total": verifications.count(),
            "status_distribution": verification_distribution,
        },
    }


@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def report_summary(request):
    """
    GET /api/reports/summary/
    Optional: ?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD
    """
    date_range, error_response = get_report_date_filters(request)

    if error_response:
        return error_response

    start_date, end_date = date_range

    data = build_report_data(start_date, end_date)

    return Response(data, status=status.HTTP_200_OK)


def safe_csv_value(value):
    """
    Prevent spreadsheet formula injection in exported CSV cells.
    """
    if value is None:
        return ""

    value = str(value)

    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value

    return value


def create_csv_report(start_date=None, end_date=None):
    """
    Export individual detection records as CSV.
    """
    runs = DetectionRun.objects.all()
    runs = apply_date_filter(
        runs, "uploaded_at", start_date, end_date
    )

    results = (
        DetectionResult.objects
        .filter(detection_run__in=runs)
        .select_related("detection_run")
        .order_by("-detection_run__uploaded_at", "id")
    )

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Run ID",
        "Filename",
        "Uploaded At",
        "Record ID",
        "Detection Timestamp",
        "Parent Prediction",
        "Final Prediction",
        "Parent Confidence",
        "Final Confidence",
        "Risk Score",
        "Risk Level",
        "Attack Severity",
        "Evidence Score",
        "Escalation Score",
        "Specialist Used",
        "Prediction Changed",
        "Detection Status",
    ])

    for result in results.iterator(chunk_size=2000):
        writer.writerow([
            safe_csv_value(result.detection_run_id),
            safe_csv_value(result.detection_run.filename),
            safe_csv_value(result.detection_run.uploaded_at),
            safe_csv_value(result.record_id),
            safe_csv_value(result.detection_timestamp),
            safe_csv_value(result.parent_prediction),
            safe_csv_value(result.final_prediction),
            safe_csv_value(result.parent_confidence),
            safe_csv_value(result.final_confidence),
            safe_csv_value(result.risk_score),
            safe_csv_value(result.risk_level),
            safe_csv_value(result.attack_severity),
            safe_csv_value(result.evidence_score),
            safe_csv_value(result.escalation_score),
            safe_csv_value(result.specialist_used),
            safe_csv_value(result.prediction_changed),
            safe_csv_value(result.detection_status),
        ])

    response = HttpResponse(
        output.getvalue(),
        content_type="text/csv; charset=utf-8",
    )
    response["Content-Disposition"] = (
        'attachment; filename="tracex_detection_report.csv"'
    )

    return response


def create_pdf_report(start_date=None, end_date=None):
    """
    Generate a formatted PDF report with summary metrics and distributions.
    """
    data = build_report_data(start_date, end_date)

    buffer = io.BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "TraceXTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#8B0000"),
        fontSize=20,
        spaceAfter=8,
    )

    subtitle_style = ParagraphStyle(
        "TraceXSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=9,
        textColor=colors.HexColor("#555555"),
    )

    heading_style = ParagraphStyle(
        "TraceXHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#8B0000"),
        spaceBefore=12,
        spaceAfter=6,
    )

    cell_style = ParagraphStyle(
        "TraceXCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
    )

    story = []

    story.append(Paragraph("TraceX Security Report", title_style))
    story.append(
        Paragraph(
            "AI-Powered Cybersecurity Threat Detection, Investigation and Response",
            subtitle_style,
        )
    )
    story.append(Spacer(1, 8))

    period = "All available records"
    if start_date or end_date:
        period = (
            f"{start_date.isoformat() if start_date else 'Beginning'}"
            f" to "
            f"{end_date.isoformat() if end_date else 'Present'}"
        )

    story.append(
        Paragraph(f"<b>Reporting period:</b> {period}", styles["Normal"])
    )
    story.append(
        Paragraph(
            f"<b>Generated:</b> {data['generated_at']}",
            styles["Normal"],
        )
    )

    detection = data["detection"]

    story.append(Paragraph("1. Detection Overview", heading_style))

    overview_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["Detection Runs", detection["total_runs"],
         "Completed Runs", detection["completed_runs"]],
        ["Failed Runs", detection["failed_runs"],
         "Processing Runs", detection["processing_runs"]],
        ["Total Records", detection["total_records"],
         "Attack Records", detection["attack_records"]],
        ["Benign Records", detection["benign_records"],
         "Specialist Records", detection["specialist_records"]],
        ["Corrected Predictions", detection["corrected_predictions"],
         "Average Risk Score", detection["average_risk_score"]],
        ["Average Confidence", detection["average_confidence"],
         "Attack Percentage", f"{detection['attack_percentage']}%"],
        ["Benign Percentage", f"{detection['benign_percentage']}%",
         "", ""],
    ]

    overview_table = Table(
        overview_rows,
        colWidths=[55 * mm, 35 * mm, 55 * mm, 35 * mm],
        repeatRows=1,
    )

    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#292929")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCCCCC")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))

    story.append(overview_table)

    def add_distribution_section(title, distribution):
        story.append(Paragraph(title, heading_style))

        rows = [["Category", "Count"]]
        if distribution:
            rows.extend([
                [Paragraph(str(key), cell_style), value]
                for key, value in distribution.items()
            ])
        else:
            rows.append(["No records available", 0])

        table = Table(
            rows,
            colWidths=[100 * mm, 35 * mm],
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#292929")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCCCCC")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(table)

    add_distribution_section(
        "2. Attack Distribution",
        data["attack_distribution"],
    )
    add_distribution_section(
        "3. Risk Distribution",
        data["risk_distribution"],
    )
    add_distribution_section(
        "4. Case Status Distribution",
        data["cases"]["status_distribution"],
    )
    add_distribution_section(
        "5. Case Severity Distribution",
        data["cases"]["severity_distribution"],
    )
    add_distribution_section(
        "6. Incident Response Status",
        data["incident_responses"]["status_distribution"],
    )
    add_distribution_section(
        "7. Response Verification Status",
        data["response_verifications"]["status_distribution"],
    )

    story.append(Spacer(1, 12))
    story.append(
        Paragraph(
            "<b>Note:</b> This report summarizes records stored in the "
            "TraceX database for the selected reporting period.",
            styles["Normal"],
        )
    )

    document.build(story)

    pdf = buffer.getvalue()
    buffer.close()

    response = HttpResponse(pdf, content_type="application/pdf")
    response["Content-Disposition"] = (
        'attachment; filename="tracex_security_report.pdf"'
    )

    return response


@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def report_export(request):
    """
        GET /api/reports/export/?export_format=pdf
        GET /api/reports/export/?export_format=csv

        Optional date filters:
        ?export_format=pdf&start_date=YYYY-MM-DD&end_date=YYYY-MM-DD
    """
    date_range, error_response = get_report_date_filters(request)

    if error_response:
        return error_response

    start_date, end_date = date_range
    export_format = request.query_params.get(
        "export_format", "pdf"
    ).lower()
    if export_format == "pdf":
        return create_pdf_report(start_date, end_date)

    if export_format == "csv":
        return create_csv_report(start_date, end_date)

    return Response(
        {"error": "Unsupported format. Choose 'pdf' or 'csv'."},
        status=status.HTTP_400_BAD_REQUEST,
    )
