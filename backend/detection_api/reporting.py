
import io
import json
from datetime import datetime

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.html import escape

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

from .models import (
    Case,
    CaseEvidence,
    IncidentResponse,
    ResponseVerification,
    IncidentReport,
    DetectionResult,
)
from .auth_views import IsTraceXInvestigator


# ============================================================
# HELPERS
# ============================================================

def format_datetime(value):
    if not value:
        return "Not recorded"

    try:
        return timezone.localtime(value).strftime("%d %b %Y, %I:%M %p")
    except (TypeError, ValueError):
        return str(value)


def get_choice_display(instance, field_name):
    display_method = getattr(instance, f"get_{field_name}_display", None)

    if callable(display_method):
        return display_method()

    return getattr(instance, field_name, "Not recorded")


def get_affected_assets(detection_result):
    """
    Extract potentially relevant asset identifiers from
    the stored network-flow features.

    Only stored values are included. No asset attribution
    is inferred.
    """
    if not detection_result:
        return []

    features = detection_result.flow_features or {}

    possible_fields = [
        "Source IP",
        "Destination IP",
        "Src IP",
        "Dst IP",
        "Source_IP",
        "Destination_IP",
        "src_ip",
        "dst_ip",
        "source_ip",
        "destination_ip",
        "Destination Port",
        "Dst Port",
        "dst_port",
        "Protocol",
    ]

    assets = []

    for field in possible_fields:
        value = features.get(field)

        if value not in (None, ""):
            assets.append({
                "field": field,
                "value": str(value),
            })

    return assets


def build_timeline(case, evidence_items, responses, verifications):
    """
    Construct a chronological timeline using actual
    timestamps stored in TraceX.
    """
    timeline = []

    timeline.append({
        "timestamp": case.created_at,
        "event": "Case created",
        "details": (
            f"Case {case.case_number} was created."
        ),
        "source": "Case record",
    })

    if case.detection_result:
        detection = case.detection_result

        timeline.append({
            "timestamp": detection.detection_timestamp
            or detection.detection_run.uploaded_at,
            "event": "Initial detection",
            "details": (
                f"Prediction: {detection.final_prediction}; "
                f"Risk: {detection.risk_level}; "
                f"Risk score: {detection.risk_score}"
            ),
            "source": "Detection record",
        })

    for item in evidence_items:
        timeline.append({
            "timestamp": item.event_timestamp or item.created_at,
            "event": "Evidence recorded",
            "details": (
                f"{item.get_evidence_type_display()} evidence "
                f"from {item.source}"
            ),
            "source": "Case evidence",
        })

    for response in responses:
        timeline.append({
            "timestamp": response.proposed_at,
            "event": "Response proposed",
            "details": (
                f"{response.get_action_display()} "
                f"for target {response.target}"
            ),
            "source": "Incident response",
        })

        if response.approved_at:
            timeline.append({
                "timestamp": response.approved_at,
                "event": "Response approved",
                "details": (
                    f"Approved by "
                    f"{response.approved_by.username}"
                ),
                "source": "Incident response",
            })

        if response.rejected_at:
            timeline.append({
                "timestamp": response.rejected_at,
                "event": "Response rejected",
                "details": (
                    f"Rejected by "
                    f"{response.rejected_by.username}"
                ),
                "source": "Incident response",
            })

        if response.completed_at:
            timeline.append({
                "timestamp": response.completed_at,
                "event": "Response completed",
                "details": response.result or response.status,
                "source": "Incident response",
            })

    for verification in verifications:
        timeline.append({
            "timestamp": verification.verified_at,
            "event": "Post-response verification",
            "details": (
                f"Status: {verification.get_verification_status_display()}"
            ),
            "source": "Response verification",
        })

    timeline.sort(
        key=lambda item: item["timestamp"]
        or timezone.make_aware(datetime.min)
    )

    return [
        {
            **item,
            "timestamp": format_datetime(item["timestamp"]),
        }
        for item in timeline
    ]


# ============================================================
# BUILD INCIDENT REPORT DATA
# ============================================================

def build_incident_report_data(case):
    detection = case.detection_result

    evidence_items = list(
        CaseEvidence.objects.filter(case=case)
        .select_related("created_by")
        .order_by("created_at")
    )

    responses = list(
        IncidentResponse.objects.filter(case=case)
        .select_related(
            "proposed_by",
            "approved_by",
            "rejected_by",
        )
        .order_by("proposed_at")
    )

    verifications = list(
        ResponseVerification.objects.filter(case=case)
        .select_related("verified_by", "response")
        .order_by("verified_at")
    )

    evidence_data = []

    for item in evidence_items:
        evidence_data.append({
            "id": item.id,
            "type": item.get_evidence_type_display(),
            "source": item.source,
            "relevance": item.get_relevance_display(),
            "related_event_id": item.related_event_id,
            "record_id": item.record_id,
            "correlation_id": item.correlation_id,
            "event_timestamp": format_datetime(item.event_timestamp),
            "observed_evidence": item.observed_evidence,
            "analyst_interpretation": item.analyst_interpretation,
            "recorded_by": item.created_by.username,
            "recorded_at": format_datetime(item.created_at),
        })

    response_data = []

    for item in responses:
        response_data.append({
            "id": item.id,
            "action": item.get_action_display(),
            "target": item.target,
            "reason": item.reason,
            "status": item.get_status_display(),
            "proposed_by": item.proposed_by.username,
            "approved_by": (
                item.approved_by.username
                if item.approved_by else None
            ),
            "rejected_by": (
                item.rejected_by.username
                if item.rejected_by else None
            ),
            "result": item.result,
            "proposed_at": format_datetime(item.proposed_at),
            "approved_at": format_datetime(item.approved_at),
            "rejected_at": format_datetime(item.rejected_at),
            "completed_at": format_datetime(item.completed_at),
        })

    verification_data = []

    for item in verifications:
        verification_data.append({
            "id": item.id,
            "response_id": item.response_id,
            "pre_risk_score": item.pre_risk_score,
            "post_risk_score": item.post_risk_score,
            "pre_activity_count": item.pre_activity_count,
            "post_activity_count": item.post_activity_count,
            "evidence": item.evidence,
            "analyst_conclusion": item.analyst_conclusion,
            "status": item.get_verification_status_display(),
            "verified_by": item.verified_by.username,
            "verified_at": format_datetime(item.verified_at),
        })

    detection_data = None

    if detection:
        detection_data = {
            "detection_result_id": detection.id,
            "detection_run_id": detection.detection_run_id,
            "filename": detection.detection_run.filename,
            "record_id": detection.record_id,
            "detection_timestamp": format_datetime(
                detection.detection_timestamp
            ),
            "parent_prediction": detection.parent_prediction,
            "final_prediction": detection.final_prediction,
            "parent_confidence": detection.parent_confidence,
            "final_confidence": detection.final_confidence,
            "specialist_used": detection.specialist_used,
            "prediction_changed": detection.prediction_changed,
            "risk_score": detection.risk_score,
            "risk_level": detection.risk_level,
            "attack_severity": detection.attack_severity,
            "evidence_score": detection.evidence_score,
            "escalation_score": detection.escalation_score,
            "detection_status": detection.detection_status,
        }

    # Diagnosis is limited to information actually stored.
    # Analyst interpretations and verification conclusions
    # are kept separate from observed evidence.
    analyst_findings = [
        {
            "evidence_id": item.id,
            "source": item.source,
            "interpretation": item.analyst_interpretation,
        }
        for item in evidence_items
        if item.analyst_interpretation
    ]

    analyst_conclusions = [
        {
            "verification_id": item.id,
            "conclusion": item.analyst_conclusion,
            "status": item.get_verification_status_display(),
        }
        for item in verifications
        if item.analyst_conclusion
    ]

    if case.status == "RESOLVED":
        outcome = "Case marked as resolved."
    elif case.status == "CLOSED":
        outcome = "Case marked as closed."
    elif case.status == "FALSE_POSITIVE":
        outcome = "Case marked as false positive."
    elif case.status == "CONTAINED":
        outcome = "Case marked as contained."
    elif case.status == "IN_PROGRESS":
        outcome = "Investigation is in progress."
    else:
        outcome = "Case remains open."

    if verifications:
        latest_verification = verifications[0]
        verification_outcome = (
            latest_verification.get_verification_status_display()
        )
    else:
        verification_outcome = "No verification recorded."

    timeline = build_timeline(
        case,
        evidence_items,
        responses,
        verifications,
    )

    return {
        "report_title": "TraceX Incident Investigation Report",
        "generated_at": timezone.localtime().isoformat(),

        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "status_display": case.get_status_display(),
            "severity": case.severity,
            "priority": case.priority,
            "attack_type": case.attack_type,
            "risk_score": case.risk_score,
            "created_by": case.created_by.username,
            "assigned_to": (
                case.assigned_to.username
                if case.assigned_to else None
            ),
            "created_at": format_datetime(case.created_at),
            "updated_at": format_datetime(case.updated_at),
        },

        "detection": detection_data,

        "affected_assets": get_affected_assets(detection),

        "evidence": evidence_data,

        "investigation": {
            "findings": analyst_findings,
            "analyst_conclusions": analyst_conclusions,
            "case_description": case.description,
            "note": (
                "Only findings and conclusions recorded in "
                "TraceX are included. No missing findings "
                "have been inferred."
            ),
        },

        "timeline": timeline,

        "responses": response_data,

        "verification": verification_data,

        "conclusion": {
            "current_case_outcome": outcome,
            "latest_verification": verification_outcome,
            "case_status": case.status,
            "note": (
                "The outcome reflects the current recorded "
                "case status and verification records."
            ),
        },
    }


# ============================================================
# GENERATE INCIDENT REPORT
# ============================================================

@api_view(["POST"])
@permission_classes([IsTraceXInvestigator])
def generate_incident_report(request, case_id):
    """
    POST /api/reports/cases/<case_id>/generate/

    Optional JSON:
    {
        "report_type": "INTERIM"
    }

    FINAL can also be requested at any case stage.
    """
    case = get_object_or_404(
        Case.objects.select_related(
            "created_by",
            "assigned_to",
            "detection_result",
            "detection_result__detection_run",
        ),
        id=case_id,
    )

    report_type = request.data.get("report_type", "INTERIM").upper()

    if report_type not in ["INTERIM", "FINAL"]:
        return Response(
            {
                "error": "report_type must be INTERIM or FINAL."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    report_data = build_incident_report_data(case)

    report = IncidentReport.objects.create(
        case=case,
        report_type=report_type,
        report_data=report_data,
        generated_by=request.user,
    )

    return Response(
            {
        "message": "Incident report generated successfully.",
        "report": {
            "id": report.id,
            "case_id": case.id,
            "case_number": case.case_number,
            "report_type": report.report_type,
            "generated_by": (
                request.user.username
                if request.user else None
            ),
            "generated_at": format_datetime(report.generated_at),
        },
    },
        status=status.HTTP_201_CREATED,
    )


# ============================================================
# LIST GENERATED REPORTS
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def incident_report_list(request):
    """
    GET /api/reports/incidents/
    """
    reports = (
        IncidentReport.objects
        .select_related("case", "generated_by")
        .order_by("-generated_at")
    )

    case_id = request.query_params.get("case_id")

    if case_id:
        if not case_id.isdigit():
            return Response(
                {"error": "Invalid case_id."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        reports = reports.filter(case_id=int(case_id))

    data = []

    for report in reports:
        data.append({
            "id": report.id,
            "case_id": report.case_id,
            "case_number": report.case.case_number,
            "case_title": report.case.title,
            "report_type": report.report_type,
            
            "generated_by": (
                report.generated_by.username
                if report.generated_by else None
            ),
            "generated_at": format_datetime(report.generated_at),
        })

    return Response(
        {"count": len(data), "reports": data},
        status=status.HTTP_200_OK,
    )


# ============================================================
# VIEW ONE GENERATED REPORT
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def incident_report_detail(request, report_id):
    """
    GET /api/reports/incidents/<report_id>/
    """
    report = get_object_or_404(
        IncidentReport.objects.select_related(
            "case",
            "generated_by",
        ),
        id=report_id,
    )

    return Response(
        {
            "id": report.id,
            "case_id": report.case_id,
            "case_number": report.case.case_number,
            "report_type": report.report_type,
            
            "generated_by": report.generated_by.username,
            "generated_at": format_datetime(report.generated_at),
            "report_data": report.report_data,
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# PDF GENERATION
# ============================================================

def create_incident_pdf(report):
    data = report.report_data

    buffer = io.BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=17 * mm,
        bottomMargin=17 * mm,
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "TraceXIncidentTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=19,
        textColor=colors.HexColor("#B5121B"),
        spaceAfter=8,
    )

    subtitle_style = ParagraphStyle(
        "TraceXIncidentSubtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=9,
        textColor=colors.HexColor("#555555"),
        spaceAfter=12,
    )

    heading_style = ParagraphStyle(
        "TraceXIncidentHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#B5121B"),
        fontSize=12,
        spaceBefore=13,
        spaceAfter=7,
    )

    body_style = ParagraphStyle(
        "TraceXIncidentBody",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=12,
        spaceAfter=4,
        wordWrap="CJK",
    )

    small_style = ParagraphStyle(
        "TraceXIncidentSmall",
        parent=body_style,
        fontSize=7.5,
        leading=10,
    )

    story = []

    def safe_text(value):
        if value is None or value == "":
            return "Not recorded"
        return escape(str(value)).replace("\n", "<br/>")

    def add_heading(text):
        story.append(Paragraph(safe_text(text), heading_style))

    def add_paragraph(label, value):
        story.append(
            Paragraph(
                f"<b>{safe_text(label)}:</b> {safe_text(value)}",
                body_style,
            )
        )

    def add_table(headers, rows, widths=None):
        table_data = [
            [
                Paragraph(f"<b>{safe_text(header)}</b>", small_style)
                for header in headers
            ]
        ]

        if rows:
            for row in rows:
                table_data.append([
                    Paragraph(safe_text(value), small_style)
                    for value in row
                ])
        else:
            table_data.append([
                Paragraph("No records available.", small_style)
                for _ in headers
            ])

        table = Table(
            table_data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT",
        )

        table.setStyle(TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#292929"),
            ),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            (
                "BACKGROUND",
                (0, 1),
                (-1, -1),
                colors.HexColor("#F5F5F5"),
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.4,
                colors.HexColor("#CCCCCC"),
            ),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))

        story.append(table)
        story.append(Spacer(1, 7))

    # --------------------------------------------------------
    # TITLE
    # --------------------------------------------------------

    story.append(
        Paragraph("TraceX Incident Investigation Report", title_style)
    )

    story.append(
        Paragraph(
            "AI-Powered Cybersecurity Threat Detection, "
            "Investigation and Response Platform",
            subtitle_style,
        )
    )

    case = data["case"]

    add_paragraph("Report ID", report.id)
    add_paragraph("Report Type", report.get_report_type_display())
    add_paragraph(
        "Generated At",
        format_datetime(report.generated_at),
    )
    add_paragraph(
        "Generated By",
        report.generated_by.username,
    )

    story.append(Spacer(1, 8))

    # --------------------------------------------------------
    # 1. INCIDENT OVERVIEW
    # --------------------------------------------------------

    add_heading("1. Incident Overview")

    add_table(
        ["Field", "Details"],
        [
            ["Case Number", case["case_number"]],
            ["Incident Title", case["title"]],
            ["Description", case["description"]],
            ["Attack Type", case["attack_type"]],
            ["Severity", case["severity"]],
            ["Priority", case["priority"]],
            ["Risk Score", case["risk_score"]],
            ["Case Status", case["status_display"]],
            ["Created By", case["created_by"]],
            ["Assigned Analyst", case["assigned_to"]],
            ["Created At", case["created_at"]],
            ["Last Updated", case["updated_at"]],
            
        ],
        widths=[55 * mm, 115 * mm],
    )

    # --------------------------------------------------------
    # 2. INITIAL DETECTION
    # --------------------------------------------------------

    add_heading("2. Initial Detection and Risk Assessment")

    detection = data.get("detection")

    if detection:
        add_table(
            ["Detection Field", "Recorded Value"],
            [
                ["Source File", detection["filename"]],
                ["Detection Record ID", detection["record_id"]],
                ["Prediction", detection["final_prediction"]],
                ["Original Prediction", detection["parent_prediction"]],
                ["Final Confidence", detection["final_confidence"]],
                ["Risk Score", detection["risk_score"]],
                ["Risk Level", detection["risk_level"]],
                ["Attack Severity", detection["attack_severity"]],
                ["Evidence Score", detection["evidence_score"]],
                ["Escalation Score", detection["escalation_score"]],
                ["Specialist Model Used", detection["specialist_used"]],
                ["Prediction Changed", detection["prediction_changed"]],
                ["Detection Status", detection["detection_status"]],
                ["Detection Timestamp", detection["detection_timestamp"]],
            ],
            widths=[65 * mm, 105 * mm],
        )
    else:
        add_paragraph(
            "Detection",
            "No linked detection result is recorded for this case.",
        )

    # --------------------------------------------------------
    # 3. AFFECTED ASSETS
    # --------------------------------------------------------

    add_heading("3. Affected Assets and Network Details")

    asset_rows = [
        [item["field"], item["value"]]
        for item in data.get("affected_assets", [])
    ]

    add_table(
        ["Field", "Recorded Value"],
        asset_rows,
        widths=[65 * mm, 105 * mm],
    )

    # --------------------------------------------------------
    # 4. EVIDENCE
    # --------------------------------------------------------

    add_heading("4. Evidence Collected")

    for index, item in enumerate(data.get("evidence", []), start=1):
        evidence_block = [
            Paragraph(
                f"<b>Evidence {index}: "
                f"{safe_text(item['type'])}</b>",
                body_style,
            ),
            Paragraph(
                f"<b>Source:</b> {safe_text(item['source'])}",
                body_style,
            ),
            Paragraph(
                f"<b>Relevance:</b> {safe_text(item['relevance'])}",
                body_style,
            ),
            Paragraph(
                f"<b>Observed Evidence:</b><br/>"
                f"{safe_text(item['observed_evidence'])}",
                body_style,
            ),
            Paragraph(
                f"<b>Analyst Interpretation:</b><br/>"
                f"{safe_text(item['analyst_interpretation'])}",
                body_style,
            ),
            Paragraph(
                f"<b>Recorded By:</b> {safe_text(item['recorded_by'])}",
                body_style,
            ),
            Paragraph(
                f"<b>Recorded At:</b> {safe_text(item['recorded_at'])}",
                body_style,
            ),
            Spacer(1, 6),
        ]

        story.append(KeepTogether(evidence_block))

    if not data.get("evidence"):
        add_paragraph("Evidence", "No evidence has been recorded.")

    # --------------------------------------------------------
    # 5. INVESTIGATION FINDINGS
    # --------------------------------------------------------

    add_heading("5. Investigation Findings")

    findings = data["investigation"]["findings"]

    if findings:
        for index, finding in enumerate(findings, start=1):
            add_paragraph(
                f"Finding {index} — Evidence {finding['evidence_id']}",
                finding["interpretation"],
            )
    else:
        add_paragraph(
            "Investigation Findings",
            "No analyst interpretations have been recorded.",
        )

    # --------------------------------------------------------
    # 6. INCIDENT TIMELINE
    # --------------------------------------------------------

    add_heading("6. Incident Timeline")

    timeline_rows = [
        [
            item["timestamp"],
            item["event"],
            item["details"],
            item["source"],
        ]
        for item in data.get("timeline", [])
    ]

    add_table(
        ["Timestamp", "Event", "Details", "Source"],
        timeline_rows,
        widths=[35 * mm, 35 * mm, 70 * mm, 30 * mm],
    )

    # --------------------------------------------------------
    # 7. RESPONSE ACTIONS
    # --------------------------------------------------------

    add_heading("7. Response and Remediation Actions")

    for index, item in enumerate(data.get("responses", []), start=1):
        add_heading(f"Response Action {index}")

        add_table(
            ["Field", "Details"],
            [
                ["Action", item["action"]],
                ["Target", item["target"]],
                ["Reason", item["reason"]],
                ["Status", item["status"]],
                ["Proposed By", item["proposed_by"]],
                ["Approved By", item["approved_by"]],
                ["Rejected By", item["rejected_by"]],
                ["Result", item["result"]],
                ["Proposed At", item["proposed_at"]],
                ["Approved At", item["approved_at"]],
                ["Completed At", item["completed_at"]],
            ],
            widths=[55 * mm, 115 * mm],
        )

    if not data.get("responses"):
        add_paragraph(
            "Response",
            "No response actions have been recorded.",
        )

    # --------------------------------------------------------
    # 8. POST-RESPONSE VERIFICATION
    # --------------------------------------------------------

    add_heading("8. Post-Response Verification")

    for index, item in enumerate(data.get("verification", []), start=1):
        add_heading(f"Verification {index}")

        add_table(
            ["Verification Field", "Recorded Value"],
            [
                ["Verification Status", item["status"]],
                ["Pre-Response Risk", item["pre_risk_score"]],
                ["Post-Response Risk", item["post_risk_score"]],
                ["Pre-Response Activity", item["pre_activity_count"]],
                ["Post-Response Activity", item["post_activity_count"]],
                ["Verification Evidence", item["evidence"]],
                ["Analyst Conclusion", item["analyst_conclusion"]],
                ["Verified By", item["verified_by"]],
                ["Verified At", item["verified_at"]],
            ],
            widths=[65 * mm, 105 * mm],
        )

    if not data.get("verification"):
        add_paragraph(
            "Verification",
            "No post-response verification has been recorded.",
        )

    # --------------------------------------------------------
    # 9. CONCLUSION
    # --------------------------------------------------------

    add_heading("9. Incident Conclusion")

    conclusion = data["conclusion"]

    add_paragraph(
        "Current Case Outcome",
        conclusion["current_case_outcome"],
    )

    add_paragraph(
        "Latest Verification",
        conclusion["latest_verification"],
    )

    add_paragraph(
        "Current Case Status",
        conclusion["case_status"],
    )

    story.append(Spacer(1, 12))

    story.append(
        Paragraph(
            "<b>Report Integrity Note:</b> This report is generated "
            "from information recorded in the TraceX database. "
            "Observed evidence, analyst interpretations and "
            "verification conclusions are presented separately. "
            "Missing information is not treated as confirmed fact.",
            body_style,
        )
    )

    document.build(story)

    pdf = buffer.getvalue()
    buffer.close()

    return pdf


# ============================================================
# DOWNLOAD GENERATED INCIDENT REPORT
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXInvestigator])
def incident_report_download(request, report_id):
    """
    GET /api/reports/incidents/<report_id>/download/
    """
    report = get_object_or_404(
        IncidentReport.objects.select_related(
            "case",
            "generated_by",
        ),
        id=report_id,
    )

    pdf = create_incident_pdf(report)

    response = HttpResponse(
        pdf,
        content_type="application/pdf",
    )

    filename = (
        f"TraceX_{report.case.case_number}_"
        f"{report.report_type}_Report.pdf"
    )

    response["Content-Disposition"] = (
        f'attachment; filename="{filename}"'
    )

    return response
