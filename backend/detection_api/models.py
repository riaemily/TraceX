from django.db import models
from django.contrib.auth.models import User


class UserProfile(models.Model):
    """
    Stores the TraceX role associated with a Django user.
    """

    ROLE_CHOICES = [
        ("ADMIN", "Administrator"),
        ("ANALYST", "Analyst"),
        ("RESEARCHER", "Researcher"),
    ]

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="profile",
    )

    role = models.CharField(
        max_length=20,
        choices=ROLE_CHOICES,
        default="RESEARCHER",
    )

    created_at = models.DateTimeField(auto_now_add=True)

    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.username} - {self.get_role_display()}"


class DetectionRun(models.Model):

    STATUS_CHOICES = [
        ("PROCESSING", "Processing"),
        ("COMPLETED", "Completed"),
        ("FAILED", "Failed"),
    ]

    # Upload information
    filename = models.CharField(max_length=255)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    # Detection execution status
    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="PROCESSING",
    )

    # Detection summary
    total_records = models.PositiveIntegerField(default=0)
    attack_records = models.PositiveIntegerField(default=0)
    benign_records = models.PositiveIntegerField(default=0)
    specialist_records = models.PositiveIntegerField(default=0)
    corrected_predictions = models.PositiveIntegerField(default=0)

    attack_percentage = models.FloatField(default=0.0)
    benign_percentage = models.FloatField(default=0.0)

    # Predicted class counts
    class_distribution = models.JSONField(default=dict)

    # Error information, if detection fails
    error_message = models.TextField(blank=True, null=True)

    class Meta:
        ordering = ["-uploaded_at"]

    def __str__(self):
        return f"Run {self.id} - {self.filename}"


class DetectionResult(models.Model):

    # Link each prediction to its detection run
    detection_run = models.ForeignKey(
        DetectionRun,
        on_delete=models.CASCADE,
        related_name="results",
    )

    # Individual network flow information
    record_id = models.CharField(max_length=100)

    detection_timestamp = models.DateTimeField(
        null=True,
        blank=True,
    )

    # Original network-flow features used for this prediction
    flow_features = models.JSONField(
        default=dict,
        blank=True,
    )

    # ML model predictions
    parent_prediction = models.CharField(max_length=100)
    final_prediction = models.CharField(max_length=100)

    parent_confidence = models.FloatField()
    final_confidence = models.FloatField()

    # Specialist model information
    specialist_used = models.BooleanField(default=False)

    specialist_xss_probability = models.FloatField(
        null=True,
        blank=True,
    )

    prediction_changed = models.BooleanField(default=False)

    # ============================================================
    # TRACE X RISK SCORING
    # ============================================================

    # Final calculated risk score from 0 to 100
    risk_score = models.FloatField(default=0.0)

    # Risk category:
    # LOW / MEDIUM / HIGH / CRITICAL
    risk_level = models.CharField(
        max_length=20,
        default="LOW",
    )

    # Individual components of the risk formula
    attack_severity = models.FloatField(default=0.0)

    confidence_score = models.FloatField(default=0.0)

    evidence_score = models.FloatField(default=0.0)

    escalation_score = models.FloatField(default=0.0)

    # Final detection status
    detection_status = models.CharField(max_length=30)

    class Meta:
        ordering = ["id"]

        constraints = [
            models.UniqueConstraint(
                fields=["detection_run", "record_id"],
                name="unique_record_per_detection_run",
            )
        ]

    def __str__(self):
        return (
            f"Record {self.record_id} - "
            f"{self.final_prediction}"
        )


class Case(models.Model):
    """
    Represents a TraceX cybersecurity investigation case.

    A case groups one or more suspicious detection results
    into an investigation that can be assigned to a user,
    tracked through different stages, and eventually resolved.
    """

    STATUS_CHOICES = [
        ("OPEN", "Open"),
        ("IN_PROGRESS", "In Progress"),
        ("CONTAINED", "Contained"),
        ("RESOLVED", "Resolved"),
        ("CLOSED", "Closed"),
        ("FALSE_POSITIVE", "False Positive"),
    ]

    PRIORITY_CHOICES = [
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("CRITICAL", "Critical"),
    ]

    # ============================================================
    # CASE IDENTIFICATION
    # ============================================================

    case_number = models.CharField(
        max_length=30,
        unique=True,
    )

    title = models.CharField(
        max_length=255,
    )

    description = models.TextField(
        blank=True,
        default="",
    )

    # ============================================================
    # SECURITY INFORMATION
    # ============================================================

    severity = models.CharField(
        max_length=20,
        choices=PRIORITY_CHOICES,
        default="MEDIUM",
    )

    priority = models.CharField(
        max_length=20,
        choices=PRIORITY_CHOICES,
        default="MEDIUM",
    )

    attack_type = models.CharField(
        max_length=100,
        blank=True,
        default="",
    )

    risk_score = models.FloatField(
        default=0.0,
    )

    # ============================================================
    # CASE STATUS
    # ============================================================

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="OPEN",
    )

    # ============================================================
    # USERS
    # ============================================================

    created_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="created_cases",
    )

    assigned_to = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_cases",
    )

    # ============================================================
    # SOURCE DETECTION
    # ============================================================

    detection_result = models.ForeignKey(
        DetectionResult,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="cases",
    )

    # ============================================================
    # TIMESTAMPS
    # ============================================================

    created_at = models.DateTimeField(
        auto_now_add=True,
    )

    updated_at = models.DateTimeField(
        auto_now=True,
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.case_number} - {self.title}"


# ============================================================
# TRACE X RESPONSE MANAGEMENT
# ============================================================

class IncidentResponse(models.Model):
    """
    Stores a proposed, approved, rejected, or simulated
    response action for a TraceX case.

    No destructive real-world action is performed by TraceX.
    Approved responses are recorded as simulated/controlled
    actions for audit and investigation purposes.
    """

    ACTION_CHOICES = [
        ("BLOCK_IP", "Block IP Address"),
        ("ISOLATE_HOST", "Isolate Host"),
        ("DISABLE_ACCOUNT", "Disable Account"),
        ("RESET_CREDENTIALS", "Reset Credentials"),
        ("QUARANTINE_FILE", "Quarantine File"),
        ("MONITOR", "Increase Monitoring"),
        ("NO_ACTION", "No Action"),
        ("OTHER", "Other"),
    ]

    STATUS_CHOICES = [
        ("PROPOSED", "Proposed"),
        ("APPROVED", "Approved"),
        ("REJECTED", "Rejected"),
        ("SIMULATED", "Simulated"),
    ]

    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="responses",
    )

    action = models.CharField(
        max_length=50,
        choices=ACTION_CHOICES,
    )

    target = models.CharField(
        max_length=255,
    )

    reason = models.TextField()

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="PROPOSED",
    )

    proposed_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="proposed_responses",
    )

    approved_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="approved_responses",
    )

    rejected_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="rejected_responses",
    )

    result = models.TextField(
        blank=True,
        default="",
    )

    proposed_at = models.DateTimeField(
        auto_now_add=True,
    )

    approved_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    rejected_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    completed_at = models.DateTimeField(
        null=True,
        blank=True,
    )

    class Meta:
        ordering = ["-proposed_at"]

    def __str__(self):
        return (
            f"{self.case.case_number} - "
            f"{self.action} - "
            f"{self.status}"
        )


# ============================================================
# CASE EVIDENCE
# ============================================================

class CaseEvidence(models.Model):
    """
    Evidence collected during a TraceX case investigation.

    Evidence is explicitly separated into:
    - observed evidence
    - analyst interpretation

    This prevents an analyst conclusion from being treated
    as an observed fact.
    """

    EVIDENCE_TYPE_CHOICES = [
        ("DETECTION", "Detection"),
        ("NETWORK", "Network"),
        ("LOG", "Log"),
        ("CORRELATION", "Correlation"),
        ("TIMELINE", "Timeline"),
        ("SYSTEM", "System"),
        ("OTHER", "Other"),
    ]

    RELEVANCE_CHOICES = [
        ("LOW", "Low"),
        ("MEDIUM", "Medium"),
        ("HIGH", "High"),
        ("CRITICAL", "Critical"),
    ]

    # ========================================================
    # CASE
    # ========================================================

    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="evidence_items",
    )

    # ========================================================
    # EVIDENCE IDENTIFICATION
    # ========================================================

    evidence_type = models.CharField(
        max_length=30,
        choices=EVIDENCE_TYPE_CHOICES,
        default="OTHER",
    )

    source = models.CharField(
        max_length=255,
    )

    relevance = models.CharField(
        max_length=20,
        choices=RELEVANCE_CHOICES,
        default="MEDIUM",
    )

    # ========================================================
    # TRACEABILITY
    # ========================================================

    related_event_id = models.CharField(
        max_length=255,
        blank=True,
        default="",
    )

    record_id = models.CharField(
        max_length=100,
        blank=True,
        default="",
    )

    correlation_id = models.CharField(
        max_length=255,
        blank=True,
        default="",
    )

    event_timestamp = models.DateTimeField(
        null=True,
        blank=True,
    )

    # ========================================================
    # EVIDENCE CONTENT
    # ========================================================

    observed_evidence = models.TextField()

    analyst_interpretation = models.TextField(
        blank=True,
        default="",
    )

    # ========================================================
    # AUDIT
    # ========================================================

    created_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="created_case_evidence",
    )

    created_at = models.DateTimeField(
        auto_now_add=True,
    )

    updated_at = models.DateTimeField(
        auto_now=True,
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return (
            f"{self.case.case_number} - "
            f"{self.get_evidence_type_display()} - "
            f"{self.source}"
        )


# ============================================================
# TRACE X POST-RESPONSE VERIFICATION
# ============================================================

class ResponseVerification(models.Model):
    """
    Stores post-response verification results.

    Verification compares the incident state before and
    after the approved/simulated response.
    """

    VERIFICATION_STATUS_CHOICES = [
        ("RESOLVED", "Resolved"),
        ("REQUIRES_ESCALATION", "Requires Escalation"),
    ]

    response = models.OneToOneField(
        IncidentResponse,
        on_delete=models.CASCADE,
        related_name="verification",
    )

    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="verifications",
    )

    # --------------------------------------------------------
    # BEFORE RESPONSE
    # --------------------------------------------------------

    pre_risk_score = models.FloatField(
        default=0.0,
    )

    pre_activity_count = models.PositiveIntegerField(
        default=0,
    )

    # --------------------------------------------------------
    # AFTER RESPONSE
    # --------------------------------------------------------

    post_risk_score = models.FloatField(
        default=0.0,
    )

    post_activity_count = models.PositiveIntegerField(
        default=0,
    )

    # --------------------------------------------------------
    # VERIFICATION EVIDENCE
    # --------------------------------------------------------

    evidence = models.TextField(
        blank=True,
        default="",
    )

    analyst_conclusion = models.TextField(
        blank=True,
        default="",
    )

    verification_status = models.CharField(
        max_length=30,
        choices=VERIFICATION_STATUS_CHOICES,
    )

    verified_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="response_verifications",
    )

    verified_at = models.DateTimeField(
        auto_now_add=True,
    )

    class Meta:
        ordering = ["-verified_at"]

    def __str__(self):
        return (
            f"{self.case.case_number} - "
            f"{self.verification_status}"
        )


class IncidentReport(models.Model):
    REPORT_TYPE_CHOICES = [
        ("INTERIM", "Interim Report"),
        ("FINAL", "Final Report"),
    ]

    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="incident_reports"
    )

    report_type = models.CharField(
        max_length=20,
        choices=REPORT_TYPE_CHOICES
    )

    generated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="generated_incident_reports"
    )

    generated_at = models.DateTimeField(auto_now_add=True)

    # Stores a snapshot of the case information used to generate the report.
    report_data = models.JSONField(default=dict, blank=True)

    # Stores the generated PDF.
    pdf_file = models.FileField(
        upload_to="incident_reports/%Y/%m/",
        blank=True,
        null=True
    )

    class Meta:
        ordering = ["-generated_at"]

    def __str__(self):
        return f"{self.get_report_type_display()} - {self.case}"

