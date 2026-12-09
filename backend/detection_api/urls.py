from django.urls import path

from .views import (
    detect_network_flows,
    detection_history,
    detection_run_details,
    dashboard_summary,

    investigation_list,
    investigation_details,
    investigation_explainability,

    case_list,
    case_details,
    create_case_from_investigation,

    case_response,
    approve_case_response,
    reject_case_response,
    case_verification,

    case_evidence,
    case_evidence_detail,

    correlation_list,
    correlation_details,
    correlation_explain,

    case_ai_investigation,
)

from .auth_views import (
    login_view,
    current_user_view,
    logout_view,
    assignable_users_view,
    csrf_cookie_view,
)

from .reporting import (
    generate_incident_report,
    incident_report_list,
    incident_report_detail,
    incident_report_download,
)

from .global_reporting import (
    report_summary,
    report_export,
)

urlpatterns = [
    path("auth/login/", login_view, name="login"),
    path("auth/me/", current_user_view, name="current-user"),
    path("auth/logout/", logout_view, name="logout"),
    path("auth/csrf/", csrf_cookie_view, name="csrf-cookie"),
    path("users/assignable/", assignable_users_view, name="assignable-users"),

    path("detect/", detect_network_flows, name="detect-network-flows"),
    path("dashboard/summary/", dashboard_summary, name="dashboard-summary"),
    path("history/", detection_history, name="detection-history"),
    path("history/<int:run_id>/", detection_run_details, name="detection-run-details"),

    path("investigations/", investigation_list, name="investigation-list"),
    path("investigations/<int:result_id>/", investigation_details, name="investigation-details"),
    path("investigations/<int:result_id>/explain/", investigation_explainability, name="investigation-explainability"),

    path("cases/", case_list, name="case-list"),
    path("cases/<int:case_id>/", case_details, name="case-details"),
    path("cases/from-investigation/<int:result_id>/", create_case_from_investigation, name="create-case-from-investigation"),

    path("cases/<int:case_id>/responses/", case_response, name="case-response"),
    path("cases/<int:case_id>/responses/<int:response_id>/approve/", approve_case_response, name="approve-case-response"),
    path("cases/<int:case_id>/responses/<int:response_id>/reject/", reject_case_response, name="reject-case-response"),
    path("cases/<int:case_id>/verification/", case_verification, name="case-verification"),

    path("cases/<int:case_id>/evidence/", case_evidence, name="case-evidence"),
    path("cases/<int:case_id>/evidence/<int:evidence_id>/", case_evidence_detail, name="case-evidence-detail"),

    path("cases/<int:case_id>/ai-investigation/", case_ai_investigation, name="case-ai-investigation"),

    path("correlations/", correlation_list, name="correlation-list"),
    path("correlations/<str:correlation_id>/", correlation_details, name="correlation-details"),
    path("correlations/<str:correlation_id>/explain/", correlation_explain, name="correlation-explain"),
           

    # Global Reports
    path(
        "reports/summary/",
        report_summary,
        name="report-summary",
    ),
    path(
        "reports/export/",
        report_export,
        name="report-export",
    ),



            # Incident Reports
    path(
        "reports/cases/<int:case_id>/generate/",
        generate_incident_report,
        name="generate-incident-report",
    ),
    path(
        "reports/incidents/",
        incident_report_list,
        name="incident-report-list",
    ),
    path(
        "reports/incidents/<int:report_id>/",
        incident_report_detail,
        name="incident-report-detail",
    ),
    path(
        "reports/incidents/<int:report_id>/download/",
        incident_report_download,
        name="incident-report-download",
    ),
]