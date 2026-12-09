
import { useEffect, useState } from "react";
import {
    FileText,
    Download,
    RefreshCw,
    ShieldAlert,
    Activity,
    Database,
    AlertTriangle,
    CheckCircle,
    Clock,
    BriefcaseBusiness,
    CalendarDays,
    FileSpreadsheet,
    LoaderCircle,
} from "lucide-react";

// Use localhost because your Django session cookie
// was successfully authenticated on localhost:8000.
const API_BASE_URL = "http://localhost:8000/api";

const COLORS = {
    red: "#ff2028",
    redLight: "#ff5a60",
    green: "#45d6a0",
    yellow: "#f5b942",
    blue: "#4da3ff",
    muted: "#929292",
};

async function getReportSummary(startDate, endDate) {
    const params = new URLSearchParams();

    if (startDate) params.append("start_date", startDate);
    if (endDate) params.append("end_date", endDate);

    const query = params.toString();

    const response = await fetch(
        `${API_BASE_URL}/reports/summary/${query ? `?${query}` : ""}`,
        {
            method: "GET",
            credentials: "include",
            headers: {
                Accept: "application/json",
            },
        }
    );

    const data = await response.json();

    if (!response.ok) {
        throw new Error(
            data.error || data.detail || "Unable to load report summary."
        );
    }

    return data;
}

function StatCard({ title, value, subtitle, icon: Icon, accent }) {
    return (
        <div className="report-stat-card">
            <div className="report-stat-top">
                <span>{title}</span>
                <div
                    className="report-stat-icon"
                    style={{ color: accent }}
                >
                    <Icon size={20} />
                </div>
            </div>

            <div className="report-stat-value">
                {Number(value || 0).toLocaleString("en-IN")}
            </div>

            <div className="report-stat-subtitle">
                {subtitle}
            </div>
        </div>
    );
}

function DistributionPanel({ title, data, color = COLORS.red }) {
    const entries = Object.entries(data || {});
    const maximum = Math.max(
        ...entries.map(([, value]) => Number(value)),
        1
    );

    return (
        <div className="report-panel">
            <div className="report-panel-heading">
                <div>
                    <h3>{title}</h3>
                    <p>Distribution of recorded events</p>
                </div>
                <Activity size={19} color={COLORS.red} />
            </div>

            {entries.length === 0 ? (
                <div className="report-empty">
                    No records available.
                </div>
            ) : (
                <div className="report-bars">
                    {entries.map(([label, value]) => (
                        <div className="report-bar-row" key={label}>
                            <div className="report-bar-label">
                                <span>{label || "Unknown"}</span>
                                <strong>
                                    {Number(value).toLocaleString("en-IN")}
                                </strong>
                            </div>

                            <div className="report-bar-track">
                                <div
                                    className="report-bar-fill"
                                    style={{
                                        width: `${(Number(value) / maximum) * 100}%`,
                                        background: color,
                                    }}
                                />
                            </div>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
}

function StatusPanel({ title, data }) {
    const entries = Object.entries(data || {});

    return (
        <div className="report-panel">
            <div className="report-panel-heading">
                <div>
                    <h3>{title}</h3>
                    <p>Current recorded status</p>
                </div>
                <BriefcaseBusiness size={19} color={COLORS.red} />
            </div>

            {entries.length === 0 ? (
                <div className="report-empty">
                    No records available.
                </div>
            ) : (
                <div className="report-status-list">
                    {entries.map(([label, value]) => (
                        <div className="report-status-row" key={label}>
                            <span>{label.replaceAll("_", " ")}</span>
                            <strong>
                                {Number(value).toLocaleString("en-IN")}
                            </strong>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
}

export default function Reports() {
    const [report, setReport] = useState(null);
    const [startDate, setStartDate] = useState("");
    const [endDate, setEndDate] = useState("");

    const [loading, setLoading] = useState(true);
    const [exporting, setExporting] = useState("");
    const [error, setError] = useState("");

    const loadReport = async () => {
        try {
            setLoading(true);
            setError("");

            const data = await getReportSummary(
                startDate,
                endDate
            );

            setReport(data);
        } catch (err) {
            setError(err.message || "Failed to load reports.");
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadReport();
    }, []);

    const applyFilters = () => {
        if (startDate && endDate && startDate > endDate) {
            setError("Start date cannot be later than end date.");
            return;
        }

        loadReport();
    };

    const resetFilters = () => {
        setStartDate("");
        setEndDate("");

        setTimeout(async () => {
            try {
                setLoading(true);
                setError("");
                const data = await getReportSummary("", "");
                setReport(data);
            } catch (err) {
                setError(err.message);
            } finally {
                setLoading(false);
            }
        }, 0);
    };

    const downloadReport = async (format) => {
        try {
            setExporting(format);
            setError("");

            const params = new URLSearchParams({
                export_format: format,
            });

            if (startDate) params.append("start_date", startDate);
            if (endDate) params.append("end_date", endDate);

            const response = await fetch(
                `${API_BASE_URL}/reports/export/?${params.toString()}`,
                {
                    method: "GET",
                    credentials: "include",
                }
            );

            if (!response.ok) {
                let message = "Report download failed.";

                try {
                    const data = await response.json();
                    message = data.error || data.detail || message;
                } catch {
                    // Keep the default message.
                }

                throw new Error(message);
            }

            const blob = await response.blob();
            const url = window.URL.createObjectURL(blob);

            const link = document.createElement("a");
            link.href = url;
            link.download =
                format === "pdf"
                    ? "tracex_security_report.pdf"
                    : "tracex_detection_report.csv";

            document.body.appendChild(link);
            link.click();
            link.remove();

            window.URL.revokeObjectURL(url);
        } catch (err) {
            setError(err.message || "Unable to download report.");
        } finally {
            setExporting("");
        }
    };

    if (loading && !report) {
        return (
            <div className="reports-loading">
                <LoaderCircle className="reports-spinner" size={34} />
                <p>Loading security reports...</p>
            </div>
        );
    }

    if (error && !report) {
        return (
            <div className="reports-page">
                <div className="report-error">
                    <AlertTriangle size={22} />
                    <span>{error}</span>
                    <button onClick={loadReport}>Retry</button>
                </div>
            </div>
        );
    }

    const detection = report?.detection || {};
    const cases = report?.cases || {};
    const responses = report?.incident_responses || {};
    const verifications = report?.response_verifications || {};

    return (
        <div className="reports-page">

            {/* HEADER */}
            <div className="reports-header">
                <div>
                    <div className="reports-eyebrow">
                        <FileText size={15} />
                        SECURITY ANALYTICS
                    </div>

                    <h1>Security Reports</h1>

                    <p>
                        Comprehensive overview of TraceX detection,
                        investigations and incident response.
                    </p>
                </div>

                <button
                    className="report-refresh-button"
                    onClick={loadReport}
                    disabled={loading}
                >
                    <RefreshCw size={16} />
                    Refresh
                </button>
            </div>

            {/* FILTERS */}
            <div className="report-filter-panel">
                <div className="report-filter-title">
                    <CalendarDays size={18} />
                    Reporting Period
                </div>

                <div className="report-filter-controls">
                    <div className="report-date-field">
                        <label>Start Date</label>
                        <input
                            type="date"
                            value={startDate}
                            onChange={(e) => setStartDate(e.target.value)}
                        />
                    </div>

                    <div className="report-date-field">
                        <label>End Date</label>
                        <input
                            type="date"
                            value={endDate}
                            onChange={(e) => setEndDate(e.target.value)}
                        />
                    </div>

                    <button
                        className="report-apply-button"
                        onClick={applyFilters}
                        disabled={loading}
                    >
                        Apply Filters
                    </button>

                    <button
                        className="report-reset-button"
                        onClick={resetFilters}
                    >
                        Reset
                    </button>
                </div>
            </div>

            {error && (
                <div className="report-error">
                    <AlertTriangle size={17} />
                    {error}
                </div>
            )}

            {loading && (
                <div className="report-refreshing">
                    Updating report data...
                </div>
            )}

            {/* EXPORT */}
            <div className="report-export-row">
                <div>
                    <h3>Export Report</h3>
                    <p>Download the current reporting period.</p>
                </div>

                <div className="report-export-buttons">
                    <button
                        className="report-pdf-button"
                        onClick={() => downloadReport("pdf")}
                        disabled={Boolean(exporting)}
                    >
                        {exporting === "pdf" ? (
                            <LoaderCircle size={17} className="reports-spinner" />
                        ) : (
                            <FileText size={17} />
                        )}
                        PDF
                    </button>

                    <button
                        className="report-csv-button"
                        onClick={() => downloadReport("csv")}
                        disabled={Boolean(exporting)}
                    >
                        {exporting === "csv" ? (
                            <LoaderCircle size={17} className="reports-spinner" />
                        ) : (
                            <FileSpreadsheet size={17} />
                        )}
                        CSV
                    </button>
                </div>
            </div>

            {/* DETECTION STATISTICS */}
            <div className="report-section-heading">
                <h2>Detection Overview</h2>
                <span>Core detection metrics</span>
            </div>

            <div className="report-stats-grid">
                <StatCard
                    title="Total Detection Runs"
                    value={detection.total_runs}
                    subtitle={`${detection.completed_runs || 0} completed`}
                    icon={Database}
                    accent={COLORS.blue}
                />

                <StatCard
                    title="Total Records"
                    value={detection.total_records}
                    subtitle="Processed network flows"
                    icon={Activity}
                    accent={COLORS.blue}
                />

                <StatCard
                    title="Attack Records"
                    value={detection.attack_records}
                    subtitle={`${detection.attack_percentage || 0}% of records`}
                    icon={ShieldAlert}
                    accent={COLORS.red}
                />

                <StatCard
                    title="Benign Records"
                    value={detection.benign_records}
                    subtitle={`${detection.benign_percentage || 0}% of records`}
                    icon={CheckCircle}
                    accent={COLORS.green}
                />

                <StatCard
                    title="Failed Runs"
                    value={detection.failed_runs}
                    subtitle={`${detection.processing_runs || 0} processing`}
                    icon={AlertTriangle}
                    accent={COLORS.yellow}
                />

                <StatCard
                    title="Average Risk Score"
                    value={detection.average_risk_score}
                    subtitle="Average recorded risk"
                    icon={Activity}
                    accent={COLORS.red}
                />

                <StatCard
                    title="Average Confidence"
                    value={detection.average_confidence}
                    subtitle="Model prediction confidence"
                    icon={CheckCircle}
                    accent={COLORS.green}
                />

                <StatCard
                    title="Specialist Records"
                    value={detection.specialist_records}
                    subtitle={`${detection.corrected_predictions || 0} corrected predictions`}
                    icon={ShieldAlert}
                    accent={COLORS.yellow}
                />
            </div>

            {/* DISTRIBUTIONS */}
            <div className="report-section-heading">
                <h2>Threat Intelligence</h2>
                <span>Prediction and risk breakdown</span>
            </div>

            <div className="report-two-column">
                <DistributionPanel
                    title="Attack Distribution"
                    data={report?.attack_distribution}
                    color={COLORS.red}
                />

                <DistributionPanel
                    title="Risk Distribution"
                    data={report?.risk_distribution}
                    color={COLORS.yellow}
                />
            </div>

            {/* CASES */}
            <div className="report-section-heading">
                <h2>Case Management</h2>
                <span>
                    Total Cases: {Number(cases.total || 0).toLocaleString("en-IN")}
                </span>
            </div>

            <div className="report-two-column">
                <StatusPanel
                    title="Case Status Distribution"
                    data={cases.status_distribution}
                />

                <StatusPanel
                    title="Case Severity Distribution"
                    data={cases.severity_distribution}
                />
            </div>

            {/* INCIDENT RESPONSE */}
            <div className="report-section-heading">
                <h2>Incident Response</h2>
                <span>
                    Total Responses: {responses.total || 0}
                </span>
            </div>

            <div className="report-two-column">
                <StatusPanel
                    title="Response Status"
                    data={responses.status_distribution}
                />

                <StatusPanel
                    title="Response Verification"
                    data={verifications.status_distribution}
                />
            </div>

            {/* FOOTER */}
            <div className="report-footer">
                <div>
                    <Activity size={15} />
                    TraceX Security Reporting System
                </div>

                <span>
                    Generated:{" "}
                    {report?.generated_at
                        ? new Date(report.generated_at).toLocaleString()
                        : "—"}
                </span>
            </div>
        </div>
    );
}
