
import React, { useEffect, useState } from "react";
import {
    FileText,
    Download,
    RefreshCw,
    FilePlus2,
    AlertCircle,
    CheckCircle2,
} from "lucide-react";

import {
    generateIncidentReport,
    getIncidentReports,
    downloadIncidentReport,
} from "../services/api";

const CaseIncidentReports = ({ caseId, caseNumber }) => {
    const [reports, setReports] = useState([]);
    const [loading, setLoading] = useState(false);
    const [generating, setGenerating] = useState("");
    const [downloading, setDownloading] = useState(null);
    const [error, setError] = useState("");
    const [success, setSuccess] = useState("");

    const loadReports = async () => {
        if (!caseId) return;

        try {
            setLoading(true);
            setError("");

            const data = await getIncidentReports(caseId);

            setReports(
                Array.isArray(data)
                    ? data
                    : data.reports || []
            );
        } catch (err) {
            console.error("Unable to load incident reports:", err);
            setError(
                err?.response?.data?.error ||
                err?.response?.data?.detail ||
                "Unable to load reports for this case."
            );
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadReports();
    }, [caseId]);

    const createReport = async (type) => {
        try {
            setGenerating(type);
            setError("");
            setSuccess("");

            await generateIncidentReport(caseId, type);

            setSuccess(
                `${type === "FINAL" ? "Final" : "Interim"} incident report generated successfully.`
            );

            await loadReports();
        } catch (err) {
            console.error("Report generation failed:", err);
            setError(
                err?.response?.data?.error ||
                err?.response?.data?.detail ||
                "Unable to generate the incident report."
            );
        } finally {
            setGenerating("");
        }
    };

    const downloadReport = async (report) => {
        try {
            setDownloading(report.id);
            setError("");

            const response = await downloadIncidentReport(report.id);

            const blob = new Blob(
                [response.data],
                { type: "application/pdf" }
            );

            const url = window.URL.createObjectURL(blob);
            const link = document.createElement("a");

            link.href = url;
            link.download = `${caseNumber || "incident"}_report_${report.id}.pdf`;

            document.body.appendChild(link);
            link.click();
            link.remove();

            window.URL.revokeObjectURL(url);
        } catch (err) {
            console.error("Report download failed:", err);
            setError(
                err?.response?.data?.error ||
                "Unable to download this report."
            );
        } finally {
            setDownloading(null);
        }
    };

    const formatDate = (value) => {
        if (!value) return "Date unavailable";

        const date = new Date(value);

        return Number.isNaN(date.getTime())
            ? value
            : date.toLocaleString();
    };

    return (
        <section className="case-incident-reports">

            <div className="cir-header">
                <div>
                    <div className="cir-eyebrow">
                        INCIDENT DOCUMENTATION
                    </div>

                    <h3>
                        <FileText size={20} />
                        Incident Reports
                    </h3>

                    <p>
                        Generate an auditable report of the investigation,
                        evidence, analyst findings and response.
                    </p>
                </div>

                <button
                    className="cir-refresh"
                    onClick={loadReports}
                    disabled={loading}
                >
                    <RefreshCw
                        size={15}
                        className={loading ? "cir-spin" : ""}
                    />
                    Refresh
                </button>
            </div>

            {error && (
                <div className="cir-message cir-error">
                    <AlertCircle size={16} />
                    {error}
                </div>
            )}

            {success && (
                <div className="cir-message cir-success">
                    <CheckCircle2 size={16} />
                    {success}
                </div>
            )}

            <div className="cir-generate-grid">

                <div className="cir-generate-card">
                    <div className="cir-card-icon">
                        <FilePlus2 size={20} />
                    </div>

                    <div>
                        <h4>Interim Report</h4>
                        <p>
                            Records the current investigation status,
                            evidence and actions taken so far.
                        </p>
                    </div>

                    <button
                        onClick={() => createReport("INTERIM")}
                        disabled={!!generating}
                    >
                        {generating === "INTERIM"
                            ? "Generating..."
                            : "Generate Interim"}
                    </button>
                </div>

                <div className="cir-generate-card">
                    <div className="cir-card-icon final">
                        <FileText size={20} />
                    </div>

                    <div>
                        <h4>Final Report</h4>
                        <p>
                            Documents the investigation outcome,
                            response, verification and final conclusion.
                        </p>
                    </div>

                    <button
                        onClick={() => createReport("FINAL")}
                        disabled={!!generating}
                    >
                        {generating === "FINAL"
                            ? "Generating..."
                            : "Generate Final"}
                    </button>
                </div>

            </div>

            <div className="cir-history">

                <div className="cir-history-heading">
                    <h4>Generated Report History</h4>
                    <span>{reports.length} reports</span>
                </div>

                {loading ? (
                    <p className="cir-empty">
                        Loading reports...
                    </p>
                ) : reports.length === 0 ? (
                    <p className="cir-empty">
                        No reports have been generated for this case yet.
                    </p>
                ) : (
                    reports.map((report) => (
                        <div
                            className="cir-report-row"
                            key={report.id}
                        >
                            <div className="cir-report-icon">
                                <FileText size={19} />
                            </div>

                            <div className="cir-report-info">
                                <strong>
                                    {report.report_type ||
                                        report.reportType ||
                                        "Incident Report"}
                                </strong>

                                <span>
                                    {caseNumber} · {formatDate(
                                        report.generated_at ||
                                        report.created_at
                                    )}
                                </span>
                            </div>

                            <span className="cir-report-status">
                                {(report.report_type ||
                                    report.reportType) === "FINAL"
                                    ? "Final"
                                    : "Interim"}
                            </span>

                            <button
                                className="cir-download"
                                onClick={() => downloadReport(report)}
                                disabled={downloading === report.id}
                                title="Download PDF"
                            >
                                <Download size={16} />
                                {downloading === report.id
                                    ? "Downloading..."
                                    : "PDF"}
                            </button>
                        </div>
                    ))
                )}

            </div>

        </section>
    );
};

export default CaseIncidentReports;
