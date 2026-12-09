import React, {
    useMemo,
    useState,
} from "react";

import {
    BrainCircuit,
    Search,
    Play,
    RefreshCw,
    ShieldAlert,
    Activity,
    Database,
    AlertTriangle,
    CheckCircle2,
    CircleAlert,
    ChevronDown,
    ChevronUp,
    Network,
    FileSearch,
    Target,
    Lightbulb,
    Lock,
    Clock3,
    Info,
} from "lucide-react";

import {
    getCaseAIInvestigation,
} from "../services/api";


const AIInvestigationPanel = ({
    selectedCase,
}) => {

    // ============================================================
    // STATE
    // ============================================================

    const [
        investigation,
        setInvestigation,
    ] = useState(null);

    const [
        question,
        setQuestion,
    ] = useState("");

    const [
        loading,
        setLoading,
    ] = useState(false);

    const [
        error,
        setError,
    ] = useState("");

    const [
        activeSection,
        setActiveSection,
    ] = useState("overview");

    const [
        expandedFeatures,
        setExpandedFeatures,
    ] = useState(false);


    // ============================================================
    // QUICK QUESTIONS
    // ============================================================

    const quickQuestions = [
        "Why was this case classified as this attack type?",

        "What network behavior supports the detection?",

        "What evidence is missing before we can confirm the incident?",

        "What should a SOC analyst investigate next?",
    ];


    // ============================================================
    // RUN INVESTIGATION
    // ============================================================

    const runInvestigation = async (
        customQuestion = ""
    ) => {

        if (!selectedCase?.id) {
            return;
        }

        try {

            setLoading(true);
            setError("");

            const result =
                await getCaseAIInvestigation(
                    selectedCase.id,
                    customQuestion
                );

            setInvestigation(
                result
            );

            setActiveSection(
                "overview"
            );

        } catch (err) {

            console.error(
                "AI investigation failed:",
                err
            );

            setError(
                err?.response?.data?.error ||
                err?.response?.data?.detail ||
                err?.message ||
                "Unable to generate AI investigation."
            );

        } finally {

            setLoading(false);

        }

    };


    // ============================================================
    // ASK QUESTION
    // ============================================================

    const askQuestion = async () => {

        const cleanQuestion =
            question.trim();

        if (!cleanQuestion) {

            setError(
                "Enter a question for the AI investigator."
            );

            return;

        }

        await runInvestigation(
            cleanQuestion
        );

    };


    // ============================================================
    // QUICK QUESTION
    // ============================================================

    const askQuickQuestion = async (
        value
    ) => {

        setQuestion(
            value
        );

        await runInvestigation(
            value
        );

    };


    // ============================================================
    // FORMAT
    // ============================================================

    const formatPercent = (
        value
    ) => {

        const number =
            Number(value);

        if (
            !Number.isFinite(number)
        ) {

            return "—";

        }

        const normalized =
            number <= 1
                ? number * 100
                : number;

        return `${normalized.toFixed(2)}%`;

    };


    const formatNumber = (
        value
    ) => {

        const number =
            Number(value);

        if (
            !Number.isFinite(number)
        ) {

            return String(
                value ?? "—"
            );

        }

        return number.toLocaleString(
            undefined,
            {
                maximumFractionDigits: 2,
            }
        );

    };


    // ============================================================
    // CASE METRICS
    // ============================================================

    const caseData =
        investigation?.case ||
        selectedCase ||
        {};

    const riskScore =
        Number(
            caseData.risk_score ??
            selectedCase?.risk_score ??
            0
        );

    const confidence =
        caseData.final_confidence ??
        selectedCase?.final_confidence;


    // ============================================================
    // EVIDENCE
    // ============================================================

    const evidenceCount =
        Number(
            investigation?.evidence_assessment?.count ??
            caseData.evidence_count ??
            selectedCase?.evidence_count ??
            0
        );


    // ============================================================
    // FEATURES
    // ============================================================

    const features =
        investigation?.feature_analysis ||
        [];


    // ============================================================
    // FINDINGS
    // ============================================================

    const findings =
        investigation?.findings ||
        [];


    // ============================================================
    // NEXT STEPS
    // ============================================================

    const nextSteps =
        investigation?.recommended_next_steps ||
        [];


    // ============================================================
    // LIMITATIONS
    // ============================================================

    const limitations =
        investigation?.limitations ||
        [];


    // ============================================================
    // EVIDENCE GAPS
    // ============================================================

    const evidenceGaps =
        investigation?.evidence_gaps ||
        [];


    // ============================================================
    // GROUNDING
    // ============================================================

    const grounding =
        investigation?.grounding ||
        {};

    const groundingSources =
        grounding.sources_used ||
        [];


    // ============================================================
    // RISK CLASS
    // ============================================================

    const riskClass = useMemo(() => {

        if (
            riskScore >= 80
        ) {

            return "critical";

        }

        if (
            riskScore >= 60
        ) {

            return "high";

        }

        if (
            riskScore >= 40
        ) {

            return "medium";

        }

        return "low";

    }, [
        riskScore,
    ]);


    // ============================================================
    // FINDING NORMALIZER
    // ============================================================

    const normalizeFinding = (
        finding
    ) => {

        if (
            typeof finding === "string"
        ) {

            return {
                title:
                    "AI Finding",

                description:
                    finding,

                severity:
                    "INFO",
            };

        }

        return {

            title:
                finding?.title ||
                "AI Finding",

            description:
                finding?.description ||
                finding?.message ||
                JSON.stringify(
                    finding
                ),

            severity:
                finding?.severity ||
                "INFO",
        };

    };


    // ============================================================
    // STEP NORMALIZER
    // ============================================================

    const normalizeStep = (
        step
    ) => {

        if (
            typeof step === "string"
        ) {

            return {
                action:
                    step,

                reason:
                    "",

                priority:
                    "MEDIUM",
            };

        }

        return {

            action:
                step?.action ||
                step?.title ||
                "Investigation action",

            reason:
                step?.reason ||
                step?.description ||
                "",

            priority:
                step?.priority ||
                "MEDIUM",
        };

    };


    // ============================================================
    // FEATURE LABEL
    // ============================================================

    const featureLabel = (
        value
    ) => {

        return String(
            value || ""
        )
            .replaceAll(
                "_",
                " "
            )
            .replace(
                /\b\w/g,
                (char) =>
                    char.toUpperCase()
            );

    };


    // ============================================================
    // EMPTY STATE
    // ============================================================

    if (!selectedCase) {

        return (
            <div className="ai-investigation-panel">

                <div className="ai-empty-state">

                    <BrainCircuit
                        size={36}
                    />

                    <h3>
                        AI Investigation
                    </h3>

                    <p>
                        Select a case to begin an
                        evidence-grounded investigation.
                    </p>

                </div>

            </div>
        );

    }


    // ============================================================
    // RENDER
    // ============================================================

    return (

        <div className="ai-investigation-panel">

            {/* ======================================================
          HEADER
      ====================================================== */}

            <div className="ai-panel-header">

                <div className="ai-panel-title-area">

                    <div className="ai-panel-icon">
                        <BrainCircuit
                            size={22}
                        />
                    </div>

                    <div>

                        <div className="ai-eyebrow">
                            AI-ASSISTED SOC INVESTIGATION
                        </div>

                        <h2>
                            TraceX AI Investigator
                        </h2>

                        <p>
                            Evidence-grounded analysis for{" "}
                            <strong>
                                {selectedCase.case_number ||
                                    `Case #${selectedCase.id}`}
                            </strong>
                        </p>

                    </div>

                </div>


                <div className="ai-status-area">

                    <span className="ai-status-pill">

                        <span className="ai-status-dot" />

                        {investigation?.llm_status ===
                            "configured"
                            ? "Qwen3 Connected"
                            : "Local AI Ready"}

                    </span>

                    <span className="ai-model-pill">
                        qwen3:8b
                    </span>

                </div>

            </div>


            {/* ======================================================
          CASE SNAPSHOT
      ====================================================== */}

            <div className="ai-case-snapshot">

                <div className="ai-snapshot-item">

                    <div className="ai-snapshot-icon">
                        <ShieldAlert
                            size={17}
                        />
                    </div>

                    <div>

                        <span>
                            Detection
                        </span>

                        <strong>
                            {selectedCase.attack_type ||
                                caseData.attack_type ||
                                "Unknown"}
                        </strong>

                    </div>

                </div>


                <div className="ai-snapshot-item">

                    <div className="ai-snapshot-icon">
                        <Activity
                            size={17}
                        />
                    </div>

                    <div>

                        <span>
                            Risk Score
                        </span>

                        <strong
                            className={`ai-risk-${riskClass}`}
                        >
                            {riskScore.toFixed(2)}
                            <small>
                                /100
                            </small>
                        </strong>

                    </div>

                </div>


                <div className="ai-snapshot-item">

                    <div className="ai-snapshot-icon">
                        <Target
                            size={17}
                        />
                    </div>

                    <div>

                        <span>
                            Model Confidence
                        </span>

                        <strong>
                            {formatPercent(
                                confidence
                            )}
                        </strong>

                    </div>

                </div>


                <div className="ai-snapshot-item">

                    <div className="ai-snapshot-icon">
                        <FileSearch
                            size={17}
                        />
                    </div>

                    <div>

                        <span>
                            Case Evidence
                        </span>

                        <strong>
                            {evidenceCount}
                        </strong>

                    </div>

                </div>

            </div>


            {/* ======================================================
          QUESTION BOX
      ====================================================== */}

            <div className="ai-question-card">

                <div className="ai-question-header">

                    <div>

                        <div className="ai-section-label">
                            ASK THE INVESTIGATOR
                        </div>

                        <p>
                            Ask a specific question about this
                            case or run a complete investigation.
                        </p>

                    </div>

                </div>


                <div className="ai-question-row">

                    <textarea
                        value={question}
                        onChange={(event) =>
                            setQuestion(
                                event.target.value
                            )
                        }
                        placeholder={
                            "Example: Why was this traffic classified as DDoS, and what evidence is still missing?"
                        }
                        rows={3}
                        disabled={loading}
                    />

                    <button
                        className="ai-ask-button"
                        onClick={askQuestion}
                        disabled={
                            loading ||
                            !question.trim()
                        }
                    >

                        {loading ? (

                            <RefreshCw
                                size={16}
                                className="spin"
                            />

                        ) : (

                            <Search
                                size={16}
                            />

                        )}

                        {loading
                            ? "Analyzing..."
                            : "Ask AI"}

                    </button>

                </div>


                {/* QUICK QUESTIONS */}

                <div className="ai-quick-questions">

                    <span>
                        Quick questions
                    </span>

                    {quickQuestions.map(
                        (item) => (

                            <button
                                key={item}
                                onClick={() =>
                                    askQuickQuestion(
                                        item
                                    )
                                }
                                disabled={loading}
                            >

                                {item}

                            </button>

                        )
                    )}

                </div>

            </div>


            {/* ======================================================
          ERROR
      ====================================================== */}

            {error && (

                <div className="ai-error">

                    <AlertTriangle
                        size={17}
                    />

                    <div>

                        <strong>
                            Investigation failed
                        </strong>

                        <p>
                            {error}
                        </p>

                    </div>

                </div>

            )}


            {/* ======================================================
          RUN BUTTON
      ====================================================== */}

            <div className="ai-run-row">

                <button
                    className="ai-run-button"
                    onClick={() =>
                        runInvestigation("")
                    }
                    disabled={loading}
                >

                    {loading ? (

                        <RefreshCw
                            size={17}
                            className="spin"
                        />

                    ) : (

                        <Play
                            size={17}
                        />

                    )}

                    {loading
                        ? "Running Investigation..."
                        : "Run Full AI Investigation"}

                </button>

                {investigation && (

                    <span className="ai-last-run">

                        <Clock3
                            size={13}
                        />

                        Grounding:
                        {" "}
                        {groundingSources.length}
                        {" "}
                        source(s)

                    </span>

                )}

            </div>


            {/* ======================================================
          AI RESULT
      ====================================================== */}

            {investigation && (

                <div className="ai-results">

                    {/* ==================================================
              RESULT NAVIGATION
          ================================================== */}

                    <div className="ai-tabs">

                        <button
                            className={
                                activeSection ===
                                    "overview"
                                    ? "active"
                                    : ""
                            }
                            onClick={() =>
                                setActiveSection(
                                    "overview"
                                )
                            }
                        >

                            <BrainCircuit
                                size={15}
                            />

                            Overview

                        </button>


                        <button
                            className={
                                activeSection ===
                                    "network"
                                    ? "active"
                                    : ""
                            }
                            onClick={() =>
                                setActiveSection(
                                    "network"
                                )
                            }
                        >

                            <Network
                                size={15}
                            />

                            Network Analysis

                        </button>


                        <button
                            className={
                                activeSection ===
                                    "evidence"
                                    ? "active"
                                    : ""
                            }
                            onClick={() =>
                                setActiveSection(
                                    "evidence"
                                )
                            }
                        >

                            <FileSearch
                                size={15}
                            />

                            Evidence

                        </button>


                        <button
                            className={
                                activeSection ===
                                    "actions"
                                    ? "active"
                                    : ""
                            }
                            onClick={() =>
                                setActiveSection(
                                    "actions"
                                )
                            }
                        >

                            <Lightbulb
                                size={15}
                            />

                            Next Steps

                        </button>

                    </div>


                    {/* ==================================================
              OVERVIEW
          ================================================== */}

                    {activeSection ===
                        "overview" && (

                            <div className="ai-result-grid">

                                {/* SUMMARY */}

                                <section className="ai-result-card ai-summary-card">

                                    <div className="ai-card-header">

                                        <div>

                                            <span className="ai-card-label">
                                                INVESTIGATION SUMMARY
                                            </span>

                                            <h3>
                                                Analyst Assessment
                                            </h3>

                                        </div>

                                        <CheckCircle2
                                            size={19}
                                        />

                                    </div>

                                    <p className="ai-summary-text">
                                        {investigation.summary ||
                                            investigation.investigation_summary ||
                                            "No summary returned."}
                                    </p>

                                </section>


                                {/* CONFIDENCE */}

                                <section className="ai-result-card">

                                    <div className="ai-card-header">

                                        <div>

                                            <span className="ai-card-label">
                                                CONFIDENCE ASSESSMENT
                                            </span>

                                            <h3>
                                                Model vs Evidence
                                            </h3>

                                        </div>

                                        <Target
                                            size={19}
                                        />

                                    </div>

                                    <p>
                                        {investigation.confidence_assessment ||
                                            "No confidence assessment returned."}
                                    </p>

                                </section>


                                {/* FINDINGS */}

                                <section className="ai-result-card ai-wide-card">

                                    <div className="ai-card-header">

                                        <div>

                                            <span className="ai-card-label">
                                                FINDINGS
                                            </span>

                                            <h3>
                                                What TraceX Found
                                            </h3>

                                        </div>

                                        <Activity
                                            size={19}
                                        />

                                    </div>


                                    <div className="ai-findings-list">

                                        {findings.length === 0 ? (

                                            <div className="ai-no-data">
                                                No findings returned.
                                            </div>

                                        ) : (

                                            findings.map(
                                                (finding, index) => {

                                                    const item =
                                                        normalizeFinding(
                                                            finding
                                                        );

                                                    return (

                                                        <div
                                                            className="ai-finding"
                                                            key={index}
                                                        >

                                                            <div className="ai-finding-marker">
                                                                <span />
                                                            </div>

                                                            <div className="ai-finding-content">

                                                                <div className="ai-finding-top">

                                                                    <strong>
                                                                        {item.title}
                                                                    </strong>

                                                                    <span
                                                                        className={`ai-severity ai-severity-${String(
                                                                            item.severity
                                                                        ).toLowerCase()}`}
                                                                    >
                                                                        {item.severity}
                                                                    </span>

                                                                </div>

                                                                <p>
                                                                    {item.description}
                                                                </p>

                                                            </div>

                                                        </div>

                                                    );

                                                }
                                            )

                                        )}

                                    </div>

                                </section>


                                {/* EVIDENCE GAPS */}

                                <section className="ai-result-card ai-wide-card">

                                    <div className="ai-card-header">

                                        <div>

                                            <span className="ai-card-label">
                                                EVIDENCE GAPS
                                            </span>

                                            <h3>
                                                What We Still Need
                                            </h3>

                                        </div>

                                        <CircleAlert
                                            size={19}
                                        />

                                    </div>


                                    {evidenceGaps.length === 0 ? (

                                        <div className="ai-success-message">

                                            <CheckCircle2
                                                size={18}
                                            />

                                            No major evidence gaps were
                                            identified by the investigation.

                                        </div>

                                    ) : (

                                        <div className="ai-gap-list">

                                            {evidenceGaps.map(
                                                (gap, index) => (

                                                    <div
                                                        className="ai-gap"
                                                        key={index}
                                                    >

                                                        <div>

                                                            <span
                                                                className={`ai-priority ai-priority-${String(
                                                                    gap.priority ||
                                                                    "MEDIUM"
                                                                ).toLowerCase()}`}
                                                            >
                                                                {gap.priority}
                                                            </span>

                                                            <strong>
                                                                {gap.gap}
                                                            </strong>

                                                        </div>

                                                        <p>
                                                            {gap.why_it_matters}
                                                        </p>

                                                    </div>

                                                )
                                            )}

                                        </div>

                                    )}

                                </section>


                                {/* LIMITATIONS */}

                                <section className="ai-result-card">

                                    <div className="ai-card-header">

                                        <div>

                                            <span className="ai-card-label">
                                                LIMITATIONS
                                            </span>

                                            <h3>
                                                Investigation Boundaries
                                            </h3>

                                        </div>

                                        <Info
                                            size={19}
                                        />

                                    </div>


                                    <ul className="ai-limitation-list">

                                        {limitations.map(
                                            (item, index) => (

                                                <li key={index}>
                                                    {typeof item === "string"
                                                        ? item
                                                        : item?.description ||
                                                        JSON.stringify(item)}
                                                </li>

                                            )
                                        )}

                                    </ul>

                                </section>

                            </div>

                        )}


                    {/* ==================================================
              NETWORK
          ================================================== */}

                    {activeSection ===
                        "network" && (

                            <div className="ai-result-card ai-wide-card">

                                <div className="ai-card-header">

                                    <div>

                                        <span className="ai-card-label">
                                            NETWORK FLOW ANALYSIS
                                        </span>

                                        <h3>
                                            Feature Interpretation
                                        </h3>

                                    </div>

                                    <Network
                                        size={19}
                                    />

                                </div>


                                <p className="ai-section-description">
                                    These values come directly from the
                                    stored TraceX network-flow record.
                                    The AI explains their meaning without
                                    inventing a normal-traffic baseline.
                                </p>


                                <div className="ai-feature-grid">

                                    {(expandedFeatures
                                        ? features
                                        : features.slice(
                                            0,
                                            10
                                        )
                                    ).map(
                                        (feature, index) => (

                                            <div
                                                className="ai-feature-card"
                                                key={index}
                                            >

                                                <div className="ai-feature-top">

                                                    <span>
                                                        {featureLabel(
                                                            feature.feature
                                                        )}
                                                    </span>

                                                    <strong>
                                                        {formatNumber(
                                                            feature.value
                                                        )}
                                                    </strong>

                                                </div>

                                                <p>
                                                    {feature.meaning}
                                                </p>

                                                <div className="ai-feature-relevance">

                                                    <span>
                                                        Relevance
                                                    </span>

                                                    <strong>
                                                        {feature.relevance ||
                                                            "Supporting"}
                                                    </strong>

                                                </div>

                                            </div>

                                        )
                                    )}

                                </div>


                                {features.length >
                                    10 && (

                                        <button
                                            className="ai-expand-button"
                                            onClick={() =>
                                                setExpandedFeatures(
                                                    !expandedFeatures
                                                )
                                            }
                                        >

                                            {expandedFeatures ? (

                                                <>
                                                    <ChevronUp
                                                        size={15}
                                                    />

                                                    Show fewer features
                                                </>

                                            ) : (

                                                <>
                                                    <ChevronDown
                                                        size={15}
                                                    />

                                                    Show all{" "}
                                                    {features.length}
                                                    {" "}
                                                    interpreted features
                                                </>

                                            )}

                                        </button>

                                    )}

                                {features.length ===
                                    0 && (

                                        <div className="ai-no-data">

                                            No network-flow feature
                                            interpretation is available.

                                        </div>

                                    )}

                            </div>

                        )}


                    {/* ==================================================
              EVIDENCE
          ================================================== */}

                    {activeSection ===
                        "evidence" && (

                            <div className="ai-result-card ai-wide-card">

                                <div className="ai-card-header">

                                    <div>

                                        <span className="ai-card-label">
                                            CASE EVIDENCE
                                        </span>

                                        <h3>
                                            Evidence Assessment
                                        </h3>

                                    </div>

                                    <FileSearch
                                        size={19}
                                    />

                                </div>


                                <div className="ai-evidence-status">

                                    <div>

                                        <span>
                                            Evidence Status
                                        </span>

                                        <strong>
                                            {investigation
                                                .evidence_assessment
                                                ?.status ||
                                                "UNKNOWN"}
                                        </strong>

                                    </div>

                                    <div>

                                        <span>
                                            Evidence Items
                                        </span>

                                        <strong>
                                            {evidenceCount}
                                        </strong>

                                    </div>

                                </div>


                                {investigation
                                    .evidence_assessment
                                    ?.message && (

                                        <div className="ai-evidence-message">

                                            <Info
                                                size={16}
                                            />

                                            {
                                                investigation
                                                    .evidence_assessment
                                                    .message
                                            }

                                        </div>

                                    )}


                                {investigation
                                    .evidence_assessment
                                    ?.items
                                    ?.length > 0 ? (

                                    <div className="ai-evidence-list">

                                        {investigation
                                            .evidence_assessment
                                            .items
                                            .map(
                                                (
                                                    item,
                                                    index
                                                ) => (

                                                    <div
                                                        className="ai-evidence-item"
                                                        key={
                                                            item.id ||
                                                            index
                                                        }
                                                    >

                                                        <div className="ai-evidence-item-header">

                                                            <strong>
                                                                {item.source ||
                                                                    "TraceX Evidence"}
                                                            </strong>

                                                            <span>
                                                                {item.relevance ||
                                                                    "UNKNOWN"}
                                                            </span>

                                                        </div>

                                                        <p>
                                                            <strong>
                                                                Observed:
                                                            </strong>{" "}
                                                            {item.observed_evidence ||
                                                                "No observation recorded."}
                                                        </p>

                                                        {item.analyst_interpretation && (

                                                            <p>
                                                                <strong>
                                                                    Analyst interpretation:
                                                                </strong>{" "}
                                                                {
                                                                    item.analyst_interpretation
                                                                }
                                                            </p>

                                                        )}

                                                    </div>

                                                )
                                            )}

                                    </div>

                                ) : (

                                    <div className="ai-empty-evidence">

                                        <FileSearch
                                            size={30}
                                        />

                                        <strong>
                                            No analyst evidence recorded
                                        </strong>

                                        <p>
                                            The detection currently has
                                            no independent case evidence.
                                            Collect supporting evidence
                                            before making a final incident
                                            conclusion.
                                        </p>

                                    </div>

                                )}

                            </div>

                        )}


                    {/* ==================================================
              NEXT STEPS
          ================================================== */}

                    {activeSection ===
                        "actions" && (

                            <div className="ai-result-card ai-wide-card">

                                <div className="ai-card-header">

                                    <div>

                                        <span className="ai-card-label">
                                            SOC RESPONSE GUIDANCE
                                        </span>

                                        <h3>
                                            Recommended Next Steps
                                        </h3>

                                    </div>

                                    <Lightbulb
                                        size={19}
                                    />

                                </div>


                                <div className="ai-action-list">

                                    {nextSteps.map(
                                        (step, index) => {

                                            const item =
                                                normalizeStep(
                                                    step
                                                );

                                            return (

                                                <div
                                                    className="ai-action-item"
                                                    key={index}
                                                >

                                                    <div className="ai-action-number">
                                                        {index + 1}
                                                    </div>

                                                    <div className="ai-action-content">

                                                        <div className="ai-action-header">

                                                            <strong>
                                                                {item.action}
                                                            </strong>

                                                            <span
                                                                className={`ai-priority ai-priority-${String(
                                                                    item.priority
                                                                ).toLowerCase()}`}
                                                            >
                                                                {item.priority}
                                                            </span>

                                                        </div>

                                                        {item.reason && (

                                                            <p>
                                                                {item.reason}
                                                            </p>

                                                        )}

                                                    </div>

                                                </div>

                                            );

                                        }
                                    )}

                                </div>

                            </div>

                        )}


                    {/* ==================================================
              GROUNDING FOOTER
          ================================================== */}

                    <div className="ai-grounding-card">

                        <div className="ai-grounding-left">

                            <Lock
                                size={15}
                            />

                            <div>

                                <strong>
                                    Retrieval Grounded
                                </strong>

                                <span>
                                    TraceX case data + network
                                    features + evidence + security
                                    knowledge
                                </span>

                            </div>

                        </div>


                        <div className="ai-grounding-right">

                            <span>
                                {investigation.mode ||
                                    "retrieval_grounded_local_llm"}
                            </span>

                            <span>
                                {groundingSources.length}
                                {" "}
                                sources
                            </span>

                        </div>

                    </div>


                    {/* ==================================================
              AI DISCLAIMER
          ================================================== */}

                    <div className="ai-disclaimer">

                        <AlertTriangle
                            size={14}
                        />

                        <span>
                            AI-generated investigation support.
                            TraceX model predictions and AI analysis
                            require human analyst validation before
                            containment, remediation or case closure.
                        </span>

                    </div>

                </div>

            )}

        </div>

    );

};


export default AIInvestigationPanel;