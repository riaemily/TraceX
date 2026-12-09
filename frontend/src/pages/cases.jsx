import React, {
  useEffect,
  useState,
} from "react";

import {
  ShieldAlert,
  Search,
  RefreshCw,
  Plus,
  X,
  Eye,
  AlertTriangle,
  CheckCircle,
  Clock,
  Activity,
  Save,
  Edit3,
  Trash2,
  FileText,
} from "lucide-react";

import {
  getCases,
  getCaseDetails,
  createCaseFromInvestigation,
  updateCase,
  getAssignableUsers,
  getCaseResponses,
  createCaseResponse,
  approveCaseResponse,
  rejectCaseResponse,
  getCaseVerification,
  createCaseVerification,
  getCaseEvidence,
  createCaseEvidence,
  updateCaseEvidence,
  deleteCaseEvidence,
} from "../services/api";


const Cases = () => {

  // ============================================================
  // CURRENT USER
  // ============================================================

  const [currentUser] = useState(() => {

    try {

      return JSON.parse(
        localStorage.getItem(
          "tracex_user"
        ) || "{}"
      );

    } catch {

      return {};

    }

  });


  const isAdmin =
    String(
      currentUser?.role || ""
    ).toUpperCase() === "ADMIN";


  // ============================================================
  // STATE
  // ============================================================

  const [cases, setCases] =
    useState([]);

  const [analysts, setAnalysts] =
    useState([]);

  const [loading, setLoading] =
    useState(true);

  const [refreshing, setRefreshing] =
    useState(false);

  const [search, setSearch] =
    useState("");

  const [statusFilter, setStatusFilter] =
    useState("ALL");

  const [selectedCase, setSelectedCase] =
    useState(null);

  const [showCreateModal, setShowCreateModal] =
    useState(false);

  const [investigationId, setInvestigationId] =
    useState("");

  const [creating, setCreating] =
    useState(false);

  const [editing, setEditing] =
    useState(false);

  const [saving, setSaving] =
    useState(false);

  const [error, setError] =
    useState("");

  const [editForm, setEditForm] =
    useState({
      status: "",
      severity: "",
      priority: "",
      assigned_to: "",
    });


  const [responses, setResponses] = useState([]);

  const [responseForm, setResponseForm] = useState({
    action: "MONITOR",
    target: "",
    reason: "",
  });

  const [responseLoading, setResponseLoading] = useState(false);
  const [responseSaving, setResponseSaving] = useState(false);
  const [responseError, setResponseError] = useState("");

  const [verification, setVerification] = useState(null);

  const [verificationForm, setVerificationForm] = useState({
    pre_risk_score: "",
    pre_activity_count: "",
    post_risk_score: "",
    post_activity_count: "",
    evidence: "",
    analyst_conclusion: "",
  });

  const [verificationLoading, setVerificationLoading] = useState(false);
  const [verificationSaving, setVerificationSaving] = useState(false);

  // ============================================================
  // CASE EVIDENCE
  // ============================================================

  const [evidence, setEvidence] = useState([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceSaving, setEvidenceSaving] = useState(false);
  const [evidenceError, setEvidenceError] = useState("");

  const [evidenceForm, setEvidenceForm] = useState({
    evidence_type: "OTHER",
    source: "",
    relevance: "MEDIUM",
    related_event_id: "",
    record_id: "",
    correlation_id: "",
    event_timestamp: "",
    observed_evidence: "",
    analyst_interpretation: "",
  });

  const [editingEvidenceId, setEditingEvidenceId] = useState(null);

  // ============================================================
  // LOAD CASES
  // ============================================================

  const loadCases = async (
    showRefresh = false
  ) => {

    try {

      setError("");

      if (showRefresh) {

        setRefreshing(true);

      } else {

        setLoading(true);

      }

      const data =
        await getCases();

      setCases(
        data.cases || []
      );

    } catch (err) {

      console.error(
        "Failed to load cases:",
        err
      );

      setError(
        err?.response?.data?.error ||
        "Failed to load cases."
      );

    } finally {

      setLoading(false);
      setRefreshing(false);

    }

  };


  // ============================================================
  // LOAD ANALYSTS
  // ============================================================

  const loadAnalysts = async () => {

    if (!isAdmin) {

      setAnalysts([]);

      return;

    }

    try {

      const data =
        await getAssignableUsers();

      setAnalysts(
        Array.isArray(data.users)
          ? data.users
          : []
      );

    } catch (err) {

      console.error(
        "Failed to load analysts:",
        err
      );

      setAnalysts([]);

      setError(
        err?.response?.data?.error ||
        "Unable to load analyst users."
      );

    }

  };


  useEffect(() => {

    loadCases();

  }, []);


  useEffect(() => {

    if (isAdmin) {

      loadAnalysts();

    }

  }, [isAdmin]);


  // ============================================================
  // OPEN CASE
  // ============================================================

  const openCase = async (
    caseId
  ) => {

    try {

      setError("");

      const data =
        await getCaseDetails(
          caseId
        );

      const caseData =
        data.case;

      setSelectedCase(
        caseData
      );

      setEditForm({

        status:
          caseData?.status ||
          "",

        severity:
          caseData?.severity ||
          "",

        priority:
          caseData?.priority ||
          "",

        assigned_to:
          caseData?.assigned_to?.id
            ? String(
              caseData.assigned_to.id
            )
            : "",
      });

      setEditing(false);

      await loadResponseData(caseId);
      await loadEvidence(caseId);
    } catch (err) {

      console.error(
        "Failed to load case:",
        err
      );

      setError(
        err?.response?.data?.error ||
        "Failed to load case details."
      );

    }

  };


  const loadResponseData = async (caseId) => {
    if (!caseId) {
      return;
    }

    try {
      setResponseLoading(true);
      setResponseError("");

      const responseData =
        await getCaseResponses(caseId);

      setResponses(
        Array.isArray(responseData.responses)
          ? responseData.responses
          : []
      );

      setVerificationLoading(true);

      const verificationData =
        await getCaseVerification(caseId);

      setVerification(
        verificationData.verification || null
      );

    } catch (err) {
      console.error(
        "Failed to load response data:",
        err
      );

      setResponseError(
        err?.response?.data?.error ||
        "Failed to load response and verification data."
      );

    } finally {
      setResponseLoading(false);
      setVerificationLoading(false);
    }
  };

  const loadEvidence = async (caseId) => {
    if (!caseId) {
      return;
    }

    try {
      setEvidenceLoading(true);
      setEvidenceError("");

      const data = await getCaseEvidence(caseId);

      setEvidence(
        Array.isArray(data.evidence)
          ? data.evidence
          : []
      );
    } catch (err) {
      console.error(
        "Failed to load case evidence:",
        err
      );

      setEvidenceError(
        err?.response?.data?.error ||
        "Failed to load case evidence."
      );
    } finally {
      setEvidenceLoading(false);
    }
  };

  const handleCreateResponse = async (e) => {
    e.preventDefault();

    if (!selectedCase?.id) {
      setResponseError("No case selected.");
      return;
    }

    if (!responseForm.target.trim()) {
      setResponseError("Response target is required.");
      return;
    }

    if (!responseForm.reason.trim()) {
      setResponseError("Response reason is required.");
      return;
    }

    try {
      setResponseSaving(true);
      setResponseError("");

      const data =
        await createCaseResponse(
          selectedCase.id,
          {
            action: responseForm.action,
            target: responseForm.target.trim(),
            reason: responseForm.reason.trim(),
          }
        );

      if (data.response) {
        setResponses((prev) => [
          data.response,
          ...prev,
        ]);
      }

      setResponseForm({
        action: "MONITOR",
        target: "",
        reason: "",
      });

      const caseData =
        await getCaseDetails(
          selectedCase.id
        );

      setSelectedCase(
        caseData.case
      );

    } catch (err) {
      console.error(
        "Failed to create response:",
        err
      );

      setResponseError(
        err?.response?.data?.error ||
        "Failed to propose incident response."
      );

    } finally {
      setResponseSaving(false);
    }
  };


  const handleApproveResponse = async (
    responseId
  ) => {
    if (!selectedCase?.id) {
      setResponseError("No case selected.");
      return;
    }

    try {
      setResponseSaving(true);
      setResponseError("");

      const data =
        await approveCaseResponse(
          selectedCase.id,
          responseId
        );

      if (data.response) {
        setResponses((prev) =>
          prev.map((response) =>
            response.id === responseId
              ? data.response
              : response
          )
        );
      }

      const caseData =
        await getCaseDetails(
          selectedCase.id
        );

      setSelectedCase(
        caseData.case
      );

    } catch (err) {
      console.error(
        "Failed to approve response:",
        err
      );

      setResponseError(
        err?.response?.data?.error ||
        "Failed to approve incident response."
      );

    } finally {
      setResponseSaving(false);
    }
  };


  const handleRejectResponse = async (
    responseId
  ) => {
    if (!selectedCase?.id) {
      setResponseError("No case selected.");
      return;
    }

    const reason = window.prompt(
      "Enter the reason for rejecting this response:"
    );

    if (!reason || !reason.trim()) {
      return;
    }

    try {
      setResponseSaving(true);
      setResponseError("");

      const data =
        await rejectCaseResponse(
          selectedCase.id,
          responseId,
          reason.trim()
        );

      if (data.response) {
        setResponses((prev) =>
          prev.map((response) =>
            response.id === responseId
              ? data.response
              : response
          )
        );
      }

      const caseData =
        await getCaseDetails(
          selectedCase.id
        );

      setSelectedCase(
        caseData.case
      );

    } catch (err) {
      console.error(
        "Failed to reject response:",
        err
      );

      setResponseError(
        err?.response?.data?.error ||
        "Failed to reject incident response."
      );

    } finally {
      setResponseSaving(false);
    }
  };


  const handleCreateVerification = async (
    e
  ) => {
    e.preventDefault();

    if (!selectedCase?.id) {
      setResponseError("No case selected.");
      return;
    }

    const hasSimulatedResponse =
      responses.some(
        (response) =>
          response.status === "SIMULATED"
      );

    if (!hasSimulatedResponse) {
      setResponseError(
        "A simulated approved response is required before verification."
      );
      return;
    }

    if (
      verificationForm.pre_risk_score === "" ||
      verificationForm.post_risk_score === ""
    ) {
      setResponseError(
        "Pre and post risk scores are required."
      );
      return;
    }

    try {
      setVerificationSaving(true);
      setResponseError("");

      const data =
        await createCaseVerification(
          selectedCase.id,
          {
            pre_risk_score:
              Number(
                verificationForm.pre_risk_score
              ),

            pre_activity_count:
              Number(
                verificationForm.pre_activity_count ||
                0
              ),

            post_risk_score:
              Number(
                verificationForm.post_risk_score
              ),

            post_activity_count:
              Number(
                verificationForm.post_activity_count ||
                0
              ),

            evidence:
              verificationForm.evidence.trim(),

            analyst_conclusion:
              verificationForm.analyst_conclusion.trim(),
          }
        );

      if (data.verification) {
        setVerification(
          data.verification
        );
      }

      const caseData =
        await getCaseDetails(
          selectedCase.id
        );

      setSelectedCase(
        caseData.case
      );

      await loadCases();

    } catch (err) {
      console.error(
        "Failed to create response verification:",
        err
      );

      setResponseError(
        err?.response?.data?.error ||
        "Failed to complete response verification."
      );

    } finally {
      setVerificationSaving(false);
    }
  };


  // ============================================================

  // ============================================================
  // CASE EVIDENCE HANDLERS
  // ============================================================

  const resetEvidenceForm = () => {
    setEvidenceForm({
      evidence_type: "OTHER",
      source: "",
      relevance: "MEDIUM",
      related_event_id: "",
      record_id: "",
      correlation_id: "",
      event_timestamp: "",
      observed_evidence: "",
      analyst_interpretation: "",
    });

    setEditingEvidenceId(null);
  };


  const formatEvidenceTimestampForInput = (
    timestamp
  ) => {
    if (!timestamp) {
      return "";
    }

    try {
      const date = new Date(timestamp);

      if (Number.isNaN(date.getTime())) {
        return "";
      }

      const pad = (value) =>
        String(value).padStart(2, "0");

      return (
        `${date.getFullYear()}-` +
        `${pad(date.getMonth() + 1)}-` +
        `${pad(date.getDate())}T` +
        `${pad(date.getHours())}:` +
        `${pad(date.getMinutes())}`
      );
    } catch {
      return "";
    }
  };


  const handleEditEvidence = (item) => {
    setEvidenceError("");

    setEvidenceForm({
      evidence_type:
        item.evidence_type || "OTHER",

      source:
        item.source || "",

      relevance:
        item.relevance || "MEDIUM",

      related_event_id:
        item.related_event_id || "",

      record_id:
        item.record_id || "",

      correlation_id:
        item.correlation_id || "",

      event_timestamp:
        formatEvidenceTimestampForInput(
          item.event_timestamp
        ),

      observed_evidence:
        item.observed_evidence || "",

      analyst_interpretation:
        item.analyst_interpretation || "",
    });

    setEditingEvidenceId(item.id);
  };


  const handleSaveEvidence = async (e) => {
    e.preventDefault();

    if (!selectedCase?.id) {
      setEvidenceError("No case selected.");
      return;
    }

    if (!evidenceForm.source.trim()) {
      setEvidenceError(
        "Evidence source is required."
      );
      return;
    }

    if (!evidenceForm.observed_evidence.trim()) {
      setEvidenceError(
        "Observed evidence is required."
      );
      return;
    }

    try {
      setEvidenceSaving(true);
      setEvidenceError("");

      const payload = {
        evidence_type:
          evidenceForm.evidence_type,

        source:
          evidenceForm.source.trim(),

        relevance:
          evidenceForm.relevance,

        related_event_id:
          evidenceForm.related_event_id.trim(),

        record_id:
          evidenceForm.record_id.trim(),

        correlation_id:
          evidenceForm.correlation_id.trim(),

        event_timestamp:
          evidenceForm.event_timestamp
            ? evidenceForm.event_timestamp
            : "",

        observed_evidence:
          evidenceForm.observed_evidence.trim(),

        analyst_interpretation:
          evidenceForm.analyst_interpretation.trim(),
      };

      if (editingEvidenceId) {
        const data =
          await updateCaseEvidence(
            selectedCase.id,
            editingEvidenceId,
            payload
          );

        if (data.evidence) {
          setEvidence((prev) =>
            prev.map((item) =>
              item.id === editingEvidenceId
                ? data.evidence
                : item
            )
          );
        }
      } else {
        const data =
          await createCaseEvidence(
            selectedCase.id,
            payload
          );

        if (data.evidence) {
          setEvidence((prev) => [
            data.evidence,
            ...prev,
          ]);
        }

        const caseData =
          await getCaseDetails(
            selectedCase.id
          );

        setSelectedCase(
          caseData.case
        );

        await loadCases();
      }

      resetEvidenceForm();
    } catch (err) {
      console.error(
        "Failed to save case evidence:",
        err
      );

      setEvidenceError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        "Failed to save case evidence."
      );
    } finally {
      setEvidenceSaving(false);
    }
  };


  const handleDeleteEvidence = async (
    evidenceId
  ) => {
    if (!selectedCase?.id || !evidenceId) {
      return;
    }

    const confirmed =
      window.confirm(
        "Delete this evidence item? This action cannot be undone."
      );

    if (!confirmed) {
      return;
    }

    try {
      setEvidenceSaving(true);
      setEvidenceError("");

      await deleteCaseEvidence(
        selectedCase.id,
        evidenceId
      );

      setEvidence((prev) =>
        prev.filter(
          (item) =>
            item.id !== evidenceId
        )
      );

      if (
        editingEvidenceId ===
        evidenceId
      ) {
        resetEvidenceForm();
      }
    } catch (err) {
      console.error(
        "Failed to delete case evidence:",
        err
      );

      setEvidenceError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        "Failed to delete case evidence."
      );
    } finally {
      setEvidenceSaving(false);
    }
  };


  // ============================================================
  // CREATE CASE
  // ============================================================

  const createFromInvestigation =
    async () => {

      if (
        !investigationId.trim()
      ) {

        return;

      }

      try {

        setCreating(true);
        setError("");

        await createCaseFromInvestigation(
          Number(
            investigationId
          )
        );

        setShowCreateModal(
          false
        );

        setInvestigationId("");

        await loadCases();

      } catch (err) {

        console.error(
          "Failed to create case:",
          err
        );

        setError(
          err?.response?.data?.error ||
          err?.response?.data?.detail ||
          "Failed to create case."
        );

      } finally {

        setCreating(false);

      }

    };


  // ============================================================
  // START EDITING
  // ============================================================

  const startEditing = () => {

    if (!selectedCase) {

      return;

    }

    setEditForm({

      status:
        selectedCase.status ||
        "",

      severity:
        selectedCase.severity ||
        "",

      priority:
        selectedCase.priority ||
        "",

      assigned_to:
        selectedCase.assigned_to?.id
          ? String(
            selectedCase.assigned_to.id
          )
          : "",
    });

    setEditing(true);

    // Refresh analyst list when ADMIN opens edit.
    if (isAdmin) {

      loadAnalysts();

    }

  };


  // ============================================================
  // SAVE CASE
  // ============================================================

  const saveCase = async () => {

    if (!selectedCase) {

      return;

    }

    try {

      setSaving(true);
      setError("");

      const payload = {

        status:
          editForm.status,

        severity:
          editForm.severity,

        priority:
          editForm.priority,
      };


      // ========================================================
      // ONLY ADMIN CAN ASSIGN ANALYST
      // ========================================================

      if (isAdmin) {

        payload.assigned_to =
          editForm.assigned_to
            ? Number(
              editForm.assigned_to
            )
            : null;

      }


      const response =
        await updateCase(
          selectedCase.id,
          payload
        );


      const updatedCase =
        response.case ||
        response;


      setSelectedCase(
        updatedCase
      );

      setEditing(false);

      await loadCases();

    } catch (err) {

      console.error(
        "Failed to update case:",
        err
      );

      setError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        "Failed to update case."
      );

    } finally {

      setSaving(false);

    }

  };


  // ============================================================
  // FILTER
  // ============================================================

  const filteredCases =
    cases.filter((item) => {

      const searchText =
        search
          .trim()
          .toLowerCase();


      const matchesSearch =
        !searchText ||

        String(
          item.case_number ||
          ""
        )
          .toLowerCase()
          .includes(searchText) ||

        String(
          item.title ||
          ""
        )
          .toLowerCase()
          .includes(searchText) ||

        String(
          item.attack_type ||
          ""
        )
          .toLowerCase()
          .includes(searchText);


      const matchesStatus =
        statusFilter === "ALL" ||
        item.status ===
        statusFilter;


      return (
        matchesSearch &&
        matchesStatus
      );

    });


  // ============================================================
  // SUMMARY
  // ============================================================

  const totalCases =
    cases.length;


  const openCases =
    cases.filter(
      (item) =>
        item.status === "OPEN"
    ).length;


  const inProgressCases =
    cases.filter(
      (item) =>
        item.status ===
        "IN_PROGRESS"
    ).length;


  const resolvedCases =
    cases.filter(
      (item) =>
        item.status ===
        "RESOLVED" ||
        item.status ===
        "CLOSED"
    ).length;


  // ============================================================
  // HELPERS
  // ============================================================

  const getSeverityClass =
    (severity) => {

      switch (severity) {

        case "LOW":
          return "severity-low";

        case "MEDIUM":
          return "severity-medium";

        case "HIGH":
          return "severity-high";

        case "CRITICAL":
          return "severity-critical";

        default:
          return "";

      }

    };


  const getStatusClass =
    (status) => {

      switch (status) {

        case "OPEN":
          return "case-status-open";

        case "IN_PROGRESS":
          return "case-status-in-progress";

        case "CONTAINED":
          return "case-status-contained";

        case "RESOLVED":
          return "case-status-resolved";

        case "CLOSED":
          return "case-status-closed";

        case "FALSE_POSITIVE":
          return "case-status-false-positive";

        default:
          return "";

      }

    };


  const formatStatus =
    (status) => {

      if (!status) {

        return "-";

      }

      return status
        .replaceAll(
          "_",
          " "
        )
        .replace(
          /\b\w/g,
          (letter) =>
            letter.toUpperCase()
        );

    };


  const formatDate =
    (date) => {

      if (!date) {

        return "-";

      }

      return new Date(
        date
      ).toLocaleString();

    };


  // ============================================================
  // RENDER
  // ============================================================

  return (

    <div className="cases-page">

      {/* ======================================================
          HEADER
      ====================================================== */}

      <div className="cases-header">

        <div className="cases-header-left">

          <div className="cases-header-icon">
            <ShieldAlert size={25} />
          </div>

          <div>

            <div className="section-eyebrow">
              INCIDENT MANAGEMENT
            </div>

            <h1 className="cases-title">
              Case Management
            </h1>

            <p className="cases-subtitle">
              Manage cybersecurity incidents
              and investigations
            </p>

          </div>

        </div>


        <div className="cases-header-actions">

          <button
            className="case-refresh-button"
            onClick={() =>
              loadCases(true)
            }
            disabled={refreshing}
          >

            <RefreshCw
              size={15}
              className={
                refreshing
                  ? "spin"
                  : ""
              }
            />

            {refreshing
              ? "Refreshing..."
              : "Refresh"}

          </button>


          {(String(
            currentUser?.role ||
            ""
          ).toUpperCase() ===
            "ADMIN" ||
            String(
              currentUser?.role ||
              ""
            ).toUpperCase() ===
            "ANALYST") && (

              <button
                className="create-case-button"
                onClick={() =>
                  setShowCreateModal(
                    true
                  )
                }
              >

                <Plus size={15} />

                Create Case

              </button>

            )}

        </div>

      </div>


      {/* ======================================================
          ERROR
      ====================================================== */}

      {error && (

        <div className="case-error-card">

          <AlertTriangle
            size={18}
          />

          <span>
            {error}
          </span>

          <button
            onClick={() =>
              setError("")
            }
          >

            <X size={15} />

          </button>

        </div>

      )}


      {/* ======================================================
          SUMMARY
      ====================================================== */}

      <div className="case-summary-grid">

        <div className="case-summary-card">

          <div className="case-summary-top">

            <div className="case-summary-icon purple">
              <ShieldAlert size={21} />
            </div>

            <span>
              Total Cases
            </span>

          </div>

          <div className="case-summary-value">
            {totalCases}
          </div>

          <div className="case-summary-description">
            All security cases
          </div>

        </div>


        <div className="case-summary-card">

          <div className="case-summary-top">

            <div className="case-summary-icon red">
              <Clock size={21} />
            </div>

            <span>
              Open
            </span>

          </div>

          <div className="case-summary-value">
            {openCases}
          </div>

          <div className="case-summary-description">
            Cases requiring attention
          </div>

        </div>


        <div className="case-summary-card">

          <div className="case-summary-top">

            <div className="case-summary-icon orange">
              <Activity size={21} />
            </div>

            <span>
              In Progress
            </span>

          </div>

          <div className="case-summary-value">
            {inProgressCases}
          </div>

          <div className="case-summary-description">
            Active investigations
          </div>

        </div>


        <div className="case-summary-card">

          <div className="case-summary-top">

            <div className="case-summary-icon green">
              <CheckCircle size={21} />
            </div>

            <span>
              Resolved / Closed
            </span>

          </div>

          <div className="case-summary-value">
            {resolvedCases}
          </div>

          <div className="case-summary-description">
            Completed cases
          </div>

        </div>

      </div>


      {/* ======================================================
          FILTERS
      ====================================================== */}

      <div className="case-filter-card">

        <div className="case-search-box">

          <Search size={16} />

          <input
            type="text"
            placeholder="Search case, attack type, title..."
            value={search}
            onChange={(e) =>
              setSearch(
                e.target.value
              )
            }
          />

        </div>


        <select
          className="case-status-select"
          value={statusFilter}
          onChange={(e) =>
            setStatusFilter(
              e.target.value
            )
          }
        >

          <option value="ALL">
            All Statuses
          </option>

          <option value="OPEN">
            Open
          </option>

          <option value="IN_PROGRESS">
            In Progress
          </option>

          <option value="CONTAINED">
            Contained
          </option>

          <option value="RESOLVED">
            Resolved
          </option>

          <option value="CLOSED">
            Closed
          </option>

          <option value="FALSE_POSITIVE">
            False Positive
          </option>

        </select>

      </div>


      {/* ======================================================
          CASE TABLE
      ====================================================== */}

      <div className="case-table-card">

        <div className="case-table-header">

          <div>

            <div className="section-eyebrow">
              SECURITY CASES
            </div>

            <h2>
              Case Registry
            </h2>

            <p>
              {filteredCases.length}
              {" "}
              case
              {filteredCases.length !== 1
                ? "s"
                : ""}
              {" "}
              found
            </p>

          </div>


          <div className="case-table-count">
            {filteredCases.length}
          </div>

        </div>


        {loading ? (

          <div className="case-empty-state">

            <RefreshCw
              size={22}
              className="spin"
            />

            <span>
              Loading cases...
            </span>

          </div>

        ) : filteredCases.length === 0 ? (

          <div className="case-empty-state">

            <ShieldAlert
              size={24}
            />

            <span>
              No cases match the
              current filters.
            </span>

          </div>

        ) : (

          <div className="case-table-wrapper">

            <table className="cases-table">

              <thead>

                <tr>

                  <th>CASE</th>
                  <th>ATTACK TYPE</th>
                  <th>RISK</th>
                  <th>SEVERITY</th>
                  <th>PRIORITY</th>
                  <th>STATUS</th>
                  <th>CREATED BY</th>
                  <th>CREATED</th>
                  <th>ACTION</th>

                </tr>

              </thead>


              <tbody>

                {filteredCases.map(
                  (item) => (

                    <tr
                      key={item.id}
                    >

                      <td>

                        <div className="case-number">
                          {item.case_number}
                        </div>

                        <div className="case-title-cell">
                          {item.title}
                        </div>

                      </td>


                      <td>

                        <span className="attack-type">
                          {item.attack_type ||
                            "-"}
                        </span>

                      </td>


                      <td>

                        <span className="risk-value">
                          {Number(
                            item.risk_score ||
                            0
                          ).toFixed(1)}
                        </span>

                      </td>


                      <td>

                        <span
                          className={`severity-text ${getSeverityClass(
                            item.severity
                          )}`}
                        >
                          {item.severity}
                        </span>

                      </td>


                      <td>

                        <span
                          className={`severity-text ${getSeverityClass(
                            item.priority
                          )}`}
                        >
                          {item.priority}
                        </span>

                      </td>


                      <td>

                        <span
                          className={`case-status ${getStatusClass(
                            item.status
                          )}`}
                        >
                          {formatStatus(
                            item.status
                          )}
                        </span>

                      </td>


                      <td>

                        <span className="created-by">
                          {item.created_by
                            ?.username ||
                            "-"}
                        </span>

                      </td>


                      <td>

                        <span className="created-date">
                          {formatDate(
                            item.created_at
                          )}
                        </span>

                      </td>


                      <td>

                        <button
                          className="case-view-button"
                          onClick={() =>
                            openCase(
                              item.id
                            )
                          }
                        >

                          <Eye size={14} />

                          View

                        </button>

                      </td>

                    </tr>

                  )
                )}

              </tbody>

            </table>

          </div>

        )}

      </div>


      {/* ======================================================
          CREATE CASE MODAL
      ====================================================== */}

      {showCreateModal && (

        <div
          className="case-modal-overlay"
          onClick={() =>
            setShowCreateModal(
              false
            )
          }
        >

          <div
            className="case-modal"
            onClick={(e) =>
              e.stopPropagation()
            }
          >

            <div className="case-modal-header">

              <div>

                <div className="section-eyebrow">
                  INCIDENT CREATION
                </div>

                <h2>
                  Create Case
                </h2>

                <p>
                  Create a case from an
                  existing investigation.
                </p>

              </div>


              <button
                className="case-modal-close"
                onClick={() =>
                  setShowCreateModal(
                    false
                  )
                }
              >

                <X size={18} />

              </button>

            </div>


            <div className="case-modal-body">

              <label className="case-input-label">
                Investigation ID
              </label>

              <input
                className="case-input"
                type="number"
                placeholder="Example: 17998"
                value={
                  investigationId
                }
                onChange={(e) =>
                  setInvestigationId(
                    e.target.value
                  )
                }
              />

              <p className="case-input-help">
                Enter the investigation
                result ID that should
                become a cybersecurity
                case.
              </p>


              <div className="case-modal-actions">

                <button
                  className="case-cancel-button"
                  onClick={() =>
                    setShowCreateModal(
                      false
                    )
                  }
                >
                  Cancel
                </button>


                <button
                  className="create-case-button"
                  onClick={
                    createFromInvestigation
                  }
                  disabled={
                    creating ||
                    !investigationId.trim()
                  }
                >

                  {creating ? (

                    <>
                      <RefreshCw
                        size={15}
                        className="spin"
                      />

                      Creating...

                    </>

                  ) : (

                    <>
                      <Plus size={15} />

                      Create Case

                    </>

                  )}

                </button>

              </div>

            </div>

          </div>

        </div>

      )}


      {/* ======================================================
          CASE DETAILS MODAL
      ====================================================== */}

      {selectedCase && (

        <div
          className="case-modal-overlay"
          onClick={() => {

            setSelectedCase(
              null
            );

            setEditing(false);
            resetEvidenceForm();

          }}
        >

          <div
            className="case-modal case-detail-modal"
            onClick={(e) =>
              e.stopPropagation()
            }
          >

            <div className="case-modal-header">

              <div>

                <div className="section-eyebrow">
                  CASE DETAILS
                </div>

                <h2>
                  {selectedCase.case_number}
                </h2>

                <p>
                  {selectedCase.title}
                </p>

              </div>


              <button
                className="case-modal-close"
                onClick={() => {

                  setSelectedCase(
                    null
                  );

                  setEditing(false);

                }}
              >

                <X size={18} />

              </button>

            </div>


            <div className="case-modal-body">


              {/* ==================================================
                  VIEW MODE
              ================================================== */}

              {!editing && (

                <>

                  <div className="case-detail-grid">

                    <div className="case-detail-card">

                      <span>
                        Attack Type
                      </span>

                      <strong>
                        {selectedCase.attack_type ||
                          "-"}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Risk Score
                      </span>

                      <strong>
                        {Number(
                          selectedCase.risk_score ||
                          0
                        ).toFixed(1)}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Severity
                      </span>

                      <strong
                        className={getSeverityClass(
                          selectedCase.severity
                        )}
                      >
                        {selectedCase.severity}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Priority
                      </span>

                      <strong
                        className={getSeverityClass(
                          selectedCase.priority
                        )}
                      >
                        {selectedCase.priority}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Status
                      </span>

                      <strong>
                        {formatStatus(
                          selectedCase.status
                        )}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Investigation ID
                      </span>

                      <strong>
                        {selectedCase.detection_result_id ||
                          "-"}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Created By
                      </span>

                      <strong>
                        {selectedCase.created_by
                          ?.username ||
                          "-"}
                      </strong>

                    </div>


                    <div className="case-detail-card">

                      <span>
                        Assigned To
                      </span>

                      <strong>
                        {selectedCase.assigned_to
                          ?.username ||
                          "Unassigned"}
                      </strong>

                    </div>

                  </div>


                  <div className="case-description-card">

                    <span>
                      Description
                    </span>

                    <p>
                      {selectedCase.description ||
                        "No description available."}
                    </p>

                  </div>


                  <div className="case-meta-row">

                    <div>

                      <span>
                        Created
                      </span>

                      <strong>
                        {formatDate(
                          selectedCase.created_at
                        )}
                      </strong>

                    </div>


                    <div>

                      <span>
                        Last Updated
                      </span>

                      <strong>
                        {formatDate(
                          selectedCase.updated_at
                        )}
                      </strong>

                    </div>

                  </div>


                  <div className="case-modal-actions">

                    {(String(
                      currentUser?.role ||
                      ""
                    ).toUpperCase() ===
                      "ADMIN" ||
                      String(
                        currentUser?.role ||
                        ""
                      ).toUpperCase() ===
                      "ANALYST") && (

                        <button
                          className="create-case-button"
                          onClick={
                            startEditing
                          }
                        >

                          <Edit3 size={15} />

                          Edit Case

                        </button>

                      )}


                    <button
                      className="case-cancel-button"
                      onClick={() =>
                        setSelectedCase(
                          null
                        )
                      }
                    >
                      Close
                    </button>

                  </div>

                  {/* ==================================================
                      CASE EVIDENCE
                  ================================================== */}

                  <section
                    id="case-evidence-management"
                    className="command-section"
                    style={{ marginTop: 24 }}
                  >

                    <div className="command-section-header">

                      <div>

                        <h3>
                          Case Evidence
                        </h3>

                        <p>
                          Collect, document, and maintain
                          traceable evidence for this incident.
                        </p>

                      </div>

                      <span className="command-section-badge">
                        {evidence.length}{" "}
                        {evidence.length === 1
                          ? "Item"
                          : "Items"}
                      </span>

                    </div>


                    {evidenceError && (

                      <div
                        className="command-placeholder"
                        style={{
                          marginBottom: 16,
                          color: "#ff6b6b",
                          borderColor:
                            "rgba(255,70,70,0.4)",
                        }}
                      >
                        {evidenceError}
                      </div>

                    )}


                    {/* ==================================================
                        EVIDENCE FORM
                    ================================================== */}

                    <div className="diagnosis-card full">

                      <div
                        style={{
                          display: "flex",
                          justifyContent:
                            "space-between",
                          alignItems: "center",
                          gap: 12,
                          marginBottom: 14,
                        }}
                      >

                        <div>

                          <span>
                            {editingEvidenceId
                              ? "Edit Evidence"
                              : "Add Evidence"}
                          </span>

                          <p
                            style={{
                              margin:
                                "6px 0 0",
                              fontSize: 12,
                              opacity: 0.7,
                            }}
                          >
                            Record observed facts separately
                            from analyst interpretation.
                          </p>

                        </div>

                        {editingEvidenceId && (

                          <button
                            type="button"
                            className="case-cancel-button"
                            onClick={
                              resetEvidenceForm
                            }
                            disabled={
                              evidenceSaving
                            }
                          >
                            Cancel Edit
                          </button>

                        )}

                      </div>


                      <form
                        onSubmit={
                          handleSaveEvidence
                        }
                      >

                        <div
                          style={{
                            display: "grid",
                            gridTemplateColumns:
                              "repeat(2, minmax(0, 1fr))",
                            gap: 14,
                          }}
                        >

                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Evidence Type
                            </label>

                            <select
                              className="case-input"
                              value={
                                evidenceForm.evidence_type
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  evidence_type:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            >

                              <option value="DETECTION">
                                Detection
                              </option>

                              <option value="NETWORK">
                                Network
                              </option>

                              <option value="LOG">
                                Log
                              </option>

                              <option value="CORRELATION">
                                Correlation
                              </option>

                              <option value="TIMELINE">
                                Timeline
                              </option>

                              <option value="SYSTEM">
                                System
                              </option>

                              <option value="OTHER">
                                Other
                              </option>

                            </select>

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Relevance
                            </label>

                            <select
                              className="case-input"
                              value={
                                evidenceForm.relevance
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  relevance:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            >

                              <option value="LOW">
                                Low
                              </option>

                              <option value="MEDIUM">
                                Medium
                              </option>

                              <option value="HIGH">
                                High
                              </option>

                              <option value="CRITICAL">
                                Critical
                              </option>

                            </select>

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Source
                            </label>

                            <input
                              className="case-input"
                              type="text"
                              placeholder="e.g. CIC-IDS2017, firewall log, SIEM..."
                              value={
                                evidenceForm.source
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  source:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            />

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Event Timestamp
                            </label>

                            <input
                              className="case-input"
                              type="datetime-local"
                              value={
                                evidenceForm.event_timestamp
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  event_timestamp:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            />

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Related Event ID
                            </label>

                            <input
                              className="case-input"
                              type="text"
                              placeholder="Optional event identifier"
                              value={
                                evidenceForm.related_event_id
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  related_event_id:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            />

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Record ID
                            </label>

                            <input
                              className="case-input"
                              type="text"
                              placeholder="Optional dataset/log record ID"
                              value={
                                evidenceForm.record_id
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  record_id:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            />

                          </div>


                          <div className="case-edit-field">

                            <label className="case-input-label">
                              Correlation ID
                            </label>

                            <input
                              className="case-input"
                              type="text"
                              placeholder="Optional correlation identifier"
                              value={
                                evidenceForm.correlation_id
                              }
                              onChange={(e) =>
                                setEvidenceForm({
                                  ...evidenceForm,
                                  correlation_id:
                                    e.target.value,
                                })
                              }
                              disabled={
                                evidenceSaving
                              }
                            />

                          </div>

                        </div>


                        <div
                          className="case-edit-field"
                          style={{
                            marginTop: 14,
                          }}
                        >

                          <label className="case-input-label">
                            Observed Evidence
                          </label>

                          <textarea
                            className="case-input"
                            rows={5}
                            placeholder="Record the observable fact, log entry, network event, detection result, or other evidence..."
                            value={
                              evidenceForm.observed_evidence
                            }
                            onChange={(e) =>
                              setEvidenceForm({
                                ...evidenceForm,
                                observed_evidence:
                                  e.target.value,
                              })
                            }
                            disabled={
                              evidenceSaving
                            }
                          />

                        </div>


                        <div
                          className="case-edit-field"
                          style={{
                            marginTop: 14,
                          }}
                        >

                          <label className="case-input-label">
                            Analyst Interpretation
                          </label>

                          <textarea
                            className="case-input"
                            rows={4}
                            placeholder="Explain what this evidence means for the investigation..."
                            value={
                              evidenceForm.analyst_interpretation
                            }
                            onChange={(e) =>
                              setEvidenceForm({
                                ...evidenceForm,
                                analyst_interpretation:
                                  e.target.value,
                              })
                            }
                            disabled={
                              evidenceSaving
                            }
                          />

                        </div>


                        <div
                          style={{
                            display: "flex",
                            justifyContent:
                              "flex-end",
                            gap: 10,
                            marginTop: 14,
                          }}
                        >

                          {editingEvidenceId && (

                            <button
                              type="button"
                              className="case-cancel-button"
                              onClick={
                                resetEvidenceForm
                              }
                              disabled={
                                evidenceSaving
                              }
                            >
                              Cancel
                            </button>

                          )}

                          <button
                            type="submit"
                            className="create-case-button"
                            disabled={
                              evidenceSaving
                            }
                          >

                            {evidenceSaving ? (

                              <>
                                <RefreshCw
                                  size={15}
                                  className="spin"
                                />

                                {editingEvidenceId
                                  ? "Updating..."
                                  : "Adding..."}
                              </>

                            ) : (

                              <>
                                {editingEvidenceId ? (
                                  <Save
                                    size={15}
                                  />
                                ) : (
                                  <Plus
                                    size={15}
                                  />
                                )}

                                {editingEvidenceId
                                  ? "Update Evidence"
                                  : "Add Evidence"}
                              </>

                            )}

                          </button>

                        </div>

                      </form>

                    </div>


                    {/* ==================================================
                        EVIDENCE LIST
                    ================================================== */}

                    <div
                      style={{
                        marginTop: 18,
                      }}
                    >

                      <div className="command-section-header">

                        <div>

                          <h3>
                            Evidence Register
                          </h3>

                          <p>
                            Traceable evidence items recorded
                            against this case.
                          </p>

                        </div>

                      </div>


                      {evidenceLoading ? (

                        <div className="command-placeholder">
                          Loading case evidence...
                        </div>

                      ) : evidence.length === 0 ? (

                        <div className="command-placeholder">

                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: 10,
                            }}
                          >

                            <FileText
                              size={17}
                            />

                            <span>
                              No evidence has been
                              recorded for this case.
                            </span>

                          </div>

                        </div>

                      ) : (

                        <div
                          style={{
                            display: "flex",
                            flexDirection:
                              "column",
                            gap: 12,
                          }}
                        >

                          {evidence.map(
                            (item) => (

                              <div
                                key={item.id}
                                className="diagnosis-card full"
                              >

                                <div
                                  style={{
                                    display: "flex",
                                    justifyContent:
                                      "space-between",
                                    alignItems:
                                      "flex-start",
                                    gap: 16,
                                  }}
                                >

                                  <div
                                    style={{
                                      minWidth: 0,
                                    }}
                                  >

                                    <div
                                      style={{
                                        display:
                                          "flex",
                                        alignItems:
                                          "center",
                                        gap: 8,
                                        flexWrap:
                                          "wrap",
                                      }}
                                    >

                                      <span>
                                        {item.evidence_type_display ||
                                          item.evidence_type}
                                      </span>

                                      <span
                                        className="command-section-badge"
                                      >
                                        {item.relevance_display ||
                                          item.relevance}
                                      </span>

                                    </div>

                                    <strong
                                      style={{
                                        display:
                                          "block",
                                        marginTop:
                                          8,
                                      }}
                                    >
                                      Source:{" "}
                                      {item.source}
                                    </strong>

                                  </div>


                                  <div
                                    style={{
                                      display:
                                        "flex",
                                      gap: 8,
                                      flexShrink:
                                        0,
                                    }}
                                  >

                                    <button
                                      type="button"
                                      className="case-cancel-button"
                                      onClick={() =>
                                        handleEditEvidence(
                                          item
                                        )
                                      }
                                      disabled={
                                        evidenceSaving
                                      }
                                      title="Edit evidence"
                                    >

                                      <Edit3
                                        size={14}
                                      />

                                    </button>


                                    <button
                                      type="button"
                                      className="case-cancel-button"
                                      onClick={() =>
                                        handleDeleteEvidence(
                                          item.id
                                        )
                                      }
                                      disabled={
                                        evidenceSaving
                                      }
                                      title="Delete evidence"
                                    >

                                      <Trash2
                                        size={14}
                                      />

                                    </button>

                                  </div>

                                </div>


                                <div
                                  className="command-placeholder"
                                  style={{
                                    marginTop: 12,
                                  }}
                                >

                                  <strong>
                                    Observed Evidence:
                                  </strong>

                                  <div
                                    style={{
                                      marginTop: 6,
                                      whiteSpace:
                                        "pre-wrap",
                                    }}
                                  >
                                    {item.observed_evidence}
                                  </div>

                                </div>


                                {item.analyst_interpretation && (

                                  <div
                                    className="command-placeholder"
                                    style={{
                                      marginTop: 10,
                                    }}
                                  >

                                    <strong>
                                      Analyst Interpretation:
                                    </strong>

                                    <div
                                      style={{
                                        marginTop: 6,
                                        whiteSpace:
                                          "pre-wrap",
                                      }}
                                    >
                                      {item.analyst_interpretation}
                                    </div>

                                  </div>

                                )}


                                <div
                                  style={{
                                    display:
                                      "grid",
                                    gridTemplateColumns:
                                      "repeat(4, minmax(0, 1fr))",
                                    gap: 10,
                                    marginTop: 12,
                                  }}
                                >

                                  <div className="case-detail-card">

                                    <span>
                                      Event ID
                                    </span>

                                    <strong>
                                      {item.related_event_id ||
                                        "-"}
                                    </strong>

                                  </div>


                                  <div className="case-detail-card">

                                    <span>
                                      Record ID
                                    </span>

                                    <strong>
                                      {item.record_id ||
                                        "-"}
                                    </strong>

                                  </div>


                                  <div className="case-detail-card">

                                    <span>
                                      Correlation ID
                                    </span>

                                    <strong>
                                      {item.correlation_id ||
                                        "-"}
                                    </strong>

                                  </div>


                                  <div className="case-detail-card">

                                    <span>
                                      Event Time
                                    </span>

                                    <strong>
                                      {formatDate(
                                        item.event_timestamp
                                      )}
                                    </strong>

                                  </div>

                                </div>


                                <div
                                  style={{
                                    marginTop: 12,
                                    fontSize: 12,
                                    opacity: 0.65,
                                  }}
                                >
                                  Added by{" "}
                                  {item.created_by?.username ||
                                    "-"}{" "}
                                  on{" "}
                                  {formatDate(
                                    item.created_at
                                  )}
                                </div>

                              </div>

                            )
                          )}

                        </div>

                      )}

                    </div>

                  </section>


                  {/* RESPONSE & VERIFICATION */}

                  <section
                    id="case-command-response"
                    className="command-section"
                  >

                    <div className="command-section-header">

                      <div>

                        <h3>
                          Response & Verification
                        </h3>

                        <p>
                          Controlled-response workspace with analyst
                          approval before execution.
                        </p>

                      </div>

                      <span className="command-section-badge">
                        Controlled
                      </span>

                    </div>


                    {/* ERROR */}

                    {responseError && (

                      <div
                        className="command-placeholder"
                        style={{
                          marginBottom: 16,
                          color: "#ff6b6b",
                          borderColor:
                            "rgba(255,70,70,0.4)",
                        }}
                      >
                        {responseError}
                      </div>

                    )}


                    {/* ========================================================
                      PROPOSE RESPONSE
                  ======================================================== */}

                    <div className="diagnosis-card full">

                      <span>
                        Propose Response
                      </span>

                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns:
                            "minmax(180px, 0.6fr) minmax(220px, 1fr)",
                          gap: 14,
                          marginTop: 14,
                        }}
                      >

                        <div className="case-edit-field">

                          <label className="case-input-label">
                            Response Action
                          </label>

                          <select
                            className="case-input"
                            value={responseForm.action}
                            onChange={(e) =>
                              setResponseForm({
                                ...responseForm,
                                action: e.target.value,
                              })
                            }
                            disabled={responseSaving}
                          >

                            <option value="BLOCK_IP">
                              Block IP Address
                            </option>

                            <option value="ISOLATE_HOST">
                              Isolate Host
                            </option>

                            <option value="DISABLE_ACCOUNT">
                              Disable Account
                            </option>

                            <option value="RESET_CREDENTIALS">
                              Reset Credentials
                            </option>

                            <option value="QUARANTINE_FILE">
                              Quarantine File
                            </option>

                            <option value="MONITOR">
                              Increase Monitoring
                            </option>

                            <option value="NO_ACTION">
                              No Action
                            </option>

                            <option value="OTHER">
                              Other
                            </option>

                          </select>

                        </div>


                        <div className="case-edit-field">

                          <label className="case-input-label">
                            Target
                          </label>

                          <input
                            className="case-input"
                            type="text"
                            placeholder="IP address, host, account, file..."
                            value={responseForm.target}
                            onChange={(e) =>
                              setResponseForm({
                                ...responseForm,
                                target: e.target.value,
                              })
                            }
                            disabled={responseSaving}
                          />

                        </div>

                      </div>


                      <div
                        className="case-edit-field"
                        style={{ marginTop: 14 }}
                      >

                        <label className="case-input-label">
                          Reason
                        </label>

                        <textarea
                          className="case-input"
                          rows={4}
                          placeholder="Explain why this response is being proposed..."
                          value={responseForm.reason}
                          onChange={(e) =>
                            setResponseForm({
                              ...responseForm,
                              reason: e.target.value,
                            })
                          }
                          disabled={responseSaving}
                        />

                      </div>


                      <div
                        style={{
                          display: "flex",
                          justifyContent: "flex-end",
                          marginTop: 14,
                        }}
                      >

                        <button
                          type="button"
                          className="create-case-button"
                          onClick={handleCreateResponse}
                          disabled={responseSaving}
                        >

                          <Plus size={15} />

                          {responseSaving
                            ? "Submitting..."
                            : "Propose Response"}

                        </button>

                      </div>

                    </div>


                    {/* ========================================================
                      RESPONSE ACTIONS
                  ======================================================== */}

                    <div style={{ marginTop: 18 }}>

                      <div className="command-section-header">

                        <div>

                          <h3>
                            Response Actions
                          </h3>

                          <p>
                            Review, approve, or reject proposed
                            response actions.
                          </p>

                        </div>

                      </div>


                      {responseLoading ? (

                        <div className="command-placeholder">
                          Loading response actions...
                        </div>

                      ) : responses.length === 0 ? (

                        <div className="command-placeholder">
                          No response actions have been proposed
                          for this case.
                        </div>

                      ) : (

                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 12,
                          }}
                        >

                          {responses.map(
                            (response) => (

                              <div
                                key={response.id}
                                className="diagnosis-card full"
                              >

                                <div
                                  style={{
                                    display: "flex",
                                    justifyContent:
                                      "space-between",
                                    alignItems:
                                      "flex-start",
                                    gap: 16,
                                  }}
                                >

                                  <div>

                                    <span>
                                      {response.action_display ||
                                        response.action}
                                    </span>

                                    <strong
                                      style={{
                                        display: "block",
                                        marginTop: 7,
                                      }}
                                    >
                                      Target:{" "}
                                      {response.target}
                                    </strong>

                                  </div>


                                  <span className="command-section-badge">
                                    {response.status_display ||
                                      response.status}
                                  </span>

                                </div>


                                <div
                                  className="command-placeholder"
                                  style={{
                                    marginTop: 12,
                                  }}
                                >

                                  <strong>
                                    Reason:
                                  </strong>{" "}

                                  {response.reason}

                                </div>


                                {response.result && (

                                  <div
                                    className="command-placeholder"
                                    style={{
                                      marginTop: 10,
                                    }}
                                  >

                                    <strong>
                                      Result:
                                    </strong>{" "}

                                    {response.result}

                                  </div>

                                )}


                                {response.status ===
                                  "PROPOSED" && (

                                    <div
                                      style={{
                                        display: "flex",
                                        justifyContent:
                                          "flex-end",
                                        gap: 10,
                                        marginTop: 14,
                                      }}
                                    >

                                      <button
                                        type="button"
                                        className="case-cancel-button"
                                        onClick={() =>
                                          handleRejectResponse(
                                            response.id
                                          )
                                        }
                                        disabled={
                                          responseSaving
                                        }
                                      >
                                        Reject
                                      </button>


                                      <button
                                        type="button"
                                        className="create-case-button"
                                        onClick={() =>
                                          handleApproveResponse(
                                            response.id
                                          )
                                        }
                                        disabled={
                                          responseSaving
                                        }
                                      >

                                        <CheckCircle
                                          size={15}
                                        />

                                        {responseSaving
                                          ? "Processing..."
                                          : "Approve & Simulate"}

                                      </button>

                                    </div>

                                  )}

                              </div>

                            )
                          )}

                        </div>

                      )}

                    </div>


                    {/* ========================================================
                      POST RESPONSE VERIFICATION
                  ======================================================== */}

                    <div style={{ marginTop: 24 }}>

                      <div className="command-section-header">

                        <div>

                          <h3>
                            Post-Response Verification
                          </h3>

                          <p>
                            Compare pre-response and post-response
                            activity to determine whether the incident
                            is resolved.
                          </p>

                        </div>


                        <span className="command-section-badge">

                          {verification
                            ? (
                              verification.verification_status_display ||
                              verification.verification_status
                            )
                            : "Pending"}

                        </span>

                      </div>


                      {verification ? (

                        <div className="diagnosis-grid">

                          <div className="diagnosis-card">

                            <span>
                              Pre Risk Score
                            </span>

                            <strong>
                              {verification.pre_risk_score}
                            </strong>

                          </div>


                          <div className="diagnosis-card">

                            <span>
                              Post Risk Score
                            </span>

                            <strong>
                              {verification.post_risk_score}
                            </strong>

                          </div>


                          <div className="diagnosis-card">

                            <span>
                              Pre Activity
                            </span>

                            <strong>
                              {verification.pre_activity_count}
                            </strong>

                          </div>


                          <div className="diagnosis-card">

                            <span>
                              Post Activity
                            </span>

                            <strong>
                              {verification.post_activity_count}
                            </strong>

                          </div>


                          <div className="diagnosis-card full">

                            <span>
                              Verification Evidence
                            </span>

                            <div
                              className="command-placeholder"
                              style={{
                                marginTop: 10,
                              }}
                            >

                              {verification.evidence ||
                                "No verification evidence recorded."}

                            </div>

                          </div>


                          <div className="diagnosis-card full">

                            <span>
                              Analyst Conclusion
                            </span>

                            <div
                              className="command-placeholder"
                              style={{
                                marginTop: 10,
                              }}
                            >

                              {verification.analyst_conclusion ||
                                "No analyst conclusion recorded."}

                            </div>

                          </div>

                        </div>

                      ) : (

                        <div className="diagnosis-card full">

                          <form
                            onSubmit={
                              handleCreateVerification
                            }
                          >

                            <div
                              style={{
                                display: "grid",
                                gridTemplateColumns:
                                  "repeat(2, minmax(0, 1fr))",
                                gap: 14,
                              }}
                            >

                              <div className="case-edit-field">

                                <label className="case-input-label">
                                  Pre-Response Risk Score
                                </label>

                                <input
                                  className="case-input"
                                  type="number"
                                  min="0"
                                  max="100"
                                  step="0.1"
                                  value={
                                    verificationForm.pre_risk_score
                                  }
                                  onChange={(e) =>
                                    setVerificationForm({
                                      ...verificationForm,
                                      pre_risk_score:
                                        e.target.value,
                                    })
                                  }
                                />

                              </div>


                              <div className="case-edit-field">

                                <label className="case-input-label">
                                  Pre-Response Activity Count
                                </label>

                                <input
                                  className="case-input"
                                  type="number"
                                  min="0"
                                  value={
                                    verificationForm.pre_activity_count
                                  }
                                  onChange={(e) =>
                                    setVerificationForm({
                                      ...verificationForm,
                                      pre_activity_count:
                                        e.target.value,
                                    })
                                  }
                                />

                              </div>


                              <div className="case-edit-field">

                                <label className="case-input-label">
                                  Post-Response Risk Score
                                </label>

                                <input
                                  className="case-input"
                                  type="number"
                                  min="0"
                                  max="100"
                                  step="0.1"
                                  value={
                                    verificationForm.post_risk_score
                                  }
                                  onChange={(e) =>
                                    setVerificationForm({
                                      ...verificationForm,
                                      post_risk_score:
                                        e.target.value,
                                    })
                                  }
                                />

                              </div>


                              <div className="case-edit-field">

                                <label className="case-input-label">
                                  Post-Response Activity Count
                                </label>

                                <input
                                  className="case-input"
                                  type="number"
                                  min="0"
                                  value={
                                    verificationForm.post_activity_count
                                  }
                                  onChange={(e) =>
                                    setVerificationForm({
                                      ...verificationForm,
                                      post_activity_count:
                                        e.target.value,
                                    })
                                  }
                                />

                              </div>

                            </div>


                            <div
                              className="case-edit-field"
                              style={{ marginTop: 14 }}
                            >

                              <label className="case-input-label">
                                Verification Evidence
                              </label>

                              <textarea
                                className="case-input"
                                rows={4}
                                placeholder="Describe the post-response evidence..."
                                value={
                                  verificationForm.evidence
                                }
                                onChange={(e) =>
                                  setVerificationForm({
                                    ...verificationForm,
                                    evidence:
                                      e.target.value,
                                  })
                                }
                              />

                            </div>


                            <div
                              className="case-edit-field"
                              style={{ marginTop: 14 }}
                            >

                              <label className="case-input-label">
                                Analyst Conclusion
                              </label>

                              <textarea
                                className="case-input"
                                rows={4}
                                placeholder="State whether the incident is resolved or requires escalation..."
                                value={
                                  verificationForm.analyst_conclusion
                                }
                                onChange={(e) =>
                                  setVerificationForm({
                                    ...verificationForm,
                                    analyst_conclusion:
                                      e.target.value,
                                  })
                                }
                              />

                            </div>


                            <div
                              style={{
                                display: "flex",
                                justifyContent:
                                  "flex-end",
                                marginTop: 14,
                              }}
                            >

                              <button
                                type="submit"
                                className="create-case-button"
                                disabled={
                                  verificationSaving ||
                                  !responses.some(
                                    (response) =>
                                      response.status ===
                                      "SIMULATED"
                                  )
                                }
                              >

                                <CheckCircle
                                  size={15}
                                />

                                {verificationSaving
                                  ? "Verifying..."
                                  : "Verify Response"}

                              </button>

                            </div>

                          </form>

                        </div>

                      )}

                    </div>

                  </section>


                </>

              )}


              {/* ==================================================
                  EDIT MODE
              ================================================== */}

              {editing && (

                <div className="case-edit-form">


                  {/* STATUS */}

                  <div className="case-edit-field">

                    <label className="case-input-label">
                      Status
                    </label>

                    <select
                      className="case-input"
                      value={
                        editForm.status
                      }
                      onChange={(e) =>
                        setEditForm({
                          ...editForm,
                          status:
                            e.target.value,
                        })
                      }
                    >

                      <option value="OPEN">
                        Open
                      </option>

                      <option value="IN_PROGRESS">
                        In Progress
                      </option>

                      <option value="CONTAINED">
                        Contained
                      </option>

                      <option value="RESOLVED">
                        Resolved
                      </option>

                      <option value="CLOSED">
                        Closed
                      </option>

                      <option value="FALSE_POSITIVE">
                        False Positive
                      </option>

                    </select>

                  </div>


                  {/* SEVERITY */}

                  <div className="case-edit-field">

                    <label className="case-input-label">
                      Severity
                    </label>

                    <select
                      className="case-input"
                      value={
                        editForm.severity
                      }
                      onChange={(e) =>
                        setEditForm({
                          ...editForm,
                          severity:
                            e.target.value,
                        })
                      }
                    >

                      <option value="LOW">
                        Low
                      </option>

                      <option value="MEDIUM">
                        Medium
                      </option>

                      <option value="HIGH">
                        High
                      </option>

                      <option value="CRITICAL">
                        Critical
                      </option>

                    </select>

                  </div>


                  {/* PRIORITY */}

                  <div className="case-edit-field">

                    <label className="case-input-label">
                      Priority
                    </label>

                    <select
                      className="case-input"
                      value={
                        editForm.priority
                      }
                      onChange={(e) =>
                        setEditForm({
                          ...editForm,
                          priority:
                            e.target.value,
                        })
                      }
                    >

                      <option value="LOW">
                        Low
                      </option>

                      <option value="MEDIUM">
                        Medium
                      </option>

                      <option value="HIGH">
                        High
                      </option>

                      <option value="CRITICAL">
                        Critical
                      </option>

                    </select>

                  </div>


                  {/* =================================================
                      ASSIGNED INVESTIGATOR
                      ADMIN ONLY
                  ================================================= */}

                  {isAdmin && (

                    <div className="case-edit-field">

                      <label className="case-input-label">
                        Assigned Investigator
                      </label>


                      <select
                        className="case-input"
                        value={
                          editForm.assigned_to
                        }
                        onChange={(e) =>
                          setEditForm({
                            ...editForm,
                            assigned_to:
                              e.target.value,
                          })
                        }
                      >

                        <option value="">
                          Unassigned
                        </option>


                        {analysts.map(
                          (analyst) => (

                            <option
                              key={
                                analyst.id
                              }
                              value={
                                String(
                                  analyst.id
                                )
                              }
                            >
                              {analyst.username}
                            </option>

                          )
                        )}

                      </select>


                      <p className="case-input-help">

                        {analysts.length > 0
                          ? "Only administrators can assign or change the investigator."
                          : "No active analysts are available."}

                      </p>

                    </div>

                  )}


                  {/* ACTIONS */}

                  <div className="case-modal-actions">

                    <button
                      className="case-cancel-button"
                      onClick={() =>
                        setEditing(false)
                      }
                      disabled={
                        saving
                      }
                    >
                      Cancel
                    </button>


                    <button
                      className="create-case-button"
                      onClick={
                        saveCase
                      }
                      disabled={
                        saving
                      }
                    >

                      {saving ? (

                        <>

                          <RefreshCw
                            size={15}
                            className="spin"
                          />

                          Saving...

                        </>

                      ) : (

                        <>

                          <Save
                            size={15}
                          />

                          Save Changes

                        </>

                      )}

                    </button>

                  </div>

                </div>

              )}

            </div>

          </div>

        </div>

      )}

    </div>

  );

};


export default Cases;