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
  Play,
  ShieldCheck,
  Ban,
  CheckCircle2,
  RotateCcw,
  GitBranch,
  FileText,
  Database,
  Pencil,
  Trash2,
} from "lucide-react";

import {
  getCases,
  getCaseDetails,
  createCaseFromInvestigation,
  updateCase,
  getAssignableUsers,
  getCaseEvidence,
  createCaseEvidence,
  updateCaseEvidence,
  deleteCaseEvidence,
  getCaseResponses,
  getCaseVerification,
  getCaseAIInvestigation,
  getCorrelations,
  getCorrelationDetails,
  getCorrelationExplanation,
  createCaseResponse,
  approveCaseResponse,
  rejectCaseResponse,
  createCaseVerification,
} from "../services/api";

import CaseIncidentReports from "../components/CaseIncidentReports";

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

  const [activeCommandTab, setActiveCommandTab] =
    useState("overview");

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
      title: "",
      description: "",
      attack_type: "",
      status: "",
      severity: "",
      priority: "",
      assigned_to: "",
    });

  // ============================================================
  // RESPONSE & VERIFICATION STATE
  // ============================================================

  const [responseForm, setResponseForm] = useState({
    action: "",
    target: "",
    reason: "",
  });

  const [responseRecord, setResponseRecord] = useState(null);

  const [verificationForm, setVerificationForm] = useState({
    postRiskScore: "",
    postActivityCount: "",
    evidence: "",
    analystConclusion: "",
  });

  const [verificationRecord, setVerificationRecord] = useState(null);

  const [responseError, setResponseError] = useState("");
  const [responseSaving, setResponseSaving] = useState(false);
  const [verificationSaving, setVerificationSaving] = useState(false);

  // ============================================================
  // INCIDENT RECONSTRUCTION / TIMELINE STATE
  // ============================================================

  const [caseEvidence, setCaseEvidence] = useState([]);
  const [evidenceForm, setEvidenceForm] = useState({
    evidence_type: "NETWORK",
    source: "Analyst observation",
    relevance: "HIGH",
    related_event_id: "",
    record_id: "",
    correlation_id: "",
    event_timestamp: "",
    observed_evidence: "",
    analyst_interpretation: "",
  });
  const [evidenceSaving, setEvidenceSaving] = useState(false);
  const [editingEvidenceId, setEditingEvidenceId] = useState(null);
  const [deletingEvidenceId, setDeletingEvidenceId] = useState(null);
  const [evidenceError, setEvidenceError] = useState("");
  const [evidenceSuccess, setEvidenceSuccess] = useState("");
  const [caseResponses, setCaseResponses] = useState([]);
  const [caseVerification, setCaseVerification] = useState(null);
  const [reconstructionLoading, setReconstructionLoading] = useState(false);
  const [reconstructionError, setReconstructionError] = useState("");

  // EVENT CORRELATION STATE
  const [caseCorrelation, setCaseCorrelation] = useState(null);
  const [correlationDetails, setCorrelationDetails] = useState(null);
  const [correlationExplanation, setCorrelationExplanation] = useState(null);
  const [correlationLoading, setCorrelationLoading] = useState(false);
  const [correlationDetailsLoading, setCorrelationDetailsLoading] = useState(false);
  const [correlationExplanationLoading, setCorrelationExplanationLoading] = useState(false);
  const [correlationError, setCorrelationError] = useState("");

  // ============================================================
  // AI INVESTIGATION STATE
  // ============================================================

  const [aiInvestigation, setAiInvestigation] = useState(null);
  const [aiInvestigationLoading, setAiInvestigationLoading] = useState(false);
  const [aiInvestigationError, setAiInvestigationError] = useState("");
  const [aiQuestion, setAiQuestion] = useState("");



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
  // LOAD INCIDENT RECONSTRUCTION DATA
  // ============================================================

  const loadReconstructionData = async (caseId) => {

    if (!caseId) {
      return;
    }

    try {

      setReconstructionLoading(true);
      setReconstructionError("");

      const [
        evidenceResult,
        responsesResult,
        verificationResult,
      ] = await Promise.allSettled([
        getCaseEvidence(caseId),
        getCaseResponses(caseId),
        getCaseVerification(caseId),
      ]);

      if (evidenceResult.status === "fulfilled") {

        const evidenceData =
          evidenceResult.value || {};

        setCaseEvidence(
          Array.isArray(evidenceData.evidence)
            ? evidenceData.evidence
            : []
        );

      } else {

        setCaseEvidence([]);

      }

      if (responsesResult.status === "fulfilled") {

        const responseData =
          responsesResult.value || {};

        const responseList =
          Array.isArray(responseData.responses)
            ? responseData.responses
            : responseData.response
              ? [responseData.response]
              : [];

        setCaseResponses(responseList);

        const completedResponse = responseList.find((item) =>
          ["SIMULATED", "REJECTED"].includes(
            String(item?.status || "").toUpperCase()
          )
        );
        setResponseRecord(completedResponse || null);

      } else {

        setCaseResponses([]);
        setResponseRecord(null);

      }

      if (verificationResult.status === "fulfilled") {

        const verificationData =
          verificationResult.value || {};

        const savedVerification =
          verificationData.verification ||
          verificationData.record ||
          null;
        setCaseVerification(savedVerification);
        setVerificationRecord(savedVerification);

      } else {

        setCaseVerification(null);
        setVerificationRecord(null);

      }

      const failedRequests = [
        evidenceResult,
        responsesResult,
        verificationResult,
      ].filter(
        (result) =>
          result.status === "rejected"
      );

      if (failedRequests.length === 3) {

        setReconstructionError(
          "Incident reconstruction data could not be loaded."
        );

      } else if (failedRequests.length > 0) {

        setReconstructionError(
          "Some reconstruction records are unavailable. The timeline only shows records successfully retrieved from TraceX."
        );

      }

    } catch (err) {

      console.error(
        "Failed to load incident reconstruction data:",
        err
      );

      setReconstructionError(
        "Incident reconstruction data could not be loaded."
      );

    } finally {

      setReconstructionLoading(false);

    }

  };



  // ============================================================
  // LOAD CASE-LINKED EVENT CORRELATION
  // ============================================================

  const loadCaseCorrelation = async (caseData) => {
    const detectionId = caseData?.detection_result_id;

    setCaseCorrelation(null);
    setCorrelationDetails(null);
    setCorrelationExplanation(null);
    setCorrelationError("");

    if (!detectionId) {
      setCorrelationError("This case has no linked detection record, so a matching correlation group cannot be identified.");
      return;
    }

    try {
      setCorrelationLoading(true);

      const data = await getCorrelations(100, 0);
      const groups = Array.isArray(data?.correlations) ? data.correlations : [];
      const matchingGroup = groups.find((group) => {
        const sequence = Array.isArray(group?.attack_sequence) ? group.attack_sequence : [];
        const sequenceMatch = sequence.some(
          (event) => String(event?.event_id) === String(detectionId)
        );

        const eventIds = Array.isArray(group?.event_ids) ? group.event_ids : [];
        const eventIdMatch = eventIds.some(
          (eventId) => String(eventId) === String(detectionId)
        );

        return sequenceMatch || eventIdMatch;
      });

      if (!matchingGroup) {
        setCorrelationError(
          `No correlation group among the latest ${groups.length ? "retrieved" : "available"} groups contains detection #${detectionId}. This does not mean the detection is harmless; it means no matching group was returned by the correlation engine.`
        );
        return;
      }

      setCaseCorrelation(matchingGroup);
    } catch (err) {
      console.error("Failed to load case event correlation:", err);
      setCorrelationError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        "Unable to retrieve event correlation from the backend."
      );
    } finally {
      setCorrelationLoading(false);
    }
  };

  const loadCorrelationDetails = async () => {
    if (!caseCorrelation?.correlation_id) return;

    try {
      setCorrelationDetailsLoading(true);
      setCorrelationError("");
      const data = await getCorrelationDetails(caseCorrelation.correlation_id);
      setCorrelationDetails(data);
    } catch (err) {
      console.error("Failed to load correlation details:", err);
      setCorrelationError(
        err?.response?.data?.error ||
        "Unable to retrieve correlation details."
      );
    } finally {
      setCorrelationDetailsLoading(false);
    }
  };

  const loadCorrelationExplanation = async () => {
    if (!caseCorrelation?.correlation_id) return;

    try {
      setCorrelationExplanationLoading(true);
      setCorrelationError("");
      const data = await getCorrelationExplanation(caseCorrelation.correlation_id);
      setCorrelationExplanation(data);
    } catch (err) {
      console.error("Failed to load correlation explanation:", err);
      setCorrelationError(
        err?.response?.data?.error ||
        "Unable to generate the correlation explanation."
      );
    } finally {
      setCorrelationExplanationLoading(false);
    }
  };


  // ============================================================
  // INCIDENT COMMAND CENTER NAVIGATION
  // ============================================================

  const navigateCommandTab = (tab) => {
    setActiveCommandTab(tab);

    const section = document.getElementById(
      `command-section-${tab}`
    );

    if (section) {
      section.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }
  };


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

      setActiveCommandTab("overview");
      setCaseEvidence([]);
      setEditingEvidenceId(null);
      setDeletingEvidenceId(null);
      setEvidenceError("");
      setEvidenceSuccess("");
      setCaseResponses([]);
      setCaseVerification(null);
      setCaseCorrelation(null);
      setCorrelationDetails(null);
      setCorrelationExplanation(null);
      setCorrelationError("");
      setResponseRecord(null);
      setVerificationRecord(null);
      setResponseError("");
      setAiInvestigation(null);
      setAiInvestigationError("");
      setAiQuestion("");

      await loadReconstructionData(
        caseId
      );

      await loadCaseCorrelation(caseData);

      setEditForm({

        title: caseData?.title || "",
        description: caseData?.description || "",
        attack_type: caseData?.attack_type || "",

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

  // ============================================================
  // ADD / UPDATE / DELETE CASE EVIDENCE
  // ============================================================

  const resetEvidenceForm = () => {
    setEditingEvidenceId(null);
    setEvidenceForm({
      evidence_type: "NETWORK",
      source: "Analyst observation",
      relevance: "HIGH",
      related_event_id: "",
      record_id: "",
      correlation_id: "",
      event_timestamp: "",
      observed_evidence: "",
      analyst_interpretation: "",
    });
    setEvidenceError("");
  };

  const startEditingEvidence = (item) => {
    setEditingEvidenceId(item.id);
    setEvidenceError("");
    setEvidenceSuccess("");

    let localTimestamp = "";
    if (item.event_timestamp) {
      const parsed = new Date(item.event_timestamp);
      if (!Number.isNaN(parsed.getTime())) {
        const local = new Date(parsed.getTime() - parsed.getTimezoneOffset() * 60000);
        localTimestamp = local.toISOString().slice(0, 16);
      }
    }

    setEvidenceForm({
      evidence_type: item.evidence_type || "OTHER",
      source: item.source || "",
      relevance: item.relevance || "MEDIUM",
      related_event_id: item.related_event_id || "",
      record_id: item.record_id || "",
      correlation_id: item.correlation_id || "",
      event_timestamp: localTimestamp,
      observed_evidence: item.observed_evidence || "",
      analyst_interpretation: item.analyst_interpretation || "",
    });

    setActiveCommandTab("evidence");
    document.getElementById("command-section-evidence")?.scrollIntoView({
      behavior: "smooth",
      block: "start",
    });
  };

  const saveCaseEvidence = async (event) => {
    event.preventDefault();

    if (!selectedCase?.id) {
      setEvidenceError("Open a case before saving evidence.");
      return;
    }

    if (!evidenceForm.source.trim() || !evidenceForm.observed_evidence.trim()) {
      setEvidenceError("Evidence source and observed evidence are required.");
      return;
    }

    try {
      setEvidenceSaving(true);
      setEvidenceError("");
      setEvidenceSuccess("");

      const payload = {
        ...evidenceForm,
        source: evidenceForm.source.trim(),
        related_event_id: evidenceForm.related_event_id.trim(),
        record_id: evidenceForm.record_id.trim(),
        correlation_id: evidenceForm.correlation_id.trim(),
        observed_evidence: evidenceForm.observed_evidence.trim(),
        analyst_interpretation: evidenceForm.analyst_interpretation.trim(),
        event_timestamp: evidenceForm.event_timestamp
          ? new Date(evidenceForm.event_timestamp).toISOString()
          : "",
      };

      if (editingEvidenceId) {
        await updateCaseEvidence(
          selectedCase.id,
          editingEvidenceId,
          payload
        );
        setEvidenceSuccess("Evidence updated successfully.");
      } else {
        await createCaseEvidence(selectedCase.id, payload);
        setEvidenceSuccess("Evidence added and saved successfully.");
      }

      await loadReconstructionData(selectedCase.id);
      const refreshed = await getCaseDetails(selectedCase.id);
      if (refreshed?.case) setSelectedCase(refreshed.case);

      resetEvidenceForm();
    } catch (err) {
      console.error("Failed to save case evidence:", err);
      setEvidenceError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        err?.message ||
        "Unable to save evidence. Please try again."
      );
    } finally {
      setEvidenceSaving(false);
    }
  };

  const removeCaseEvidence = async (item) => {
    if (!selectedCase?.id || !item?.id) return;

    const confirmed = window.confirm(
      "Delete this evidence record? This action cannot be undone."
    );
    if (!confirmed) return;

    try {
      setDeletingEvidenceId(item.id);
      setEvidenceError("");
      setEvidenceSuccess("");

      await deleteCaseEvidence(selectedCase.id, item.id);
      await loadReconstructionData(selectedCase.id);

      if (editingEvidenceId === item.id) {
        resetEvidenceForm();
      }

      setEvidenceSuccess("Evidence deleted successfully.");
    } catch (err) {
      console.error("Failed to delete case evidence:", err);
      setEvidenceError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        err?.message ||
        "Unable to delete evidence. Please try again."
      );
    } finally {
      setDeletingEvidenceId(null);
    }
  };


  // ============================================================
  // RUN AI INVESTIGATION
  // ============================================================

  const runAIInvestigation = async (question = "") => {
    if (!selectedCase?.id) {
      setAiInvestigationError("Open a case before starting an AI investigation.");
      return;
    }

    try {
      setAiInvestigationLoading(true);
      setAiInvestigationError("");

      const response = await getCaseAIInvestigation(
        selectedCase.id,
        String(question || "").trim()
      );

      // Support both API helpers that return response.data directly
      // and helpers that return the complete Axios response.
      const payload = response?.data ?? response;

      if (!payload || typeof payload !== "object") {
        throw new Error("The AI investigation endpoint returned an invalid response.");
      }

      // Some backend versions wrap the investigation in `result`.
      const investigation =
        payload.investigation ||
        payload.result ||
        payload;

      setAiInvestigation({
        ...investigation,
        summary:
          investigation.summary ||
          investigation.investigation_summary ||
          payload.summary ||
          payload.investigation_summary ||
          "",
        findings: Array.isArray(investigation.findings)
          ? investigation.findings
          : Array.isArray(payload.findings)
            ? payload.findings
            : [],
        recommended_next_steps: Array.isArray(
          investigation.recommended_next_steps
        )
          ? investigation.recommended_next_steps
          : Array.isArray(payload.recommended_next_steps)
            ? payload.recommended_next_steps
            : [],
        limitations:
          investigation.limitations ??
          payload.limitations ??
          [],
        metadata:
          investigation.metadata ||
          payload.metadata ||
          {},
        grounding:
          investigation.grounding ||
          payload.grounding ||
          "",
        mode:
          investigation.mode ||
          payload.mode ||
          "",
        llm_status:
          investigation.llm_status ||
          payload.llm_status ||
          "",
      });
    } catch (err) {
      console.error("AI Investigation failed:", err);

      setAiInvestigationError(
        err?.response?.data?.error ||
        err?.response?.data?.detail ||
        err?.message ||
        "Unable to run AI investigation. Check the backend server and try again."
      );
    } finally {
      setAiInvestigationLoading(false);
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

      title: selectedCase.title || "",
      description: selectedCase.description || "",
      attack_type: selectedCase.attack_type || "",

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

        title: editForm.title.trim(),
        description: editForm.description.trim(),
        attack_type: editForm.attack_type.trim(),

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
  // CONTROLLED RESPONSE
  // ============================================================

  const getApiError = (err, fallback) =>
    err?.response?.data?.error ||
    err?.response?.data?.detail ||
    err?.message ||
    fallback;

  // Create a proposal first, then persist approval/simulation.
  const approveResponse = async () => {
    if (!selectedCase?.id) return;

    if (!responseForm.action || !responseForm.target.trim() || !responseForm.reason.trim()) {
      setResponseError("Action, target and reason are required before approval.");
      return;
    }

    try {
      setResponseSaving(true);
      setResponseError("");

      const proposalResult = await createCaseResponse(selectedCase.id, {
        action: responseForm.action,
        target: responseForm.target.trim(),
        reason: responseForm.reason.trim(),
      });

      const proposal = proposalResult?.response || proposalResult?.data?.response;
      if (!proposal?.id) throw new Error("The backend did not return a response ID.");

      const approvalResult = await approveCaseResponse(selectedCase.id, proposal.id);
      const approved = approvalResult?.response || approvalResult?.data?.response;
      if (!approved?.id) throw new Error("The backend did not return the approved response.");

      setResponseRecord(approved);
      await loadReconstructionData(selectedCase.id);
      await loadCases();
    } catch (err) {
      console.error("Response approval failed:", err);
      setResponseError(getApiError(err, "Unable to approve and simulate the response."));
    } finally {
      setResponseSaving(false);
    }
  };

  // Rejection is also persisted: create PROPOSED, then reject with a reason.
  const rejectResponse = async () => {
    if (!selectedCase?.id) return;

    if (!responseForm.action || !responseForm.target.trim() || !responseForm.reason.trim()) {
      setResponseError("Action, target and rejection reason are required.");
      return;
    }

    try {
      setResponseSaving(true);
      setResponseError("");

      const proposalResult = await createCaseResponse(selectedCase.id, {
        action: responseForm.action,
        target: responseForm.target.trim(),
        reason: responseForm.reason.trim(),
      });

      const proposal = proposalResult?.response || proposalResult?.data?.response;
      if (!proposal?.id) throw new Error("The backend did not return a response ID.");

      const rejectionResult = await rejectCaseResponse(
        selectedCase.id,
        proposal.id,
        `Rejected by analyst: ${responseForm.reason.trim()}`
      );
      const rejected = rejectionResult?.response || rejectionResult?.data?.response;
      if (!rejected?.id) throw new Error("The backend did not return the rejected response.");

      setResponseRecord(rejected);
      await loadReconstructionData(selectedCase.id);
      await loadCases();
    } catch (err) {
      console.error("Response rejection failed:", err);
      setResponseError(getApiError(err, "Unable to save the response rejection."));
    } finally {
      setResponseSaving(false);
    }
  };

  const resetResponse = () => {
    setResponseRecord(null);
    setResponseError("");
    setResponseForm({ action: "", target: "", reason: "" });
    setVerificationRecord(null);
    setVerificationForm({
      postRiskScore: "",
      postActivityCount: "",
      evidence: "",
      analystConclusion: "",
    });
  };

  // Verification is accepted only for a backend-approved SIMULATED response.
  const runVerification = async () => {
    if (!selectedCase?.id) return;

    if (!responseRecord?.id || String(responseRecord.status || "").toUpperCase() !== "SIMULATED") {
      setResponseError("Only an approved and simulated response can be verified.");
      return;
    }

    if (
      verificationForm.postRiskScore === "" ||
      verificationForm.postActivityCount === "" ||
      !verificationForm.evidence.trim()
    ) {
      setResponseError("Post-response risk, activity count and verification evidence are required.");
      return;
    }

    const preRisk = Number(selectedCase.risk_score ?? 0);
    const postRisk = Number(verificationForm.postRiskScore);
    const preActivity = Number(
      caseCorrelation?.event_count ??
      caseCorrelation?.attack_sequence?.length ??
      (selectedCase.detection_result_id ? 1 : 0)
    );
    const postActivity = Number(verificationForm.postActivityCount);

    if (
      !Number.isFinite(preRisk) || !Number.isFinite(postRisk) ||
      postRisk < 0 || postRisk > 100 ||
      !Number.isFinite(preActivity) || !Number.isFinite(postActivity) ||
      preActivity < 0 || postActivity < 0
    ) {
      setResponseError("Enter valid risk scores (0–100) and non-negative activity counts.");
      return;
    }

    try {
      setVerificationSaving(true);
      setResponseError("");

      const result = await createCaseVerification(selectedCase.id, {
        response_id: responseRecord.id,
        pre_risk_score: preRisk,
        pre_activity_count: preActivity,
        post_risk_score: postRisk,
        post_activity_count: postActivity,
        evidence: verificationForm.evidence.trim(),
        analyst_conclusion:
          verificationForm.analystConclusion.trim() ||
          "Analyst verification recorded from supplied post-response evidence.",
      });

      const saved = result?.verification || result?.data?.verification;
      if (!saved?.id) throw new Error("The backend did not return the saved verification.");

      setVerificationRecord(saved);
      setCaseVerification(saved);
      await loadReconstructionData(selectedCase.id);
      await loadCases();

      const latestCase = await getCaseDetails(selectedCase.id);
      if (latestCase?.case) setSelectedCase(latestCase.case);
    } catch (err) {
      console.error("Response verification failed:", err);
      setResponseError(getApiError(err, "Unable to save response verification."));
    } finally {
      setVerificationSaving(false);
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
  // INCIDENT RECONSTRUCTION HELPERS
  // ============================================================

  const buildIncidentTimeline = () => {

    if (!selectedCase) {
      return [];
    }

    const timeline = [];

    const addEvent = (
      timestamp,
      type,
      title,
      description,
      metadata = {}
    ) => {

      if (!timestamp) {
        return;
      }

      timeline.push({
        id: `${type}-${timestamp}-${timeline.length}`,
        timestamp,
        type,
        title,
        description,
        metadata,
      });

    };

    addEvent(
      selectedCase.created_at,
      "CASE",
      "Incident case created",
      `${selectedCase.created_by?.username || "Unknown user"} created ${selectedCase.case_number || "this case"}.`,
      {
        status: formatStatus(
          selectedCase.status
        ),
      }
    );

    if (selectedCase.detection_result_id) {

      addEvent(
        selectedCase.detection?.detection_timestamp || selectedCase.created_at,
        "DETECTION",
        "Detection linked to case",
        `Detection / investigation #${selectedCase.detection_result_id} is linked to this incident.`,
        {
          detectionId:
            selectedCase.detection_result_id,
        }
      );

    }

    caseEvidence.forEach((item) => {

      const timestamp =
        item.event_timestamp ||
        item.created_at;

      const evidenceLabel =
        item.evidence_type
          ? formatStatus(
            item.evidence_type
          )
          : "Evidence";

      const source =
        item.source ||
        "Unknown source";

      addEvent(
        timestamp,
        "EVIDENCE",
        `${evidenceLabel} evidence recorded`,
        `${source}: ${item.observed_evidence || "Observed evidence recorded without a description."}`,
        {
          relevance:
            formatStatus(
              item.relevance
            ),
          evidenceId:
            item.id,
          recordId:
            item.record_id,
          correlationId:
            item.correlation_id,
        }
      );

    });

    caseResponses.forEach((item) => {

      if (item.proposed_at) {

        addEvent(
          item.proposed_at,
          "RESPONSE",
          "Response proposed",
          `${formatStatus(item.action || "Response")} proposed for ${item.target || "the specified target"}.`,
          {
            status:
              formatStatus(
                item.status
              ),
            responseId:
              item.id,
          }
        );

      }

      if (item.approved_at) {

        addEvent(
          item.approved_at,
          "RESPONSE",
          "Response approved",
          `Analyst approval recorded for ${item.target || "the specified target"}.`,
          {
            status:
              formatStatus(
                item.status
              ),
            responseId:
              item.id,
          }
        );

      }

      if (item.rejected_at) {

        addEvent(
          item.rejected_at,
          "RESPONSE",
          "Response rejected",
          `The proposed response for ${item.target || "the specified target"} was rejected.`,
          {
            status: "Rejected",
            responseId:
              item.id,
          }
        );

      }

      if (item.completed_at) {

        addEvent(
          item.completed_at,
          "RESPONSE",
          "Response completed",
          `Response processing was recorded as completed for ${item.target || "the specified target"}.`,
          {
            status:
              formatStatus(
                item.status
              ),
            responseId:
              item.id,
          }
        );

      }

    });

    if (caseVerification?.verified_at) {

      addEvent(
        caseVerification.verified_at,
        "VERIFICATION",
        "Post-response verification recorded",
        `Verification concluded with status ${formatStatus(caseVerification.verification_status || caseVerification.outcome || "Recorded")}.`,
        {
          verificationStatus:
            formatStatus(
              caseVerification.verification_status ||
              caseVerification.outcome
            ),
        }
      );

    }

    if (
      selectedCase.updated_at &&
      selectedCase.updated_at !==
      selectedCase.created_at
    ) {

      addEvent(
        selectedCase.updated_at,
        "CASE",
        "Incident case updated",
        `The case was last updated with status ${formatStatus(selectedCase.status)}.`,
        {
          status:
            formatStatus(
              selectedCase.status
            ),
        }
      );

    }

    return timeline.sort(
      (a, b) =>
        new Date(a.timestamp) -
        new Date(b.timestamp)
    );

  };


  const getTimelineIcon = (
    type
  ) => {

    switch (type) {

      case "DETECTION":
        return (
          <ShieldAlert size={16} />
        );

      case "EVIDENCE":
        return (
          <FileText size={16} />
        );

      case "RESPONSE":
        return (
          <ShieldCheck size={16} />
        );

      case "VERIFICATION":
        return (
          <CheckCircle2 size={16} />
        );

      default:
        return (
          <Activity size={16} />
        );

    }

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

                  {/* ==================================================
                      INCIDENT COMMAND CENTER
                  ================================================== */}

                  <style>{`
                    .incident-command {
                      display: flex;
                      flex-direction: column;

                      gap: 18px;
                    }

                    .incident-command-header {
                      display: flex;
                      justify-content: space-between;
                      gap: 18px;
                      padding: 20px;
                      border: 1px solid rgba(255, 60, 60, 0.28);
                      border-radius: 14px;
                      background: linear-gradient(135deg, rgba(20, 20, 22, 0.98), rgba(10, 10, 12, 0.98));
                      box-shadow: 0 0 30px rgba(255, 0, 0, 0.08);
                    }

                    .incident-command-header-left {
                      display: flex;
                      align-items: flex-start;
                      gap: 14px;
                    }

                    .incident-command-icon {
                      width: 44px;
                      height: 44px;
                      display: grid;
                      place-items: center;
                      border-radius: 10px;
                      color: #ff4d4d;
                      background: rgba(255, 40, 40, 0.10);
                      border: 1px solid rgba(255, 60, 60, 0.28);
                    }

                    .incident-command-eyebrow {
                      color: #ff5a5a;
                      font-size: 10px;
                      font-weight: 800;
                      letter-spacing: 1.8px;
                      margin-bottom: 5px;
                    }

                    .incident-command-title {
                      margin: 0;
                      font-size: 22px;
                      color: #f5f5f5;
                    }

                    .incident-command-subtitle {
                      margin: 6px 0 0;
                      color: #9b9b9f;
                      font-size: 12px;
                    }

                    .incident-command-status {
                      display: flex;
                      align-items: center;
                      gap: 8px;
                      align-self: flex-start;
                      padding: 8px 12px;
                      border-radius: 999px;
                      border: 1px solid rgba(255, 255, 255, 0.10);
                      background: rgba(255, 255, 255, 0.04);
                      color: #f1f1f1;
                      font-size: 11px;
                      font-weight: 800;
                      text-transform: uppercase;
                    }

                    .incident-command-status-dot {
                      width: 7px;
                      height: 7px;
                      border-radius: 50%;
                      background: #ff4d4d;
                      box-shadow: 0 0 10px rgba(255, 50, 50, 0.8);
                    }

                    .incident-summary-grid {
                      display: grid;
                      grid-template-columns: repeat(4, minmax(0, 1fr));
                      gap: 12px;
                    }

                    .incident-summary-card {
                      min-height: 86px;
                      padding: 15px;
                      border-radius: 12px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #111113;
                    }

                    .incident-summary-label {
                      color: #858589;
                      font-size: 10px;
                      font-weight: 800;
                      letter-spacing: 1px;
                      text-transform: uppercase;
                    }

                    .incident-summary-value {
                      margin-top: 8px;
                      color: #f4f4f4;
                      font-size: 19px;
                      font-weight: 800;
                    }

                    .incident-summary-value.red {
                      color: #ff5a5a;
                    }

                    .incident-summary-value.orange {
                      color: #ff9f43;
                    }

                    .incident-command-nav {
                      display: grid;
                      grid-template-columns: repeat(7, minmax(0, 1fr));
                      gap: 7px;
                      padding: 7px;
                      background: #0e0e10;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                      border-radius: 10px;
                    }

                    .incident-command-nav button {
                      padding: 9px 7px;
                      text-align: center;
                      color: #88888d;
                      font-size: 9px;
                      font-weight: 800;
                      letter-spacing: 0.8px;
                      text-transform: uppercase;
                      border-radius: 7px;
                      border: 1px solid transparent;
                      background: transparent;
                      cursor: pointer;
                      transition: background 0.18s ease, color 0.18s ease, border-color 0.18s ease;
                    }

                    .incident-command-nav button:hover {
                      color: #fff;
                      background: rgba(255, 255, 255, 0.05);
                    }

                    .incident-command-nav button.active {
                      color: #fff;
                      background: rgba(255, 40, 40, 0.12);
                      border: 1px solid rgba(255, 60, 60, 0.20);
                    }

                    .command-section {
                      padding: 18px;
                      border-radius: 13px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #111113;
                    }

                    .command-section-header {
                      display: flex;
                      justify-content: space-between;
                      align-items: center;
                      gap: 12px;
                      margin-bottom: 15px;
                    }

                    .command-section-header h3 {
                      margin: 0;
                      color: #f2f2f2;
                      font-size: 14px;
                    }

                    .command-section-header p {
                      margin: 4px 0 0;
                      color: #77777b;
                      font-size: 10px;
                    }

                    .command-section-badge {
                      color: #ff6464;
                      font-size: 9px;
                      font-weight: 800;
                      letter-spacing: 1px;
                      text-transform: uppercase;
                    }

                    .command-overview-grid,
                    .evidence-grid,
                    .ml-analysis-grid,
                    .diagnosis-grid {
                      display: grid;
                      grid-template-columns: repeat(2, minmax(0, 1fr));
                      gap: 12px;
                    }

                    .command-info-card,
                    .evidence-card,
                    .ml-card,
                    .diagnosis-card {
                      padding: 14px;
                      border-radius: 10px;
                      background: #0d0d0f;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                    }

                    .command-info-card span,
                    .evidence-card span,
                    .ml-card span,
                    .diagnosis-card span {
                      display: block;
                      color: #77777b;
                      font-size: 9px;
                      font-weight: 800;
                      letter-spacing: 0.9px;
                      text-transform: uppercase;
                      margin-bottom: 6px;
                    }

                    .command-info-card strong,
                    .evidence-card strong,
                    .ml-card strong,
                    .diagnosis-card strong {
                      color: #ededed;
                      font-size: 12px;
                    }

                    .command-description {
                      margin-top: 12px;
                      padding: 14px;
                      border-left: 2px solid #ff4040;
                      background: rgba(255, 40, 40, 0.04);
                      color: #bdbdc1;
                      font-size: 11px;
                      line-height: 1.6;
                    }

                    .evidence-observation-note {
                      margin-top: 12px;
                      padding: 10px 12px;
                      border: 1px dashed rgba(255, 255, 255, 0.13);
                      border-radius: 8px;
                      color: #8f8f94;
                      font-size: 10px;
                      line-height: 1.5;
                    }

                    .command-timeline {
                      display: flex;
                      flex-direction: column;
                      gap: 0;
                    }

                    .timeline-item {
                      display: grid;
                      grid-template-columns: 12px 120px 1fr;
                      gap: 12px;
                      align-items: start;
                      min-height: 54px;
                    }

                    .timeline-marker {
                      width: 9px;
                      height: 9px;
                      margin-top: 4px;
                      border-radius: 50%;
                      background: #ff4747;
                      box-shadow: 0 0 10px rgba(255, 50, 50, 0.5);
                    }

                    .timeline-time {
                      color: #77777b;
                      font-size: 9px;
                    }

                    .timeline-content strong {
                      display: block;
                      color: #e9e9e9;
                      font-size: 11px;
                    }

                    .timeline-content span {
                      display: block;
                      margin-top: 3px;
                      color: #858589;
                      font-size: 10px;
                    }

                    .correlation-flow {
                      display: flex;
                      align-items: center;
                      gap: 8px;
                      overflow-x: auto;
                      padding: 4px 0 8px;
                    }

                    .correlation-node {
                      min-width: 130px;
                      padding: 12px;
                      border-radius: 9px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #0d0d0f;
                    }

                    .correlation-node small {
                      display: block;
                      color: #77777b;
                      font-size: 8px;
                      text-transform: uppercase;
                      letter-spacing: 0.8px;
                    }

                    .correlation-node strong {
                      display: block;
                      margin-top: 5px;
                      color: #ededed;
                      font-size: 10px;
                    }

                    .correlation-arrow {
                      color: #ff4d4d;
                      font-size: 15px;
                    }

                    .correlation-warning {
                      margin-top: 10px;
                      color: #8d8d92;
                      font-size: 9px;
                      line-height: 1.5;
                    }

                    .diagnosis-card.full {
                      grid-column: 1 / -1;
                    }

                    .command-placeholder {
                      padding: 14px;
                      border: 1px dashed rgba(255, 255, 255, 0.12);
                      border-radius: 9px;
                      color: #88888d;
                      background: rgba(255, 255, 255, 0.015);
                      font-size: 10px;
                      line-height: 1.6;
                    }

                    .ai-investigation-workspace {
                      display: flex;
                      flex-direction: column;
                      gap: 12px;
                    }

                    .ai-investigation-card {
                      padding: 16px;
                      border-radius: 11px;
                      border: 1px solid rgba(255, 70, 70, 0.18);
                      background: #0d0d0f;
                    }

                    .ai-investigation-header {
                      display: flex;
                      align-items: flex-start;
                      justify-content: space-between;
                      gap: 12px;
                    }

                    .ai-investigation-title {
                      display: flex;
                      align-items: flex-start;
                      gap: 10px;
                    }

                    .ai-investigation-title > svg {
                      color: #ff5555;
                      margin-top: 2px;
                      flex: 0 0 auto;
                    }

                    .ai-investigation-title strong {
                      display: block;
                      color: #f2f2f2;
                      font-size: 12px;
                    }

                    .ai-investigation-title span {
                      display: block;
                      margin-top: 4px;
                      color: #77777b;
                      font-size: 10px;
                      line-height: 1.5;
                    }

                    .ai-investigation-status {
                      padding: 5px 8px;
                      border-radius: 999px;
                      border: 1px solid rgba(255, 70, 70, 0.24);
                      background: rgba(255, 45, 45, 0.07);
                      color: #ff6666;
                      font-size: 8px;
                      font-weight: 800;
                      letter-spacing: 0.8px;
                      text-transform: uppercase;
                      white-space: nowrap;
                    }

                    .ai-question-row {
                      display: flex;
                      gap: 9px;
                      align-items: stretch;
                      margin-top: 14px;
                    }

                    .ai-question-input {
                      flex: 1;
                      min-height: 42px;
                      resize: vertical;
                      box-sizing: border-box;
                      padding: 10px 11px;
                      border: 1px solid rgba(255, 255, 255, 0.10);
                      border-radius: 8px;
                      background: #141416;
                      color: #f4f4f4;
                      outline: none;
                      font-size: 11px;
                      font-family: inherit;
                      line-height: 1.5;
                    }

                    .ai-question-input:focus {
                      border-color: rgba(255, 70, 70, 0.55);
                      box-shadow: 0 0 0 3px rgba(255, 40, 40, 0.06);
                    }

                    .ai-run-button,
                    .ai-ask-button {
                      display: inline-flex;
                      align-items: center;
                      justify-content: center;
                      gap: 7px;
                      min-height: 42px;
                      padding: 9px 13px;
                      border-radius: 8px;
                      border: 1px solid rgba(255, 70, 70, 0.42);
                      background: rgba(255, 45, 45, 0.11);
                      color: #fff;
                      cursor: pointer;
                      font-size: 10px;
                      font-weight: 800;
                      white-space: nowrap;
                    }

                    .ai-run-button:disabled,
                    .ai-ask-button:disabled {
                      opacity: 0.55;
                      cursor: not-allowed;
                    }

                    .ai-results {
                      display: flex;
                      flex-direction: column;
                      gap: 10px;
                      margin-top: 14px;
                    }

                    .ai-result-block {
                      padding: 13px;
                      border-radius: 9px;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                      background: #111113;
                    }

                    .ai-result-block > span {
                      display: block;
                      margin-bottom: 6px;
                      color: #77777b;
                      font-size: 8px;
                      font-weight: 800;
                      letter-spacing: 0.9px;
                      text-transform: uppercase;
                    }

                    .ai-result-block p {
                      margin: 0;
                      color: #c7c7cb;
                      font-size: 10px;
                      line-height: 1.6;
                    }

                    .ai-result-list {
                      margin: 0;
                      padding-left: 18px;
                      color: #c7c7cb;
                      font-size: 10px;
                      line-height: 1.7;
                    }

                    .ai-result-list li + li {
                      margin-top: 4px;
                    }

                    .ai-grounding-grid {
                      display: grid;
                      grid-template-columns: repeat(3, minmax(0, 1fr));
                      gap: 8px;
                    }

                    .ai-grounding-item {
                      padding: 10px;
                      border-radius: 8px;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                      background: #0d0d0f;
                    }

                    .ai-grounding-item span {
                      display: block;
                      color: #77777b;
                      font-size: 8px;
                      font-weight: 800;
                      letter-spacing: 0.7px;
                      text-transform: uppercase;
                    }

                    .ai-grounding-item strong {
                      display: block;
                      margin-top: 5px;
                      color: #e9e9e9;
                      font-size: 10px;
                      word-break: break-word;
                    }

                    .ai-empty-state {
                      padding: 14px;
                      border: 1px dashed rgba(255, 255, 255, 0.12);
                      border-radius: 9px;
                      color: #88888d;
                      background: rgba(255, 255, 255, 0.015);
                      font-size: 10px;
                      line-height: 1.6;
                    }

                    .ai-investigation-error {
                      display: flex;
                      align-items: center;
                      gap: 8px;
                      margin-top: 12px;
                      padding: 10px 12px;
                      border: 1px solid rgba(255, 70, 70, 0.25);
                      border-radius: 8px;
                      background: rgba(127, 29, 29, 0.20);
                      color: #fca5a5;
                      font-size: 10px;
                    }

                    @media (max-width: 600px) {
                      .ai-question-row {
                        flex-direction: column;
                      }

                      .ai-grounding-grid {
                        grid-template-columns: 1fr;
                      }
                    }

                    .response-workspace,
                    .response-recorded-workspace {
                      display: flex;
                      flex-direction: column;
                      gap: 12px;
                    }

                    .response-proposal-card,
                    .verification-card {
                      padding: 16px;
                      border-radius: 11px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #0d0d0f;
                    }

                    .response-card-title,
                    .verification-header,
                    .response-record-header,
                    .verification-result-header {
                      display: flex;
                      align-items: flex-start;
                      justify-content: space-between;
                      gap: 12px;
                    }

                    .response-card-title {
                      justify-content: flex-start;
                    }

                    .response-card-title > svg {
                      color: #ff5555;
                      margin-top: 2px;
                      flex: 0 0 auto;
                    }

                    .response-card-title strong,
                    .verification-header strong {
                      display: block;
                      color: #f2f2f2;
                      font-size: 12px;
                    }

                    .response-card-title span,
                    .verification-header span {
                      display: block;
                      margin-top: 4px;
                      color: #77777b;
                      font-size: 10px;
                    }

                    .response-form-grid {
                      display: grid;
                      grid-template-columns: repeat(2, minmax(0, 1fr));
                      gap: 12px;
                      margin-top: 15px;
                    }

                    .response-form-field {
                      display: flex;
                      flex-direction: column;
                      gap: 6px;
                    }

                    .response-form-field.full {
                      grid-column: 1 / -1;
                    }

                    .response-form-field label {
                      color: #858589;
                      font-size: 9px;
                      font-weight: 800;
                      letter-spacing: 0.9px;
                      text-transform: uppercase;
                    }

                    .response-form-field input,
                    .response-form-field select,
                    .response-form-field textarea {
                      width: 100%;
                      box-sizing: border-box;
                      padding: 10px 11px;
                      border: 1px solid rgba(255, 255, 255, 0.10);
                      border-radius: 8px;
                      background: #141416;
                      color: #f4f4f4;
                      outline: none;
                      font-size: 11px;
                      font-family: inherit;
                    }

                    .response-form-field textarea {
                      resize: vertical;
                      line-height: 1.5;
                    }

                    .response-form-field input:focus,
                    .response-form-field select:focus,
                    .response-form-field textarea:focus {
                      border-color: rgba(255, 70, 70, 0.55);
                      box-shadow: 0 0 0 3px rgba(255, 40, 40, 0.06);
                    }

                    .response-actions {
                      display: flex;
                      justify-content: flex-end;
                      gap: 9px;
                      margin-top: 14px;
                    }

                    .response-approve-button,
                    .response-reject-button,
                    .verification-run-button,
                    .response-reset-button {
                      display: inline-flex;
                      align-items: center;
                      justify-content: center;
                      gap: 7px;
                      padding: 9px 13px;
                      border-radius: 8px;
                      cursor: pointer;
                      font-size: 10px;
                      font-weight: 800;
                    }

                    .response-approve-button {
                      border: 1px solid rgba(255, 70, 70, 0.45);
                      background: rgba(255, 45, 45, 0.13);
                      color: #fff;
                    }

                    .response-reject-button {
                      border: 1px solid rgba(255, 255, 255, 0.10);
                      background: #171719;
                      color: #c8c8cc;
                    }

                    .verification-run-button {
                      margin-top: 14px;
                      border: 1px solid rgba(255, 70, 70, 0.42);
                      background: rgba(255, 45, 45, 0.11);
                      color: #fff;
                    }

                    .response-reset-button {
                      border: 1px solid rgba(255, 255, 255, 0.10);
                      background: #171719;
                      color: #c8c8cc;
                    }

                    .response-approve-button:disabled,
                    .response-reject-button:disabled,
                    .verification-run-button:disabled {
                      opacity: 0.55;
                      cursor: not-allowed;
                    }

                    .response-error {
                      display: flex;
                      align-items: center;
                      gap: 8px;
                      margin-top: 12px;
                      padding: 10px 12px;
                      border: 1px solid rgba(255, 70, 70, 0.25);
                      border-radius: 8px;
                      background: rgba(127, 29, 29, 0.20);
                      color: #fca5a5;
                      font-size: 10px;
                    }

                    .response-record-header {
                      padding: 13px 14px;
                      border-radius: 10px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #111113;
                    }

                    .response-record-status {
                      display: flex;
                      align-items: center;
                      gap: 9px;
                    }

                    .response-record-status svg {
                      color: #ff5757;
                    }

                    .response-record-status strong {
                      display: block;
                      color: #f1f1f1;
                      font-size: 11px;
                    }

                    .response-record-status span {
                      display: block;
                      margin-top: 3px;
                      color: #77777b;
                      font-size: 9px;
                    }

                    .response-record-grid {
                      display: grid;
                      grid-template-columns: repeat(4, minmax(0, 1fr));
                      gap: 9px;
                    }

                    .response-record-item {
                      padding: 11px;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                      border-radius: 8px;
                      background: #0d0d0f;
                    }

                    .response-record-item span,
                    .response-reason > span,
                    .verification-evidence > span,
                    .verification-metrics span {
                      display: block;
                      color: #77777b;
                      font-size: 8px;
                      font-weight: 800;
                      letter-spacing: 0.8px;
                      text-transform: uppercase;
                    }

                    .response-record-item strong {
                      display: block;
                      margin-top: 5px;
                      color: #e8e8e8;
                      font-size: 10px;
                      word-break: break-word;
                    }

                    .response-reason {
                      padding: 12px;
                      border-left: 2px solid #ff4545;
                      background: rgba(255, 45, 45, 0.04);
                    }

                    .response-reason p {
                      margin: 6px 0 0;
                      color: #bdbdc1;
                      font-size: 10px;
                      line-height: 1.5;
                    }

                    .verification-card {
                      margin-top: 2px;
                      border-color: rgba(255, 70, 70, 0.18);
                    }

                    .verification-badge {
                      color: #ff6666 !important;
                      font-size: 8px !important;
                      font-weight: 800;
                      letter-spacing: 0.8px;
                      text-transform: uppercase;
                    }

                    .verification-result {
                      margin-top: 14px;
                      padding: 14px;
                      border-radius: 10px;
                      border: 1px solid rgba(255, 255, 255, 0.08);
                      background: #111113;
                    }

                    .verification-result-header {
                      align-items: center;
                    }

                    .verification-result-header > svg {
                      color: #ff5a5a;
                    }

                    .verification-result-header span {
                      display: block;
                      color: #77777b;
                      font-size: 8px;
                      font-weight: 800;
                      letter-spacing: 0.8px;
                      text-transform: uppercase;
                    }

                    .verification-result-header strong {
                      display: block;
                      margin-top: 4px;
                      font-size: 12px;
                    }

                    .verification-resolved {
                      color: #4ade80;
                    }

                    .verification-escalate {
                      color: #ff6b6b;
                    }

                    .verification-metrics {
                      display: grid;
                      grid-template-columns: repeat(4, minmax(0, 1fr));
                      gap: 8px;
                      margin-top: 13px;
                    }

                    .verification-metrics > div {
                      padding: 10px;
                      border-radius: 8px;
                      background: #0d0d0f;
                      border: 1px solid rgba(255, 255, 255, 0.07);
                    }

                    .verification-metrics strong {
                      display: block;
                      margin-top: 5px;
                      color: #ededed;
                      font-size: 14px;
                    }

                    .verification-evidence {
                      margin-top: 11px;
                      padding: 11px;
                      border-radius: 8px;
                      background: rgba(255, 255, 255, 0.025);
                    }

                    .verification-evidence p {
                      margin: 6px 0 0;
                      color: #bdbdc1;
                      font-size: 10px;
                      line-height: 1.55;
                    }

                    .verification-evidence p + p {
                      margin-top: 8px;
                    }

                    .command-actions {
                      display: flex;
                      justify-content: flex-end;
                      gap: 10px;
                      padding-top: 2px;
                    }

                    @media (max-width: 900px) {
                      .response-form-grid,
                      .response-record-grid,
                      .verification-metrics {
                        grid-template-columns: 1fr 1fr;
                      }

                      .response-form-field.full {
                        grid-column: 1 / -1;
                      }

                      .incident-summary-grid,
                      .incident-command-nav {
                        grid-template-columns: repeat(2, minmax(0, 1fr));
                      }

                      .command-overview-grid,
                      .evidence-grid,
                      .ml-analysis-grid,
                      .diagnosis-grid {
                        grid-template-columns: 1fr;
                      }

                      .incident-command-header {
                        flex-direction: column;
                      }
                    }

                    @media (max-width: 600px) {
                      .response-form-grid,
                      .response-record-grid,
                      .verification-metrics {
                        grid-template-columns: 1fr;
                      }

                      .response-form-field.full {
                        grid-column: auto;
                      }

                      .incident-summary-grid,
                      .incident-command-nav {
                        grid-template-columns: 1fr;
                      }

                      .timeline-item {
                        grid-template-columns: 10px 1fr;
                      }

                      .timeline-time {
                        grid-column: 2;
                      }

                      .timeline-content {
                        grid-column: 2;
                      }
                    }
                  `}</style>

                  <div className="incident-command">

                    <div className="incident-command-header">

                      <div className="incident-command-header-left">

                        <div className="incident-command-icon">
                          <ShieldAlert size={22} />
                        </div>

                        <div>
                          <div className="incident-command-eyebrow">
                            INCIDENT COMMAND CENTER
                          </div>

                          <h3 className="incident-command-title">
                            {selectedCase.case_number} — {selectedCase.title}
                          </h3>

                          <p className="incident-command-subtitle">
                            Investigation workspace for detection, evidence, reconstruction, diagnosis and response.
                          </p>



                        </div>

                      </div>

                      <div className="incident-command-status">
                        <span className="incident-command-status-dot" />
                        {formatStatus(selectedCase.status)}
                      </div>

                    </div>

                    {/* INCIDENT REPORTS — FULL WIDTH */}
                    <CaseIncidentReports
                      caseId={selectedCase.id}
                      caseNumber={selectedCase.case_number}
                    />

                    <div className="incident-summary-grid">

                      <div className="incident-summary-card">
                        <div className="incident-summary-label">Risk Score</div>
                        <div className="incident-summary-value red">
                          {Number(selectedCase.risk_score || 0).toFixed(1)}
                        </div>
                      </div>

                      <div className="incident-summary-card">
                        <div className="incident-summary-label">Severity</div>
                        <div className={`incident-summary-value ${getSeverityClass(selectedCase.severity)}`}>
                          {selectedCase.severity || "-"}
                        </div>
                      </div>

                      <div className="incident-summary-card">
                        <div className="incident-summary-label">Priority</div>
                        <div className={`incident-summary-value ${getSeverityClass(selectedCase.priority)}`}>
                          {selectedCase.priority || "-"}
                        </div>
                      </div>

                      <div className="incident-summary-card">
                        <div className="incident-summary-label">Attack Type</div>
                        <div className="incident-summary-value orange">
                          {selectedCase.attack_type || "-"}
                        </div>
                      </div>

                    </div>


                    <div className="incident-command-nav">
                      {[
                        ["overview", "Overview"],
                        ["evidence", "Evidence"],
                        ["timeline", "Timeline"],
                        ["correlation", "Correlation"],
                        ["ml-analysis", "ML Analysis"],
                        ["diagnosis", "Diagnosis"],
                        ["ai-investigation", "AI Investigation"],
                        ["response", "Response"],
                      ].map(([tab, label]) => (
                        <button
                          key={tab}
                          type="button"
                          className={activeCommandTab === tab ? "active" : ""}
                          onClick={() => navigateCommandTab(tab)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>


                    {/* INCIDENT OVERVIEW */}
                    <section id="command-section-overview" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Incident Overview</h3>
                          <p>Core case identity and ownership information.</p>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <span className="command-section-badge">Observed</span>
                          {(String(currentUser?.role || "").toUpperCase() === "ADMIN" ||
                            String(currentUser?.role || "").toUpperCase() === "ANALYST") && (
                              <button
                                type="button"
                                className="create-case-button"
                                onClick={startEditing}
                                style={{ padding: "8px 12px", minHeight: "34px" }}
                              >
                                <Edit3 size={14} />
                                Edit Case
                              </button>
                            )}
                        </div>
                      </div>

                      <div className="command-overview-grid">

                        <div className="command-info-card">
                          <span>Case ID</span>
                          <strong>{selectedCase.case_number || "-"}</strong>
                        </div>

                        <div className="command-info-card">
                          <span>Investigation / Detection ID</span>
                          <strong>{selectedCase.detection_result_id || "-"}</strong>
                        </div>

                        <div className="command-info-card">
                          <span>Created By</span>
                          <strong>{selectedCase.created_by?.username || "-"}</strong>
                        </div>

                        <div className="command-info-card">
                          <span>Assigned Investigator</span>
                          <strong>{selectedCase.assigned_to?.username || "Unassigned"}</strong>
                        </div>

                      </div>

                      <div className="command-description">
                        <strong>Description</strong>
                        <br />
                        {selectedCase.description || "No description available."}
                      </div>

                      <p className="case-input-help" style={{ marginTop: "12px" }}>
                        Case title, description, attack classification, status, severity, priority and investigator assignment can be changed using Edit Case. Case ID, linked detection ID and creator are source audit fields and are read-only.
                      </p>

                    </section>


                    {/* EVIDENCE BOARD */}
                    <section id="command-section-evidence" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Evidence Board</h3>
                          <p>Evidence currently exposed by the case record.</p>
                        </div>
                        <span className="command-section-badge">Evidence</span>
                      </div>

                      <div className="evidence-grid">

                        <div className="evidence-card">
                          <span>Detection Evidence</span>
                          <strong>
                            {selectedCase.detection_result_id
                              ? `Detection / Investigation #${selectedCase.detection_result_id}`
                              : "No detection result linked"}
                          </strong>
                        </div>

                        <div className="evidence-card">
                          <span>Attack Classification</span>
                          <strong>{selectedCase.attack_type || "Not available"}</strong>
                        </div>

                        <div className="evidence-card">
                          <span>Risk Evidence</span>
                          <strong>
                            Risk score {Number(selectedCase.risk_score || 0).toFixed(1)} / 100
                          </strong>
                        </div>

                        <div className="evidence-card">
                          <span>Case State</span>
                          <strong>{formatStatus(selectedCase.status)}</strong>
                        </div>

                      </div>

                      <form onSubmit={saveCaseEvidence} className="case-edit-form" style={{ marginTop: "18px", padding: "18px", border: "1px solid rgba(255,255,255,0.10)", borderRadius: "14px", background: "rgba(255,255,255,0.02)" }}>
                        <div className="command-section-header" style={{ marginBottom: "14px" }}>
                          <div>
                            <h3 style={{ margin: 0 }}>{editingEvidenceId ? "Edit Case Evidence" : "Add Case Evidence"}</h3>
                            <p style={{ marginTop: "5px" }}>Record observed evidence separately from analyst interpretation.</p>
                          </div>
                          <span className="command-section-badge">{editingEvidenceId ? "Editing evidence" : "New evidence"}</span>
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Evidence Type</label>
                          <select className="case-input" value={evidenceForm.evidence_type} onChange={(e) => setEvidenceForm((f) => ({ ...f, evidence_type: e.target.value }))}>
                            <option value="DETECTION">Detection</option>
                            <option value="NETWORK">Network</option>
                            <option value="LOG">Log</option>
                            <option value="CORRELATION">Correlation</option>
                            <option value="TIMELINE">Timeline</option>
                            <option value="SYSTEM">System</option>
                            <option value="OTHER">Other</option>
                          </select>
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Evidence Source *</label>
                          <input className="case-input" value={evidenceForm.source} onChange={(e) => setEvidenceForm((f) => ({ ...f, source: e.target.value }))} placeholder="e.g. CIC-IDS2017 detection / analyst observation" required />
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Relevance</label>
                          <select className="case-input" value={evidenceForm.relevance} onChange={(e) => setEvidenceForm((f) => ({ ...f, relevance: e.target.value }))}>
                            <option value="LOW">Low</option>
                            <option value="MEDIUM">Medium</option>
                            <option value="HIGH">High</option>
                            <option value="CRITICAL">Critical</option>
                          </select>
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Related Event ID</label>
                          <input className="case-input" value={evidenceForm.related_event_id} onChange={(e) => setEvidenceForm((f) => ({ ...f, related_event_id: e.target.value }))} placeholder="Optional" />
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Record ID</label>
                          <input className="case-input" value={evidenceForm.record_id} onChange={(e) => setEvidenceForm((f) => ({ ...f, record_id: e.target.value }))} placeholder="Optional" />
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Correlation ID</label>
                          <input className="case-input" value={evidenceForm.correlation_id} onChange={(e) => setEvidenceForm((f) => ({ ...f, correlation_id: e.target.value }))} placeholder="Optional" />
                        </div>

                        <div className="case-edit-field">
                          <label className="case-input-label">Event Timestamp</label>
                          <input className="case-input" type="datetime-local" value={evidenceForm.event_timestamp} onChange={(e) => setEvidenceForm((f) => ({ ...f, event_timestamp: e.target.value }))} />
                        </div>

                        <div className="case-edit-field" style={{ gridColumn: "1 / -1" }}>
                          <label className="case-input-label">Observed Evidence *</label>
                          <textarea className="case-input" style={{ minHeight: "110px", resize: "vertical", lineHeight: 1.5 }} value={evidenceForm.observed_evidence} onChange={(e) => setEvidenceForm((f) => ({ ...f, observed_evidence: e.target.value }))} placeholder="Describe the actual detection, network event, log entry or artifact observed." rows={4} required />
                        </div>

                        <div className="case-edit-field" style={{ gridColumn: "1 / -1" }}>
                          <label className="case-input-label">Analyst Interpretation</label>
                          <textarea className="case-input" style={{ minHeight: "90px", resize: "vertical", lineHeight: 1.5 }} value={evidenceForm.analyst_interpretation} onChange={(e) => setEvidenceForm((f) => ({ ...f, analyst_interpretation: e.target.value }))} placeholder="Explain what the observed evidence may indicate. Keep interpretation separate from facts." rows={3} />
                        </div>

                        {evidenceError && <div className="correlation-warning" style={{ marginTop: "12px", gridColumn: "1 / -1" }}>{evidenceError}</div>}
                        {evidenceSuccess && <div className="evidence-observation-note" style={{ marginTop: "12px", gridColumn: "1 / -1" }}>{evidenceSuccess}</div>}

                        <div className="case-modal-actions" style={{ gridColumn: "1 / -1", marginTop: "8px" }}>
                          {editingEvidenceId && (
                            <button
                              type="button"
                              className="response-reset-button"
                              onClick={resetEvidenceForm}
                              disabled={evidenceSaving}
                            >
                              Cancel Edit
                            </button>
                          )}
                          <button type="submit" className="create-case-button" disabled={evidenceSaving}>
                            {evidenceSaving ? "Saving Evidence..." : editingEvidenceId ? "Save Changes" : "Add Evidence"}
                          </button>
                        </div>
                      </form>

                      <div style={{ marginTop: "18px" }}>
                        <div className="command-section-header">
                          <div>
                            <h3>Recorded Evidence ({caseEvidence.length})</h3>
                            <p>Evidence records saved to this case.</p>
                          </div>
                        </div>

                        {caseEvidence.length === 0 ? (
                          <div className="empty-state" style={{ marginTop: "12px" }}>
                            <FileText size={18} />
                            <span>No additional evidence has been recorded for this case yet.</span>
                          </div>
                        ) : (
                          <div style={{ display: "grid", gap: "12px", marginTop: "12px" }}>
                            {caseEvidence.map((item) => (
                              <article key={item.id} className="evidence-card" style={{ padding: "16px" }}>
                                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: "10px" }}>
                                  <div style={{ display: "grid", gap: "6px" }}>
                                    <strong>{item.evidence_type_display || item.evidence_type || "Evidence"} — {item.source}</strong>
                                    <span className="command-section-badge" style={{ width: "fit-content" }}>{item.relevance_display || item.relevance || "MEDIUM"}</span>
                                  </div>
                                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                                    <button
                                      type="button"
                                      className="response-reset-button"
                                      onClick={() => startEditingEvidence(item)}
                                      disabled={Boolean(deletingEvidenceId)}
                                      style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
                                    >
                                      <Pencil size={14} /> Edit
                                    </button>
                                    <button
                                      type="button"
                                      className="response-reset-button"
                                      onClick={() => removeCaseEvidence(item)}
                                      disabled={deletingEvidenceId === item.id}
                                      style={{ display: "inline-flex", alignItems: "center", gap: "6px", borderColor: "rgba(239,68,68,0.35)", color: "#f87171" }}
                                    >
                                      <Trash2 size={14} /> {deletingEvidenceId === item.id ? "Deleting..." : "Delete"}
                                    </button>
                                  </div>
                                </div>
                                <p style={{ marginTop: "10px", whiteSpace: "pre-wrap" }}>{item.observed_evidence}</p>
                                {item.analyst_interpretation && (
                                  <p style={{ marginTop: "8px", whiteSpace: "pre-wrap" }}><strong>Analyst interpretation: </strong>{item.analyst_interpretation}</p>
                                )}
                                <small style={{ display: "block", marginTop: "9px", opacity: 0.7 }}>
                                  {item.record_id ? `Record: ${item.record_id} · ` : ""}
                                  {item.correlation_id ? `Correlation: ${item.correlation_id} · ` : ""}
                                  Added by {item.created_by?.username || "TraceX user"} · {formatDate(item.created_at)}
                                </small>
                              </article>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="evidence-observation-note" style={{ marginTop: "14px" }}>
                        Observed evidence and analyst interpretation are stored separately. Only enter facts supported by detection results, logs, network records or other traceable sources.
                      </div>

                    </section>


                    {/* INCIDENT TIMELINE / RECONSTRUCTION */}
                    <section id="command-section-timeline" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Incident Reconstruction & Timeline</h3>
                          <p>
                            Chronological reconstruction built only from
                            case, detection, evidence, response and
                            verification records retrieved from TraceX.
                          </p>
                        </div>

                        <span className="command-section-badge">
                          Reconstruction
                        </span>
                      </div>


                      {/* RECONSTRUCTION SUMMARY */}
                      <div className="evidence-grid">

                        <div className="evidence-card">
                          <span>Timeline Events</span>
                          <strong>
                            {buildIncidentTimeline().length}
                          </strong>
                        </div>

                        <div className="evidence-card">
                          <span>Evidence Records</span>
                          <strong>
                            {caseEvidence.length}
                          </strong>
                        </div>

                        <div className="evidence-card">
                          <span>Response Records</span>
                          <strong>
                            {caseResponses.length}
                          </strong>
                        </div>

                        <div className="evidence-card">
                          <span>Verification</span>
                          <strong>
                            {caseVerification
                              ? "Recorded"
                              : "Not recorded"}
                          </strong>
                        </div>

                      </div>


                      {reconstructionError && (
                        <div
                          className="correlation-warning"
                          style={{
                            marginTop: "16px",
                          }}
                        >
                          {reconstructionError}
                        </div>
                      )}


                      {reconstructionLoading ? (

                        <div
                          className="empty-state"
                          style={{
                            marginTop: "18px",
                          }}
                        >
                          <RefreshCw
                            size={18}
                            className="spin"
                          />
                          <span>
                            Loading incident reconstruction...
                          </span>
                        </div>

                      ) : buildIncidentTimeline().length === 0 ? (

                        <div
                          className="empty-state"
                          style={{
                            marginTop: "18px",
                          }}
                        >
                          <Clock size={18} />
                          <span>
                            No chronological incident records are
                            currently available.
                          </span>
                        </div>

                      ) : (

                        <div
                          className="command-timeline"
                          style={{
                            marginTop: "20px",
                          }}
                        >

                          {buildIncidentTimeline().map(
                            (event) => (

                              <div
                                className="timeline-item"
                                key={event.id}
                              >

                                <span
                                  className="timeline-marker"
                                />

                                <span
                                  className="timeline-time"
                                >
                                  {formatDate(
                                    event.timestamp
                                  )}
                                </span>

                                <div
                                  className="timeline-content"
                                >

                                  <div
                                    style={{
                                      display: "flex",
                                      alignItems: "center",
                                      gap: "8px",
                                      marginBottom: "5px",
                                    }}
                                  >

                                    {getTimelineIcon(
                                      event.type
                                    )}

                                    <strong>
                                      {event.title}
                                    </strong>

                                  </div>

                                  <span>
                                    {event.description}
                                  </span>


                                  {Object.entries(
                                    event.metadata || {}
                                  ).filter(
                                    ([, value]) =>
                                      value !==
                                      undefined &&
                                      value !== null &&
                                      value !== ""
                                  ).length > 0 && (

                                      <div
                                        style={{
                                          display: "flex",
                                          flexWrap: "wrap",
                                          gap: "8px",
                                          marginTop: "9px",
                                        }}
                                      >

                                        {Object.entries(
                                          event.metadata
                                        )
                                          .filter(
                                            ([, value]) =>
                                              value !==
                                              undefined &&
                                              value !==
                                              null &&
                                              value !== ""
                                          )
                                          .map(
                                            ([key, value]) => (

                                              <span
                                                key={key}
                                                style={{
                                                  display:
                                                    "inline-flex",
                                                  alignItems:
                                                    "center",
                                                  gap: "4px",
                                                  padding:
                                                    "4px 8px",
                                                  border:
                                                    "1px solid rgba(255,255,255,0.08)",
                                                  borderRadius:
                                                    "999px",
                                                  fontSize:
                                                    "10px",
                                                  color:
                                                    "#9ca3af",
                                                }}
                                              >
                                                {formatStatus(
                                                  key
                                                )}
                                                :{" "}
                                                {String(
                                                  value
                                                )}
                                              </span>

                                            )
                                          )}

                                      </div>

                                    )}

                                </div>

                              </div>

                            )
                          )}

                        </div>

                      )}


                      <div
                        className="evidence-observation-note"
                        style={{
                          marginTop: "18px",
                        }}
                      >
                        Reconstruction is evidence-grounded: TraceX
                        displays timestamps and relationships that are
                        actually present in retrieved records. Missing
                        timestamps, hosts, IP addresses, processes or
                        causal relationships are not invented.
                      </div>

                    </section>


                    {/* EVENT CORRELATION */}
                    <section id="command-section-correlation" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Event Correlation & Reconstruction</h3>
                          <p>Correlation groups retrieved from the TraceX event-correlation engine and matched to this case's detection record.</p>
                        </div>
                        <span className="command-section-badge">Live Backend Data</span>
                      </div>

                      <div className="correlation-flow">
                        <div className="correlation-node">
                          <small>Detection</small>
                          <strong>
                            {selectedCase.detection_result_id
                              ? `#${selectedCase.detection_result_id}`
                              : "Not linked"}
                          </strong>
                        </div>
                        <span className="correlation-arrow">→</span>
                        <div className="correlation-node">
                          <small>Correlation Group</small>
                          <strong>{caseCorrelation?.correlation_id || "No match"}</strong>
                        </div>
                        <span className="correlation-arrow">→</span>
                        <div className="correlation-node">
                          <small>Case</small>
                          <strong>{selectedCase.case_number || `#${selectedCase.id}`}</strong>
                        </div>
                      </div>

                      {correlationLoading && (
                        <div className="correlation-warning">Loading correlation groups from TraceX...</div>
                      )}

                      {correlationError && !correlationLoading && (
                        <div className="correlation-warning">{correlationError}</div>
                      )}

                      {caseCorrelation && (
                        <div className="command-card" style={{ marginTop: "16px" }}>
                          <div className="command-section-header">
                            <div>
                              <h4 style={{ margin: 0 }}>Matched Correlation Group</h4>
                              <p style={{ marginTop: "5px" }}>{caseCorrelation.correlation_id}</p>
                            </div>
                            <span className="command-section-badge">
                              {caseCorrelation.highest_risk_level || "Correlated"}
                            </span>
                          </div>

                          <div className="ml-analysis-grid" style={{ marginTop: "14px" }}>
                            <div className="ml-analysis-card">
                              <small>Related Events</small>
                              <strong>{caseCorrelation.event_count ?? caseCorrelation.attack_sequence?.length ?? "—"}</strong>
                            </div>
                            <div className="ml-analysis-card">
                              <small>Maximum Risk Score</small>
                              <strong>{caseCorrelation.maximum_risk_score ?? "—"}</strong>
                            </div>
                            <div className="ml-analysis-card">
                              <small>Average Risk Score</small>
                              <strong>{caseCorrelation.average_risk_score ?? "—"}</strong>
                            </div>
                            <div className="ml-analysis-card">
                              <small>Attack Types</small>
                              <strong>
                                {Array.isArray(caseCorrelation.attack_types)
                                  ? caseCorrelation.attack_types.join(", ")
                                  : "—"}
                              </strong>
                            </div>
                          </div>

                          {(caseCorrelation.first_seen || caseCorrelation.last_seen) && (
                            <div style={{ marginTop: "12px", color: "#a1a1aa", fontSize: "12px" }}>
                              {caseCorrelation.first_seen ? `First seen: ${caseCorrelation.first_seen}` : ""}
                              {caseCorrelation.first_seen && caseCorrelation.last_seen ? " · " : ""}
                              {caseCorrelation.last_seen ? `Last seen: ${caseCorrelation.last_seen}` : ""}
                            </div>
                          )}

                          {Array.isArray(caseCorrelation.correlation_reasons) && caseCorrelation.correlation_reasons.length > 0 && (
                            <div style={{ marginTop: "16px" }}>
                              <strong>Correlation Reasons</strong>
                              <ul style={{ marginTop: "8px", paddingLeft: "20px", color: "#c4c4cc" }}>
                                {caseCorrelation.correlation_reasons.map((reason, index) => (
                                  <li key={index} style={{ marginBottom: "6px" }}>
                                    {typeof reason === "string" ? reason : JSON.stringify(reason)}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {Array.isArray(caseCorrelation.attack_sequence) && caseCorrelation.attack_sequence.length > 0 && (
                            <div style={{ marginTop: "16px" }}>
                              <strong>Correlated Event Sequence</strong>
                              <div style={{ display: "grid", gap: "8px", marginTop: "10px" }}>
                                {caseCorrelation.attack_sequence.map((event, index) => (
                                  <div key={`${event.event_id ?? index}`} className="correlation-node" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
                                    <div>
                                      <small>Event {index + 1} · ID {event.event_id ?? "—"}</small>
                                      <strong>{event.attack_type || event.label || event.detection_type || "Attack event"}</strong>
                                    </div>
                                    <span style={{ color: "#a1a1aa", fontSize: "11px" }}>
                                      {event.timestamp || event.event_timestamp || ""}
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          <div style={{ display: "flex", flexWrap: "wrap", gap: "10px", marginTop: "18px" }}>
                            <button
                              type="button"
                              className="create-case-button"
                              onClick={loadCorrelationDetails}
                              disabled={correlationDetailsLoading}
                            >
                              {correlationDetailsLoading ? "Loading Details..." : "View Correlation Details"}
                            </button>
                            <button
                              type="button"
                              className="response-reset-button"
                              onClick={loadCorrelationExplanation}
                              disabled={correlationExplanationLoading}
                            >
                              {correlationExplanationLoading ? "Generating..." : "Explain Correlation"}
                            </button>
                          </div>

                          {correlationDetails && (
                            <div className="evidence-observation-note" style={{ marginTop: "14px" }}>
                              <strong>Correlation Details Retrieved</strong>
                              <p style={{ marginBottom: 0 }}>
                                The full correlation group was successfully retrieved from the details endpoint.
                                {Array.isArray(correlationDetails.attack_sequence)
                                  ? ` It contains ${correlationDetails.attack_sequence.length} sequence events.`
                                  : ""}
                              </p>
                            </div>
                          )}

                          {correlationExplanation && (
                            <div className="evidence-observation-note" style={{ marginTop: "14px" }}>
                              <strong>Correlation Explanation</strong>
                              <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", fontFamily: "inherit", color: "#d4d4d8", marginBottom: 0 }}>
                                {typeof correlationExplanation === "string"
                                  ? correlationExplanation
                                  : correlationExplanation.explanation ||
                                  correlationExplanation.summary ||
                                  correlationExplanation.incident_explanation ||
                                  JSON.stringify(correlationExplanation, null, 2)}
                              </pre>
                            </div>
                          )}
                        </div>
                      )}

                      <div className="correlation-warning" style={{ marginTop: "14px" }}>
                        Correlation identifies related records based on the backend engine's matching logic. It does not independently prove causality.
                      </div>

                    </section>


                    {/* ML ANALYSIS */}
                    <section id="command-section-ml-analysis" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>ML Analysis</h3>
                          <p>Prediction and risk attributes returned by the linked DetectionResult record.</p>
                        </div>
                        <span className="command-section-badge">Linked Model Output</span>
                      </div>

                      <div className="ml-analysis-grid">
                        <div className="ml-card">
                          <span>Parent Prediction</span>
                          <strong>{selectedCase.detection?.parent_prediction || "Not available"}</strong>
                        </div>
                        <div className="ml-card">
                          <span>Final Prediction</span>
                          <strong>{selectedCase.detection?.final_prediction || selectedCase.attack_type || "Not available"}</strong>
                        </div>
                        <div className="ml-card">
                          <span>Final Confidence</span>
                          <strong>
                            {selectedCase.detection?.final_confidence != null
                              ? `${(Number(selectedCase.detection.final_confidence) * 100).toFixed(2)}%`
                              : "Not available"}
                          </strong>
                        </div>
                        <div className="ml-card">
                          <span>Risk Score</span>
                          <strong>{Number(selectedCase.detection?.risk_score ?? selectedCase.risk_score ?? 0).toFixed(1)} / 100</strong>
                        </div>
                        <div className="ml-card">
                          <span>Risk Level</span>
                          <strong>{selectedCase.detection?.risk_level || selectedCase.severity || "Not available"}</strong>
                        </div>
                        <div className="ml-card">
                          <span>Detection Status</span>
                          <strong>{selectedCase.detection?.detection_status || "Not available"}</strong>
                        </div>
                        <div className="ml-card">
                          <span>Specialist Model</span>
                          <strong>{selectedCase.detection?.specialist_used ? "Used" : selectedCase.detection ? "Not used" : "Not available"}</strong>
                        </div>
                        <div className="ml-card">
                          <span>Prediction Changed</span>
                          <strong>{selectedCase.detection ? (selectedCase.detection.prediction_changed ? "Yes" : "No") : "Not available"}</strong>
                        </div>
                      </div>

                      {selectedCase.detection && (
                        <>
                          <div className="command-section-header" style={{ marginTop: "18px" }}>
                            <div>
                              <h4>Risk Score Components</h4>
                              <p>Stored components from the TraceX risk calculation.</p>
                            </div>
                          </div>
                          <div className="ml-analysis-grid">
                            {[
                              ["Attack Severity", selectedCase.detection.attack_severity],
                              ["Confidence Component", selectedCase.detection.confidence_score],
                              ["Evidence Component", selectedCase.detection.evidence_score],
                              ["Escalation Component", selectedCase.detection.escalation_score],
                            ].map(([label, value]) => (
                              <div className="ml-card" key={label}>
                                <span>{label}</span>
                                <strong>{value != null ? Number(value).toFixed(2) : "Not available"}</strong>
                              </div>
                            ))}
                          </div>
                          <div className="evidence-observation-note" style={{ marginTop: "14px" }}>
                            <strong>Detection Record:</strong> {selectedCase.detection.record_id || "—"}
                            {" · "}
                            <strong>Run:</strong> {selectedCase.detection.detection_run?.filename || "—"}
                            {" · "}
                            <strong>Timestamp:</strong> {formatDate(selectedCase.detection.detection_timestamp)}
                          </div>
                          {selectedCase.detection.flow_features && Object.keys(selectedCase.detection.flow_features).length > 0 && (
                            <div style={{ marginTop: "14px" }}>
                              <h4>Source Flow Features</h4>
                              <div className="ml-analysis-grid">
                                {Object.entries(selectedCase.detection.flow_features).slice(0, 12).map(([key, value]) => (
                                  <div className="ml-card" key={key}>
                                    <span>{formatStatus(key)}</span>
                                    <strong>{String(value)}</strong>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </>
                      )}

                      {!selectedCase.detection && (
                        <div className="evidence-observation-note" style={{ marginTop: "14px" }}>
                          The case is not currently returning linked detection model details. The backend case serializer must provide a linked detection result before model-level confidence and feature data can be displayed.
                        </div>
                      )}
                    </section>


                    {/* DIAGNOSIS */}
                    <section id="command-section-diagnosis" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Diagnosis & Analyst Assessment</h3>
                          <p>Observed case facts are separated from analyst interpretation and AI-assisted findings.</p>
                        </div>
                        <span className="command-section-badge">Evidence Grounded</span>
                      </div>

                      <div className="diagnosis-grid">
                        <div className="diagnosis-card">
                          <span>Detection Classification</span>
                          <strong>
                            {selectedCase.detection?.final_prediction ||
                              selectedCase.attack_type ||
                              "No classification returned"}
                          </strong>
                          <small>
                            {selectedCase.detection?.detection_status ||
                              "Detection status unavailable"}
                          </small>
                        </div>

                        <div className="diagnosis-card">
                          <span>Observed Evidence Records</span>
                          <strong>{caseEvidence.length} recorded</strong>
                          <small>
                            {caseEvidence.length
                              ? "Evidence records are retrieved from the case evidence API."
                              : "No analyst-added evidence has been recorded yet."}
                          </small>
                        </div>

                        <div className="diagnosis-card full">
                          <span>Observed Facts</span>
                          {caseEvidence.length ? (
                            <ul className="ai-result-list">
                              {caseEvidence.map((item) => (
                                <li key={`diagnosis-observed-${item.id}`}>
                                  <strong>{item.source}: </strong>
                                  {item.observed_evidence}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <p>{selectedCase.description || "No case description or additional observed evidence is available."}</p>
                          )}
                        </div>

                        <div className="diagnosis-card full">
                          <span>Analyst Interpretation</span>
                          {caseEvidence.filter((item) => item.analyst_interpretation).length ? (
                            <ul className="ai-result-list">
                              {caseEvidence.filter((item) => item.analyst_interpretation).map((item) => (
                                <li key={`diagnosis-interpretation-${item.id}`}>
                                  {item.analyst_interpretation}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <p>No analyst interpretation has been recorded. Add one through the Evidence Board.</p>
                          )}
                          <button
                            type="button"
                            className="response-reset-button"
                            onClick={() => navigateCommandTab("evidence")}
                            style={{ marginTop: "10px" }}
                          >
                            Add / Edit Evidence Interpretation
                          </button>
                        </div>

                        <div className="diagnosis-card full">
                          <span>AI Investigation Findings</span>
                          {Array.isArray(aiInvestigation?.findings) && aiInvestigation.findings.length ? (
                            <ul className="ai-result-list">
                              {aiInvestigation.findings.map((finding, index) => (
                                <li key={`diagnosis-ai-${index}`}>
                                  {typeof finding === "string"
                                    ? finding
                                    : finding?.finding || finding?.description || JSON.stringify(finding)}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <p>Run the AI Investigation section to retrieve evidence-grounded findings for this case.</p>
                          )}
                          <button
                            type="button"
                            className="response-reset-button"
                            onClick={() => navigateCommandTab("ai-investigation")}
                            style={{ marginTop: "10px" }}
                          >
                            Open AI Investigation
                          </button>
                        </div>
                      </div>
                    </section>


                    {/* AI INVESTIGATION */}
                    <section id="command-section-ai-investigation" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>AI Investigation</h3>
                          <p>
                            Retrieval-grounded investigation support based on the case and linked evidence.
                          </p>
                        </div>
                        <span className="command-section-badge">
                          AI-Assisted
                        </span>
                      </div>

                      <div className="ai-investigation-workspace">

                        <div className="ai-investigation-card">

                          <div className="ai-investigation-header">

                            <div className="ai-investigation-title">
                              <ShieldAlert size={17} />

                              <div>
                                <strong>
                                  TraceX AI Investigation
                                </strong>

                                <span>
                                  Run an evidence-grounded investigation or ask a focused question about this case.
                                </span>
                              </div>
                            </div>

                            <span className="ai-investigation-status">
                              Retrieval Grounded
                            </span>

                          </div>

                          <div className="ai-question-row">

                            <textarea
                              className="ai-question-input"
                              rows={2}
                              placeholder="Optional: Ask something about this case, e.g. What should the analyst verify next?"
                              value={aiQuestion}
                              onChange={(e) =>
                                setAiQuestion(e.target.value)
                              }
                            />

                            <button
                              className="ai-ask-button"
                              onClick={() =>
                                runAIInvestigation(
                                  aiQuestion.trim()
                                )
                              }
                              disabled={aiInvestigationLoading}
                            >
                              {aiInvestigationLoading ? (
                                <>
                                  <RefreshCw
                                    size={14}
                                    className="spin"
                                  />
                                  Investigating...
                                </>
                              ) : (
                                <>
                                  <Search size={14} />
                                  Ask AI
                                </>
                              )}
                            </button>

                          </div>

                          <div
                            style={{
                              display: "flex",
                              justifyContent: "flex-end",
                              marginTop: "9px",
                            }}
                          >
                            <button
                              className="ai-run-button"
                              onClick={() =>
                                runAIInvestigation("")
                              }
                              disabled={aiInvestigationLoading}
                            >
                              {aiInvestigationLoading ? (
                                <>
                                  <RefreshCw
                                    size={14}
                                    className="spin"
                                  />
                                  Running Investigation...
                                </>
                              ) : (
                                <>
                                  <Play size={14} />
                                  Run AI Investigation
                                </>
                              )}
                            </button>
                          </div>

                          {aiInvestigationError && (
                            <div className="ai-investigation-error">
                              <AlertTriangle size={15} />
                              <span>{aiInvestigationError}</span>
                            </div>
                          )}

                          {!aiInvestigation && !aiInvestigationLoading && !aiInvestigationError && (
                            <div className="ai-empty-state" style={{ marginTop: "12px" }}>
                              No AI investigation has been run for this case yet.
                            </div>
                          )}

                          {aiInvestigation && (
                            <div className="ai-results">

                              <div className="ai-result-block">
                                <span>Investigation Summary</span>
                                <p>
                                  {aiInvestigation.summary ||
                                    aiInvestigation.result?.summary ||
                                    "No investigation summary was returned."}
                                </p>
                              </div>

                              <div className="ai-result-block">
                                <span>Findings</span>

                                {Array.isArray(aiInvestigation.findings) &&
                                  aiInvestigation.findings.length > 0 ? (
                                  <ul className="ai-result-list">
                                    {aiInvestigation.findings.map(
                                      (finding, index) => (
                                        <li key={`ai-finding-${index}`}>
                                          {typeof finding === "string"
                                            ? finding
                                            : finding?.finding ||
                                            finding?.description ||
                                            JSON.stringify(finding)}
                                        </li>
                                      )
                                    )}
                                  </ul>
                                ) : (
                                  <p>No specific findings were returned.</p>
                                )}
                              </div>

                              <div className="ai-result-block">
                                <span>Recommended Next Steps</span>

                                {Array.isArray(aiInvestigation.recommended_next_steps) &&
                                  aiInvestigation.recommended_next_steps.length > 0 ? (
                                  <ul className="ai-result-list">
                                    {aiInvestigation.recommended_next_steps.map(
                                      (step, index) => (
                                        <li key={`ai-step-${index}`}>
                                          {typeof step === "string"
                                            ? step
                                            : step?.step ||
                                            step?.action ||
                                            step?.description ||
                                            JSON.stringify(step)}
                                        </li>
                                      )
                                    )}
                                  </ul>
                                ) : (
                                  <p>No recommended next steps were returned.</p>
                                )}
                              </div>

                              <div className="ai-grounding-grid">

                                <div className="ai-grounding-item">
                                  <span>Grounding</span>
                                  <strong>
                                    {typeof aiInvestigation.grounding === "string"
                                      ? aiInvestigation.grounding
                                      : typeof aiInvestigation.metadata?.grounding === "string"
                                        ? aiInvestigation.metadata.grounding
                                        : "Case evidence"}
                                  </strong>
                                </div>

                                <div className="ai-grounding-item">
                                  <span>Mode</span>
                                  <strong>
                                    {aiInvestigation.metadata?.mode ||
                                      aiInvestigation.mode ||
                                      "Retrieval grounded"}
                                  </strong>
                                </div>

                                <div className="ai-grounding-item">
                                  <span>LLM Status</span>
                                  <strong>
                                    {aiInvestigation.metadata?.llm_status ||
                                      aiInvestigation.llm_status ||
                                      "Not configured"}
                                  </strong>
                                </div>

                              </div>

                              {aiInvestigation.limitations && (
                                <div className="ai-result-block">
                                  <span>Limitations</span>
                                  <p>
                                    {Array.isArray(aiInvestigation.limitations)
                                      ? aiInvestigation.limitations.join(" ")
                                      : String(aiInvestigation.limitations)}
                                  </p>
                                </div>
                              )}

                            </div>
                          )}

                        </div>

                      </div>

                    </section>


                    {/* RESPONSE & VERIFICATION */}
                    <section id="command-section-response" className="command-section" style={{ scrollMarginTop: "18px" }}>

                      <div className="command-section-header">
                        <div>
                          <h3>Response & Verification</h3>
                          <p>
                            Analyst-approved controlled response followed by evidence-based verification.
                          </p>
                        </div>
                        <span className="command-section-badge">
                          Human-in-the-Loop
                        </span>
                      </div>


                      {/* RESPONSE APPROVAL */}
                      {!responseRecord ? (

                        <div className="response-workspace">

                          <div className="response-proposal-card">

                            <div className="response-card-title">
                              <ShieldCheck size={17} />
                              <div>
                                <strong>Proposed Response Action</strong>
                                <span>
                                  The analyst must review and approve the action before simulation.
                                </span>
                              </div>
                            </div>


                            <div className="response-form-grid">

                              <div className="response-form-field">

                                <label>Action</label>

                                <select
                                  value={responseForm.action}
                                  onChange={(e) =>
                                    setResponseForm({
                                      ...responseForm,
                                      action: e.target.value,
                                    })
                                  }
                                >
                                  <option value="">
                                    Select controlled action
                                  </option>

                                  <option value="ISOLATE_HOST">Isolate Host — Simulation</option>
                                  <option value="BLOCK_IP">Block Source IP — Simulation</option>
                                  <option value="DISABLE_ACCOUNT">Disable Account — Simulation</option>
                                  <option value="RESET_CREDENTIALS">Reset Credentials — Simulation</option>
                                  <option value="QUARANTINE_FILE">Quarantine File — Simulation</option>
                                  <option value="MONITOR">Monitor Activity</option>
                                  <option value="NO_ACTION">No Action</option>
                                  <option value="OTHER">Other Controlled Action</option>
                                </select>

                              </div>


                              <div className="response-form-field">

                                <label>Target</label>

                                <input
                                  type="text"
                                  placeholder="Asset / IP / username"
                                  value={responseForm.target}
                                  onChange={(e) =>
                                    setResponseForm({
                                      ...responseForm,
                                      target: e.target.value,
                                    })
                                  }
                                />

                              </div>


                              <div className="response-form-field full">

                                <label>Reason for Action</label>

                                <textarea
                                  rows={3}
                                  placeholder="Explain why this response is being proposed."
                                  value={responseForm.reason}
                                  onChange={(e) =>
                                    setResponseForm({
                                      ...responseForm,
                                      reason: e.target.value,
                                    })
                                  }
                                />

                              </div>

                            </div>


                            {responseError && (
                              <div className="response-error">
                                <AlertTriangle size={15} />
                                {responseError}
                              </div>
                            )}


                            <div className="response-actions">

                              <button
                                className="response-reject-button"
                                onClick={rejectResponse}
                                disabled={responseSaving}
                              >
                                <Ban size={15} />
                                Reject
                              </button>


                              <button
                                className="response-approve-button"
                                onClick={approveResponse}
                                disabled={responseSaving}
                              >
                                {responseSaving ? (
                                  <>
                                    <RefreshCw
                                      size={15}
                                      className="spin"
                                    />
                                    Recording...
                                  </>
                                ) : (
                                  <>
                                    <Play size={15} />
                                    Approve & Simulate
                                  </>
                                )}
                              </button>

                            </div>

                          </div>

                        </div>

                      ) : (

                        <div className="response-recorded-workspace">

                          <div className="response-record-header">

                            <div className="response-record-status">
                              {responseRecord.result === "REJECTED" ? (
                                <Ban size={18} />
                              ) : (
                                <CheckCircle2 size={18} />
                              )}

                              <div>
                                <strong>
                                  {String(responseRecord.status || "").toUpperCase() === "REJECTED"
                                    ? "REJECTED"
                                    : "APPROVED — SIMULATED"}
                                </strong>

                                <span>
                                  {responseRecord.status_display || responseRecord.status || "Recorded"}
                                </span>
                              </div>
                            </div>


                            <button
                              className="response-reset-button"
                              onClick={resetResponse}
                            >
                              <RotateCcw size={14} />
                              New Response
                            </button>

                          </div>


                          <div className="response-record-grid">

                            <div className="response-record-item">
                              <span>Action</span>
                              <strong>
                                {responseRecord.action}
                              </strong>
                            </div>

                            <div className="response-record-item">
                              <span>Target</span>
                              <strong>
                                {responseRecord.target}
                              </strong>
                            </div>

                            <div className="response-record-item">
                              <span>Analyst</span>
                              <strong>
                                {typeof responseRecord.approved_by === "object"
                                  ? responseRecord.approved_by?.username
                                  : responseRecord.approved_by || responseRecord.rejected_by || responseRecord.proposed_by || "Analyst"}
                              </strong>
                            </div>

                            <div className="response-record-item">
                              <span>Time</span>
                              <strong>
                                {formatDate(responseRecord.approved_at || responseRecord.rejected_at || responseRecord.proposed_at)}
                              </strong>
                            </div>

                          </div>


                          <div className="response-reason">
                            <span>Recorded Reason</span>
                            <p>
                              {responseRecord.reason}
                            </p>
                          </div>


                          {/* VERIFICATION */}
                          {String(responseRecord.status || "").toUpperCase() === "SIMULATED" && (
                            <div className="verification-card">

                              <div className="verification-header">

                                <div>
                                  <strong>
                                    Post-Response Verification
                                  </strong>

                                  <span>
                                    Compare observed activity and risk after the controlled response.
                                  </span>
                                </div>

                                <span className="verification-badge">
                                  Evidence Required
                                </span>

                              </div>


                              <div className="response-form-grid">

                                <div className="response-form-field">

                                  <label>
                                    Post-Response Risk Score
                                  </label>

                                  <input
                                    type="number"
                                    min="0"
                                    max="100"
                                    step="0.1"
                                    placeholder="0–100"
                                    value={
                                      verificationForm.postRiskScore
                                    }
                                    onChange={(e) =>
                                      setVerificationForm({
                                        ...verificationForm,
                                        postRiskScore:
                                          e.target.value,
                                      })
                                    }
                                  />

                                </div>


                                <div className="response-form-field">

                                  <label>
                                    Post-Response Activity Count
                                  </label>

                                  <input
                                    type="number"
                                    min="0"
                                    step="1"
                                    placeholder="Observed events"
                                    value={
                                      verificationForm.postActivityCount
                                    }
                                    onChange={(e) =>
                                      setVerificationForm({
                                        ...verificationForm,
                                        postActivityCount:
                                          e.target.value,
                                      })
                                    }
                                  />

                                </div>


                                <div className="response-form-field full">

                                  <label>
                                    Verification Evidence
                                  </label>

                                  <textarea
                                    rows={3}
                                    placeholder="Describe the subsequent events/evidence observed after the response."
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


                                <div className="response-form-field full">

                                  <label>
                                    Analyst Conclusion
                                  </label>

                                  <textarea
                                    rows={2}
                                    placeholder="Optional analyst interpretation."
                                    value={
                                      verificationForm.analystConclusion
                                    }
                                    onChange={(e) =>
                                      setVerificationForm({
                                        ...verificationForm,
                                        analystConclusion:
                                          e.target.value,
                                      })
                                    }
                                  />

                                </div>

                              </div>


                              <button
                                className="verification-run-button"
                                onClick={runVerification}
                                disabled={verificationSaving}
                              >
                                {verificationSaving ? (
                                  <>
                                    <RefreshCw
                                      size={15}
                                      className="spin"
                                    />
                                    Verifying...
                                  </>
                                ) : (
                                  <>
                                    <ShieldCheck size={15} />
                                    Record Verification
                                  </>
                                )}
                              </button>


                              {verificationRecord && (

                                <div className="verification-result">

                                  <div className="verification-result-header">
                                    <div>
                                      <span>Verification Result</span>

                                      <strong
                                        className={
                                          (verificationRecord.verification_status === "RESOLVED" ||
                                            verificationRecord.outcome === "APPEARS_RESOLVED")
                                            ? "verification-resolved"
                                            : "verification-escalate"
                                        }
                                      >
                                        {(verificationRecord.verification_status === "RESOLVED" ||
                                          verificationRecord.outcome === "APPEARS_RESOLVED")
                                          ? "APPEARS RESOLVED"
                                          : "REQUIRES ESCALATION"}
                                      </strong>
                                    </div>

                                    <CheckCircle2 size={20} />

                                  </div>


                                  <div className="verification-metrics">

                                    <div>
                                      <span>Pre Risk</span>
                                      <strong>
                                        {Number(verificationRecord.pre_risk_score ?? verificationRecord.pre_response_risk ?? 0).toFixed(1)}
                                      </strong>
                                    </div>

                                    <div>
                                      <span>Post Risk</span>
                                      <strong>
                                        {Number(verificationRecord.post_risk_score ?? verificationRecord.post_response_risk ?? 0).toFixed(1)}
                                      </strong>
                                    </div>

                                    <div>
                                      <span>Risk Change</span>
                                      <strong>
                                        {verificationRecord.risk_change > 0 ? "+" : ""}
                                        {Number(verificationRecord.risk_change ?? 0).toFixed(1)}
                                      </strong>
                                    </div>

                                    <div>
                                      <span>Activity Change</span>
                                      <strong>
                                        {verificationRecord.activity_change > 0 ? "+" : ""}
                                        {Number(verificationRecord.activity_change ?? 0)}
                                      </strong>
                                    </div>

                                  </div>


                                  <div className="verification-evidence">

                                    <span>Retained Evidence</span>

                                    <p>
                                      {verificationRecord.evidence}
                                    </p>

                                    {verificationRecord.analyst_conclusion && (
                                      <p>
                                        <strong>Analyst conclusion:</strong>{" "}
                                        {verificationRecord.analyst_conclusion}
                                      </p>
                                    )}

                                  </div>

                                </div>

                              )}

                            </div>
                          )}

                        </div>

                      )}

                    </section>


                    <div className="command-actions">

                      {(String(currentUser?.role || "").toUpperCase() === "ADMIN" ||
                        String(currentUser?.role || "").toUpperCase() === "ANALYST") && (
                          <button
                            className="create-case-button"
                            onClick={startEditing}
                          >
                            <Edit3 size={15} />
                            Edit Case
                          </button>
                        )}

                      <button
                        className="case-cancel-button"
                        onClick={() => setSelectedCase(null)}
                      >
                        Close Command Center
                      </button>

                    </div>

                  </div>

                </>

              )}


              {/* ==================================================
                  EDIT MODE
              ================================================== */}

              {editing && (

                <div className="case-edit-form">

                  {/* CASE TITLE */}
                  <div className="case-edit-field" style={{ gridColumn: "1 / -1" }}>
                    <label className="case-input-label">Case Title</label>
                    <input
                      className="case-input"
                      type="text"
                      value={editForm.title}
                      onChange={(e) => setEditForm({ ...editForm, title: e.target.value })}
                      placeholder="Enter case title"
                      maxLength={255}
                      required
                    />
                  </div>

                  {/* CASE DESCRIPTION */}
                  <div className="case-edit-field" style={{ gridColumn: "1 / -1" }}>
                    <label className="case-input-label">Case Description</label>
                    <textarea
                      className="case-input"
                      value={editForm.description}
                      onChange={(e) => setEditForm({ ...editForm, description: e.target.value })}
                      placeholder="Describe the incident and its context"
                      rows={4}
                      style={{ minHeight: "100px", resize: "vertical", lineHeight: 1.5 }}
                    />
                  </div>

                  {/* ATTACK TYPE */}
                  <div className="case-edit-field">
                    <label className="case-input-label">Attack Classification</label>
                    <input
                      className="case-input"
                      type="text"
                      value={editForm.attack_type}
                      onChange={(e) => setEditForm({ ...editForm, attack_type: e.target.value })}
                      placeholder="e.g. DDoS, PortScan"
                      maxLength={100}
                    />
                  </div>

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