
import axios from "axios";

const api = axios.create({
  baseURL: "http://localhost:8000/api/",
  headers: {
    "Content-Type": "application/json",
  },
  withCredentials: true,
});


/* ============================================================
   CSRF TOKEN
============================================================ */

const getCookie = (name) => {
  const cookies = document.cookie.split("; ");

  for (const cookie of cookies) {
    const [key, ...value] = cookie.split("=");

    if (key === name) {
      return decodeURIComponent(value.join("="));
    }
  }

  return null;
};


/* ============================================================
   REQUEST INTERCEPTOR
============================================================ */

api.interceptors.request.use(
  (config) => {
    const csrfToken = getCookie("csrftoken");

    if (csrfToken) {
      config.headers["X-CSRFToken"] = csrfToken;
    }

    return config;
  },
  (error) => Promise.reject(error)
);


/* ============================================================
   AUTHENTICATION
============================================================ */

export const getCsrfCookie = async () => {
  const response = await api.get("auth/csrf/");
  return response.data;
};

export const loginUser = async (username, password) => {
  await getCsrfCookie();

  const response = await api.post("auth/login/", {
    username,
    password,
  });

  return response.data;
};

export const getCurrentUser = async () => {
  const response = await api.get("auth/me/");
  return response.data;
};

export const logoutUser = async () => {
  const response = await api.post("auth/logout/");
  return response.data;
};


/* ============================================================
   ASSIGNABLE USERS
============================================================ */

export const getAssignableUsers = async () => {
  const response = await api.get("users/assignable/");
  return response.data;
};


/* ============================================================
   GLOBAL DASHBOARD
============================================================ */

export const getDashboardSummary = async (days = "30") => {
  const response = await api.get("dashboard/summary/", {
    params: { days },
  });

  return response.data;
};


/* ============================================================
   DETECTION HISTORY
============================================================ */

export const getDetectionHistory = async (
  limit = 20,
  offset = 0
) => {
  const response = await api.get("history/", {
    params: { limit, offset },
  });

  return response.data;
};

export const getDetectionDetails = async (
  runId,
  limit = 50,
  offset = 0
) => {
  const response = await api.get(
    `history/${runId}/`,
    {
      params: { limit, offset },
    }
  );

  return response.data;
};


/* ============================================================
   THREAT DETECTION
============================================================ */

export const uploadDetectionFile = async (file) => {
  const formData = new FormData();

  formData.append("file", file);

  const response = await api.post(
    "detect/",
    formData,
    {
      headers: {
        "Content-Type": "multipart/form-data",
      },
    }
  );

  return response.data;
};


/* ============================================================
   INVESTIGATIONS
============================================================ */

export const getInvestigations = async ({
  limit = 20,
  offset = 0,
  attackType = "",
  minConfidence = "0",
  maxConfidence = "",
} = {}) => {
  const params = {
    limit,
    offset,
  };

  if (attackType && attackType.trim()) {
    params.attack_type = attackType.trim();
  }

  if (
    minConfidence !== "" &&
    Number(minConfidence) > 0
  ) {
    params.min_confidence = minConfidence;
  }

  if (
    maxConfidence !== "" &&
    Number(maxConfidence) < 1
  ) {
    params.max_confidence = maxConfidence;
  }

  const response = await api.get("investigations/", {
    params,
  });

  return response.data;
};

export const getInvestigationDetails = async (resultId) => {
  const response = await api.get(
    `investigations/${resultId}/`
  );

  return response.data;
};

export const getInvestigationExplainability = async (resultId) => {
  const response = await api.get(
    `investigations/${resultId}/explain/`
  );

  return response.data;
};


/* ============================================================
   CASE MANAGEMENT
============================================================ */

export const getCases = async () => {
  const response = await api.get("cases/");
  return response.data;
};

export const getCaseDetails = async (caseId) => {
  const response = await api.get(`cases/${caseId}/`);
  return response.data;
};

export const createCase = async (caseData) => {
  const response = await api.post("cases/", caseData);
  return response.data;
};

export const createCaseFromInvestigation = async (resultId) => {
  const response = await api.post(
    `cases/from-investigation/${resultId}/`
  );

  return response.data;
};

export const updateCase = async (caseId, caseData) => {
  const response = await api.patch(
    `cases/${caseId}/`,
    caseData
  );

  return response.data;
};


/* ============================================================
   AI INVESTIGATION
============================================================ */

export const getCaseAIInvestigation = async (
  caseId,
  question = ""
) => {
  const cleanQuestion = String(question || "").trim();

  if (cleanQuestion) {
    const response = await api.post(
      `cases/${caseId}/ai-investigation/`,
      {
        question: cleanQuestion,
      }
    );

    return response.data;
  }

  const response = await api.get(
    `cases/${caseId}/ai-investigation/`
  );

  return response.data;
};

export const askCaseAIInvestigation = async (
  caseId,
  question
) => {
  const cleanQuestion = String(question || "").trim();

  if (!cleanQuestion) {
    throw new Error(
      "Please enter an investigation question."
    );
  }

  const response = await api.post(
    `cases/${caseId}/ai-investigation/`,
    {
      question: cleanQuestion,
    }
  );

  return response.data;
};


/* ============================================================
   INCIDENT RESPONSE
============================================================ */

export const getCaseResponses = async (caseId) => {
  const response = await api.get(
    `cases/${caseId}/responses/`
  );

  return response.data;
};

export const createCaseResponse = async (
  caseId,
  payload
) => {
  const response = await api.post(
    `cases/${caseId}/responses/`,
    payload
  );

  return response.data;
};

export const approveCaseResponse = async (
  caseId,
  responseId
) => {
  const response = await api.post(
    `cases/${caseId}/responses/${responseId}/approve/`
  );

  return response.data;
};

export const rejectCaseResponse = async (
  caseId,
  responseId,
  reason
) => {
  const response = await api.post(
    `cases/${caseId}/responses/${responseId}/reject/`,
    {
      reason,
    }
  );

  return response.data;
};


/* ============================================================
   RESPONSE VERIFICATION
============================================================ */

export const getCaseVerification = async (caseId) => {
  const response = await api.get(
    `cases/${caseId}/verification/`
  );

  return response.data;
};

export const createCaseVerification = async (
  caseId,
  payload
) => {
  const response = await api.post(
    `cases/${caseId}/verification/`,
    payload
  );

  return response.data;
};


/* ============================================================
   CASE EVIDENCE API
============================================================ */

export const getCaseEvidence = async (caseId) => {
  const response = await api.get(
    `cases/${caseId}/evidence/`
  );

  return response.data;
};

export const createCaseEvidence = async (
  caseId,
  payload
) => {
  const response = await api.post(
    `cases/${caseId}/evidence/`,
    payload
  );

  return response.data;
};

export const updateCaseEvidence = async (
  caseId,
  evidenceId,
  payload
) => {
  const response = await api.patch(
    `cases/${caseId}/evidence/${evidenceId}/`,
    payload
  );

  return response.data;
};

export const deleteCaseEvidence = async (
  caseId,
  evidenceId
) => {
  const response = await api.delete(
    `cases/${caseId}/evidence/${evidenceId}/`
  );

  return response.data;
};


/* ============================================================
   EVENT CORRELATION
============================================================ */

export const getCorrelations = async (
  limit = 20,
  offset = 0
) => {
  const response = await api.get(
    "correlations/",
    {
      params: { limit, offset },
    }
  );

  return response.data;
};

export const getCorrelationDetails = async (correlationId) => {
  const response = await api.get(
    `correlations/${correlationId}/`
  );

  return response.data;
};

export const getCorrelationExplanation = async (
  correlationId
) => {
  const response = await api.get(
    `correlations/${correlationId}/explain/`
  );

  return response.data;
};



/* ============================================================
   REPORTS
============================================================ */

// Fetch report summary with optional date filters
export const getReportSummary = async ({
  startDate = "",
  endDate = "",
} = {}) => {
  const params = {};

  if (startDate) {
    params.start_date = startDate;
  }

  if (endDate) {
    params.end_date = endDate;
  }

  const response = await api.get("reports/summary/", {
    params,
  });

  return response.data;
};


// Download PDF or CSV report
export const downloadReport = async (
  format = "pdf",
  {
    startDate = "",
    endDate = "",
  } = {}
) => {
  const params = {
    export_format: format,
  };

  if (startDate) {
    params.start_date = startDate;
  }

  if (endDate) {
    params.end_date = endDate;
  }

  const response = await api.get("reports/export/", {
    params,
    responseType: "blob",
  });

  const blob = new Blob(
    [response.data],
    {
      type:
        format === "pdf"
          ? "application/pdf"
          : "text/csv;charset=utf-8",
    }
  );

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

  return true;
};


/* ============================================================
   INCIDENT REPORTS API
============================================================ */

// Generate an interim or final report for a case
export const generateIncidentReport = async (
  caseId,
  reportType = "INTERIM"
) => {
  const response = await api.post(
    `reports/cases/${caseId}/generate/`,
    {
      report_type: reportType,
    }
  );

  return response.data;
};


// Get all generated incident reports
export const getIncidentReports = async (
  caseId = null
) => {
  const response = await api.get(
    "reports/incidents/",
    {
      params: caseId ? { case_id: caseId } : {},
    }
  );

  return response.data;
};


// Get one generated report and its saved contents
export const getIncidentReportDetails = async (
  reportId
) => {
  const response = await api.get(
    `reports/incidents/${reportId}/`
  );

  return response.data;
};


// Download a generated incident report as PDF
export const downloadIncidentReport = async (
  reportId
) => {
  const response = await api.get(
    `reports/incidents/${reportId}/download/`,
    {
      responseType: "blob",
    }
  );

  return response;
};


/* ============================================================
   DEFAULT EXPORT
============================================================ */

export default api;
