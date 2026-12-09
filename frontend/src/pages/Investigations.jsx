import { useCallback, useEffect, useState, useRef } from "react";
import {
  Activity,
  AlertTriangle,
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  X,
  ShieldAlert,
  FileSearch,
  Database,
  Brain,
  CheckCircle2,
  Plus,
} from "lucide-react";

import { useNavigate } from "react-router-dom";

import {
  getInvestigations,
  getInvestigationDetails,
  getInvestigationExplainability,
  createCaseFromInvestigation,
} from "../services/api";


const formatConfidence = (value) =>
  `${(Number(value || 0) * 100).toFixed(2)}%`;


const formatValue = (value) => {
  if (value === null || value === undefined) {
    return "N/A";
  }

  if (typeof value === "number") {
    return value.toLocaleString("en-US", {
      maximumFractionDigits: 6,
    });
  }

  return String(value);
};


export default function Investigations() {

  const navigate = useNavigate();

  const [attacks, setAttacks] = useState([]);
  const [totalAttacks, setTotalAttacks] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [attackType, setAttackType] = useState("");
  const [minConfidence, setMinConfidence] = useState("0");
  const [searchTerm, setSearchTerm] = useState("");

  const [limit] = useState(20);
  const [offset, setOffset] = useState(0);

  const detailsPanelRef = useRef(null);

  const [selectedAttack, setSelectedAttack] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsError, setDetailsError] = useState("");

  const [creatingCase, setCreatingCase] = useState(false);
  const [caseMessage, setCaseMessage] = useState("");
  const [caseError, setCaseError] = useState("");

  const [explainability, setExplainability] = useState(null);
  const [explainabilityLoading, setExplainabilityLoading] = useState(false);
  const [explainabilityError, setExplainabilityError] = useState("");


  const currentUser = (() => {
    try {
      return JSON.parse(
        localStorage.getItem("tracex_user") || "{}"
      );
    } catch {
      return {};
    }
  })();


  const canCreateCase =
    currentUser.role === "ADMIN" ||
    currentUser.role === "ANALYST";


  const loadInvestigations = useCallback(async () => {

    setLoading(true);
    setError("");

    try {

      const data = await getInvestigations({
        limit,
        offset,
        attackType,
        minConfidence,
      });

      setAttacks(data.attacks || []);
      setTotalAttacks(
        data.total_attacks || 0
      );

    } catch (err) {

      setError(
        err.response?.data?.error ||
        "Unable to load investigation records. Check the backend server."
      );

    } finally {

      setLoading(false);

    }

  }, [
    limit,
    offset,
    attackType,
    minConfidence,
  ]);


  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);


  useEffect(() => {

    if (
      selectedAttack &&
      detailsPanelRef.current
    ) {

      detailsPanelRef.current.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });

    }

  }, [selectedAttack]);


  const openInvestigation = async (attackId) => {

    setSelectedAttack(null);
    setDetailsError("");
    setCaseMessage("");
    setCaseError("");
    setDetailsLoading(true);

    try {

      const data =
        await getInvestigationDetails(
          attackId
        );

      setSelectedAttack(data);

    } catch (err) {

      setDetailsError(
        err.response?.data?.error ||
        "Unable to load investigation details."
      );

    } finally {

      setDetailsLoading(false);

    }

  };


  const closeInvestigation = () => {

    setSelectedAttack(null);
    setDetailsError("");
    setCaseMessage("");
    setCaseError("");
    setExplainability(null);
    setExplainabilityError("");
    setExplainabilityLoading(false);

  };


  const loadExplainability = async () => {

    if (!selectedAttack) {
      return;
    }

    setExplainabilityLoading(true);
    setExplainabilityError("");
    setExplainability(null);

    try {

      const data =
        await getInvestigationExplainability(
          selectedAttack.id
        );

      setExplainability(data);

    } catch (err) {

      setExplainabilityError(
        err.response?.data?.error ||
        err.response?.data?.detail ||
        "Unable to generate model explainability."
      );

    } finally {

      setExplainabilityLoading(false);

    }

  };


  const createCase = async () => {

    if (
      !selectedAttack ||
      !canCreateCase
    ) {
      return;
    }

    setCreatingCase(true);
    setCaseMessage("");
    setCaseError("");

    try {

      const response =
        await createCaseFromInvestigation(
          selectedAttack.id
        );

      setCaseMessage(
        response.message ||
        "Case created successfully."
      );

      /*
       * Give the success message a moment,
       * then return to Case Management.
       */
      setTimeout(() => {
        navigate("/cases");
      }, 800);

    } catch (err) {

      setCaseError(
        err.response?.data?.error ||
        err.response?.data?.detail ||
        "Unable to create case."
      );

    } finally {

      setCreatingCase(false);

    }

  };


  const handleFilterChange = (
    setter,
    value
  ) => {

    setter(value);
    setOffset(0);
    setSelectedAttack(null);

  };


  const visibleAttacks =
    attacks.filter((attack) => {

      const search =
        searchTerm
          .trim()
          .toLowerCase();

      if (!search) {
        return true;
      }

      return (
        String(
          attack.record_id
        )
          .toLowerCase()
          .includes(search) ||

        String(
          attack.final_prediction
        )
          .toLowerCase()
          .includes(search) ||

        String(
          attack.filename
        )
          .toLowerCase()
          .includes(search)
      );

    });


  const highConfidenceCount =
    attacks.filter(
      (attack) =>
        Number(
          attack.final_confidence
        ) >= 0.8
    ).length;


  const specialistCount =
    attacks.filter(
      (attack) =>
        attack.specialist_used
    ).length;


  const currentPage =
    Math.floor(offset / limit) + 1;


  const totalPages =
    Math.max(
      1,
      Math.ceil(
        totalAttacks / limit
      )
    );


  const hasPrevious =
    offset > 0;


  const hasNext =
    offset + limit <
    totalAttacks;


  const changePage = (
    direction
  ) => {

    setOffset((current) =>

      direction === "next"
        ? current + limit
        : Math.max(
          0,
          current - limit
        )

    );

    setSelectedAttack(null);

  };


  const flowFeatures =
    selectedAttack?.flow_features ||
    {};


  const groundTruth = {
    Label:
      flowFeatures.Label,

    Binary_Label:
      flowFeatures.Binary_Label,
  };


  const modelFeatures =
    Object.entries(
      flowFeatures
    ).filter(
      ([key]) =>
        key !== "Label" &&
        key !== "Binary_Label"
    );


  return (

    <div className="investigation-page">

      {/* =====================================================
          PAGE HEADING
          ===================================================== */}

      <div className="page-heading">

        <div>

          <span className="eyebrow">
            THREAT ANALYSIS CENTER
          </span>

          <h1>
            Investigations
          </h1>

          <p>
            Examine detected attacks, model predictions and
            original network-flow information.
          </p>

        </div>


        <button
          className="refresh-button"
          onClick={loadInvestigations}
          disabled={loading}
        >

          <RefreshCw
            size={15}
            className={
              loading
                ? "spinning"
                : ""
            }
          />

          Refresh

        </button>

      </div>


      {/* =====================================================
          STATISTICS
          ===================================================== */}

      <div className="investigation-stats">

        <div className="investigation-stat-card">

          <div className="investigation-stat-icon purple">
            <ShieldAlert size={20} />
          </div>

          <div>

            <p>
              Matching Attacks
            </p>

            <h2>
              {totalAttacks.toLocaleString()}
            </h2>

            <span>
              Based on current filters
            </span>

          </div>

        </div>


        <div className="investigation-stat-card">

          <div className="investigation-stat-icon red">
            <Activity size={20} />
          </div>

          <div>

            <p>
              High Confidence
            </p>

            <h2>
              {highConfidenceCount}
            </h2>

            <span>
              80% or above on this page
            </span>

          </div>

        </div>


        <div className="investigation-stat-card">

          <div className="investigation-stat-icon blue">
            <Brain size={20} />
          </div>

          <div>

            <p>
              Specialist Used
            </p>

            <h2>
              {specialistCount}
            </h2>

            <span>
              On this page
            </span>

          </div>

        </div>


        <div className="investigation-stat-card">

          <div className="investigation-stat-icon green">
            <Database size={20} />
          </div>

          <div>

            <p>
              Records Loaded
            </p>

            <h2>
              {attacks.length}
            </h2>

            <span>
              Current page
            </span>

          </div>

        </div>

      </div>


      {/* =====================================================
          FILTER PANEL
          ===================================================== */}

      <div className="content-panel investigation-filter-panel">

        <div className="investigation-filter-heading">

          <div>

            <h2>
              Filter Investigations
            </h2>

            <p>
              Find attacks using prediction type and confidence.
            </p>

          </div>

          <FileSearch size={20} />

        </div>


        <div className="investigation-filters">

          <div className="investigation-filter-field">

            <label>
              Attack Type
            </label>

            <input
              type="text"
              placeholder="e.g. DDoS, PortScan, Bot"
              value={attackType}
              onChange={(e) =>
                handleFilterChange(
                  setAttackType,
                  e.target.value
                )
              }
              onKeyDown={(e) => {

                if (e.key === "Enter") {
                  loadInvestigations();
                }

              }}
            />

          </div>


          <div className="investigation-filter-field">

            <label>
              Minimum Confidence:{" "}
              {formatConfidence(
                minConfidence
              )}
            </label>

            <input
              type="range"
              min="0"
              max="1"
              step="0.05"
              value={minConfidence}
              onChange={(e) =>
                handleFilterChange(
                  setMinConfidence,
                  e.target.value
                )
              }
            />

            <div className="range-labels">
              <span>0%</span>
              <span>100%</span>
            </div>

          </div>


          <div className="investigation-filter-field">

            <label>
              Search Current Page
            </label>

            <div className="investigation-search">

              <Search size={16} />

              <input
                type="text"
                placeholder="Record ID, attack or filename"
                value={searchTerm}
                onChange={(e) =>
                  setSearchTerm(
                    e.target.value
                  )
                }
              />

              {searchTerm && (

                <button
                  onClick={() =>
                    setSearchTerm("")
                  }
                  title="Clear search"
                >
                  <X size={14} />
                </button>

              )}

            </div>

          </div>


          <button
            className="reset-filter-button"
            onClick={() => {

              setAttackType("");
              setMinConfidence("0");
              setSearchTerm("");
              setOffset(0);
              setSelectedAttack(null);

            }}
          >
            Reset Filters
          </button>

        </div>

      </div>


      {/* =====================================================
          ERROR
          ===================================================== */}

      {error && (

        <div className="error-message">

          <AlertTriangle size={16} />

          {error}

        </div>

      )}


      {/* =====================================================
          ATTACK TABLE
          ===================================================== */}

      <div className="content-panel investigation-table-panel">

        <div className="panel-heading">

          <div>

            <h2>
              Detected Attack Records
            </h2>

            <p>
              Select an attack record to examine its full
              investigation.
            </p>

          </div>

          <span className="investigation-count">
            {totalAttacks} attacks
          </span>

        </div>


        {loading ? (

          <div className="loading-state">
            Loading investigation records...
          </div>

        ) : visibleAttacks.length === 0 ? (

          <div className="empty-state">

            <FileSearch size={30} />

            <p>
              No matching investigation records found.
            </p>

          </div>

        ) : (

          <div className="table-wrapper">

            <table className="investigation-table">

              <thead>

                <tr>

                  <th>
                    RECORD ID
                  </th>

                  <th>
                    ATTACK TYPE
                  </th>

                  <th>
                    CONFIDENCE
                  </th>

                  <th>
                    PRIMARY MODEL
                  </th>

                  <th>
                    SPECIALIST
                  </th>

                  <th>
                    STATUS
                  </th>

                  <th>
                    ACTION
                  </th>

                </tr>

              </thead>


              <tbody>

                {visibleAttacks.map(
                  (attack) => (

                    <tr
                      key={attack.id}
                    >

                      <td>
                        <strong>
                          #{attack.record_id}
                        </strong>
                      </td>


                      <td>

                        <span className="attack-type-badge">
                          {attack.final_prediction}
                        </span>

                      </td>


                      <td>

                        <div className="confidence-cell">

                          <strong>
                            {formatConfidence(
                              attack.final_confidence
                            )}
                          </strong>

                          <div className="confidence-track">

                            <div
                              className="confidence-fill"
                              style={{
                                width: `${Math.max(
                                  0,
                                  Math.min(
                                    100,
                                    Number(
                                      attack.final_confidence
                                    ) * 100
                                  )
                                )}%`,
                              }}
                            />

                          </div>

                        </div>

                      </td>


                      <td>
                        {attack.parent_prediction}
                      </td>


                      <td>

                        {attack.specialist_used ? (

                          <span className="specialist-yes">

                            <CheckCircle2
                              size={13}
                            />

                            Yes

                          </span>

                        ) : (

                          <span className="specialist-no">
                            No
                          </span>

                        )}

                      </td>


                      <td>

                        <span className="status-badge attack-status">
                          ATTACK
                        </span>

                      </td>


                      <td>

                        <button
                          className="investigate-button"
                          onClick={() =>
                            openInvestigation(
                              attack.id
                            )
                          }
                        >

                          Investigate

                          <ChevronRight
                            size={14}
                          />

                        </button>

                      </td>

                    </tr>

                  )
                )}

              </tbody>

            </table>

          </div>

        )}


        {/* PAGINATION */}

        <div className="investigation-pagination">

          <span>

            Page {currentPage} of {totalPages}
            {" · "}
            {totalAttacks} matching attacks

          </span>


          <div>

            <button
              onClick={() =>
                changePage(
                  "previous"
                )
              }
              disabled={
                !hasPrevious ||
                loading
              }
              title="Previous page"
            >

              <ChevronLeft
                size={17}
              />

            </button>


            <button
              onClick={() =>
                changePage(
                  "next"
                )
              }
              disabled={
                !hasNext ||
                loading
              }
              title="Next page"
            >

              <ChevronRight
                size={17}
              />

            </button>

          </div>

        </div>

      </div>


      {/* =====================================================
          INVESTIGATION DETAILS
          ===================================================== */}

      {(detailsLoading ||
        detailsError ||
        selectedAttack) && (

          <div
            className="investigation-detail-panel"
            id="investigation-details"
            ref={detailsPanelRef}
          >

            <div className="investigation-detail-heading">

              <div>

                <span className="eyebrow">
                  DETAILED ANALYSIS
                </span>

                <h2>
                  Investigation Details
                </h2>

                <p>
                  Prediction information and original
                  network-flow data.
                </p>

              </div>


              <div className="investigation-detail-actions">

                {selectedAttack && (

                  <button
                    className="investigate-button"
                    onClick={loadExplainability}
                    disabled={explainabilityLoading}
                  >

                    {explainabilityLoading ? (

                      <>
                        <RefreshCw
                          size={14}
                          className="spinning"
                        />

                        Analyzing...
                      </>

                    ) : (

                      <>
                        <Brain size={14} />

                        Explain Prediction
                      </>

                    )}

                  </button>

                )}


                {selectedAttack &&
                  canCreateCase && (

                    <button
                      className="create-case-button"
                      onClick={
                        createCase
                      }
                      disabled={
                        creatingCase
                      }
                    >

                      {creatingCase ? (

                        <>
                          <RefreshCw
                            size={14}
                            className="spinning"
                          />

                          Creating...
                        </>

                      ) : (

                        <>
                          <Plus size={14} />

                          Create Case
                        </>

                      )}

                    </button>

                  )}


                <button
                  className="detail-close-button"
                  onClick={
                    closeInvestigation
                  }
                  title="Close details"
                >

                  <X size={18} />

                </button>

              </div>

            </div>


            {/* CASE SUCCESS */}

            {caseMessage && (

              <div className="case-success-message">

                <CheckCircle2
                  size={16}
                />

                <span>
                  {caseMessage}
                </span>

              </div>

            )}


            {/* CASE ERROR */}

            {caseError && (

              <div className="case-error-message">

                <AlertTriangle
                  size={16}
                />

                <span>
                  {caseError}
                </span>

                <button
                  onClick={() =>
                    setCaseError("")
                  }
                >

                  <X size={14} />

                </button>

              </div>

            )}


            {detailsLoading && (

              <div className="loading-state">
                Loading investigation details...
              </div>

            )}


            {detailsError && (

              <div className="error-message">
                {detailsError}
              </div>

            )}


            {selectedAttack && (

              <>

                {/* SUMMARY */}

                <div className="detail-summary-grid">

                  <div>

                    <span>
                      Investigation ID
                    </span>

                    <strong>
                      #{selectedAttack.id}
                    </strong>

                  </div>


                  <div>

                    <span>
                      Record ID
                    </span>

                    <strong>
                      #{selectedAttack.record_id}
                    </strong>

                  </div>


                  <div>

                    <span>
                      Attack Type
                    </span>

                    <strong className="attack-value">
                      {selectedAttack.final_prediction}
                    </strong>

                  </div>


                  <div>

                    <span>
                      Final Confidence
                    </span>

                    <strong>
                      {formatConfidence(
                        selectedAttack.final_confidence
                      )}
                    </strong>

                  </div>

                </div>


                {/* MODEL COMPARISON */}

                <div className="detail-section">

                  <h3>

                    <Brain size={17} />

                    Model Prediction Analysis

                  </h3>


                  <div className="model-comparison-grid">

                    <div className="model-result-card">

                      <span>
                        Primary Model
                      </span>

                      <strong>
                        {selectedAttack.parent_prediction}
                      </strong>

                      <p>
                        Confidence:{" "}
                        {formatConfidence(
                          selectedAttack.parent_confidence
                        )}
                      </p>

                    </div>


                    <div className="model-result-card final-model">

                      <span>
                        Final Prediction
                      </span>

                      <strong>
                        {selectedAttack.final_prediction}
                      </strong>

                      <p>
                        Confidence:{" "}
                        {formatConfidence(
                          selectedAttack.final_confidence
                        )}
                      </p>

                    </div>

                  </div>


                  <div className="investigation-metadata">

                    <div>

                      <span>
                        Specialist Model Used
                      </span>

                      <strong>
                        {selectedAttack.specialist_used
                          ? "Yes"
                          : "No"}
                      </strong>

                    </div>


                    <div>

                      <span>
                        Prediction Changed
                      </span>

                      <strong>
                        {selectedAttack.prediction_changed
                          ? "Yes"
                          : "No"}
                      </strong>

                    </div>


                    <div>

                      <span>
                        XSS Probability
                      </span>

                      <strong>

                        {selectedAttack.specialist_xss_probability ===
                          null
                          ? "N/A"
                          : formatConfidence(
                            selectedAttack.specialist_xss_probability
                          )}

                      </strong>

                    </div>


                    <div>

                      <span>
                        Source File
                      </span>

                      <strong>
                        {selectedAttack.filename}
                      </strong>

                    </div>


                    <div>

                      <span>
                        Detection Run
                      </span>

                      <strong>
                        #{selectedAttack.detection_run_id}
                      </strong>

                    </div>

                  </div>

                </div>

                {/* Risk Assessment */}
                <div className="investigation-section">

                  <h3>
                    Risk Assessment
                  </h3>

                  <div className="risk-assessment-grid">

                    <div className="risk-score-card">

                      <span>
                        Risk Score
                      </span>

                      <strong>
                        {selectedAttack.risk_score ?? "N/A"}
                      </strong>

                      <p>
                        Overall calculated risk
                      </p>

                    </div>


                    <div className="risk-level-card">

                      <span>
                        Risk Level
                      </span>

                      <strong>
                        {selectedAttack.risk_level ?? "N/A"}
                      </strong>

                      <p>
                        Current threat level
                      </p>

                    </div>


                    <div className="risk-metric-card">

                      <span>
                        Attack Severity
                      </span>

                      <strong>
                        {selectedAttack.attack_severity ?? "N/A"}
                      </strong>

                      <p>
                        Severity score
                      </p>

                    </div>


                    <div className="risk-metric-card">

                      <span>
                        Confidence Score
                      </span>

                      <strong>
                        {selectedAttack.confidence_score ?? "N/A"}%
                      </strong>

                      <p>
                        Model confidence
                      </p>

                    </div>


                    <div className="risk-metric-card">

                      <span>
                        Evidence Score
                      </span>

                      <strong>
                        {selectedAttack.evidence_score ?? "N/A"}
                      </strong>

                      <p>
                        Supporting evidence
                      </p>

                    </div>


                    <div className="risk-metric-card">

                      <span>
                        Escalation Score
                      </span>

                      <strong>
                        {selectedAttack.escalation_score ?? "N/A"}
                      </strong>

                      <p>
                        Escalation indicator
                      </p>

                    </div>

                  </div>

                </div>


                {/* =====================================================
                  MODEL EXPLAINABILITY
                  ===================================================== */}

                <div className="detail-section">

                  <h3>

                    <Brain size={17} />

                    Model Explainability

                  </h3>

                  {!explainability &&
                    !explainabilityLoading &&
                    !explainabilityError && (

                      <div className="detail-note">

                        Click <strong>Explain Prediction</strong> to
                        calculate the features that contributed most
                        to this model prediction.

                      </div>

                    )}

                  {explainabilityLoading && (

                    <div className="loading-state">

                      Generating model explanation...

                    </div>

                  )}

                  {explainabilityError && (

                    <div className="error-message">

                      <AlertTriangle size={16} />

                      {explainabilityError}

                    </div>

                  )}

                  {explainability && (

                    <>

                      <div className="model-comparison-grid">

                        <div className="model-result-card">

                          <span>
                            Explanation Method
                          </span>

                          <strong>
                            {explainability.method || "N/A"}
                          </strong>

                          <p>
                            Model:{" "}
                            {explainability.model_type || "N/A"}
                          </p>

                        </div>

                        <div className="model-result-card final-model">

                          <span>
                            Explained Prediction
                          </span>

                          <strong>
                            {explainability.prediction || "N/A"}
                          </strong>

                          <p>
                            Parent prediction:{" "}
                            {explainability.parent_prediction || "N/A"}
                          </p>

                        </div>

                      </div>

                      <div className="investigation-metadata">

                        <div>

                          <span>
                            Specialist Model Used
                          </span>

                          <strong>
                            {explainability.specialist_used
                              ? "Yes"
                              : "No"}
                          </strong>

                        </div>

                        <div>

                          <span>
                            Features Explained
                          </span>

                          <strong>
                            {Array.isArray(
                              explainability.top_features
                            )
                              ? explainability.top_features.length
                              : 0}
                          </strong>

                        </div>

                      </div>

                      {Array.isArray(
                        explainability.top_features
                      ) &&
                        explainability.top_features.length > 0 ? (

                        <div className="flow-feature-grid">

                          {explainability.top_features.map(
                            (feature, index) => {

                              const featureName =
                                feature.feature ||
                                feature.name ||
                                feature.feature_name ||
                                `Feature ${index + 1}`;

                              const contribution =
                                Number(
                                  feature.contribution ?? 0
                                );

                              const direction =
                                feature.direction ||
                                "unknown";

                              return (

                                <div
                                  className="flow-feature-item"
                                  key={`${featureName}-${index}`}
                                >

                                  <span>
                                    {index + 1}.{" "}
                                    {featureName}
                                  </span>

                                  <strong>
                                    Contribution:{" "}
                                    {contribution.toFixed(6)}
                                  </strong>

                                  <small>
                                    {direction ===
                                      "supports_prediction"
                                      ? "Supports prediction"
                                      : direction ===
                                        "opposes_prediction"
                                        ? "Opposes prediction"
                                        : direction}
                                  </small>

                                  {feature.value !==
                                    undefined && (

                                      <small>
                                        Feature value:{" "}
                                        {formatValue(
                                          feature.value
                                        )}
                                      </small>

                                    )}

                                </div>

                              );

                            }
                          )}

                        </div>

                      ) : (

                        <div className="empty-state">

                          No feature contribution data
                          available for this prediction.

                        </div>

                      )}

                      {explainability.explanation && (

                        <div className="detail-note">

                          <strong>
                            Explanation:
                          </strong>{" "}
                          {explainability.explanation}

                        </div>

                      )}

                    </>

                  )}

                </div>


                {/* GROUND TRUTH */}

                <div className="detail-section">

                  <h3>

                    <Database size={17} />

                    Dataset Ground Truth

                  </h3>


                  <div className="ground-truth-grid">

                    <div>

                      <span>
                        Original Label
                      </span>

                      <strong>
                        {formatValue(
                          groundTruth.Label
                        )}
                      </strong>

                    </div>


                    <div>

                      <span>
                        Binary Label
                      </span>

                      <strong>
                        {formatValue(
                          groundTruth.Binary_Label
                        )}
                      </strong>

                    </div>

                  </div>


                  <p className="detail-note">

                    These are labels supplied by the
                    dataset. They are not model predictions
                    or input features.

                  </p>

                </div>


                {/* ORIGINAL FLOW FEATURES */}

                <div className="detail-section">

                  <div className="flow-feature-heading">

                    <div>

                      <h3>

                        <Activity size={17} />

                        Original Network-Flow Features

                      </h3>

                      <p>
                        {modelFeatures.length} stored
                        feature values
                      </p>

                    </div>

                  </div>


                  {modelFeatures.length === 0 ? (

                    <div className="empty-state">

                      No original flow features are
                      available for this record.
                      Older detection records may not
                      contain saved features.

                    </div>

                  ) : (

                    <div className="flow-feature-grid">

                      {modelFeatures.map(
                        ([key, value]) => (

                          <div
                            className="flow-feature-item"
                            key={key}
                          >

                            <span>
                              {key}
                            </span>

                            <strong>
                              {formatValue(
                                value
                              )}
                            </strong>

                          </div>

                        )
                      )}

                    </div>

                  )}

                </div>

              </>

            )}

          </div>

        )}

    </div>

  );

}