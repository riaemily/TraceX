import { useEffect, useState } from "react";
import {
  History as HistoryIcon,
  RefreshCw,
  Eye,
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  LoaderCircle,
} from "lucide-react";

import {
  getDetectionHistory,
  getDetectionDetails,
} from "../services/api";

export default function History() {
  const [runs, setRuns] = useState([]);
  const [selectedRun, setSelectedRun] = useState(null);
  const [predictions, setPredictions] = useState([]);

  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [error, setError] = useState("");

  const [page, setPage] = useState(0);
  const [totalRuns, setTotalRuns] = useState(0);

  const [predictionOffset, setPredictionOffset] = useState(0);
  const [totalPredictions, setTotalPredictions] = useState(0);

  const HISTORY_LIMIT = 10;
  const PREDICTION_LIMIT = 20;

  const loadHistory = async (requestedPage = page) => {
    try {
      setLoading(true);
      setError("");

      const safePage = Math.max(0, requestedPage);

      const data = await getDetectionHistory(
        HISTORY_LIMIT,
        safePage * HISTORY_LIMIT
      );

      setRuns(data.history || []);
      setTotalRuns(Number(data.total_runs || 0));
      setPage(safePage);
    } catch (err) {
      setError(
        err.response?.data?.error ||
        "Unable to load detection history."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory(page);
  }, [page]);

  const openRun = async (runId) => {
    try {
      setDetailsLoading(true);
      setError("");
      setPredictionOffset(0);

      const data = await getDetectionDetails(
        runId,
        PREDICTION_LIMIT,
        0
      );

      setSelectedRun(data.run);
      setPredictions(data.predictions || []);
      setTotalPredictions(
        Number(data.total_predictions || 0)
      );
    } catch (err) {
      setError(
        err.response?.data?.error ||
        "Unable to load detection run details."
      );
    } finally {
      setDetailsLoading(false);
    }
  };

  const changePredictionPage = async (newOffset) => {
    if (!selectedRun) return;

    const safeOffset = Math.max(
      0,
      Math.min(
        newOffset,
        Math.max(totalPredictions - PREDICTION_LIMIT, 0)
      )
    );

    if (safeOffset === predictionOffset) return;

    try {
      setDetailsLoading(true);
      setError("");

      const data = await getDetectionDetails(
        selectedRun.id,
        PREDICTION_LIMIT,
        safeOffset
      );

      setPredictions(data.predictions || []);
      setPredictionOffset(safeOffset);
    } catch (err) {
      setError(
        err.response?.data?.error ||
        "Unable to load the requested predictions."
      );
    } finally {
      setDetailsLoading(false);
    }
  };

  const totalPages = Math.ceil(totalRuns / HISTORY_LIMIT);
  const totalPredictionPages = Math.ceil(
    totalPredictions / PREDICTION_LIMIT
  );

  const paginationContainerStyle = {
    display: "flex",
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    width: "100%",
    boxSizing: "border-box",
    padding: "20px 8px 8px",
    gap: "24px",
    marginTop: "0px",
  };

  const paginationButtonStyle = {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "8px",
    minWidth: "110px",
    height: "40px",
    padding: "8px 16px",
    boxSizing: "border-box",
    border: "1px solid var(--border)",
    borderRadius: "8px",
    background: "var(--surface-hover)",
    color: "white",
    fontSize: "14px",
    fontWeight: "500",
    whiteSpace: "nowrap",
  };

  const paginationInfoStyle = {
    flex: "1",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    textAlign: "center",
    color: "var(--muted)",
    fontSize: "14px",
    fontWeight: "500",
    whiteSpace: "nowrap",
  };

  const handleRefresh = () => {
    loadHistory(page);
  };

  const handleBackToHistory = () => {
    setSelectedRun(null);
    setPredictions([]);
    setTotalPredictions(0);
    setPredictionOffset(0);
    setError("");
  };

  return (
    <div className="dashboard-page">
      <div className="page-heading">
        <div>
          <span className="eyebrow">RECORD MANAGEMENT</span>
          <h1>Detection History</h1>
          <p>
            Review previous network traffic analyses and their predictions.
          </p>
        </div>

        <button
          className="refresh-button"
          onClick={handleRefresh}
          disabled={loading}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="error-message">
          {error}
        </div>
      )}

      {selectedRun ? (
        <section className="history-detail">
          <button
            className="back-button"
            onClick={handleBackToHistory}
          >
            <ArrowLeft size={16} />
            Back to Detection History
          </button>

          <div className="content-panel">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">DETECTION REPORT</span>
                <h2>{selectedRun.filename}</h2>
                <p>
                  Run #{selectedRun.id} ·{" "}
                  {new Date(selectedRun.uploaded_at).toLocaleString()}
                </p>
              </div>

              <span
                className={`status-badge ${String(
                  selectedRun.status
                ).toLowerCase()}`}
              >
                {selectedRun.status}
              </span>
            </div>

            <div className="history-summary">
              <div>
                <span>Total Records</span>
                <strong>
                  {Number(selectedRun.total_records || 0).toLocaleString()}
                </strong>
              </div>

              <div>
                <span>Predicted Attacks</span>
                <strong className="attack-value">
                  {Number(selectedRun.attack_records || 0).toLocaleString()}
                </strong>
              </div>

              <div>
                <span>Predicted Benign</span>
                <strong>
                  {Number(selectedRun.benign_records || 0).toLocaleString()}
                </strong>
              </div>

              <div>
                <span>Specialist Records</span>
                <strong>
                  {Number(selectedRun.specialist_records || 0).toLocaleString()}
                </strong>
              </div>
            </div>

            <div className="panel-heading">
              <div>
                <h2>Individual Predictions</h2>
                <p>
                  Showing {predictions.length} of{" "}
                  {totalPredictions.toLocaleString()} records
                </p>
              </div>
              <HistoryIcon size={20} />
            </div>

            {detailsLoading ? (
              <div className="loading-state">
                <LoaderCircle className="spinning" size={22} />
                Loading predictions...
              </div>
            ) : (
              <>
                <div className="table-wrapper">
                  <table>
                    <thead>
                      <tr>
                        <th>Record ID</th>
                        <th>Parent Prediction</th>
                        <th>Final Prediction</th>
                        <th>Confidence</th>
                        <th>Specialist</th>
                        <th>Status</th>
                      </tr>
                    </thead>

                    <tbody>
                      {predictions.length === 0 ? (
                        <tr>
                          <td colSpan="6" style={{ textAlign: "center" }}>
                            No predictions found.
                          </td>
                        </tr>
                      ) : (
                        predictions.map((item) => (
                          <tr key={item.record_id}>
                            <td>{item.record_id}</td>
                            <td>{item.parent_prediction}</td>
                            <td>{item.final_prediction}</td>
                            <td>
                              {(
                                Number(item.final_confidence || 0) * 100
                              ).toFixed(2)}
                              %
                            </td>
                            <td>
                              {item.specialist_used ? "Yes" : "No"}
                            </td>
                            <td>
                              <span
                                className={`status-badge ${item.detection_status === "ATTACK"
                                    ? "failed"
                                    : "completed"
                                  }`}
                              >
                                {item.detection_status}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>

                <div style={paginationContainerStyle}>
                  <button
                    style={{
                      ...paginationButtonStyle,
                      opacity: predictionOffset === 0 ? 0.4 : 1,
                      cursor: predictionOffset === 0
                        ? "not-allowed"
                        : "pointer",
                    }}
                    onClick={() =>
                      changePredictionPage(
                        predictionOffset - PREDICTION_LIMIT
                      )
                    }
                    disabled={predictionOffset === 0 || detailsLoading}
                  >
                    <ChevronLeft size={16} />
                    Previous
                  </button>

                  <div style={paginationInfoStyle}>
                    Page{" "}
                    {Math.floor(
                      predictionOffset / PREDICTION_LIMIT
                    ) + 1}{" "}
                    of {Math.max(totalPredictionPages, 1)}
                  </div>

                  <button
                    style={{
                      ...paginationButtonStyle,
                      opacity:
                        predictionOffset + PREDICTION_LIMIT >=
                          totalPredictions
                          ? 0.4
                          : 1,
                      cursor:
                        predictionOffset + PREDICTION_LIMIT >=
                          totalPredictions
                          ? "not-allowed"
                          : "pointer",
                    }}
                    onClick={() =>
                      changePredictionPage(
                        predictionOffset + PREDICTION_LIMIT
                      )
                    }
                    disabled={
                      predictionOffset + PREDICTION_LIMIT >=
                      totalPredictions ||
                      detailsLoading
                    }
                  >
                    Next
                    <ChevronRight size={16} />
                  </button>
                </div>
              </>
            )}
          </div>
        </section>
      ) : (
        <section className="content-panel">
          <div className="panel-heading">
            <div>
              <h2>Previous Detection Runs</h2>
              <p>
                {totalRuns.toLocaleString()} saved detection runs found in
                the database
              </p>
            </div>
            <HistoryIcon size={21} />
          </div>

          {loading ? (
            <div className="loading-state">
              <LoaderCircle className="spinning" size={22} />
              Loading detection history...
            </div>
          ) : runs.length === 0 ? (
            <div className="empty-state">
              No detection runs found. Upload a CSV file to begin.
            </div>
          ) : (
            <>
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>Run ID</th>
                      <th>Filename</th>
                      <th>Date</th>
                      <th>Records</th>
                      <th>Attacks</th>
                      <th>Benign</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>

                  <tbody>
                    {runs.map((run) => (
                      <tr key={run.id}>
                        <td>#{run.id}</td>
                        <td>{run.filename}</td>
                        <td>
                          {new Date(run.uploaded_at).toLocaleString()}
                        </td>
                        <td>
                          {Number(run.total_records || 0).toLocaleString()}
                        </td>
                        <td className="attack-value">
                          {Number(run.attack_records || 0).toLocaleString()}
                        </td>
                        <td>
                          {Number(run.benign_records || 0).toLocaleString()}
                        </td>
                        <td>
                          <span
                            className={`status-badge ${String(
                              run.status
                            ).toLowerCase()}`}
                          >
                            {run.status}
                          </span>
                        </td>
                        <td>
                          <button
                            className="view-button"
                            onClick={() => openRun(run.id)}
                          >
                            <Eye size={15} />
                            View
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div style={paginationContainerStyle}>
                <button
                  style={{
                    ...paginationButtonStyle,
                    opacity: page === 0 ? 0.4 : 1,
                    cursor: page === 0 ? "not-allowed" : "pointer",
                  }}
                  onClick={() =>
                    setPage((current) => Math.max(current - 1, 0))
                  }
                  disabled={page === 0 || loading}
                >
                  <ChevronLeft size={16} />
                  Previous
                </button>

                <div style={paginationInfoStyle}>
                  Page {page + 1} of {Math.max(totalPages, 1)}
                </div>

                <button
                  style={{
                    ...paginationButtonStyle,
                    opacity:
                      (page + 1) * HISTORY_LIMIT >= totalRuns ? 0.4 : 1,
                    cursor:
                      (page + 1) * HISTORY_LIMIT >= totalRuns
                        ? "not-allowed"
                        : "pointer",
                  }}
                  onClick={() =>
                    setPage((current) =>
                      Math.min(current + 1, Math.max(totalPages - 1, 0))
                    )
                  }
                  disabled={
                    (page + 1) * HISTORY_LIMIT >= totalRuns || loading
                  }
                >
                  Next
                  <ChevronRight size={16} />
                </button>
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}