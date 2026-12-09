import { useRef, useState } from "react";
import {
  UploadCloud,
  FileSpreadsheet,
  ShieldAlert,
  ShieldCheck,
  Activity,
  LoaderCircle,
  X,
  CheckCircle2,
  AlertTriangle,
  Flame,
} from "lucide-react";
import { uploadDetectionFile } from "../services/api";

export default function Detection() {
  const fileInputRef = useRef(null);

  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [predictionSearch, setPredictionSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [attackFilter, setAttackFilter] = useState("ALL");

  const selectFile = (selectedFile) => {
    setError("");
    setResult(null);

    if (!selectedFile) return;

    if (!selectedFile.name.toLowerCase().endsWith(".csv")) {
      setError("Only CSV files are supported.");
      setFile(null);
      return;
    }

    if (selectedFile.size > 50 * 1024 * 1024) {
      setError("File size must not exceed 50 MB.");
      setFile(null);
      return;
    }

    setFile(selectedFile);
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setDragging(false);
    selectFile(event.dataTransfer.files[0]);
  };

  const handleUpload = async () => {
    if (!file) {
      setError("Please select a CSV file first.");
      return;
    }

    try {
      setLoading(true);
      setError("");
      setResult(null);

      const data = await uploadDetectionFile(file);

      setResult(data);
      setFile(null);

      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    } catch (err) {
      setError(
        err.response?.data?.error ||
        "Detection failed. Please check the backend server."
      );
    } finally {
      setLoading(false);
    }
  };

  const summary = result?.summary;
  const riskSummary = result?.risk_summary || {};

  const getRiskClass = (level) => {
    switch (level) {
      case "LOW":
        return "risk-low";

      case "MEDIUM":
        return "risk-medium";

      case "HIGH":
        return "risk-high";

      case "CRITICAL":
        return "risk-critical";

      default:
        return "risk-low";
    }
  };

  const getRiskIcon = (level) => {
    switch (level) {
      case "LOW":
        return <ShieldCheck size={18} />;

      case "MEDIUM":
        return <AlertTriangle size={18} />;

      case "HIGH":
        return <ShieldAlert size={18} />;

      case "CRITICAL":
        return <Flame size={18} />;

      default:
        return <ShieldCheck size={18} />;
    }
  };

  const attackTypes = Array.from(
    new Set(
      (result?.preview || [])
        .map((item) => String(item.final_prediction || "").trim())
        .filter(Boolean)
    )
  ).sort();

  return (
    <div className="dashboard-page">
      <div className="page-heading">
        <div>
          <span className="eyebrow">AI SECURITY ANALYSIS</span>

          <h1>Threat Detection</h1>

          <p>
            Upload network traffic data and analyze it using the
            TraceX hybrid detection engine.
          </p>
        </div>
      </div>

      {/* ======================================================
          UPLOAD SECTION
      ====================================================== */}

      <section className="content-panel upload-panel">
        <div className="panel-heading">
          <div>
            <h2>Upload Network Traffic Dataset</h2>

            <p>
              Select a prepared network-flow CSV file for analysis.
            </p>
          </div>

          <UploadCloud size={23} />
        </div>

        <div
          className={`upload-zone ${dragging ? "dragging" : ""}`}
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              fileInputRef.current?.click();
            }
          }}
        >
          <div className="upload-icon">
            <UploadCloud size={32} />
          </div>

          <h3>Drag and drop your CSV file here</h3>

          <p>
            or click to browse files from your computer
          </p>

          <span className="browse-button">
            Browse Files
          </span>

          <div className="upload-requirements">
            CSV format · Maximum 50 MB · Maximum 100,000 records
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,text/csv"
            hidden
            onChange={(event) =>
              selectFile(event.target.files?.[0])
            }
          />
        </div>

        {file && (
          <div className="selected-file">
            <FileSpreadsheet size={23} />

            <div className="selected-file-info">
              <strong>{file.name}</strong>

              <span>
                {(file.size / (1024 * 1024)).toFixed(2)} MB
              </span>
            </div>

            <button
              className="remove-file"
              onClick={() => {
                setFile(null);

                if (fileInputRef.current) {
                  fileInputRef.current.value = "";
                }
              }}
              title="Remove file"
            >
              <X size={18} />
            </button>
          </div>
        )}

        {error && (
          <div className="error-message">
            {error}
          </div>
        )}

        <button
          className="run-detection-button"
          onClick={handleUpload}
          disabled={!file || loading}
        >
          {loading ? (
            <>
              <LoaderCircle
                size={18}
                className="spinning"
              />

              Analyzing Network Traffic...
            </>
          ) : (
            <>
              <ShieldCheck size={18} />

              Run AI Threat Detection
            </>
          )}
        </button>

        <p className="upload-note">
          The uploaded dataset is processed by the existing
          TraceX detection engine. Results are saved in the
          database.
        </p>
      </section>

      {/* ======================================================
          RESULTS
      ====================================================== */}

      {result && summary && (
        <section className="results-section">

          {/* ==================================================
              RESULTS HEADER
          ================================================== */}

          <div className="results-heading">
            <div>
              <span className="eyebrow">
                ANALYSIS COMPLETE
              </span>

              <h2>
                Detection Results
              </h2>

              <p>
                {result.filename} · Run #
                {result.detection_run_id}
              </p>
            </div>

            <span className="status-badge completed">
              <CheckCircle2 size={13} />

              COMPLETED
            </span>
          </div>

          {/* ==================================================
              MAIN STATISTICS
          ================================================== */}

          <div className="stats-grid">

            <div className="stat-card">
              <div className="stat-card-top">
                Total Records
                <Activity size={19} />
              </div>

              <h2>
                {summary.total_records.toLocaleString()}
              </h2>

              <p>
                Network flows analyzed
              </p>
            </div>

            <div className="stat-card">
              <div className="stat-card-top">
                Attacks Detected
                <ShieldAlert size={19} />
              </div>

              <h2 className="attack-value">
                {summary.attack_records.toLocaleString()}
              </h2>

              <p>
                {summary.attack_percentage}% of analyzed records
              </p>
            </div>

            <div className="stat-card">
              <div className="stat-card-top">
                Benign Traffic
                <ShieldCheck size={19} />
              </div>

              <h2>
                {summary.benign_records.toLocaleString()}
              </h2>

              <p>
                {summary.benign_percentage}% of analyzed records
              </p>
            </div>

            <div className="stat-card">
              <div className="stat-card-top">
                Specialist Analysis
                <Activity size={19} />
              </div>

              <h2>
                {summary.specialist_records.toLocaleString()}
              </h2>

              <p>
                Records handled by specialist model
              </p>
            </div>

          </div>

          {/* ==================================================
              RISK ASSESSMENT
          ================================================== */}

          <section className="content-panel result-panel">

            <div className="panel-heading">
              <div>
                <h2>
                  Risk Assessment
                </h2>

                <p>
                  TraceX risk scoring based on attack severity,
                  model confidence, evidence and escalation.
                </p>
              </div>

              <ShieldAlert size={23} />
            </div>

            <div
              className="stats-grid"
              style={{
                marginTop: "20px",
              }}
            >

              {/* LOW */}

              <div
                className={`stat-card ${getRiskClass("LOW")}`}
              >
                <div className="stat-card-top">
                  LOW
                  <ShieldCheck size={19} />
                </div>

                <h2>
                  {Number(
                    riskSummary.low || 0
                  ).toLocaleString()}
                </h2>

                <p>
                  Risk Score: 0–24
                </p>
              </div>

              {/* MEDIUM */}

              <div
                className={`stat-card ${getRiskClass("MEDIUM")}`}
              >
                <div className="stat-card-top">
                  MEDIUM
                  <AlertTriangle size={19} />
                </div>

                <h2>
                  {Number(
                    riskSummary.medium || 0
                  ).toLocaleString()}
                </h2>

                <p>
                  Risk Score: 25–49
                </p>
              </div>

              {/* HIGH */}

              <div
                className={`stat-card ${getRiskClass("HIGH")}`}
              >
                <div className="stat-card-top">
                  HIGH
                  <ShieldAlert size={19} />
                </div>

                <h2>
                  {Number(
                    riskSummary.high || 0
                  ).toLocaleString()}
                </h2>

                <p>
                  Risk Score: 50–74
                </p>
              </div>

              {/* CRITICAL */}

              <div
                className={`stat-card ${getRiskClass("CRITICAL")}`}
              >
                <div className="stat-card-top">
                  CRITICAL
                  <Flame size={19} />
                </div>

                <h2>
                  {Number(
                    riskSummary.critical || 0
                  ).toLocaleString()}
                </h2>

                <p>
                  Risk Score: 75–100
                </p>
              </div>

            </div>

          </section>

          {/* ==================================================
              ATTACK CLASS DISTRIBUTION
          ================================================== */}

          <section className="content-panel result-panel">

            <div className="panel-heading">

              <div>
                <h2>
                  Attack Class Distribution
                </h2>

                <p>
                  Predicted classes from the uploaded dataset
                </p>
              </div>

            </div>

            <div className="distribution-list">

              {Object.entries(
                result.class_distribution || {}
              )
                .sort(
                  (a, b) => b[1] - a[1]
                )
                .map(([label, count]) => {

                  const percentage =
                    summary.total_records > 0
                      ? (count /
                        summary.total_records) *
                      100
                      : 0;

                  return (
                    <div
                      className="distribution-item"
                      key={label}
                    >

                      <div className="distribution-label">

                        <strong>
                          {label}
                        </strong>

                        <span>
                          {count.toLocaleString()} ·{" "}
                          {percentage.toFixed(2)}%
                        </span>

                      </div>

                      <div className="distribution-track">

                        <div
                          className={`distribution-fill ${label === "BENIGN"
                            ? "benign-fill"
                            : "attack-fill"
                            }`}
                          style={{
                            width:
                              `${percentage}%`,
                          }}
                        />

                      </div>

                    </div>
                  );
                })}

            </div>

          </section>

          {/* ==================================================
              PREDICTION PREVIEW
          ================================================== */}

          <section className="content-panel result-panel">

            <div className="panel-heading">

              <div>
                <h2>
                  Prediction Preview
                </h2>

                <p>
                  Showing{" "}
                  {result.preview?.length || 0}{" "}
                  of{" "}
                  {result.total_predictions}{" "}
                  predictions
                </p>
              </div>

              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "10px",
                }}
              >
                <input
                  type="text"
                  placeholder="Search Record ID or prediction..."
                  value={predictionSearch}
                  onChange={(event) =>
                    setPredictionSearch(event.target.value)
                  }
                  style={{
                    width: "260px",
                    padding: "10px 12px",
                    borderRadius: "8px",
                    border: "1px solid #30284a",
                    background: "#151229",
                    color: "#ffffff",
                    outline: "none",
                    fontSize: "12px",
                  }}
                />
              </div>

              <select
                value={riskFilter}
                onChange={(event) =>
                  setRiskFilter(event.target.value)
                }
                style={{
                  padding: "10px 12px",
                  borderRadius: "8px",
                  border: "1px solid #30284a",
                  background: "#151229",
                  color: "#ffffff",
                  outline: "none",
                  fontSize: "12px",
                }}
              >
                <option value="ALL">All Risk Levels</option>
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>

              <select
                value={attackFilter}
                onChange={(event) =>
                  setAttackFilter(event.target.value)
                }
                style={{
                  padding: "10px 12px",
                  borderRadius: "8px",
                  border: "1px solid #30284a",
                  background: "#151229",
                  color: "#ffffff",
                  outline: "none",
                  fontSize: "12px",
                  maxWidth: "190px",
                }}
              >
                <option value="ALL">All Attack Types</option>
                {attackTypes.map((attackType) => (
                  <option key={attackType} value={attackType}>
                    {attackType}
                  </option>
                ))}
              </select>

            </div>

            <div className="table-wrapper">

              <table>

                <thead>

                  <tr>

                    <th>
                      Record ID
                    </th>

                    <th>
                      Final Prediction
                    </th>

                    <th>
                      Confidence
                    </th>

                    <th>
                      Risk Score
                    </th>

                    <th>
                      Risk Level
                    </th>

                    <th>
                      Specialist
                    </th>

                    <th>
                      Status
                    </th>

                  </tr>

                </thead>

                <tbody>

                  {(result.preview || [])
                    .filter((item) => {
                      const search = predictionSearch
                        .trim()
                        .toLowerCase();

                      const matchesSearch =
                        !search ||
                        String(item.record_id)
                          .toLowerCase()
                          .includes(search) ||
                        String(item.final_prediction)
                          .toLowerCase()
                          .includes(search);

                      const matchesRisk =
                        riskFilter === "ALL" ||
                        String(item.risk_level).toUpperCase() ===
                        riskFilter;

                      const matchesAttack =
                        attackFilter === "ALL" ||
                        String(item.final_prediction || "") ===
                        attackFilter;

                      return (
                        matchesSearch &&
                        matchesRisk &&
                        matchesAttack
                      );
                    })
                    .slice(0, 100)
                    .map((item) => (

                      <tr
                        key={item.record_id}
                      >

                        <td>
                          {item.record_id}
                        </td>

                        <td>
                          {item.final_prediction}
                        </td>

                        <td>
                          {(
                            Number(
                              item.final_confidence
                            ) * 100
                          ).toFixed(2)}
                          %
                        </td>

                        <td>

                          <strong>
                            {Number(
                              item.risk_score || 0
                            ).toFixed(2)}
                          </strong>

                        </td>

                        <td>

                          <span
                            className={`status-badge ${getRiskClass(
                              item.risk_level
                            )}`}
                            style={{
                              display:
                                "inline-flex",
                              alignItems:
                                "center",
                              gap: "6px",
                            }}
                          >

                            {getRiskIcon(
                              item.risk_level
                            )}

                            {item.risk_level ||
                              "LOW"}

                          </span>

                        </td>

                        <td>
                          {item.specialist_used
                            ? "Yes"
                            : "No"}
                        </td>

                        <td>

                          <span
                            className={`status-badge ${item.detection_status ===
                              "ATTACK"
                              ? "failed"
                              : "completed"
                              }`}
                          >

                            {
                              item.detection_status
                            }

                          </span>

                        </td>

                      </tr>

                    ))}

                </tbody>

              </table>

            </div>

          </section>

        </section>
      )}
    </div>
  );
}