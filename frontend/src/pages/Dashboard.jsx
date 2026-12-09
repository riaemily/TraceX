import { useEffect, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  Database,
  RefreshCw,
  Clock,
  AlertTriangle,
  TrendingUp,
} from "lucide-react";
import { getDashboardSummary } from "../services/api";

function StatCard({ title, value, subtitle, icon: Icon, className = "" }) {
  return (
    <div className={`stat-card ${className}`}>
      <div className="stat-card-top">
        <span>{title}</span>
        <Icon size={21} />
      </div>

      <h2>{value}</h2>

      <p>{subtitle}</p>
    </div>
  );
}

function RiskCard({ title, value, description, className }) {
  return (
    <div className={`risk-card ${className}`}>
      <div className="risk-card-title">
        <span>{title}</span>
      </div>

      <div className="risk-card-value">
        {value.toLocaleString()}
      </div>

      <p>{description}</p>
    </div>
  );
}

export default function Dashboard() {
  const [history, setHistory] = useState([]);
  const [dashboardSummary, setDashboardSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  // ============================================================
  // LOAD DASHBOARD
  // ============================================================

  const loadDashboard = async (isRefresh = false) => {
    try {
      setError("");

      if (isRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }

      const data = await getDashboardSummary("all");

      setDashboardSummary(data || null);
      setHistory(data.recent_runs || []);
    } catch (err) {
      console.error("Failed to load dashboard:", err);

      setError(
        err?.response?.data?.error ||
        "Unable to connect to the TraceX backend."
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  // ============================================================
  // CALCULATE OVERALL METRICS
  // ============================================================

  // Database-wide totals are returned by the dashboard summary API.
  // The recent activity table below still uses the latest 10 runs.
  const dashboardMetrics = dashboardSummary?.metrics || {};

  const totalRecords = Number(dashboardMetrics.total_records || 0);
  const totalAttacks = Number(dashboardMetrics.total_attacks || 0);
  const totalBenign = Number(dashboardMetrics.total_benign || 0);

  const completedRuns = Number(dashboardMetrics.completed_runs || 0);
  const failedRuns = Number(dashboardMetrics.failed_runs || 0);
  const totalRuns = Number(dashboardMetrics.total_runs || 0);

  const attackPercentage =
    Number(dashboardMetrics.attack_percentage || 0).toFixed(1);

  const benignPercentage =
    Number(dashboardMetrics.benign_percentage || 0).toFixed(1);

  // ============================================================
  // ATTACK DISTRIBUTION
  // ============================================================

  const sortedAttackTypes = (
    dashboardSummary?.attack_distribution || []
  )
    .map((item) => [
      item.attack_type,
      Number(item.count || 0),
    ])
    .slice(0, 8);

  // ============================================================
  // RISK ESTIMATE
  // ============================================================
  //
  // The history endpoint gives run-level attack/benign data,
  // but not individual risk levels.
  //
  // Therefore we do NOT invent HIGH/CRITICAL numbers here.
  // We show attack/benign distribution instead.
  //
  // ============================================================

  const latestRuns = [...history]
    .sort((a, b) => {
      const dateA = new Date(a.uploaded_at || 0).getTime();
      const dateB = new Date(b.uploaded_at || 0).getTime();

      return dateB - dateA;
    })
    .slice(0, 10);

  // ============================================================
  // RENDER
  // ============================================================

  return (
    <div className="dashboard-page">

      {/* ======================================================
          HEADER
      ====================================================== */}

      <div className="page-heading">

        <div>
          <span className="eyebrow">
            SECURITY OPERATIONS
          </span>

          <h1>
            Security Dashboard
          </h1>

          <p>
            Monitor network traffic, detection activity,
            and cybersecurity threats.
          </p>
        </div>

        <button
          className="refresh-button"
          onClick={() => loadDashboard(true)}
          disabled={refreshing}
        >
          <RefreshCw
            size={16}
            className={refreshing ? "spin" : ""}
          />

          {refreshing ? "Refreshing..." : "Refresh"}
        </button>

      </div>

      {/* ======================================================
          ERROR
      ====================================================== */}

      {error && (
        <div className="error-message">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {/* ======================================================
          LOADING
      ====================================================== */}

      {loading ? (

        <div className="loading-state">
          <RefreshCw
            size={22}
            className="spin"
          />

          <span>
            Loading security data...
          </span>
        </div>

      ) : (

        <>

          {/* ==================================================
              MAIN STAT CARDS
          ================================================== */}

          <div className="stats-grid">

            <StatCard
              title="Total Traffic Records"
              value={totalRecords.toLocaleString()}
              subtitle="Records analyzed across all runs"
              icon={Activity}
            />

            <StatCard
              title="Detected Attacks"
              value={totalAttacks.toLocaleString()}
              subtitle={`${attackPercentage}% of analyzed traffic`}
              icon={ShieldAlert}
              className="attack-stat-card"
            />

            <StatCard
              title="Benign Records"
              value={totalBenign.toLocaleString()}
              subtitle={`${benignPercentage}% of analyzed traffic`}
              icon={ShieldCheck}
              className="benign-stat-card"
            />

            <StatCard
              title="Detection Runs"
              value={completedRuns}
              subtitle={`${failedRuns} failed runs`}
              icon={Database}
            />

          </div>

          {/* ==================================================
              SECURITY OVERVIEW
          ================================================== */}

          <section className="dashboard-overview-grid">

            <div className="content-panel security-overview-panel">

              <div className="panel-heading">

                <div>
                  <span className="eyebrow">
                    TRAFFIC ANALYSIS
                  </span>

                  <h2>
                    Security Overview
                  </h2>

                  <p>
                    Overall distribution of analyzed network traffic.
                  </p>
                </div>

                <TrendingUp size={20} />

              </div>

              <div className="traffic-overview">

                <div className="traffic-bar">

                  <div
                    className="traffic-bar-attack"
                    style={{
                      width: `${attackPercentage}%`,
                    }}
                  />

                  <div
                    className="traffic-bar-benign"
                    style={{
                      width: `${benignPercentage}%`,
                    }}
                  />

                </div>

                <div className="traffic-legend">

                  <div className="legend-item">

                    <span className="legend-dot attack-dot" />

                    <div>
                      <strong>
                        Attacks
                      </strong>

                      <span>
                        {totalAttacks.toLocaleString()}
                        {" "}
                        ({attackPercentage}%)
                      </span>
                    </div>

                  </div>

                  <div className="legend-item">

                    <span className="legend-dot benign-dot" />

                    <div>
                      <strong>
                        Benign
                      </strong>

                      <span>
                        {totalBenign.toLocaleString()}
                        {" "}
                        ({benignPercentage}%)
                      </span>
                    </div>

                  </div>

                </div>

              </div>

            </div>

            {/* ==================================================
                RUN STATUS
            ================================================== */}

            <div className="content-panel">

              <div className="panel-heading">

                <div>
                  <span className="eyebrow">
                    SYSTEM STATUS
                  </span>

                  <h2>
                    Detection Runs
                  </h2>

                  <p>
                    Current processing status.
                  </p>
                </div>

                <Database size={20} />

              </div>

              <div className="run-status-list">

                <div className="run-status-row">

                  <div>
                    <span className="status-indicator completed" />
                    <span>Completed</span>
                  </div>

                  <strong>
                    {completedRuns}
                  </strong>

                </div>

                <div className="run-status-row">

                  <div>
                    <span className="status-indicator failed" />
                    <span>Failed</span>
                  </div>

                  <strong>
                    {failedRuns}
                  </strong>

                </div>

                <div className="run-status-row">

                  <div>
                    <span className="status-indicator total" />
                    <span>Total Runs</span>
                  </div>

                  <strong>
                    {totalRuns}
                  </strong>

                </div>

              </div>

            </div>

          </section>

          {/* ==================================================
              ATTACK DISTRIBUTION
          ================================================== */}

          <section className="content-panel">

            <div className="panel-heading">

              <div>
                <span className="eyebrow">
                  THREAT INTELLIGENCE
                </span>

                <h2>
                  Attack Distribution
                </h2>

                <p>
                  Most frequently detected attack classes.
                </p>
              </div>

              <ShieldAlert size={20} />

            </div>

            {sortedAttackTypes.length === 0 ? (

              <div className="empty-state">
                No attack classification data available.
              </div>

            ) : (

              <div className="attack-distribution">

                {sortedAttackTypes.map(
                  ([attackType, count]) => {

                    const percentage =
                      totalAttacks > 0
                        ? (count / totalAttacks) * 100
                        : 0;

                    return (
                      <div
                        className="attack-distribution-row"
                        key={attackType}
                      >

                        <div className="attack-distribution-info">

                          <span>
                            {attackType}
                          </span>

                          <strong>
                            {count.toLocaleString()}
                          </strong>

                        </div>

                        <div className="attack-progress">

                          <div
                            className="attack-progress-fill"
                            style={{
                              width: `${Math.min(
                                percentage,
                                100
                              )}%`,
                            }}
                          />

                        </div>

                        <span className="attack-percentage">
                          {percentage.toFixed(1)}%
                        </span>

                      </div>
                    );
                  }
                )}

              </div>

            )}

          </section>

          {/* ==================================================
              RECENT DETECTION ACTIVITY
          ================================================== */}

          <section className="content-panel">

            <div className="panel-heading">

              <div>
                <span className="eyebrow">
                  DETECTION ACTIVITY
                </span>

                <h2>
                  Recent Detection Activity
                </h2>

                <p>
                  Previously processed network traffic files.
                </p>
              </div>

              <Clock size={20} />

            </div>

            {latestRuns.length === 0 ? (

              <p className="empty-state">
                No detection history available.
                Upload a CSV to begin.
              </p>

            ) : (

              <div className="table-wrapper">

                <table>

                  <thead>

                    <tr>

                      <th>
                        RUN ID
                      </th>

                      <th>
                        FILENAME
                      </th>

                      <th>
                        RECORDS
                      </th>

                      <th>
                        ATTACKS
                      </th>

                      <th>
                        BENIGN
                      </th>

                      <th>
                        ATTACK %
                      </th>

                      <th>
                        STATUS
                      </th>

                    </tr>

                  </thead>

                  <tbody>

                    {latestRuns.map((run) => {

                      const runAttackPercentage =
                        Number(run.total_records || 0) > 0
                          ? (
                            (Number(
                              run.attack_records || 0
                            ) /
                              Number(
                                run.total_records || 0
                              )) *
                            100
                          ).toFixed(1)
                          : "0.0";

                      return (

                        <tr key={run.id}>

                          <td>
                            #{run.id}
                          </td>

                          <td>
                            {run.filename}
                          </td>

                          <td>
                            {Number(
                              run.total_records || 0
                            ).toLocaleString()}
                          </td>

                          <td className="attack-value">
                            {Number(
                              run.attack_records || 0
                            ).toLocaleString()}
                          </td>

                          <td>
                            {Number(
                              run.benign_records || 0
                            ).toLocaleString()}
                          </td>

                          <td>
                            {runAttackPercentage}%
                          </td>

                          <td>

                            <span
                              className={`status-badge ${String(
                                run.status || ""
                              ).toLowerCase()}`}
                            >
                              {run.status}
                            </span>

                          </td>

                        </tr>

                      );
                    })}

                  </tbody>

                </table>

              </div>

            )}

          </section>

          {/* ==================================================
              FOOTER SUMMARY
          ================================================== */}

          <div className="dashboard-footer-summary">

            <div>

              <ShieldCheck size={18} />

              <span>
                TraceX Detection Engine
              </span>

            </div>

            <span>
              {completedRuns} completed detection runs
            </span>

            <span>
              {totalAttacks.toLocaleString()} attacks detected
            </span>

          </div>

        </>

      )}

    </div>
  );
}