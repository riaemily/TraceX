import { useEffect, useState } from "react";

import {
  Activity,
  AlertTriangle,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  ShieldAlert,
  Network,
  Brain,
  CheckCircle2,
  Clock,
  FileText,
} from "lucide-react";

import {
  getCorrelations,
  getCorrelationDetails,
  getCorrelationExplanation,
} from "../services/api";


export default function Correlations() {

  const [correlations, setCorrelations] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [expandedId, setExpandedId] = useState(null);
  const [details, setDetails] = useState({});
  const [detailsLoading, setDetailsLoading] = useState(null);

  const [explanations, setExplanations] = useState({});
  const [explanationLoading, setExplanationLoading] = useState(null);
  const [explanationError, setExplanationError] = useState({});


  const loadCorrelations = async () => {

    setLoading(true);
    setError("");

    try {

      const data = await getCorrelations(20, 0);

      setCorrelations(
        data.correlations || []
      );

    } catch (err) {

      setError(
        err.response?.data?.error ||
        err.response?.data?.detail ||
        "Unable to load event correlations."
      );

    } finally {

      setLoading(false);

    }

  };


  useEffect(() => {
    loadCorrelations();
  }, []);


  const toggleCorrelation = async (correlationId) => {

    if (expandedId === correlationId) {

      setExpandedId(null);
      return;

    }

    setExpandedId(correlationId);

    if (details[correlationId]) {
      return;
    }

    setDetailsLoading(correlationId);

    try {

      const data =
        await getCorrelationDetails(
          correlationId
        );

      setDetails((previous) => ({
        ...previous,
        [correlationId]: data,
      }));

    } catch (err) {

      setError(
        err.response?.data?.error ||
        err.response?.data?.detail ||
        "Unable to load correlation details."
      );

    } finally {

      setDetailsLoading(null);

    }

  };


  const loadExplanation = async (correlationId) => {

    setExplanationLoading(correlationId);

    setExplanationError((previous) => ({
      ...previous,
      [correlationId]: "",
    }));

    try {

      const data =
        await getCorrelationExplanation(
          correlationId
        );

      setExplanations((previous) => ({
        ...previous,
        [correlationId]: data,
      }));

    } catch (err) {

      setExplanationError((previous) => ({
        ...previous,
        [correlationId]:
          err.response?.data?.error ||
          err.response?.data?.detail ||
          "Unable to generate incident explanation.",
      }));

    } finally {

      setExplanationLoading(null);

    }

  };


  const getRiskClass = (level) => {

    switch (level) {

      case "CRITICAL":
        return "risk-critical";

      case "HIGH":
        return "risk-high";

      case "MEDIUM":
        return "risk-medium";

      default:
        return "risk-low";

    }

  };


  const formatScore = (value) => {

    if (
      value === null ||
      value === undefined ||
      value === ""
    ) {
      return "N/A";
    }

    const number = Number(value);

    if (Number.isNaN(number)) {
      return value;
    }

    return number.toFixed(2);

  };


  return (

    <div
      style={{
        padding: "28px",
        color: "#f5f5f5",
        minHeight: "100%",
      }}
    >

      {/* PAGE HEADER */}

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "28px",
        }}
      >

        <div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
            }}
          >

            <Network
              size={28}
              style={{ color: "#ef4444" }}
            />

            <h1
              style={{
                margin: 0,
                fontSize: "28px",
                fontWeight: 700,
              }}
            >
              Event Correlation
            </h1>

          </div>


          <p
            style={{
              marginTop: "8px",
              color: "#9ca3af",
            }}
          >
            Correlated attack events and reconstructed attack sequences
          </p>

        </div>


        <button
          onClick={loadCorrelations}
          disabled={loading}
          style={{
            display: "flex",
            alignItems: "center",
            gap: "8px",
            padding: "10px 16px",
            borderRadius: "10px",
            border: "1px solid #3f3f46",
            background: "#18181b",
            color: "#fff",
            cursor: loading ? "wait" : "pointer",
          }}
        >

          <RefreshCw
            size={17}
            className={loading ? "spin" : ""}
          />

          Refresh

        </button>

      </div>


      {/* ERROR */}

      {error && (

        <div
          style={{
            background: "rgba(127, 29, 29, 0.25)",
            border: "1px solid #7f1d1d",
            padding: "14px 18px",
            borderRadius: "12px",
            marginBottom: "20px",
            color: "#fca5a5",
            display: "flex",
            gap: "10px",
            alignItems: "center",
          }}
        >

          <AlertTriangle size={18} />

          {error}

        </div>

      )}


      {/* SUMMARY CARDS */}

      <div
        style={{
          display: "grid",
          gridTemplateColumns:
            "repeat(3, minmax(0, 1fr))",
          gap: "18px",
          marginBottom: "26px",
        }}
      >

        <SummaryCard
          icon={<Network size={21} />}
          title="Correlation Groups"
          value={correlations.length}
        />

        <SummaryCard
          icon={<ShieldAlert size={21} />}
          title="Attack Events"
          value={correlations.reduce(
            (total, group) =>
              total + (group.event_count || 0),
            0
          )}
        />

        <SummaryCard
          icon={<Activity size={21} />}
          title="High Risk Groups"
          value={correlations.filter(
            (group) =>
              group.highest_risk_level === "HIGH" ||
              group.highest_risk_level === "CRITICAL"
          ).length}
        />

      </div>


      {/* LOADING */}

      {loading && (

        <div
          style={{
            padding: "50px",
            textAlign: "center",
            color: "#9ca3af",
          }}
        >
          Loading correlation groups...
        </div>

      )}


      {/* EMPTY */}

      {!loading &&
        correlations.length === 0 &&
        !error && (

          <div
            style={{
              background: "#111113",
              border: "1px solid #27272a",
              borderRadius: "16px",
              padding: "50px",
              textAlign: "center",
            }}
          >

            <Network
              size={42}
              style={{
                color: "#71717a",
                marginBottom: "12px",
              }}
            />

            <h3>No correlation groups found</h3>

            <p
              style={{
                color: "#71717a",
              }}
            >
              No related attack events were identified.
            </p>

          </div>

        )}


      {/* CORRELATION GROUPS */}

      {!loading &&
        correlations.map((group, index) => {

          const isExpanded =
            expandedId === group.correlation_id;

          const groupDetails =
            details[group.correlation_id];

          const explanation =
            explanations[group.correlation_id];

          const currentExplanationError =
            explanationError[group.correlation_id];

          return (

            <div
              key={group.correlation_id}
              style={{
                background:
                  "linear-gradient(145deg, #111113, #18181b)",
                border:
                  "1px solid #29292e",
                borderRadius: "16px",
                marginBottom: "18px",
                overflow: "hidden",
                boxShadow:
                  "0 10px 30px rgba(0,0,0,0.25)",
              }}
            >

              {/* GROUP HEADER */}

              <button
                onClick={() =>
                  toggleCorrelation(
                    group.correlation_id
                  )
                }
                style={{
                  width: "100%",
                  background: "transparent",
                  border: "none",
                  color: "#fff",
                  padding: "22px",
                  cursor: "pointer",
                  textAlign: "left",
                }}
              >

                <div
                  style={{
                    display: "flex",
                    justifyContent:
                      "space-between",
                    alignItems: "center",
                    gap: "20px",
                  }}
                >

                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "15px",
                    }}
                  >

                    <div
                      style={{
                        width: "42px",
                        height: "42px",
                        borderRadius: "10px",
                        background:
                          "rgba(239,68,68,0.12)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        color: "#ef4444",
                      }}
                    >
                      <Network size={21} />
                    </div>


                    <div>

                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: "10px",
                        }}
                      >

                        <strong
                          style={{
                            fontSize: "17px",
                          }}
                        >
                          Correlation Group{" "}
                          {index + 1}
                        </strong>

                        <span
                          className={getRiskClass(
                            group.highest_risk_level
                          )}
                          style={{
                            padding:
                              "4px 9px",
                            borderRadius:
                              "999px",
                            fontSize: "11px",
                            fontWeight: 700,
                          }}
                        >
                          {group.highest_risk_level}
                        </span>

                      </div>


                      <div
                        style={{
                          marginTop: "6px",
                          color: "#a1a1aa",
                          fontSize: "13px",
                        }}
                      >
                        {group.attack_types?.join(
                          ", "
                        )}
                      </div>

                    </div>

                  </div>


                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "25px",
                    }}
                  >

                    <Metric
                      label="Events"
                      value={group.event_count}
                    />

                    <Metric
                      label="Max Risk"
                      value={group.maximum_risk_score}
                    />

                    <Metric
                      label="Ports"
                      value={
                        group.destination_ports
                          ?.length || 0
                      }
                    />

                    {isExpanded ? (
                      <ChevronUp />
                    ) : (
                      <ChevronDown />
                    )}

                  </div>

                </div>

              </button>


              {/* DETAILS */}

              {isExpanded && (

                <div
                  style={{
                    borderTop:
                      "1px solid #27272a",
                    padding: "24px",
                  }}
                >

                  {detailsLoading ===
                    group.correlation_id && (

                    <div
                      style={{
                        padding: "25px",
                        textAlign: "center",
                        color: "#a1a1aa",
                      }}
                    >
                      Loading attack sequence...
                    </div>

                  )}


                  {groupDetails && (

                    <>

                      {/* GROUP INFORMATION */}

                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns:
                            "repeat(4, 1fr)",
                          gap: "12px",
                          marginBottom: "24px",
                        }}
                      >

                        <InfoCard
                          label="First Seen"
                          value={
                            groupDetails.first_seen
                          }
                        />

                        <InfoCard
                          label="Last Seen"
                          value={
                            groupDetails.last_seen
                          }
                        />

                        <InfoCard
                          label="Average Risk"
                          value={
                            formatScore(
                              groupDetails.average_risk_score
                            )
                          }
                        />

                        <InfoCard
                          label="Protocols"
                          value={
                            groupDetails
                              .protocols
                              ?.join(", ") ||
                            "Not available"
                          }
                        />

                      </div>


                      {/* INCIDENT EXPLANATION */}

                      <div
                        style={{
                          marginBottom: "28px",
                          padding: "22px",
                          borderRadius: "14px",
                          background:
                            "linear-gradient(145deg, rgba(127,29,29,0.18), rgba(24,24,27,0.95))",
                          border:
                            "1px solid rgba(239,68,68,0.25)",
                        }}
                      >

                        <div
                          style={{
                            display: "flex",
                            justifyContent:
                              "space-between",
                            alignItems: "center",
                            gap: "15px",
                            marginBottom: "14px",
                          }}
                        >

                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: "10px",
                            }}
                          >

                            <Brain
                              size={21}
                              style={{
                                color: "#ef4444",
                              }}
                            />

                            <h3
                              style={{
                                fontSize: "16px",
                                margin: 0,
                              }}
                            >
                              Incident Explanation
                            </h3>

                          </div>


                          <button
                            onClick={() =>
                              loadExplanation(
                                group.correlation_id
                              )
                            }
                            disabled={
                              explanationLoading ===
                              group.correlation_id
                            }
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: "8px",
                              padding:
                                "9px 14px",
                              borderRadius: "9px",
                              border:
                                "1px solid rgba(239,68,68,0.45)",
                              background:
                                "rgba(239,68,68,0.12)",
                              color: "#fff",
                              cursor:
                                explanationLoading ===
                                group.correlation_id
                                  ? "wait"
                                  : "pointer",
                              fontWeight: 600,
                            }}
                          >

                            <Brain size={16} />

                            {explanationLoading ===
                            group.correlation_id
                              ? "Generating..."
                              : explanation
                                ? "Regenerate"
                                : "Explain Incident"}

                          </button>

                        </div>


                        {!explanation &&
                          !currentExplanationError && (

                            <div
                              style={{
                                padding:
                                  "14px",
                                color:
                                  "#a1a1aa",
                                fontSize:
                                  "13px",
                              }}
                            >
                              Generate an evidence-based
                              explanation of what happened,
                              why the events were correlated,
                              and how TraceX reached its
                              risk conclusion.
                            </div>

                          )}


                        {currentExplanationError && (

                          <div
                            style={{
                              padding:
                                "14px",
                              borderRadius:
                                "9px",
                              background:
                                "rgba(127,29,29,0.25)",
                              border:
                                "1px solid #7f1d1d",
                              color:
                                "#fca5a5",
                            }}
                          >
                            {currentExplanationError}
                          </div>

                        )}


                        {explanation && (

                          <div>

                            {/* SUMMARY */}

                            <div
                              style={{
                                marginTop:
                                  "18px",
                                padding:
                                  "18px",
                                background:
                                  "rgba(255,255,255,0.035)",
                                borderRadius:
                                  "10px",
                                border:
                                  "1px solid #27272a",
                              }}
                            >

                              <div
                                style={{
                                  display:
                                    "flex",
                                  alignItems:
                                    "center",
                                  gap: "8px",
                                  marginBottom:
                                    "10px",
                                }}
                              >

                                <FileText
                                  size={17}
                                  style={{
                                    color:
                                      "#ef4444",
                                  }}
                                />

                                <strong>
                                  What Happened?
                                </strong>

                              </div>

                              <p
                                style={{
                                  margin: 0,
                                  color:
                                    "#d4d4d8",
                                  lineHeight:
                                    1.7,
                                  fontSize:
                                    "13px",
                                }}
                              >
                                {
                                  explanation.incident_summary
                                }
                              </p>

                            </div>


                            {/* ATTACK PROGRESSION */}

                            <div
                              style={{
                                marginTop:
                                  "20px",
                              }}
                            >

                              <h4
                                style={{
                                  marginBottom:
                                    "14px",
                                }}
                              >
                                Attack Progression
                              </h4>

                              {(
                                explanation.attack_progression ||
                                []
                              ).map((step) => (

                                <div
                                  key={step.step}
                                  style={{
                                    display:
                                      "flex",
                                    gap: "14px",
                                    marginBottom:
                                      "14px",
                                  }}
                                >

                                  <div
                                    style={{
                                      minWidth:
                                        "30px",
                                      height:
                                        "30px",
                                      borderRadius:
                                        "50%",
                                      background:
                                        "rgba(239,68,68,0.12)",
                                      border:
                                        "1px solid rgba(239,68,68,0.4)",
                                      color:
                                        "#f87171",
                                      display:
                                        "flex",
                                      alignItems:
                                        "center",
                                      justifyContent:
                                        "center",
                                      fontSize:
                                        "12px",
                                      fontWeight:
                                        700,
                                    }}
                                  >
                                    {step.step}
                                  </div>

                                  <div
                                    style={{
                                      paddingTop:
                                        "4px",
                                    }}
                                  >

                                    <strong
                                      style={{
                                        fontSize:
                                          "13px",
                                      }}
                                    >
                                      {
                                        step.title
                                      }
                                    </strong>

                                    <p
                                      style={{
                                        margin:
                                          "5px 0 0",
                                        color:
                                          "#a1a1aa",
                                        lineHeight:
                                          1.6,
                                        fontSize:
                                          "12px",
                                      }}
                                    >
                                      {
                                        step.description
                                      }
                                    </p>

                                  </div>

                                </div>

                              ))}

                            </div>


                            {/* EVIDENCE */}

                            <div
                              style={{
                                marginTop:
                                  "20px",
                              }}
                            >

                              <h4
                                style={{
                                  marginBottom:
                                    "12px",
                                }}
                              >
                                Evidence
                              </h4>

                              <div
                                style={{
                                  display:
                                    "grid",
                                  gridTemplateColumns:
                                    "repeat(2, minmax(0, 1fr))",
                                  gap: "10px",
                                }}
                              >

                                {(
                                  explanation.evidence ||
                                  []
                                ).map(
                                  (
                                    item,
                                    itemIndex
                                  ) => (

                                    <div
                                      key={
                                        itemIndex
                                      }
                                      style={{
                                        padding:
                                          "14px",
                                        background:
                                          "rgba(255,255,255,0.035)",
                                        border:
                                          "1px solid #27272a",
                                        borderRadius:
                                          "10px",
                                      }}
                                    >

                                      <div
                                        style={{
                                          display:
                                            "flex",
                                          alignItems:
                                            "center",
                                          gap: "7px",
                                          marginBottom:
                                            "6px",
                                        }}
                                      >

                                        <CheckCircle2
                                          size={
                                            15
                                          }
                                          style={{
                                            color:
                                              "#ef4444",
                                          }}
                                        />

                                        <strong
                                          style={{
                                            fontSize:
                                              "12px",
                                          }}
                                        >
                                          {
                                            item.title
                                          }
                                        </strong>

                                      </div>

                                      <p
                                        style={{
                                          margin: 0,
                                          color:
                                            "#a1a1aa",
                                          fontSize:
                                            "12px",
                                          lineHeight:
                                            1.6,
                                        }}
                                      >
                                        {
                                          item.description
                                        }
                                      </p>

                                    </div>

                                  )
                                )}

                              </div>

                            </div>


                            {/* RISK ASSESSMENT */}

                            <div
                              style={{
                                marginTop:
                                  "20px",
                              }}
                            >

                              <h4
                                style={{
                                  marginBottom:
                                    "12px",
                                }}
                              >
                                Risk Assessment
                              </h4>

                              <div
                                style={{
                                  display:
                                    "grid",
                                  gridTemplateColumns:
                                    "repeat(3, 1fr)",
                                  gap: "10px",
                                }}
                              >

                                <InfoCard
                                  label="Risk Level"
                                  value={
                                    explanation
                                      .risk_assessment
                                      ?.level
                                  }
                                />

                                <InfoCard
                                  label="Maximum Risk"
                                  value={
                                    formatScore(
                                      explanation
                                        .risk_assessment
                                        ?.maximum_score
                                    )
                                  }
                                />

                                <InfoCard
                                  label="Average Risk"
                                  value={
                                    formatScore(
                                      explanation
                                        .risk_assessment
                                        ?.average_score
                                    )
                                  }
                                />

                              </div>

                              <p
                                style={{
                                  marginTop:
                                    "12px",
                                  color:
                                    "#a1a1aa",
                                  lineHeight:
                                    1.6,
                                  fontSize:
                                    "12px",
                                }}
                              >
                                {
                                  explanation
                                    .risk_assessment
                                    ?.reasoning
                                }
                              </p>

                            </div>


                            {/* CONCLUSION */}

                            <div
                              style={{
                                marginTop:
                                  "20px",
                                padding:
                                  "18px",
                                borderRadius:
                                  "10px",
                                background:
                                  "rgba(239,68,68,0.07)",
                                border:
                                  "1px solid rgba(239,68,68,0.2)",
                              }}
                            >

                              <h4
                                style={{
                                  marginTop: 0,
                                  marginBottom:
                                    "10px",
                                }}
                              >
                                Conclusion
                              </h4>

                              <p
                                style={{
                                  margin: 0,
                                  color:
                                    "#d4d4d8",
                                  lineHeight:
                                    1.7,
                                  fontSize:
                                    "13px",
                                }}
                              >
                                {
                                  explanation.conclusion
                                }
                              </p>

                            </div>


                            {/* LIMITATIONS */}

                            <div
                              style={{
                                marginTop:
                                  "20px",
                              }}
                            >

                              <h4
                                style={{
                                  marginBottom:
                                    "10px",
                                }}
                              >
                                Limitations
                              </h4>

                              <ul
                                style={{
                                  margin: 0,
                                  paddingLeft:
                                    "20px",
                                  color:
                                    "#a1a1aa",
                                  fontSize:
                                    "12px",
                                  lineHeight:
                                    1.8,
                                }}
                              >

                                {(
                                  explanation.limitations ||
                                  []
                                ).map(
                                  (
                                    limitation,
                                    limitationIndex
                                  ) => (

                                    <li
                                      key={
                                        limitationIndex
                                      }
                                    >
                                      {
                                        limitation
                                      }
                                    </li>

                                  )
                                )}

                              </ul>

                            </div>

                          </div>

                        )}

                      </div>


                      {/* CORRELATION REASONS */}

                      <div
                        style={{
                          marginBottom: "24px",
                        }}
                      >

                        <h3
                          style={{
                            fontSize: "15px",
                            marginBottom: "12px",
                          }}
                        >
                          Correlation Evidence
                        </h3>


                        <div
                          style={{
                            display: "flex",
                            flexWrap: "wrap",
                            gap: "8px",
                          }}
                        >

                          {(
                            groupDetails
                              .correlation_reasons ||
                            []
                          ).map(
                            (reason, i) => (

                              <span
                                key={i}
                                style={{
                                  background:
                                    "#27272a",
                                  border:
                                    "1px solid #3f3f46",
                                  padding:
                                    "7px 10px",
                                  borderRadius:
                                    "8px",
                                  fontSize:
                                    "12px",
                                  color:
                                    "#d4d4d8",
                                }}
                              >
                                {reason}
                              </span>

                            )
                          )}

                        </div>

                      </div>


                      {/* ATTACK SEQUENCE */}

                      <h3
                        style={{
                          fontSize: "15px",
                          marginBottom: "12px",
                        }}
                      >
                        Attack Sequence
                      </h3>


                      <div
                        style={{
                          overflowX:
                            "auto",
                        }}
                      >

                        <table
                          style={{
                            width: "100%",
                            borderCollapse:
                              "collapse",
                            fontSize:
                              "13px",
                          }}
                        >

                          <thead>

                            <tr>

                              <th style={thStyle}>
                                Sequence
                              </th>

                              <th style={thStyle}>
                                Event ID
                              </th>

                              <th style={thStyle}>
                                Record
                              </th>

                              <th style={thStyle}>
                                Attack Type
                              </th>

                              <th style={thStyle}>
                                Risk
                              </th>

                              <th style={thStyle}>
                                Level
                              </th>

                              <th style={thStyle}>
                                Timestamp
                              </th>

                            </tr>

                          </thead>


                          <tbody>

                            {(
                              groupDetails
                                .attack_sequence ||
                              []
                            ).map(
                              (event) => (

                                <tr
                                  key={
                                    event.event_id
                                  }
                                >

                                  <td style={tdStyle}>
                                    {
                                      event.sequence
                                    }
                                  </td>

                                  <td style={tdStyle}>
                                    {
                                      event.event_id
                                    }
                                  </td>

                                  <td style={tdStyle}>
                                    {
                                      event.record_id
                                    }
                                  </td>

                                  <td style={tdStyle}>
                                    {
                                      event.attack_type
                                    }
                                  </td>

                                  <td style={tdStyle}>
                                    {formatScore(
                                      event.risk_score
                                    )}
                                  </td>

                                  <td style={tdStyle}>

                                    <span
                                      className={getRiskClass(
                                        event.risk_level
                                      )}
                                      style={{
                                        padding:
                                          "4px 8px",
                                        borderRadius:
                                          "999px",
                                        fontSize:
                                          "11px",
                                        fontWeight:
                                          700,
                                      }}
                                    >
                                      {
                                        event.risk_level
                                      }
                                    </span>

                                  </td>

                                  <td style={tdStyle}>
                                    {
                                      event.timestamp
                                    }
                                  </td>

                                </tr>

                              )
                            )}

                          </tbody>

                        </table>

                      </div>

                    </>

                  )}

                </div>

              )}

            </div>

          );

        })}

    </div>
  );
}


/* ============================================================
   SMALL COMPONENTS
   ============================================================ */

function SummaryCard({
  icon,
  title,
  value,
}) {

  return (

    <div
      style={{
        background:
          "linear-gradient(145deg, #111113, #18181b)",
        border:
          "1px solid #29292e",
        borderRadius: "14px",
        padding: "20px",
        display: "flex",
        alignItems: "center",
        gap: "15px",
      }}
    >

      <div
        style={{
          width: "42px",
          height: "42px",
          borderRadius: "10px",
          background:
            "rgba(239,68,68,0.12)",
          color: "#ef4444",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        {icon}
      </div>


      <div>

        <div
          style={{
            color: "#a1a1aa",
            fontSize: "12px",
          }}
        >
          {title}
        </div>

        <div
          style={{
            fontSize: "24px",
            fontWeight: 700,
            marginTop: "3px",
          }}
        >
          {value}
        </div>

      </div>

    </div>

  );
}


function Metric({
  label,
  value,
}) {

  return (

    <div
      style={{
        textAlign: "right",
      }}
    >

      <div
        style={{
          color: "#71717a",
          fontSize: "10px",
          textTransform: "uppercase",
        }}
      >
        {label}
      </div>

      <div
        style={{
          fontWeight: 700,
          marginTop: "3px",
        }}
      >
        {value}
      </div>

    </div>

  );
}


function InfoCard({
  label,
  value,
}) {

  return (

    <div
      style={{
        background: "#18181b",
        border: "1px solid #27272a",
        borderRadius: "10px",
        padding: "13px",
      }}
    >

      <div
        style={{
          fontSize: "10px",
          color: "#71717a",
          textTransform: "uppercase",
          marginBottom: "5px",
        }}
      >
        {label}
      </div>

      <div
        style={{
          fontSize: "12px",
          color: "#d4d4d8",
          wordBreak: "break-word",
        }}
      >
        {value || "Not available"}
      </div>

    </div>

  );

}


const thStyle = {
  padding: "12px",
  textAlign: "left",
  color: "#a1a1aa",
  borderBottom: "1px solid #27272a",
  whiteSpace: "nowrap",
};


const tdStyle = {
  padding: "12px",
  borderBottom: "1px solid #27272a",
  color: "#d4d4d8",
  whiteSpace: "nowrap",
};