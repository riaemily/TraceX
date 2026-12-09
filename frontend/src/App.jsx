import {
  Shield,
  LayoutDashboard,
  Upload,
  History as HistoryIcon,
  FileSearch,
  Settings,
  Bell,
  Search,
  Activity,
  ChevronRight,
  LogOut,
  ShieldAlert,
  Network,
  FileText
} from "lucide-react";

import {
  BrowserRouter,
  Routes,
  Route,
  NavLink,
  useLocation,
  Navigate,
  useNavigate,
} from "react-router-dom";

import {
  useEffect,
  useState,
  useRef,
} from "react";

import Dashboard from "./pages/Dashboard";
import Detection from "./pages/Detection";
import History from "./pages/History";
import Investigations from "./pages/Investigations";
import Correlations from "./pages/Correlations";
import Cases from "./pages/Cases_Response_Verification";
import Login from "./pages/login";
import Reports from "./pages/Reports";

import {
  getCurrentUser,
  logoutUser,
  getInvestigations,
  getDetectionHistory,
} from "./services/api";


// ============================================================
// AUTHENTICATION PROTECTION
// ============================================================

function ProtectedRoute({
  authenticated,
  children,
}) {
  if (!authenticated) {
    return (
      <Navigate
        to="/login"
        replace
      />
    );
  }

  return children;
}


// ============================================================
// ROLE-BASED ROUTE PROTECTION
// ============================================================

function RoleProtectedRoute({
  user,
  allowedRoles,
  children,
}) {
  const role = user?.role;

  if (
    !role ||
    !allowedRoles.includes(role)
  ) {
    return (
      <Navigate
        to="/"
        replace
      />
    );
  }

  return children;
}


// ============================================================
// MAIN APPLICATION LAYOUT
// ============================================================

function AppLayout({
  user,
  onLogout,
}) {
  const location = useLocation();

  const [showNotifications, setShowNotifications] =
    useState(false);
  // ==========================================================
  // SEARCH REFERENCES AND STATE
  // ==========================================================

  const searchInputRef = useRef(null);

  const [searchTerm, setSearchTerm] =
    useState("");

  const [searchOpen, setSearchOpen] =
    useState(false);

  const [searchLoading, setSearchLoading] =
    useState(false);

  const [searchResults, setSearchResults] =
    useState([]);


  // ==========================================================
  // PAGE NAMES
  // ==========================================================

  const pageNames = {
    "/": "Dashboard",
    "/detection": "Threat Detection",
    "/history": "Detection History",
    "/investigations": "Investigations",
    "/cases": "Case Management",
    "/correlations": "Event Correlation",
    "/reports": "Reports",
  };


  const pageName =
    pageNames[location.pathname] ||
    "Dashboard";


  // ==========================================================
  // GLOBAL SEARCH
  // ==========================================================

  const runGlobalSearch = async (value) => {

    const query =
      value.trim().toLowerCase();


    // --------------------------------------------------------
    // EMPTY SEARCH
    // --------------------------------------------------------

    if (!query) {

      setSearchResults([]);
      setSearchOpen(false);

      return;
    }


    setSearchOpen(true);
    setSearchLoading(true);


    try {

      // ======================================================
      // FETCH INVESTIGATIONS AND DETECTION HISTORY
      // ======================================================

      const [
        investigationData,
        historyData,
      ] = await Promise.all([

        getInvestigations({
          limit: 100,
          offset: 0,
          attackType: "",
          minConfidence: "0",
        }),

        getDetectionHistory(
          100,
          0
        ),

      ]);


      const results = [];


      // ======================================================
      // SEARCH INVESTIGATIONS
      // ======================================================

      const investigations =
        investigationData?.attacks ||
        investigationData?.results ||
        investigationData?.data ||
        [];


      investigations.forEach(
        (item) => {

          const searchable = [

            item.id,

            item.record_id,

            item.final_prediction,

            item.parent_prediction,

            item.filename,

            item.attack_type,

            item.prediction,

          ]
            .filter(
              (value) =>
                value !== null &&
                value !== undefined
            )
            .join(" ")
            .toLowerCase();


          if (
            searchable.includes(query)
          ) {

            results.push({

              id:
                `investigation-${item.id}`,

              type:
                "Investigation",

              title:
                item.final_prediction ||
                item.attack_type ||
                "Investigation",

              subtitle:
                `Record #${item.record_id ??
                item.id
                } · ${item.filename ||
                "Network flow"
                }`,

              path:
                "/investigations",

            });

          }

        }
      );


      // ======================================================
      // SEARCH DETECTION HISTORY
      // ======================================================

      const history =
        historyData?.history ||
        historyData?.results ||
        historyData?.data ||
        [];


      history.forEach(
        (item) => {

          const searchable = [

            item.id,

            item.run_id,

            item.filename,

            item.status,

            item.total_records,

            item.attack_records,

            item.benign_records,

            item.attack_count,

            item.benign_count,

          ]
            .filter(
              (value) =>
                value !== null &&
                value !== undefined
            )
            .join(" ")
            .toLowerCase();


          if (
            searchable.includes(query)
          ) {

            results.push({

              id:
                `history-${item.id ?? item.run_id}`,

              type:
                "Detection History",

              title:
                item.filename ||
                `Detection Run #${item.id ??
                item.run_id
                }`,

              subtitle:
                `Run #${item.id ??
                item.run_id
                } · ${item.status ||
                "Unknown status"
                }`,

              path:
                "/history",

            });

          }

        }
      );


      // ======================================================
      // SEARCH TRACE X PAGES
      // ======================================================

      const pageShortcuts = [

        {
          label:
            "Dashboard",

          path:
            "/",

        },

        {
          label:
            "Threat Detection",

          path:
            "/detection",

        },

        {
          label:
            "Detection History",

          path:
            "/history",

        },

        {
          label:
            "Investigations",

          path:
            "/investigations",

        },

        {
          label:
            "Case Management",

          path:
            "/cases",

        },

        {
          label:
            "Event Correlation",

          path:
            "/correlations",

        },

      ];


      pageShortcuts.forEach(
        (page) => {

          if (
            page.label
              .toLowerCase()
              .includes(query)
          ) {

            results.push({

              id:
                `page-${page.path}`,

              type:
                "Page",

              title:
                page.label,

              subtitle:
                "Open TraceX page",

              path:
                page.path,

            });

          }

        }
      );


      // ======================================================
      // LIMIT RESULTS
      // ======================================================

      setSearchResults(
        results.slice(0, 8)
      );

    } catch (error) {

      console.error(
        "Global search failed:",
        error
      );

      setSearchResults([]);

    } finally {

      setSearchLoading(false);

    }

  };


  // ==========================================================
  // KEYBOARD SHORTCUTS
  // ==========================================================

  useEffect(() => {

    const handleKeyDown = (
      event
    ) => {

      // ------------------------------------------------------
      // CTRL + K
      // ------------------------------------------------------

      if (
        (
          event.ctrlKey ||
          event.metaKey
        ) &&
        event.key.toLowerCase() ===
        "k"
      ) {

        event.preventDefault();

        searchInputRef
          .current
          ?.focus();

        setSearchOpen(true);

      }


      // ------------------------------------------------------
      // ESCAPE
      // ------------------------------------------------------

      if (
        event.key === "Escape"
      ) {

        setSearchOpen(false);

      }

    };


    window.addEventListener(
      "keydown",
      handleKeyDown
    );


    return () =>
      window.removeEventListener(
        "keydown",
        handleKeyDown
      );

  }, []);


  // ==========================================================
  // SEARCH INPUT CHANGE
  // ==========================================================

  const handleSearchChange = (
    event
  ) => {

    const value =
      event.target.value;

    setSearchTerm(value);

    runGlobalSearch(value);

  };


  // ==========================================================
  // OPEN SEARCH RESULT
  // ==========================================================

  const openSearchResult = (
    result
  ) => {

    setSearchOpen(false);

    setSearchTerm("");

    navigate(
      result.path
    );

  };


  // ==========================================================
  // LOGOUT
  // ==========================================================

  const handleLogout =
    async () => {

      try {

        await logoutUser();

      } catch (error) {

        console.error(
          "Logout request failed:",
          error
        );

      }


      onLogout();

    };


  // ==========================================================
  // RETURN APPLICATION LAYOUT
  // ==========================================================

  return (

    <div className="app-shell">


      {/* ======================================================
          SIDEBAR
          ====================================================== */}

      <aside className="sidebar">


        {/* ====================================================
            BRAND
            ==================================================== */}

        <div className="brand">

          <div className="brand-icon">

            <Shield size={25} />

          </div>


          <div>

            <h2>
              Trace<span>X</span>
            </h2>

            <p>
              THREAT INTELLIGENCE
            </p>

          </div>

        </div>


        {/* ====================================================
            MAIN NAVIGATION
            ==================================================== */}

        <div className="nav-section">

          <span className="nav-label">
            MAIN MENU
          </span>


          {/* ==================================================
              DASHBOARD
              ================================================== */}

          <NavLink
            to="/"
            end
            className={({
              isActive,
            }) =>
              `nav-item ${isActive
                ? "active"
                : ""
              }`
            }
          >

            <LayoutDashboard
              size={19}
            />

            <span>
              Dashboard
            </span>

            <ChevronRight
              size={16}
              className="nav-arrow"
            />

          </NavLink>


          {/* ==================================================
              THREAT DETECTION
              ================================================== */}

          {[
            "ADMIN",
            "ANALYST",
          ].includes(
            user?.role
          ) && (

              <NavLink
                to="/detection"
                className={({
                  isActive,
                }) =>
                  `nav-item ${isActive
                    ? "active"
                    : ""
                  }`
                }
              >

                <Upload
                  size={19}
                />

                <span>
                  Threat Detection
                </span>

                <ChevronRight
                  size={16}
                  className="nav-arrow"
                />

              </NavLink>

            )}


          {/* ==================================================
              DETECTION HISTORY
              ================================================== */}

          <NavLink
            to="/history"
            className={({
              isActive,
            }) =>
              `nav-item ${isActive
                ? "active"
                : ""
              }`
            }
          >

            <HistoryIcon
              size={19}
            />

            <span>
              Detection History
            </span>

            <ChevronRight
              size={16}
              className="nav-arrow"
            />

          </NavLink>


          {/* ==================================================
              INVESTIGATIONS
              ================================================== */}

          <NavLink
            to="/investigations"
            className={({
              isActive,
            }) =>
              `nav-item ${isActive
                ? "active"
                : ""
              }`
            }
          >

            <FileSearch
              size={19}
            />

            <span>
              Investigations
            </span>

            <ChevronRight
              size={16}
              className="nav-arrow"
            />

          </NavLink>


          {/* ==================================================
              CASE MANAGEMENT
              ================================================== */}

          <NavLink
            to="/cases"
            className={({
              isActive,
            }) =>
              `nav-item ${isActive
                ? "active"
                : ""
              }`
            }
          >

            <ShieldAlert
              size={19}
            />

            <span>
              Case Management
            </span>

            <ChevronRight
              size={16}
              className="nav-arrow"
            />

          </NavLink>


          {/* ==================================================
              EVENT CORRELATION
              ================================================== */}

          <NavLink
            to="/correlations"
            className={({
              isActive,
            }) =>
              `nav-item ${isActive
                ? "active"
                : ""
              }`
            }
          >

            <Network
              size={19}
            />

            <span>
              Event Correlation
            </span>

            <ChevronRight
              size={16}
              className="nav-arrow"
            />

          </NavLink>

          {/* REPORTS */}
          <NavLink
            to="/reports"
            className={({ isActive }) =>
              `nav-item ${isActive ? "active" : ""}`
            }
          >
            <FileText size={19} />
            <span>Reports</span>
            <ChevronRight size={16} className="nav-arrow" />
          </NavLink>

        </div>


        {/* ====================================================
            SYSTEM NAVIGATION
            ==================================================== */}

        <div
          className="nav-section system-section"
        >

          <span className="nav-label">
            SYSTEM
          </span>


          <a
            className="nav-item disabled-nav"
            href="#settings"
            onClick={(
              event
            ) =>
              event.preventDefault()
            }
          >

            <Settings
              size={19}
            />

            <span>
              Settings
            </span>

          </a>

        </div>


        {/* ====================================================
            SIDEBAR FOOTER
            ==================================================== */}

        <div className="sidebar-bottom">

          <div className="system-status">

            <div className="online-dot" />


            <div>

              <strong>
                System Online
              </strong>

              <p>
                TraceX detection engine
              </p>

            </div>

          </div>


          <p className="sidebar-version">
            TRACEX PLATFORM · V1.0
          </p>

        </div>

      </aside>


      {/* ======================================================
          MAIN CONTENT
          ====================================================== */}

      <main className="main-area">


        {/* ====================================================
            TOPBAR
            ==================================================== */}

        <header className="topbar">


          <div className="breadcrumb">

            <span>
              TraceX
            </span>

            <ChevronRight
              size={15}
            />

            <strong>
              {pageName}
            </strong>

          </div>


          <div className="topbar-actions">


            {/* =================================================
                GLOBAL SEARCH
                ================================================= */}

            <div
              className="search-box"
              style={{
                position:
                  "relative",
              }}
            >

              <Search
                size={17}
              />


              <input
                ref={
                  searchInputRef
                }
                value={
                  searchTerm
                }
                onChange={
                  handleSearchChange
                }
                onFocus={() => {

                  if (
                    searchTerm.trim()
                  ) {

                    setSearchOpen(
                      true
                    );

                  }

                }}
                onKeyDown={(
                  event
                ) => {

                  if (
                    event.key ===
                    "Enter" &&
                    searchResults.length >
                    0
                  ) {

                    openSearchResult(
                      searchResults[0]
                    );

                  }

                }}
                placeholder="Search TraceX..."
                aria-label="Global TraceX search"
              />


              <kbd>
                Ctrl K
              </kbd>


              {/* =================================================
                  SEARCH RESULTS DROPDOWN
                  ================================================= */}

              {searchOpen && (

                <div
                  style={{
                    position:
                      "absolute",

                    top:
                      "44px",

                    right:
                      "0",

                    width:
                      "390px",

                    maxHeight:
                      "430px",

                    overflowY:
                      "auto",

                    background:
                      "#151229",

                    border:
                      "1px solid #30284a",

                    borderRadius:
                      "12px",

                    boxShadow:
                      "0 18px 45px rgba(0, 0, 0, 0.45)",

                    zIndex:
                      9999,

                  }}
                >


                  {/* SEARCH HEADER */}

                  <div
                    style={{
                      padding:
                        "13px 15px",

                      borderBottom:
                        "1px solid #30284a",

                      color:
                        "#8d87a5",

                      fontSize:
                        "10px",

                      fontWeight:
                        600,

                      letterSpacing:
                        "0.5px",

                    }}
                  >

                    GLOBAL SEARCH

                  </div>


                  {/* SEARCHING */}

                  {searchLoading ? (

                    <div
                      style={{
                        padding:
                          "24px",

                        textAlign:
                          "center",

                        color:
                          "#8d87a5",

                        fontSize:
                          "11px",

                      }}
                    >

                      Searching TraceX...

                    </div>

                  ) : searchResults.length ===
                    0 ? (

                    /* =========================================
                       NO RESULTS
                       ========================================= */

                    <div
                      style={{
                        padding:
                          "28px 20px",

                        textAlign:
                          "center",

                      }}
                    >

                      <Search
                        size={20}
                        style={{
                          color:
                            "#756d91",

                          marginBottom:
                            "9px",

                        }}
                      />


                      <div
                        style={{
                          color:
                            "#ffffff",

                          fontSize:
                            "12px",

                          fontWeight:
                            600,

                        }}
                      >

                        No results found

                      </div>


                      <div
                        style={{
                          color:
                            "#8d87a5",

                          fontSize:
                            "10px",

                          marginTop:
                            "6px",

                          lineHeight:
                            "1.5",

                        }}
                      >

                        Try an attack type,
                        filename, record ID
                        or run ID.

                      </div>

                    </div>

                  ) : (

                    /* =========================================
                       SEARCH RESULTS
                       ========================================= */

                    searchResults.map(
                      (result) => (

                        <button
                          key={
                            result.id
                          }
                          type="button"
                          onClick={() =>
                            openSearchResult(
                              result
                            )
                          }
                          style={{
                            width:
                              "100%",

                            padding:
                              "13px 15px",

                            display:
                              "block",

                            textAlign:
                              "left",

                            border:
                              "0",

                            borderBottom:
                              "1px solid #25203b",

                            background:
                              "transparent",

                            color:
                              "white",

                            cursor:
                              "pointer",

                          }}
                          onMouseEnter={(
                            event
                          ) => {

                            event
                              .currentTarget
                              .style
                              .background =
                              "#211b3b";

                          }}
                          onMouseLeave={(
                            event
                          ) => {

                            event
                              .currentTarget
                              .style
                              .background =
                              "transparent";

                          }}
                        >


                          <div
                            style={{
                              display:
                                "flex",

                              justifyContent:
                                "space-between",

                              alignItems:
                                "center",

                              gap:
                                "12px",

                            }}
                          >

                            <strong
                              style={{
                                fontSize:
                                  "11px",

                                color:
                                  "#ffffff",

                              }}
                            >

                              {
                                result.title
                              }

                            </strong>


                            <span
                              style={{
                                color:
                                  "#a98cff",

                                fontSize:
                                  "9px",

                                whiteSpace:
                                  "nowrap",

                              }}
                            >

                              {
                                result.type
                              }

                            </span>

                          </div>


                          <div
                            style={{
                              marginTop:
                                "5px",

                              color:
                                "#8d87a5",

                              fontSize:
                                "9px",

                            }}
                          >

                            {
                              result.subtitle
                            }

                          </div>

                        </button>

                      )
                    )

                  )}

                </div>

              )}

            </div>


            {/* =================================================
    NOTIFICATIONS
    ================================================= */}

            <div
              style={{
                position: "relative",
              }}
            >

              <button
                type="button"
                className="icon-button"
                title="Notifications"
                onClick={() =>
                  setShowNotifications(
                    (current) => !current
                  )
                }
              >

                <Bell size={19} />

                <span className="notification-dot" />

              </button>


              {showNotifications && (

                <div
                  style={{
                    position: "absolute",
                    top: "42px",
                    right: "0",
                    width: "300px",
                    background: "#151229",
                    border: "1px solid #30284a",
                    borderRadius: "12px",
                    boxShadow:
                      "0 18px 45px rgba(0, 0, 0, 0.45)",
                    zIndex: 9999,
                    overflow: "hidden",
                  }}
                >

                  {/* HEADER */}

                  <div
                    style={{
                      padding: "15px 17px",
                      borderBottom:
                        "1px solid #30284a",
                      display: "flex",
                      alignItems: "center",
                      gap: "9px",
                    }}
                  >

                    <Bell
                      size={16}
                      style={{
                        color: "#a98cff",
                      }}
                    />

                    <strong
                      style={{
                        color: "#ffffff",
                        fontSize: "12px",
                      }}
                    >
                      Notifications
                    </strong>

                  </div>


                  {/* EMPTY STATE */}

                  <div
                    style={{
                      padding: "30px 20px",
                      textAlign: "center",
                    }}
                  >

                    <div
                      style={{
                        width: "45px",
                        height: "45px",
                        margin: "0 auto 12px",
                        borderRadius: "50%",
                        background:
                          "rgba(155, 123, 255, 0.12)",
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                      }}
                    >

                      <Bell
                        size={20}
                        style={{
                          color: "#9b7bff",
                        }}
                      />

                    </div>


                    <p
                      style={{
                        margin: 0,
                        color: "#ffffff",
                        fontSize: "12px",
                        fontWeight: 600,
                      }}
                    >
                      Oops! No notifications
                    </p>


                    <p
                      style={{
                        margin:
                          "7px 0 0",
                        color: "#8d87a5",
                        fontSize: "10px",
                      }}
                    >
                      You're all caught up.
                    </p>

                  </div>

                </div>

              )}

            </div>


            {/* =================================================
                USER PROFILE
                ================================================= */}

            <div className="profile">


              <div className="profile-avatar">

                {(
                  user?.username ||
                  "TX"
                )
                  .substring(
                    0,
                    2
                  )
                  .toUpperCase()}

              </div>


              <div className="profile-info">

                <strong>

                  {user?.first_name ||
                    user?.username ||
                    "User"}

                </strong>


                <span>

                  {user?.role ||
                    "RESEARCHER"}

                </span>

              </div>


              {/* =================================================
                  LOGOUT
                  ================================================= */}

              <button
                type="button"
                onClick={
                  handleLogout
                }
                title="Logout"
                style={{
                  background:
                    "transparent",

                  border:
                    "none",

                  color:
                    "inherit",

                  cursor:
                    "pointer",

                  marginLeft:
                    "8px",

                  display:
                    "flex",

                  alignItems:
                    "center",

                  padding:
                    "5px",

                }}
              >

                <LogOut
                  size={17}
                />

              </button>

            </div>

          </div>

        </header>


        {/* ====================================================
            PAGE ROUTING
            ==================================================== */}

        <div className="main-content">

          <Routes>


            {/* ==================================================
                DASHBOARD
                ================================================== */}

            <Route
              path="/"
              element={
                <Dashboard />
              }
            />


            {/* ==================================================
                THREAT DETECTION
                ================================================== */}

            <Route
              path="/detection"
              element={

                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                  ]}
                >

                  <Detection />

                </RoleProtectedRoute>

              }
            />


            {/* ==================================================
                DETECTION HISTORY
                ================================================== */}

            <Route
              path="/history"
              element={

                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                    "RESEARCHER",
                  ]}
                >

                  <History />

                </RoleProtectedRoute>

              }
            />

            {/* REPORTS */}
            <Route
              path="/reports"
              element={
                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                    "RESEARCHER",
                  ]}
                >
                  <Reports />
                </RoleProtectedRoute>
              }
            />


            {/* ==================================================
                INVESTIGATIONS
                ================================================== */}

            <Route
              path="/investigations"
              element={

                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                    "RESEARCHER",
                  ]}
                >

                  <Investigations />

                </RoleProtectedRoute>

              }
            />


            {/* ==================================================
                CASE MANAGEMENT
                ================================================== */}

            <Route
              path="/cases"
              element={

                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                    "RESEARCHER",
                  ]}
                >

                  <Cases />

                </RoleProtectedRoute>

              }
            />


            {/* ==================================================
                EVENT CORRELATION
                ================================================== */}

            <Route
              path="/correlations"
              element={

                <RoleProtectedRoute
                  user={user}
                  allowedRoles={[
                    "ADMIN",
                    "ANALYST",
                    "RESEARCHER",
                  ]}
                >

                  <Correlations />

                </RoleProtectedRoute>

              }
            />


            {/* ==================================================
                UNKNOWN ROUTE
                ================================================== */}

            <Route
              path="*"
              element={

                <Navigate
                  to="/"
                  replace
                />

              }
            />

          </Routes>

        </div>


        {/* ====================================================
            FOOTER
            ==================================================== */}

        <footer className="app-footer">

          <span>
            TraceX Cybersecurity Platform
          </span>


          <span>

            <Activity
              size={13}
            />

            AI Detection Engine

          </span>

        </footer>

      </main>

    </div>
  );
}


// ============================================================
// MAIN APP
// ============================================================

export default function App() {

  const [user, setUser] =
    useState(null);

  const [authLoading, setAuthLoading] =
    useState(true);


  // ==========================================================
  // RESTORE EXISTING DJANGO SESSION
  // ==========================================================

  useEffect(() => {

    let isMounted = true;

    const restoreSession = async () => {

      try {

        // Django authenticates using its session cookie.
        // Do not look for a localStorage token here.
        const data = await getCurrentUser();

        if (isMounted) {
          setUser(data?.user || null);
        }

      } catch (error) {

        // No valid Django session: show the login page.
        if (isMounted) {
          setUser(null);
        }

      } finally {

        if (isMounted) {
          setAuthLoading(false);
        }

      }

    };

    restoreSession();

    return () => {
      isMounted = false;
    };

  }, []);


  // ==========================================================
  // AUTHENTICATION LOADING SCREEN
  // ==========================================================

  if (authLoading) {

    return (

      <div
        style={{
          minHeight:
            "100vh",

          background:
            "#050505",

          color:
            "#ffffff",

          display:
            "flex",

          alignItems:
            "center",

          justifyContent:
            "center",

          fontFamily:
            "Inter, sans-serif",

        }}
      >

        <div
          style={{
            textAlign:
              "center",
          }}
        >

          <Shield
            size={42}
            color="#dc2626"
          />


          <p
            style={{
              marginTop:
                "14px",

              color:
                "#999999",

            }}
          >

            Initializing TraceX...

          </p>

        </div>

      </div>

    );

  }


  // ==========================================================
  // APPLICATION ROUTING
  // ==========================================================

  return (

    <BrowserRouter>

      <Routes>


        {/* ====================================================
            LOGIN
            ==================================================== */}

        <Route
          path="/login"
          element={

            user ? (

              <Navigate
                to="/"
                replace
              />

            ) : (

              <Login
                onLogin={
                  setUser
                }
              />

            )

          }
        />


        {/* ====================================================
            PROTECTED APPLICATION
            ==================================================== */}

        <Route
          path="/*"
          element={

            <ProtectedRoute
              authenticated={
                Boolean(user)
              }
            >

              <AppLayout
                user={user}
                onLogout={() =>
                  setUser(null)
                }
              />

            </ProtectedRoute>

          }
        />

      </Routes>

    </BrowserRouter>

  );
}