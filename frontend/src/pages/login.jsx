import { useState } from "react";
import {
  Shield,
  User,
  Lock,
  Eye,
  EyeOff,
  AlertCircle,
} from "lucide-react";
import { loginUser } from "../services/api";
import { useNavigate } from "react-router-dom";

export default function Login({ onLogin }) {
  const navigate = useNavigate();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const [showPassword, setShowPassword] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();

    setError("");

    if (!username.trim() || !password) {
      setError("Please enter your username and password.");
      return;
    }

    setLoading(true);

    try {
      const data = await loginUser(
        username.trim(),
        password
      );

      if (data.token) {
        localStorage.setItem(
          "tracex_token",
          data.token
        );
      }

      if (data.user) {
        localStorage.setItem(
          "tracex_user",
          JSON.stringify(data.user)
        );
      }

      if (onLogin) {
        onLogin(data.user || null);
      }

      navigate("/", {
        replace: true,
      });

    } catch (err) {
      console.error("TraceX login error:", err);

      if (err.response?.data?.detail) {
        setError(err.response.data.detail);
      } else if (err.response?.data?.error) {
        setError(err.response.data.error);
      } else if (err.response?.status === 401) {
        setError("Invalid username or password.");
      } else {
        setError(
          "Login failed. Please check that the TraceX server is running."
        );
      }

    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        width: "100%",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background:
          "linear-gradient(135deg, #050505 0%, #0b0b0b 50%, #160606 100%)",
        color: "#ffffff",
        fontFamily:
          "Inter, system-ui, -apple-system, BlinkMacSystemFont, sans-serif",
        padding: "24px",
        boxSizing: "border-box",
      }}
    >

      {/* Background glow */}
      <div
        style={{
          position: "fixed",
          width: "500px",
          height: "500px",
          borderRadius: "50%",
          background:
            "radial-gradient(circle, rgba(220,38,38,0.15) 0%, rgba(220,38,38,0) 70%)",
          top: "-180px",
          left: "-180px",
          pointerEvents: "none",
        }}
      />

      <div
        style={{
          position: "fixed",
          width: "500px",
          height: "500px",
          borderRadius: "50%",
          background:
            "radial-gradient(circle, rgba(185,28,28,0.12) 0%, rgba(185,28,28,0) 70%)",
          bottom: "-200px",
          right: "-180px",
          pointerEvents: "none",
        }}
      />

      {/* Login Card */}
      <div
        style={{
          width: "100%",
          maxWidth: "430px",
          position: "relative",
          zIndex: 1,
        }}
      >

        {/* Logo */}
        <div
          style={{
            display: "flex",
            justifyContent: "center",
            marginBottom: "28px",
          }}
        >
          <div
            style={{
              width: "64px",
              height: "64px",
              borderRadius: "18px",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              background:
                "linear-gradient(135deg, #991b1b, #dc2626)",
              boxShadow:
                "0 0 35px rgba(220,38,38,0.35)",
            }}
          >
            <Shield size={34} />
          </div>
        </div>

        {/* Heading */}
        <div
          style={{
            textAlign: "center",
            marginBottom: "30px",
          }}
        >
          <h1
            style={{
              margin: 0,
              fontSize: "32px",
              fontWeight: 700,
              letterSpacing: "-0.5px",
            }}
          >
            Trace<span style={{ color: "#ef4444" }}>X</span>
          </h1>

          <p
            style={{
              marginTop: "8px",
              marginBottom: "0",
              color: "#9ca3af",
              fontSize: "12px",
              letterSpacing: "3px",
              textTransform: "uppercase",
            }}
          >
            Threat Intelligence Platform
          </p>
        </div>

        {/* Card */}
        <div
          style={{
            background:
              "rgba(15, 15, 15, 0.95)",
            border:
              "1px solid rgba(220, 38, 38, 0.25)",
            borderRadius: "18px",
            padding: "32px",
            boxShadow:
              "0 20px 70px rgba(0,0,0,0.55)",
          }}
        >

          <div style={{ marginBottom: "26px" }}>
            <h2
              style={{
                margin: 0,
                fontSize: "22px",
                fontWeight: 600,
              }}
            >
              Welcome back
            </h2>

            <p
              style={{
                marginTop: "7px",
                marginBottom: 0,
                color: "#9ca3af",
                fontSize: "14px",
              }}
            >
              Sign in to access the TraceX security platform.
            </p>
          </div>

          {/* Error */}
          {error && (
            <div
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: "10px",
                padding: "12px 14px",
                marginBottom: "20px",
                borderRadius: "10px",
                background:
                  "rgba(127, 29, 29, 0.25)",
                border:
                  "1px solid rgba(239, 68, 68, 0.45)",
                color: "#fca5a5",
                fontSize: "13px",
              }}
            >
              <AlertCircle
                size={18}
                style={{
                  flexShrink: 0,
                  marginTop: "1px",
                }}
              />

              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>

            {/* Username */}
            <div style={{ marginBottom: "20px" }}>

              <label
                style={{
                  display: "block",
                  marginBottom: "8px",
                  fontSize: "13px",
                  fontWeight: 500,
                  color: "#d1d5db",
                }}
              >
                Username
              </label>

              <div
                style={{
                  position: "relative",
                }}
              >
                <User
                  size={18}
                  style={{
                    position: "absolute",
                    left: "14px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    color: "#6b7280",
                  }}
                />

                <input
                  type="text"
                  value={username}
                  onChange={(event) =>
                    setUsername(event.target.value)
                  }
                  placeholder="Enter your username"
                  autoComplete="username"
                  disabled={loading}
                  style={{
                    width: "100%",
                    height: "48px",
                    boxSizing: "border-box",
                    padding:
                      "0 14px 0 44px",
                    borderRadius: "9px",
                    border:
                      "1px solid #292929",
                    outline: "none",
                    background: "#0b0b0b",
                    color: "#ffffff",
                    fontSize: "14px",
                  }}
                />
              </div>
            </div>

            {/* Password */}
            <div style={{ marginBottom: "25px" }}>

              <label
                style={{
                  display: "block",
                  marginBottom: "8px",
                  fontSize: "13px",
                  fontWeight: 500,
                  color: "#d1d5db",
                }}
              >
                Password
              </label>

              <div
                style={{
                  position: "relative",
                }}
              >
                <Lock
                  size={18}
                  style={{
                    position: "absolute",
                    left: "14px",
                    top: "50%",
                    transform: "translateY(-50%)",
                    color: "#6b7280",
                  }}
                />

                <input
                  type={
                    showPassword
                      ? "text"
                      : "password"
                  }
                  value={password}
                  onChange={(event) =>
                    setPassword(event.target.value)
                  }
                  placeholder="Enter your password"
                  autoComplete="current-password"
                  disabled={loading}
                  style={{
                    width: "100%",
                    height: "48px",
                    boxSizing: "border-box",
                    padding:
                      "0 45px 0 44px",
                    borderRadius: "9px",
                    border:
                      "1px solid #292929",
                    outline: "none",
                    background: "#0b0b0b",
                    color: "#ffffff",
                    fontSize: "14px",
                  }}
                />

                <button
                  type="button"
                  onClick={() =>
                    setShowPassword(
                      !showPassword
                    )
                  }
                  disabled={loading}
                  style={{
                    position: "absolute",
                    right: "12px",
                    top: "50%",
                    transform:
                      "translateY(-50%)",
                    border: "none",
                    background: "transparent",
                    color: "#6b7280",
                    cursor: "pointer",
                    padding: "5px",
                  }}
                >
                  {showPassword ? (
                    <EyeOff size={18} />
                  ) : (
                    <Eye size={18} />
                  )}
                </button>
              </div>
            </div>

            {/* Login Button */}
            <button
              type="submit"
              disabled={loading}
              style={{
                width: "100%",
                height: "48px",
                border: "none",
                borderRadius: "9px",
                background:
                  loading
                    ? "#7f1d1d"
                    : "linear-gradient(90deg, #991b1b, #dc2626)",
                color: "#ffffff",
                fontSize: "14px",
                fontWeight: 600,
                cursor:
                  loading
                    ? "not-allowed"
                    : "pointer",
                boxShadow:
                  "0 8px 25px rgba(220,38,38,0.25)",
              }}
            >
              {loading
                ? "Signing in..."
                : "Sign In"}
            </button>

          </form>

          {/* Footer */}
          <div
            style={{
              marginTop: "25px",
              paddingTop: "20px",
              borderTop:
                "1px solid #242424",
              textAlign: "center",
              color: "#6b7280",
              fontSize: "11px",
            }}
          >
            TraceX Cybersecurity Platform
          </div>

        </div>

        <p
          style={{
            textAlign: "center",
            marginTop: "18px",
            color: "#4b5563",
            fontSize: "11px",
          }}
        >
          AI-Powered Threat Detection & Investigation
        </p>

      </div>
    </div>
  );
}