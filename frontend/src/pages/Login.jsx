import { useCallback, useEffect, useState } from "react";
import { Shield, User, Lock, RefreshCw, ServerCrash } from "lucide-react";

import api from "../services/api";
import { formatDuration } from "../theme";

// Codes that make the user wait before the next attempt
const WAIT_CODES = ["ACCOUNT_LOCKED", "IP_BLOCKED", "RATE_LIMITED", "TOO_SOON"];

function waitMessage(code, remaining) {
  const time = formatDuration(remaining);
  switch (code) {
    case "ACCOUNT_LOCKED":
      return `Too many failed attempts. This account is locked. Try again in ${time}.`;
    case "IP_BLOCKED":
      return `Login from this IP address is blocked. Try again in ${time}.`;
    case "RATE_LIMITED":
      return `Too many login requests from this IP. Try again in ${time}.`;
    case "TOO_SOON":
      return `Please wait ${time} before trying again.`;
    default:
      return "";
  }
}

export default function Login({ onLogin, onShowRegister }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [serverUnavailable, setServerUnavailable] = useState(false);

  // Last error from the server: { code, message }
  const [error, setError] = useState(null);

  // Countdown for lockout / block / delay: { code, until (ms) }
  const [wait, setWait] = useState(null);
  const [now, setNow] = useState(() => Date.now());

  // CAPTCHA challenge: { id, image } when required
  const [captcha, setCaptcha] = useState(null);
  const [captchaAnswer, setCaptchaAnswer] = useState("");
  const [captchaLoading, setCaptchaLoading] = useState(false);

  const remaining = wait ? Math.ceil((wait.until - now) / 1000) : 0;
  const waiting = remaining > 0;

  // Tick once a second while a countdown is running
  useEffect(() => {
    if (!wait) return undefined;
    const timer = setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= wait.until) setWait(null);
    }, 1000);
    return () => clearInterval(timer);
  }, [wait]);

  const loadCaptcha = useCallback(async () => {
    setCaptchaLoading(true);
    setCaptchaAnswer("");
    try {
      const response = await api.get("/auth/captcha");
      setCaptcha({ id: response.data.captcha_id, image: response.data.image });
    } catch {
      setCaptcha(null);
      setError({ code: "CAPTCHA", message: "Could not load the CAPTCHA. Please try again." });
    } finally {
      setCaptchaLoading(false);
    }
  }, []);

  const handleUsernameChange = (value) => {
    setUsername(value);
    // Lockout and delay are per username: clear them when it changes
    if (wait && (wait.code === "ACCOUNT_LOCKED" || wait.code === "TOO_SOON")) {
      setWait(null);
      setError(null);
    }
  };

  async function handleLogin(e) {
    e.preventDefault();
    if (waiting) return;

    setLoading(true);
    setError(null);
    setServerUnavailable(false);

    const body = { username, password };
    if (captcha) {
      body.captcha_id = captcha.id;
      body.captcha_answer = captchaAnswer;
    }

    try {
      const response = await api.post("/auth/login", body);
      localStorage.setItem("access_token", response.data.access_token);
      onLogin();
    } catch (err) {
      if (!err.response) {
        setServerUnavailable(true);
        return;
      }

      const data = err.response.data || {};
      const code = data.code;

      if (err.response.status === 422) {
        setError({ code: "VALIDATION", message: "Please enter a username and password." });
        return;
      }

      setError({ code, message: data.message || "Login failed. Please try again." });

      // Countdown for blocks and delays
      if (data.retry_after_seconds && (WAIT_CODES.includes(code) || code === "INVALID_CREDENTIALS")) {
        setNow(Date.now());
        setWait({
          code: code === "INVALID_CREDENTIALS" ? "TOO_SOON" : code,
          until: Date.now() + data.retry_after_seconds * 1000,
        });
      }

      // Every submitted CAPTCHA is used up: load a fresh one when needed
      if (data.captcha_required) {
        await loadCaptcha();
      } else {
        setCaptcha(null);
        setCaptchaAnswer("");
      }
    } finally {
      setLoading(false);
    }
  }

  async function checkServer() {
    setLoading(true);
    try {
      await api.get("/health");
      setServerUnavailable(false);
    } catch {
      setServerUnavailable(true);
    } finally {
      setLoading(false);
    }
  }

  if (serverUnavailable) {
    return (
      <div className="auth-page">
        <div className="auth-card server-down">
          <ServerCrash size={32} className="muted" />
          <h2>Server not available</h2>
          <p>Unable to connect to the backend. Start it and try again.</p>
          <button type="button" className="auth-submit" onClick={checkServer} disabled={loading}>
            {loading ? "Checking..." : "Try again"}
          </button>
        </div>
      </div>
    );
  }

  // While a countdown runs, show the live message instead of the static one
  const showWaitNotice = waiting && wait;
  const noticeClass =
    error?.code === "ACCOUNT_LOCKED" || error?.code === "IP_BLOCKED" ? "auth-error" : "notice warning";

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-logo">
          <Shield size={22} />
        </div>

        <h1>Sign in to CyberGuard</h1>
        <p className="auth-subtitle">Security monitoring and incident response</p>

        <form onSubmit={handleLogin}>
          <label htmlFor="login-username">Username</label>
          <div className="auth-input">
            <User size={16} />
            <input
              id="login-username"
              type="text"
              autoComplete="username"
              placeholder="Enter username"
              value={username}
              onChange={(e) => handleUsernameChange(e.target.value)}
              required
            />
          </div>

          <label htmlFor="login-password">Password</label>
          <div className="auth-input">
            <Lock size={16} />
            <input
              id="login-password"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              placeholder="Enter password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button
              type="button"
              className="password-toggle"
              onClick={() => setShowPassword(!showPassword)}
            >
              {showPassword ? "Hide" : "Show"}
            </button>
          </div>

          {captcha && (
            <div className="captcha-box">
              <label htmlFor="login-captcha">Type the characters in the image</label>
              <div className="captcha-row">
                <img src={captcha.image} alt="CAPTCHA challenge" />
                <button
                  type="button"
                  className="icon-button"
                  onClick={loadCaptcha}
                  disabled={captchaLoading}
                  title="Get a new image"
                  aria-label="Get a new CAPTCHA image"
                >
                  <RefreshCw size={15} />
                </button>
              </div>
              <input
                id="login-captcha"
                className="input"
                type="text"
                autoComplete="off"
                placeholder="Characters (not case-sensitive)"
                value={captchaAnswer}
                onChange={(e) => setCaptchaAnswer(e.target.value)}
                required
              />
            </div>
          )}

          {showWaitNotice ? (
            <div className={noticeClass} role="status">
              {waitMessage(wait.code, remaining)}
            </div>
          ) : (
            error && error.code !== "TOO_SOON" && error.code !== "RATE_LIMITED" && (
              <div className="auth-error" role="alert">
                {error.message}
              </div>
            )
          )}

          <button type="submit" className="auth-submit" disabled={loading || waiting}>
            {loading ? "Signing in..." : waiting ? `Wait ${formatDuration(remaining)}` : "Sign in"}
          </button>
        </form>

        <p className="auth-switch">
          No account yet?{" "}
          <button type="button" onClick={onShowRegister}>
            Create an account
          </button>
        </p>
      </div>
    </div>
  );
}
