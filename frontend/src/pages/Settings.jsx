import { useEffect, useState } from "react";

import api, { apiErrorMessage } from "../services/api";

function minutes(n) {
  return n >= 60 && n % 60 === 0 ? `${n / 60} h` : `${n} min`;
}

function Group({ title, rows }) {
  return (
    <div className="card">
      <div className="card-header">
        <h3>{title}</h3>
      </div>
      <ul className="settings-list">
        {rows.map(([label, value]) => (
          <li key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Settings() {
  const [s, setS] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get("/security/settings")
      .then((res) => setS(res.data))
      .catch((err) => setError(apiErrorMessage(err, "Unable to load settings.")));
  }, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Protection settings</h1>
          <p>Read-only. To change a value, edit backend\.env and restart the backend.</p>
        </div>
      </div>

      {error && <div className="auth-error page-notice">{error}</div>}
      {!s && !error && <p className="dashboard-message">Loading settings...</p>}

      {s && (
        <div className="settings-grid">
          <Group
            title="Account lockout"
            rows={[
              ["Failed logins before lock", s.lockout_max_failures],
              ["Counted within", minutes(s.lockout_window_minutes)],
              ["Lock duration", minutes(s.lockout_duration_minutes)],
            ]}
          />
          <Group
            title="IP rate limiting"
            rows={[
              ["Failed logins per IP before block", s.ip_max_failures],
              ["Counted within", minutes(s.ip_failure_window_minutes)],
              ["IP block duration", minutes(s.ip_block_duration_minutes)],
              ["Login requests per IP per minute", s.ip_max_requests_per_minute],
            ]}
          />
          <Group
            title="Progressive delay"
            rows={[
              ["Starts after consecutive failures", s.backoff_start_after_failures],
              ["First wait", `${s.backoff_base_seconds} s, then doubles`],
              ["Maximum wait", `${s.backoff_max_seconds} s`],
            ]}
          />
          <Group
            title="CAPTCHA"
            rows={[
              ["Required after failures (username or IP)", s.captcha_after_failures],
              ["Challenge expires after", `${s.captcha_ttl_seconds / 60} min`],
            ]}
          />
          <Group
            title="Automatic IP blocklist"
            rows={[
              ["Triggered by", "Password Spraying, High Login Velocity"],
              ["Spraying: usernames within window", `${s.spraying_username_threshold} in ${s.spraying_window_minutes} min`],
              ["Velocity: attempts within window", `${s.velocity_threshold} in ${s.velocity_window_seconds} s`],
              ["Block duration", `${s.auto_block_duration_hours} h`],
              ["Loopback (127.0.0.1, ::1) exempt", s.auto_block_exempt_loopback ? "Yes" : "No"],
            ]}
          />
          <Group
            title="Demo"
            rows={[["Simulated IPs (X-Forwarded-For) trusted", s.demo_allow_simulated_ip ? "Yes" : "No"]]}
          />
        </div>
      )}
    </div>
  );
}

export default Settings;
