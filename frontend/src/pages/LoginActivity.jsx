import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Search } from "lucide-react";

import api, { apiErrorMessage } from "../services/api";
import { formatDateTime } from "../theme";

const PAGE_SIZE = 25;

const FILTERS = [
  { value: "", label: "All" },
  { value: "success", label: "Successful" },
  { value: "failed", label: "Failed" },
  { value: "blocked", label: "Blocked" },
];

const OUTCOME_LABELS = { success: "Success", failed: "Failed", blocked: "Blocked" };

const REASON_LABELS = {
  ACCOUNT_LOCKED: "Account locked",
  IP_BLOCKED: "IP blocked",
  RATE_LIMITED: "Rate limited",
  TOO_SOON: "Too soon (delay)",
  CAPTCHA_REQUIRED: "CAPTCHA missing",
  CAPTCHA_INVALID: "CAPTCHA wrong",
};

function SummaryCard({ label, value, hint }) {
  return (
    <div className="card">
      <div className="summary-label">{label}</div>
      <div className="summary-value">{value}</div>
      <div className="summary-hint">{hint}</div>
    </div>
  );
}

function TopList({ title, rows }) {
  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3>{title}</h3>
          <p className="section-subtitle">Failed attempts, last 7 days</p>
        </div>
      </div>
      {rows.length === 0 ? (
        <p className="muted">No failed attempts.</p>
      ) : (
        <ul className="settings-list">
          {rows.map((row) => (
            <li key={row.value}>
              <span className="mono">{row.value}</span>
              <strong>{row.failed_attempts}</strong>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function LoginActivity() {
  const [summary, setSummary] = useState(null);
  const [attempts, setAttempts] = useState({ items: [], total: 0 });
  const [outcome, setOutcome] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  // Debounce the search box
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = { page, page_size: PAGE_SIZE };
      if (outcome) params.outcome = outcome;
      if (search) params.search = search;

      const [summaryRes, attemptsRes] = await Promise.all([
        api.get("/security/login-attempts/summary"),
        api.get("/security/login-attempts", { params }),
      ]);
      setSummary(summaryRes.data);
      setAttempts(attemptsRes.data);
    } catch (err) {
      setError(apiErrorMessage(err, "Unable to load login activity."));
    } finally {
      setLoading(false);
    }
  }, [page, outcome, search]);

  useEffect(() => {
    load();
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(attempts.total / PAGE_SIZE));
  const today = summary?.today;
  const week = summary?.last_7_days;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Login Activity</h1>
          <p>All login attempts, including those rejected by the protections.</p>
        </div>
        <button type="button" className="refresh-button" onClick={load} disabled={loading}>
          <RefreshCw size={15} />
          {loading ? "Loading..." : "Refresh"}
        </button>
      </div>

      {error && <div className="auth-error page-notice">{error}</div>}

      {summary && (
        <>
          <div className="summary-grid">
            <SummaryCard label="Attempts today" value={today.total} hint={`${week.total} in the last 7 days`} />
            <SummaryCard label="Successful today" value={today.success} hint={`${week.success} in the last 7 days`} />
            <SummaryCard label="Failed today" value={today.failed} hint={`${week.failed} in the last 7 days`} />
            <SummaryCard label="Blocked today" value={today.blocked} hint={`${week.blocked} in the last 7 days`} />
          </div>

          <div className="analytics-grid section-gap">
            <TopList title="Top IPs" rows={summary.top_failed_ips} />
            <TopList title="Top usernames" rows={summary.top_failed_usernames} />
          </div>
        </>
      )}

      <div className="card">
        <div className="toolbar">
          <div className="segmented" role="group" aria-label="Filter by outcome">
            {FILTERS.map((f) => (
              <button
                key={f.label}
                type="button"
                className={outcome === f.value ? "active" : ""}
                onClick={() => {
                  setOutcome(f.value);
                  setPage(1);
                }}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="search-input">
            <Search size={15} />
            <input
              type="search"
              placeholder="Search username or IP"
              aria-label="Search username or IP"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
            />
          </div>
        </div>

        {loading && attempts.items.length === 0 ? (
          <p className="dashboard-message">Loading login attempts...</p>
        ) : attempts.items.length === 0 ? (
          <p className="empty-state">No login attempts match these filters.</p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Username</th>
                  <th>IP address</th>
                  <th>Outcome</th>
                  <th>Reason</th>
                  <th>User agent</th>
                </tr>
              </thead>
              <tbody>
                {attempts.items.map((a) => (
                  <tr key={a.id}>
                    <td>{formatDateTime(a.timestamp)}</td>
                    <td>{a.attempted_username}</td>
                    <td className="mono">{a.source_ip}</td>
                    <td>
                      <span className={`badge ${a.outcome}`}>{OUTCOME_LABELS[a.outcome] || a.outcome}</span>
                    </td>
                    <td className="muted">
                      {a.block_reason ? REASON_LABELS[a.block_reason] || a.block_reason : "—"}
                    </td>
                    <td className="cell-truncate" title={a.user_agent || ""}>
                      {a.user_agent || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="pagination">
          <span>
            {attempts.total} attempt{attempts.total === 1 ? "" : "s"} · page {page} of {totalPages}
          </span>
          <div className="pagination-buttons">
            <button type="button" className="btn btn-small" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)}>
              Previous
            </button>
            <button type="button" className="btn btn-small" disabled={page >= totalPages || loading} onClick={() => setPage(page + 1)}>
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default LoginActivity;
