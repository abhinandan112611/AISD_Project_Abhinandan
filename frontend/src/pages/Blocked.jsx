import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";

import api, { apiErrorMessage } from "../services/api";
import { formatDateTime, formatDuration } from "../theme";

const HISTORY_PAGE_SIZE = 25;

const DURATIONS = [
  { value: "60", label: "1 hour" },
  { value: "1440", label: "24 hours" },
  { value: "10080", label: "7 days" },
  { value: "", label: "Permanent" },
];

function SourceBadge({ source }) {
  return <span className={`badge ${source === "manual" ? "accent" : "outline"}`}>{source}</span>;
}

function TimeRemaining({ block, now, loadedAt }) {
  if (!block.expires_at) return <span className="muted">Permanent</span>;
  const elapsed = (now - loadedAt) / 1000;
  const left = (block.seconds_remaining ?? 0) - elapsed;
  return left > 0 ? <span>{formatDuration(left)}</span> : <span className="muted">Expired</span>;
}

function ActiveTable({ title, emptyText, blocks, isAdmin, onUnblock, busyId, now, loadedAt, valueLabel }) {
  return (
    <div className="card section-gap">
      <div className="card-header">
        <div>
          <h3>{title}</h3>
          <p className="section-subtitle">{blocks.length} active</p>
        </div>
      </div>

      {blocks.length === 0 ? (
        <p className="muted">{emptyText}</p>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>{valueLabel}</th>
                <th>Reason</th>
                <th>Source</th>
                <th>Blocked at</th>
                <th>Time remaining</th>
                {isAdmin && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.id}>
                  <td className="mono">{b.value}</td>
                  <td className="cell-truncate" title={b.reason}>{b.reason}</td>
                  <td><SourceBadge source={b.source} /></td>
                  <td>{formatDateTime(b.created_at)}</td>
                  <td><TimeRemaining block={b} now={now} loadedAt={loadedAt} /></td>
                  {isAdmin && (
                    <td>
                      <button
                        type="button"
                        className="btn btn-small"
                        disabled={busyId === b.id}
                        onClick={() => onUnblock(b)}
                      >
                        {busyId === b.id ? "Unblocking..." : "Unblock"}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AddIpForm({ onAdded }) {
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("");
  const [duration, setDuration] = useState("1440");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setSaving(true);
    setMessage(null);
    try {
      const body = { ip: ip.trim(), reason: reason.trim() };
      if (duration) body.expires_in_minutes = Number(duration);
      await api.post("/security/blocklist", body);
      setMessage({ type: "success", text: `${body.ip} added to the blocklist.` });
      setIp("");
      setReason("");
      onAdded();
    } catch (err) {
      setMessage({ type: "error", text: apiErrorMessage(err, "Could not add the IP.") });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card section-gap">
      <div className="card-header">
        <div>
          <h3>Add IP to blocklist</h3>
          <p className="section-subtitle">Blocks login and registration from this IP. Other pages stay reachable.</p>
        </div>
      </div>
      <form className="inline-form" onSubmit={submit}>
        <div className="form-field">
          <label htmlFor="block-ip">IP address</label>
          <input id="block-ip" className="input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="203.0.113.45" required />
        </div>
        <div className="form-field">
          <label htmlFor="block-reason">Reason</label>
          <input id="block-reason" className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why is this IP blocked?" minLength={3} required />
        </div>
        <div className="form-field">
          <label htmlFor="block-duration">Duration</label>
          <select id="block-duration" value={duration} onChange={(e) => setDuration(e.target.value)}>
            {DURATIONS.map((d) => (
              <option key={d.label} value={d.value}>{d.label}</option>
            ))}
          </select>
        </div>
        <button type="submit" className="btn btn-primary" disabled={saving}>
          {saving ? "Adding..." : "Add to blocklist"}
        </button>
      </form>
      {message && (
        <div className={`notice form-notice ${message.type}`}>
          {message.text}
        </div>
      )}
    </div>
  );
}

function HistoryTab() {
  const [data, setData] = useState({ items: [], total: 0 });
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .get("/security/blocks/history", { params: { page, page_size: HISTORY_PAGE_SIZE } })
      .then((res) => !cancelled && setData(res.data))
      .catch((err) => !cancelled && setError(apiErrorMessage(err, "Unable to load block history.")))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [page]);

  const totalPages = Math.max(1, Math.ceil(data.total / HISTORY_PAGE_SIZE));

  return (
    <div className="card">
      {error && <div className="auth-error page-notice">{error}</div>}
      {loading && data.items.length === 0 ? (
        <p className="dashboard-message">Loading history...</p>
      ) : data.items.length === 0 ? (
        <p className="empty-state">No past locks or blocks.</p>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Reason</th>
                <th>Source</th>
                <th>Blocked at</th>
                <th>Ended</th>
                <th>How it ended</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((b) => (
                <tr key={b.id}>
                  <td><span className="badge outline">{b.block_type === "ip" ? "IP" : "Account"}</span></td>
                  <td className="mono">{b.value}</td>
                  <td className="cell-truncate" title={b.reason}>{b.reason}</td>
                  <td><SourceBadge source={b.source} /></td>
                  <td>{formatDateTime(b.created_at)}</td>
                  <td>{formatDateTime(b.unblocked_at || b.expires_at)}</td>
                  <td className="muted">
                    {b.unblocked_at
                      ? `Unblocked by ${b.unblocked_by_username || "command line"}`
                      : "Expired"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="pagination">
        <span>{data.total} past block{data.total === 1 ? "" : "s"} · page {page} of {totalPages}</span>
        <div className="pagination-buttons">
          <button type="button" className="btn btn-small" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)}>Previous</button>
          <button type="button" className="btn btn-small" disabled={page >= totalPages || loading} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      </div>
    </div>
  );
}

function Blocked({ isAdmin }) {
  const [tab, setTab] = useState("active");
  const [blocks, setBlocks] = useState([]);
  const [loadedAt, setLoadedAt] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busyId, setBusyId] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const res = await api.get("/security/blocks/active");
      setBlocks(res.data);
      setLoadedAt(Date.now());
      setNow(Date.now());
    } catch (err) {
      setError(apiErrorMessage(err, "Unable to load blocks."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Live countdown; reload when a block runs out
  useEffect(() => {
    const timer = setInterval(() => {
      const current = Date.now();
      setNow(current);
      const elapsed = (current - loadedAt) / 1000;
      const expired = blocks.some(
        (b) => b.expires_at && (b.seconds_remaining ?? 0) - elapsed <= 0
      );
      if (expired) load();
    }, 1000);
    return () => clearInterval(timer);
  }, [blocks, loadedAt, load]);

  const unblock = async (block) => {
    const label = block.block_type === "ip" ? `IP ${block.value}` : `account "${block.value}"`;
    if (!window.confirm(`Unblock ${label}?`)) return;
    setBusyId(block.id);
    setNotice("");
    try {
      await api.post(`/security/blocks/${block.id}/unblock`);
      setNotice(`Unblocked ${label}.`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err, "Could not unblock."));
    } finally {
      setBusyId(null);
    }
  };

  const accounts = blocks.filter((b) => b.block_type === "account");
  const ips = blocks.filter((b) => b.block_type === "ip");

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Blocked</h1>
          <p>
            Locked accounts and blocked IPs.
            {isAdmin ? "" : " Only administrators can unblock or add IPs."}
          </p>
        </div>
        <button type="button" className="refresh-button" onClick={load} disabled={loading}>
          <RefreshCw size={15} />
          {loading ? "Loading..." : "Refresh"}
        </button>
      </div>

      <div className="tabs" role="tablist">
        <button type="button" role="tab" aria-selected={tab === "active"} className={tab === "active" ? "active" : ""} onClick={() => setTab("active")}>
          Active
        </button>
        <button type="button" role="tab" aria-selected={tab === "history"} className={tab === "history" ? "active" : ""} onClick={() => setTab("history")}>
          History
        </button>
      </div>

      {error && <div className="auth-error page-notice">{error}</div>}
      {notice && <div className="notice success page-notice">{notice}</div>}

      {tab === "active" ? (
        <>
          <ActiveTable
            title="Locked accounts"
            emptyText="No accounts are locked."
            valueLabel="Username"
            blocks={accounts}
            isAdmin={isAdmin}
            onUnblock={unblock}
            busyId={busyId}
            now={now}
            loadedAt={loadedAt}
          />
          <ActiveTable
            title="Blocked IPs"
            emptyText="No IP addresses are blocked."
            valueLabel="IP address"
            blocks={ips}
            isAdmin={isAdmin}
            onUnblock={unblock}
            busyId={busyId}
            now={now}
            loadedAt={loadedAt}
          />
          {isAdmin && <AddIpForm onAdded={load} />}
        </>
      ) : (
        <HistoryTab />
      )}
    </div>
  );
}

export default Blocked;
