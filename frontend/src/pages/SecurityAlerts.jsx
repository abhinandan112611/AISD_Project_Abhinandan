
import { useEffect, useMemo, useState } from "react";
import {
  RefreshCw,
  ShieldAlert,
  AlertTriangle,
  Search,
  Eye,
  X,
  Activity
} from "lucide-react";

import api from "../services/api";

function SecurityAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [updatingId, setUpdatingId] = useState(null);

  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [creatingIncident, setCreatingIncident] = useState(false);
  const [createMessage, setCreateMessage] = useState("");
  const [createdIncidentId, setCreatedIncidentId] = useState(null); 

  const fetchAlerts = async () => {
    try {
      setLoading(true);
      setError("");

      const response = await api.get("/alerts/");
      const data = response.data;

      setAlerts(
        Array.isArray(data) ? data : data.items || data.alerts || []
      );
    } catch (err) {
      console.error("Alerts API error:", err);

      setError(
        err.response?.status === 401
          ? "Session expired. Please log in again."
          : "Unable to load security alerts."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, []);

  const updateStatus = async (alertId, newStatus) => {
    try {
      setUpdatingId(alertId);
      setError("");

      await api.patch(`/alerts/${alertId}/status`, null, {
        params: { new_status: newStatus }
      });

      await fetchAlerts();

      if (selectedAlert?.id === alertId) {
        const updated = await api.get(`/alerts/${alertId}`);
        setSelectedAlert(updated.data);
      }
    } catch (err) {
      console.error("Status update error:", err);
      setError(
        err.response?.data?.detail || "Unable to update alert status."
      );
    } finally {
      setUpdatingId(null);
    }
  };


const createIncident = async () => {
  if (!selectedAlert) return;

  try {
    setCreatingIncident(true);
    setCreateMessage("");

    const priority = ["critical", "high", "medium", "low"].includes(
      selectedAlert.severity?.toLowerCase()
    )
      ? selectedAlert.severity.toLowerCase()
      : "medium";

    const response = await api.post("/incidents/", {
      alert_id: selectedAlert.id,
      title: `${selectedAlert.alert_type} Investigation`,
      description:
        selectedAlert.description ||
        `Investigate security alert #${selectedAlert.id}.`,
      priority: priority
    });

    setCreatedIncidentId(response.data.id);
    setCreateMessage(
      `Incident #${response.data.id} created successfully!`
    );

  } catch (err) {
    console.error("Create incident error:", err);

    setCreateMessage(
      err.response?.data?.detail ||
      "Unable to create incident."
    );

  } finally {
    setCreatingIncident(false);
  }
};


  const counts = useMemo(() => ({
    total: alerts.length,
    critical: alerts.filter(a => a.severity?.toLowerCase() === "critical").length,
    high: alerts.filter(a => a.severity?.toLowerCase() === "high").length,
    open: alerts.filter(a => a.status?.toLowerCase() === "open").length
  }), [alerts]);

  const filteredAlerts = useMemo(() => {
    return alerts.filter(alert => {
      const query = search.toLowerCase();

      const matchesSearch =
        String(alert.id).includes(query) ||
        (alert.alert_type || "").toLowerCase().includes(query) ||
        (alert.source_ip || "").toLowerCase().includes(query);

      const matchesSeverity =
        severityFilter === "all" ||
        alert.severity?.toLowerCase() === severityFilter;

      return matchesSearch && matchesSeverity;
    });
  }, [alerts, search, severityFilter]);

  const severityClass = (severity) =>
    `severity-badge ${String(severity || "low").toLowerCase()}`;

  const statusClass = (status) =>
    `alert-status-badge ${String(status || "open").toLowerCase()}`;

  return (
    <div className="alerts-page">

      <div className="alerts-heading">
        <div>
          <h1>Security Alerts</h1>
          <p>Monitor and investigate detected security threats.</p>
        </div>

        <button
          className="refresh-button"
          onClick={fetchAlerts}
          disabled={loading}
        >
          <RefreshCw size={17} />
          {loading ? "Loading..." : "Refresh"}
        </button>
      </div>

      {error && <div className="auth-error">{error}</div>}

      {/* Summary cards */}
      <div className="alert-stat-grid">

        <div className="alert-stat-card">
          <div className="alert-stat-icon blue">
            <ShieldAlert size={23} />
          </div>
          <p>Total Alerts</p>
          <h2>{counts.total}</h2>
          <span>Detected security events</span>
        </div>

        <div className="alert-stat-card">
          <div className="alert-stat-icon red">
            <AlertTriangle size={23} />
          </div>
          <p>Critical Alerts</p>
          <h2>{counts.critical}</h2>
          <span>Require urgent investigation</span>
        </div>

        <div className="alert-stat-card">
          <div className="alert-stat-icon orange">
            <Activity size={23} />
          </div>
          <p>High Severity</p>
          <h2>{counts.high}</h2>
          <span>Potential security threats</span>
        </div>

        <div className="alert-stat-card">
          <div className="alert-stat-icon purple">
            <ShieldAlert size={23} />
          </div>
          <p>Open Alerts</p>
          <h2>{counts.open}</h2>
          <span>Awaiting investigation</span>
        </div>

      </div>

      {/* Alerts table */}
      <div className="alerts-table-container">

        <div className="alerts-table-heading">
          <div>
            <h3>Detected Security Events</h3>
            <p>Review and manage detected threats.</p>
          </div>

          <div className="alerts-filters">

            <div className="alert-search-box">
              <Search size={17} />
              <input
                type="text"
                placeholder="Search alerts..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

          </div>
        </div>

        {loading ? (
          <p className="dashboard-message">Loading security alerts...</p>
        ) : filteredAlerts.length === 0 ? (
          <p className="empty-state">No matching security alerts found.</p>
        ) : (

          <div className="table-scroll">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Alert Type</th>
                  <th>Source IP</th>
                  <th>Risk Score</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>

              <tbody>
                {filteredAlerts.map((alert) => (
                  <tr key={alert.id}>

                    <td>#{alert.id}</td>

                    <td className="alert-type-cell">
                      {alert.alert_type}
                    </td>

                    <td>{alert.source_ip || "Unknown"}</td>

                    <td>
                      <strong>{alert.risk_score}/100</strong>
                    </td>

                    <td>
                      <span className={severityClass(alert.severity)}>
                        {alert.severity}
                      </span>
                    </td>

                    <td>
                      <span className={statusClass(alert.status)}>
                        {alert.status?.replace("_", " ")}
                      </span>
                    </td>

                    <td>
                      <div className="alert-action-group">

                        <button
                          className="alert-view-button"
                          onClick={() => setSelectedAlert(alert)}
                          title="View alert details"
                        >
                          <Eye size={16} />
                        </button>

                        <select
                          className="alert-status-select"
                          value={alert.status}
                          disabled={updatingId === alert.id}
                          onChange={(e) =>
                            updateStatus(alert.id, e.target.value)
                          }
                        >
                          <option value="open">Open</option>
                          <option value="investigating">Investigating</option>
                          <option value="resolved">Resolved</option>
                          <option value="false_positive">False Positive</option>
                        </select>

                      </div>
                    </td>

                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Alert details modal */}
      {selectedAlert && (
        <div
          className="alert-modal-overlay"
          onClick={() => setSelectedAlert(null)}
        >
          <div
            className="alert-details-modal"
            onClick={(e) => e.stopPropagation()}
          >

            <div className="alert-modal-heading">
              <div>
                <h2>Alert #{selectedAlert.id}</h2>
                <p>{selectedAlert.alert_type}</p>
              </div>

              <button
                className="alert-modal-close"
                onClick={() => setSelectedAlert(null)}
              >
                <X size={22} />
              </button>
            </div>

            <div className="alert-modal-grid">

              <div>
                <span>Source IP</span>
                <strong>{selectedAlert.source_ip || "Unknown"}</strong>
              </div>

              <div>
                <span>Risk Score</span>
                <strong>{selectedAlert.risk_score}/100</strong>
              </div>

              <div>
                <span>Severity</span>
                <strong>{selectedAlert.severity}</strong>
              </div>

              <div>
                <span>Status</span>
                <strong>{selectedAlert.status}</strong>
              </div>

              <div>
                <span>Detected At</span>
                <strong>
                  {selectedAlert.detected_at
                    ? new Date(selectedAlert.detected_at).toLocaleString()
                    : "—"}
                </strong>
              </div>

            </div>

            <div className="alert-modal-description">
              <h4>Description</h4>
              <p>
                {selectedAlert.description || "No description available."}
              </p>
            </div>
<div className="create-incident-section">
  <button
    className="create-incident-button"
    onClick={createIncident}
    disabled={creatingIncident || createdIncidentId !== null}
  >
    {creatingIncident
      ? "Creating Incident..."
      : createdIncidentId !== null
      ? "Incident Created"
      : "Create Incident"}
  </button>

  {createMessage && (
    <p className="create-incident-message">
      {createMessage}
    </p>
  )}
</div>
            <button
              className="alert-modal-done"
              onClick={() => setSelectedAlert(null)}
            >
              Close Details
            </button>

          </div>
        </div>
      )}

    </div>
  );
}

export default SecurityAlerts;
