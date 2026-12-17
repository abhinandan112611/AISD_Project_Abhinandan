
import { useEffect, useState } from "react";
import {
  ClipboardList,
  RefreshCw,
  Eye,
  X,
  Save
} from "lucide-react";

import api from "../services/api";

function Incidents() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [selectedIncident, setSelectedIncident] = useState(null);
  const [status, setStatus] = useState("open");
  const [notes, setNotes] = useState("");

  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");

  // Fetch all incidents
  const fetchIncidents = async () => {
    try {
      setLoading(true);
      setError("");

      const response = await api.get("/incidents/");
      setIncidents(response.data);
    } catch (err) {
      console.error("Incidents API error:", err);

      setError(
        err.response?.status === 401
          ? "Session expired. Please log in again."
          : "Unable to load incidents."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  // Open incident details
  const viewIncident = async (incidentId) => {
    try {
      setMessage("");

      const response = await api.get(`/incidents/${incidentId}`);

      setSelectedIncident(response.data);
      setStatus(response.data.status);
      setNotes(response.data.investigation_notes || "");
    } catch (err) {
      console.error("Incident details error:", err);
      setMessage("Unable to load incident details.");
    }
  };

  // Update incident
  const updateIncident = async () => {
    if (!selectedIncident) return;

    try {
      setSaving(true);
      setMessage("");

      const response = await api.patch(
        `/incidents/${selectedIncident.id}`,
        {
          status: status,
          investigation_notes: notes
        }
      );

      setSelectedIncident(response.data);
      setStatus(response.data.status);
      setNotes(response.data.investigation_notes || "");

      await fetchIncidents();

      setMessage("Incident updated successfully.");
    } catch (err) {
      console.error("Incident update error:", err);

      setMessage(
        err.response?.data?.detail || "Unable to update incident."
      );
    } finally {
      setSaving(false);
    }
  };

  const closeModal = () => {
    setSelectedIncident(null);
    setMessage("");
  };

  const formatDate = (date) => {
    return date ? new Date(date).toLocaleString() : "—";
  };

  return (
    <div className="incidents-page">

      {/* Page heading */}
      <div className="page-title-row">
        <div>
          <h1>Incident Management</h1>
          <p>Investigate, track and manage security incidents.</p>
        </div>

        <button
          className="refresh-button"
          onClick={fetchIncidents}
          disabled={loading}
        >
          <RefreshCw size={17} />
          {loading ? "Loading..." : "Refresh"}
        </button>
      </div>

      {/* Summary */}
      <div className="incidents-summary">
        <div className="incident-summary-card">
          <ClipboardList size={22} />
          <span>Total Incidents</span>
          <h2>{incidents.length}</h2>
        </div>
      </div>

      {/* Incident table */}
      <div className="incidents-table-container">
        <h3>All Incidents</h3>

        {loading ? (
          <p>Loading incidents...</p>
        ) : error ? (
          <p className="dashboard-error">{error}</p>
        ) : incidents.length === 0 ? (
          <p>No incidents found. Create an incident from a security alert.</p>
        ) : (
          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Priority</th>
                  <th>Status</th>
                  <th>Assigned To</th>
                  <th>Created At</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {incidents.map((incident) => (
                  <tr key={incident.id}>
                    <td>#{incident.id}</td>

                    <td>{incident.title}</td>

                    <td>
                      <span className={`priority-badge ${incident.priority}`}>
                        {incident.priority}
                      </span>
                    </td>

                    <td>
                      <span className={`status-badge ${incident.status}`}>
                        {incident.status}
                      </span>
                    </td>

                    <td>{incident.assigned_to ?? "Unassigned"}</td>

                    <td>{formatDate(incident.created_at)}</td>

                    <td>
                      <button
                        className="incident-view-button"
                        onClick={() => viewIncident(incident.id)}
                      >
                        <Eye size={16} />
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Incident details modal */}
      {selectedIncident && (
        <div className="incident-modal-overlay">
          <div className="incident-modal">

            <div className="incident-modal-heading">
              <div>
                <h2>Incident #{selectedIncident.id}</h2>
                <p>{selectedIncident.title}</p>
              </div>

              <button
                className="incident-close-button"
                onClick={closeModal}
              >
                <X size={22} />
              </button>
            </div>

            <div className="incident-details">
              <div>
                <span>Alert ID</span>
                <strong>#{selectedIncident.alert_id}</strong>
              </div>

              <div>
                <span>Priority</span>
                <strong>{selectedIncident.priority}</strong>
              </div>

              <div>
                <span>Assigned To</span>
                <strong>{selectedIncident.assigned_to ?? "Unassigned"}</strong>
              </div>

              <div>
                <span>Created At</span>
                <strong>{formatDate(selectedIncident.created_at)}</strong>
              </div>
            </div>

            <div className="incident-description">
              <h4>Description</h4>
              <p>{selectedIncident.description || "No description available."}</p>
            </div>

            <div className="incident-form-group">
              <label htmlFor="incident-status">Update Status</label>

              <select
                id="incident-status"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
              >
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="resolved">Resolved</option>
              </select>
            </div>

            <div className="incident-form-group">
              <label htmlFor="incident-notes">
                Investigation Notes
              </label>

              <textarea
                id="incident-notes"
                rows="5"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Enter investigation findings..."
              />
            </div>

            {message && (
              <p className="incident-message">{message}</p>
            )}

            <button
              className="incident-save-button"
              onClick={updateIncident}
              disabled={saving}
            >
              <Save size={17} />
              {saving ? "Saving..." : "Save Changes"}
            </button>

          </div>
        </div>
      )}

    </div>
  );
}

export default Incidents;
