
import { useEffect, useState } from "react";
import {
  Activity,
  ShieldAlert,
  AlertTriangle,
  ClipboardList
} from "lucide-react";

import api from "../services/api";

function Dashboard() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const fetchAnalytics = async () => {
      try {
        const response = await api.get("/analytics/summary");
        setStats(response.data);
        setError("");
      } catch (err) {
        console.error("Analytics API error:", err);

        setError(
          err.response?.status === 401
            ? "Session expired. Please log in again."
            : "Unable to load dashboard statistics."
        );
      } finally {
        setLoading(false);
      }
    };

    fetchAnalytics();
  }, []);

  if (loading) {
    return (
      <div className="dashboard-message">
        Loading dashboard statistics...
      </div>
    );
  }

  if (error) {
    return <div className="dashboard-error">{error}</div>;
  }

  if (!stats?.login_statistics || !stats?.alert_statistics || !stats?.incident_statistics) {
    return (
      <div className="dashboard-error">
        The analytics API returned incomplete data.
      </div>
    );
  }

  const cards = [
    {
      title: "Total Login Attempts",
      value: stats.login_statistics.total,
      icon: Activity,
      color: "blue"
    },
    {
      title: "Failed Logins",
      value: stats.login_statistics.failed,
      icon: AlertTriangle,
      color: "red"
    },
    {
      title: "Security Alerts",
      value: stats.alert_statistics.total,
      icon: ShieldAlert,
      color: "orange"
    },
    {
      title: "Total Incidents",
      value: stats.incident_statistics.total,
      icon: ClipboardList,
      color: "purple"
    }
  ];

  return (
    <div className="dashboard">
      <div className="dashboard-heading">
        <div>
          <h1>Security Overview</h1>
          <p>Real-time security statistics from your database.</p>
        </div>

        <span className="live-status">
          <span className="live-dot"></span>
          API Connected
        </span>
      </div>

      <div className="stats-grid">
        {cards.map((card) => {
          const Icon = card.icon;

          return (
            <div className="stat-card" key={card.title}>
              <div className="stat-card-top">
                <span>{card.title}</span>

                <div className={`stat-icon ${card.color}`}>
                  <Icon size={21} />
                </div>
              </div>

              <h2>{card.value}</h2>
              <p>Fetched from PostgreSQL</p>
            </div>
          );
        })}
      </div>

      <div className="dashboard-panels">
        <div className="dashboard-panel">
          <h3>Login Statistics</h3>
          <p>
            Successful logins: {stats.login_statistics.successful}
          </p>
          <p>
            Failed logins: {stats.login_statistics.failed}
          </p>
        </div>

        <div className="dashboard-panel">
          <h3>Alert Severity</h3>
          <p>Critical: {stats.alert_statistics.critical}</p>
          <p>High: {stats.alert_statistics.high}</p>
          <p>Medium: {stats.alert_statistics.medium}</p>
          <p>Low: {stats.alert_statistics.low}</p>
        </div>

        <div className="dashboard-panel">
          <h3>Incident Status</h3>
          <p>Open: {stats.incident_statistics.open}</p>
          <p>Investigating: {stats.incident_statistics.investigating}</p>
          <p>Resolved: {stats.incident_statistics.resolved}</p>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
