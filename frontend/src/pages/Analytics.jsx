
import { useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend
} from "recharts";

import api from "../services/api";
import { chartPalette } from "../theme";

function Analytics() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const fetchAnalytics = async () => {
      try {
        const response = await api.get("/analytics/summary");
        setStats(response.data);
      } catch (err) {
        console.error("Analytics API error:", err);
        setError("Unable to load analytics data.");
      } finally {
        setLoading(false);
      }
    };

    fetchAnalytics();
  }, []);

  if (loading) return <p>Loading analytics...</p>;
  if (error) return <p className="dashboard-error">{error}</p>;
  if (!stats) return <p>No analytics data available.</p>;

  const loginData = [
    { name: "Successful", value: stats.login_statistics.successful },
    { name: "Failed", value: stats.login_statistics.failed }
  ];

  const alertData = [
    { name: "Critical", value: stats.alert_statistics.critical },
    { name: "High", value: stats.alert_statistics.high },
    { name: "Medium", value: stats.alert_statistics.medium },
    { name: "Low", value: stats.alert_statistics.low }
  ];

  const incidentData = [
    { name: "Open", value: stats.incident_statistics.open },
    { name: "Investigating", value: stats.incident_statistics.investigating },
    { name: "Resolved", value: stats.incident_statistics.resolved }
  ];

  const palette = chartPalette();
  const loginColors = [palette.success, palette.critical];
  const severityColors = [palette.critical, palette.high, palette.medium, palette.low];
  const axisProps = { tick: { fill: palette.axis, fontSize: 12 }, stroke: palette.grid };
  const tooltipProps = { cursor: { fill: palette.grid, opacity: 0.4 } };

  return (
    <div className="analytics-page">
      <h1>Security Analytics</h1>
      <p>Security activity and threat statistics from PostgreSQL.</p>

      <div className="analytics-grid">
        <div className="analytics-card">
          <h3>Login Activity</h3>
          <ResponsiveContainer width="100%" height={280}>
            <PieChart>
              <Pie
                data={loginData}
                dataKey="value"
                nameKey="name"
                outerRadius={90}
                innerRadius={50}
                stroke="none"
                label
              >
                {loginData.map((entry, index) => (
                  <Cell
                    key={entry.name}
                    fill={loginColors[index]}
                  />
                ))}
              </Pie>
              <Tooltip />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>

        <div className="analytics-card">
          <h3>Alert Severity</h3>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={alertData}>
              <CartesianGrid vertical={false} stroke={palette.grid} />
              <XAxis dataKey="name" {...axisProps} />
              <YAxis allowDecimals={false} {...axisProps} />
              <Tooltip {...tooltipProps} />
              <Bar dataKey="value" radius={[3, 3, 0, 0]} maxBarSize={48}>
                {alertData.map((entry, index) => (
                  <Cell key={entry.name} fill={severityColors[index]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="analytics-card">
          <h3>Incident Status</h3>
          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={incidentData}>
              <CartesianGrid vertical={false} stroke={palette.grid} />
              <XAxis dataKey="name" {...axisProps} />
              <YAxis allowDecimals={false} {...axisProps} />
              <Tooltip {...tooltipProps} />
              <Bar dataKey="value" fill={palette.accent} radius={[3, 3, 0, 0]} maxBarSize={48} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}

export default Analytics;
