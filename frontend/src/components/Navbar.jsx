const SUBTITLES = {
  Dashboard: "Overview of login activity, alerts and incidents",
  "Security Alerts": "Threats raised by detectors, the ML model and login protections",
  "Login Activity": "Every login attempt: successful, failed and blocked",
  Blocked: "Locked accounts and blocked IP addresses",
  Incidents: "Investigations opened from security alerts",
  Analytics: "Charts of security activity",
  Settings: "Login protection limits currently in force",
};

function Navbar({ activePage }) {
  return (
    <header className="navbar">
      <div className="navbar-left">
        <h2>{activePage}</h2>
        <p>{SUBTITLES[activePage] || ""}</p>
      </div>
    </header>
  );
}

export default Navbar;
