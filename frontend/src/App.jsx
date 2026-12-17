import { useEffect, useState } from "react";

import Sidebar from "./components/Sidebar";
import Navbar from "./components/Navbar";
import Dashboard from "./pages/Dashboard";
import SecurityAlerts from "./pages/SecurityAlerts";
import LoginActivity from "./pages/LoginActivity";
import Blocked from "./pages/Blocked";
import Login from "./pages/Login";
import Register from "./pages/Register";
import Incidents from "./pages/Incidents";
import Analytics from "./pages/Analytics";
import Settings from "./pages/Settings";

import api from "./services/api";
import "./App.css";

function App() {
  const [user, setUser] = useState(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [authPage, setAuthPage] = useState("login");
  const [activePage, setActivePage] = useState("Dashboard");

  // Load the logged-in user (username + role) from /auth/me
  const loadCurrentUser = async () => {
    const token = localStorage.getItem("access_token");

    if (!token) {
      setUser(null);
      setCheckingAuth(false);
      return;
    }

    try {
      const response = await api.get("/auth/me");
      setUser(response.data);
    } catch {
      localStorage.removeItem("access_token");
      setUser(null);
    } finally {
      setCheckingAuth(false);
    }
  };

  useEffect(() => {
    loadCurrentUser();
  }, []);

  const handleLogin = async () => {
    setAuthPage("login");
    setActivePage("Dashboard");
    await loadCurrentUser();
  };

  const handleLogout = () => {
    localStorage.removeItem("access_token");
    setUser(null);
    setAuthPage("login");
    setActivePage("Dashboard");
  };

  if (checkingAuth) {
    return <div className="auth-loading">Checking authentication...</div>;
  }

  if (!user) {
    return authPage === "register" ? (
      <Register onShowLogin={() => setAuthPage("login")} />
    ) : (
      <Login
        onLogin={handleLogin}
        onShowRegister={() => setAuthPage("register")}
      />
    );
  }

  const isAdmin = user.role === "admin";

  return (
    <div className="app-container">
      <Sidebar
        activePage={activePage}
        setActivePage={setActivePage}
        onLogout={handleLogout}
        user={user}
      />

      <main className="main-content">
        <Navbar activePage={activePage} />

        <div className="page-content">
          {activePage === "Dashboard" && <Dashboard />}
          {activePage === "Security Alerts" && <SecurityAlerts />}
          {activePage === "Login Activity" && <LoginActivity />}
          {activePage === "Blocked" && <Blocked isAdmin={isAdmin} />}
          {activePage === "Incidents" && <Incidents />}
          {activePage === "Analytics" && <Analytics />}
          {activePage === "Settings" && <Settings />}
        </div>
      </main>
    </div>
  );
}

export default App;
