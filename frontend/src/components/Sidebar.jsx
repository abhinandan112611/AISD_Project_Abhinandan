import {
  Shield,
  LayoutDashboard,
  ShieldAlert,
  History,
  Ban,
  ClipboardList,
  BarChart3,
  Settings,
  LogOut
} from "lucide-react";

const menuItems = [
  { name: "Dashboard", icon: LayoutDashboard },
  { name: "Security Alerts", icon: ShieldAlert },
  { name: "Login Activity", icon: History },
  { name: "Blocked", icon: Ban },
  { name: "Incidents", icon: ClipboardList },
  { name: "Analytics", icon: BarChart3 }
];

function NavButton({ name, icon: Icon, activePage, onClick }) {
  return (
    <button
      type="button"
      className={`nav-item ${activePage === name ? "active" : ""}`}
      onClick={onClick}
      aria-current={activePage === name ? "page" : undefined}
    >
      <Icon size={17} />
      <span>{name}</span>
    </button>
  );
}

function Sidebar({ activePage, setActivePage, onLogout, user }) {
  const initials = (user?.username || "?").slice(0, 2);

  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <div className="logo-icon">
          <Shield size={18} />
        </div>

        <div>
          <h2>CyberGuard</h2>
          <span>Threat Intelligence</span>
        </div>
      </div>

      <div className="sidebar-section">
        <p className="sidebar-label">Main menu</p>

        <nav>
          {menuItems.map((item) => (
            <NavButton
              key={item.name}
              name={item.name}
              icon={item.icon}
              activePage={activePage}
              onClick={() => setActivePage(item.name)}
            />
          ))}
        </nav>
      </div>

      <div className="sidebar-bottom">
        <NavButton
          name="Settings"
          icon={Settings}
          activePage={activePage}
          onClick={() => setActivePage("Settings")}
        />

        <button type="button" className="nav-item" onClick={onLogout}>
          <LogOut size={17} />
          <span>Log out</span>
        </button>

        <div className="sidebar-user">
          <div className="user-avatar">{initials}</div>

          <div>
            <strong title={user?.username}>{user?.username}</strong>
            <span>{user?.role}</span>
          </div>
        </div>
      </div>
    </aside>
  );
}

export default Sidebar;
