import { NavLink, Outlet, useNavigate } from "react-router-dom";

const NAV = [
  { to: "/",       label: "Dashboard", end: true  },
  { to: "/alerts", label: "Alerts",    end: false },
  { to: "/pcap", label: "PCAP Analyzer", end: false },
];

export default function Layout() {
  const navigate = useNavigate();
  const logout = () => { localStorage.removeItem("nids_token"); navigate("/login"); };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh", background: "var(--bg)" }}>
      <header style={{
        display: "flex", alignItems: "center", height: 52, padding: "0 20px", flexShrink: 0,
        background: "var(--bg2)", borderBottom: "1px solid var(--border)",
      }}>
        <span style={{ fontWeight: 700, fontSize: 15, color: "var(--text)", marginRight: 32 }}>🛡️ NetShield</span>
        <nav style={{ display: "flex", height: "100%" }}>
          {NAV.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end}
              style={({ isActive }) => ({
                display: "flex", alignItems: "center", padding: "0 14px", fontSize: 13,
                fontWeight: isActive ? 600 : 400, textDecoration: "none",
                color: isActive ? "var(--cyan)" : "var(--text2)",
                borderBottom: `2px solid ${isActive ? "var(--cyan)" : "transparent"}`,
              })}>{item.label}</NavLink>
          ))}
        </nav>
        <button onClick={logout} style={{
          marginLeft: "auto", fontSize: 12, color: "var(--text3)", background: "transparent",
          border: "1px solid var(--border2)", padding: "4px 12px", borderRadius: 6, cursor: "pointer",
        }}>Sign out</button>
      </header>
      <main style={{ flex: 1, overflowY: "auto" }}>
        <Outlet />
      </main>
    </div>
  );
}
