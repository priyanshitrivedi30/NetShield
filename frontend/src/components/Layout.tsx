import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";

const NAV = [
  { to: "/",          label: "Dashboard",   end: true  },
  { to: "/alerts",    label: "Alerts",      end: false },
  { to: "/forensics", label: "Forensics",   end: false },
  { to: "/scan",      label: "Active Scan", end: false },
  { to: "/settings",  label: "Settings",    end: false },
];

function Clock() {
  const [t, setT] = useState(new Date());
  useEffect(() => {
    const id = setInterval(() => setT(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return (
    <span style={{ fontFamily: "monospace", fontSize: 12, color: "var(--text3)", letterSpacing: "0.05em" }}>
      {t.toLocaleTimeString("en-US", { hour12: false })}
    </span>
  );
}

export default function Layout() {
  const navigate = useNavigate();
  const logout = () => { localStorage.removeItem("nids_token"); navigate("/login"); };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100vh", background: "var(--bg)", overflow: "hidden" }}>
      <header style={{
        display: "flex", alignItems: "center", height: 52,
        padding: "0 20px",
        background: "var(--bg2)",
        borderBottom: "1px solid var(--border)",
        flexShrink: 0, zIndex: 10,
      }}>
        {/* Logo */}
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginRight: 32, flexShrink: 0 }}>
          <div style={{
            width: 28, height: 28,
            background: "linear-gradient(135deg, var(--cyan), var(--green))",
            borderRadius: 7,
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 13, fontWeight: 700, color: "#070b0f",
          }}>N</div>
          <span style={{ fontWeight: 700, fontSize: 14, color: "var(--text)" }}>NetShield</span>
          <span style={{ fontSize: 10, color: "var(--text3)", fontFamily: "monospace", marginLeft: 2 }}>v3.0</span>
        </div>

        {/* Nav */}
        <nav style={{ display: "flex", alignItems: "stretch", height: "100%", gap: 2 }}>
          {NAV.map(item => (
            <NavLink key={item.to} to={item.to} end={item.end}
              style={({ isActive }) => ({
                display: "flex", alignItems: "center",
                padding: "0 14px",
                fontSize: 13, fontWeight: isActive ? 600 : 400,
                color: isActive ? "var(--cyan)" : "var(--text2)",
                borderBottom: `2px solid ${isActive ? "var(--cyan)" : "transparent"}`,
                textDecoration: "none", transition: "all 0.15s",
              })}
            >{item.label}</NavLink>
          ))}
        </nav>

        {/* Right side — Redis + Postgres only */}
        <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 16 }}>
          <Clock />
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {[["Redis", "cyan"], ["Postgres", "green"]].map(([label, color]) => (
              <div key={label} style={{ display: "flex", alignItems: "center", gap: 5 }}>
                <span style={{
                  width: 7, height: 7, borderRadius: "50%",
                  background: `var(--${color})`,
                  boxShadow: `0 0 6px var(--${color})`,
                  display: "inline-block",
                }} />
                <span style={{ fontSize: 12, color: `var(--${color})`, fontFamily: "monospace", fontWeight: 500 }}>{label}</span>
              </div>
            ))}
          </div>
          <div style={{ width: 1, height: 16, background: "var(--border2)" }} />
          <button onClick={logout} style={{
            fontSize: 12, color: "var(--text3)",
            border: "1px solid var(--border2)",
            padding: "4px 12px", borderRadius: 6,
            background: "transparent", cursor: "pointer",
          }}>Sign out</button>
        </div>
      </header>

      <main style={{ flex: 1, overflowY: "auto", background: "var(--bg)" }}>
        <Outlet />
      </main>
    </div>
  );
}
