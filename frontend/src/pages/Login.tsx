import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { login } from "@/lib/api";

export default function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError]       = useState("");
  const [loading, setLoading]   = useState(false);
  const navigate = useNavigate();

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true); setError("");
    try {
      const res = await login(username, password);
      localStorage.setItem("nids_token", res.data.access_token);
      navigate("/");
    } catch { setError("Invalid username or password."); }
    finally { setLoading(false); }
  };

  const inp: React.CSSProperties = {
    width:"100%", padding:"10px 14px",
    background:"var(--bg3)", border:"1px solid var(--border2)",
    borderRadius:"var(--r)", color:"var(--text)", fontSize:14,
    fontFamily:"var(--font)", outline:"none", transition:"border-color 0.15s",
  };

  return (
    <div style={{
      minHeight:"100vh", display:"flex", alignItems:"center", justifyContent:"center",
      background:"var(--bg)", padding:20, position:"relative", overflow:"hidden",
    }}>
      {/* Background hex grid */}
      <div className="hex-bg" style={{ position:"absolute", inset:0, opacity:0.5 }} />

      {/* Glow blobs */}
      <div style={{ position:"absolute", top:"20%", left:"30%", width:400, height:400, background:"radial-gradient(circle, rgba(0,212,255,0.04) 0%, transparent 70%)", borderRadius:"50%", pointerEvents:"none" }} />
      <div style={{ position:"absolute", bottom:"20%", right:"25%", width:300, height:300, background:"radial-gradient(circle, rgba(0,229,160,0.04) 0%, transparent 70%)", borderRadius:"50%", pointerEvents:"none" }} />

      <div style={{ width:"100%", maxWidth:400, animation:"fade-in 0.35s ease", position:"relative" }}>

        {/* Logo area */}
        <div style={{ textAlign:"center", marginBottom:32 }}>
          <div style={{
            width:52, height:52, margin:"0 auto 16px",
            background:"linear-gradient(135deg, var(--cyan), var(--green))",
            borderRadius:14, display:"flex", alignItems:"center", justifyContent:"center",
            fontSize:22, fontWeight:800, color:"#070b0f",
            boxShadow:"0 0 32px rgba(0,212,255,0.25), 0 0 64px rgba(0,212,255,0.08)",
          }}>N</div>
          <h1 style={{ fontSize:24, fontWeight:800, color:"var(--text)", margin:"0 0 6px", letterSpacing:"-0.03em" }}>NetShield</h1>
          <p style={{ fontSize:13, color:"var(--text3)" }}>Sentinel Network Intrusion Detection</p>
        </div>

        {/* Card */}
        <div style={{
          background:"var(--bg2)", border:"1px solid var(--border)",
          borderRadius:"var(--r2)", padding:"28px 28px",
          boxShadow:"0 0 40px rgba(0,0,0,0.4), 0 0 1px rgba(0,212,255,0.1)",
          position:"relative", overflow:"hidden",
        }}>
          {/* Top accent */}
          <div style={{ position:"absolute", top:0, left:0, right:0, height:1, background:"linear-gradient(90deg, transparent, var(--cyan) 50%, transparent)" }} />

          <h2 style={{ fontSize:15, fontWeight:700, color:"var(--text)", marginBottom:22, letterSpacing:"-0.01em" }}>Sign in</h2>

          <form onSubmit={submit} style={{ display:"flex", flexDirection:"column", gap:16 }}>
            <div>
              <label style={{ display:"block", fontSize:11, fontWeight:700, color:"var(--text3)", marginBottom:6, textTransform:"uppercase", letterSpacing:"0.06em" }}>Username</label>
              <input value={username} onChange={e => setUsername(e.target.value)} style={inp}
                onFocus={e => (e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
                onBlur={e => (e.target as HTMLInputElement).style.borderColor="var(--border2)"} />
            </div>
            <div>
              <label style={{ display:"block", fontSize:11, fontWeight:700, color:"var(--text3)", marginBottom:6, textTransform:"uppercase", letterSpacing:"0.06em" }}>Password</label>
              <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Enter your password" style={inp}
                onFocus={e => (e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
                onBlur={e => (e.target as HTMLInputElement).style.borderColor="var(--border2)"} />
            </div>
            {error && (
              <div className="shake" style={{ padding:"10px 14px", background:"rgba(255,71,87,0.08)", border:"1px solid rgba(255,71,87,0.25)", borderRadius:"var(--r)", fontSize:13, color:"var(--red)" }}>{error}</div>
            )}
            <button type="submit" disabled={loading} style={{
              width:"100%", padding:"11px 16px", borderRadius:"var(--r)", border:"none",
              background: loading ? "var(--bg3)" : "linear-gradient(135deg, var(--cyan), var(--green))",
              color: loading ? "var(--text3)" : "#070b0f",
              fontSize:14, fontWeight:800, cursor: loading ? "not-allowed" : "pointer",
              transition:"all 0.2s", marginTop:4, letterSpacing:"-0.01em",
              boxShadow: !loading ? "0 0 20px rgba(0,212,255,0.2)" : "none",
            }}>
              {loading ? "Signing in…" : "Sign in →"}
            </button>
          </form>

          <p style={{ textAlign:"center", fontSize:12, color:"var(--text3)", marginTop:16 }}>
            No account yet? Run <code style={{ fontFamily:"var(--mono)", color:"var(--text2)" }}>docker compose exec backend python -m scripts.create_admin</code>
          </p>
        </div>
      </div>
    </div>
  );
}
