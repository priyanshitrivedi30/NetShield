import { useEffect, useState } from "react";
import { fetchFirewallStatus, blockIP, unblockIP, setIPSMode, FirewallStatus, BlockedIP } from "@/lib/api";


export default function Firewall() {
  const [status, setStatus]   = useState<FirewallStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [ipInput, setIpInput] = useState("");
  const [reason, setReason]   = useState("");
  const [duration, setDuration] = useState("");
  const [blocking, setBlocking] = useState(false);
  const [msg, setMsg]         = useState("");
  const [modeChanging, setModeChanging] = useState(false);

  const load = () => {
    setLoading(true);
    fetchFirewallStatus().then(setStatus).catch(() => {}).finally(() => setLoading(false));
  };
  useEffect(() => { load(); }, []);

  const doBlock = async () => {
    if (!ipInput.trim()) return;
    setBlocking(true); setMsg("");
    try {
      await blockIP(ipInput.trim(), reason || "Manually blocked", duration ? parseInt(duration) : undefined);
      setMsg(`✅ ${ipInput} blocked`);
      setIpInput(""); setReason(""); setDuration("");
      load();
    } catch (e: any) {
      setMsg(`❌ ${e.response?.data?.detail || "Failed"}`);
    } finally { setBlocking(false); }
  };

  const doUnblock = async (ip: string) => { await unblockIP(ip); load(); };

  const toggleMode = async (newMode: "IPS" | "IDS") => {
    setModeChanging(true);
    try {
      await setIPSMode(newMode);
      load();
    } catch (e: any) {
      setMsg(`❌ ${e.response?.data?.detail || "Failed to switch mode"}`);
    } finally { setModeChanging(false); }
  };

  const ipsOn = status !== null && status.ips_mode === "true";
  const inp: React.CSSProperties = {
    width:"100%", padding:"9px 12px",
    background:"var(--bg3)", border:"1px solid var(--border2)",
    borderRadius:"var(--r)", color:"var(--text)", fontSize:13,
    fontFamily:"var(--font)", outline:"none", transition:"border-color 0.15s",
  };

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:18, height:"100%", boxSizing:"border-box", overflowY:"auto" }}>
      <div>
        <h1 style={{ fontSize:18, fontWeight:700, color:"var(--text)", letterSpacing:"-0.02em" }}>Firewall / IPS</h1>
        <p style={{ fontSize:12, color:"var(--text3)", marginTop:2 }}>Block malicious IPs. Toggle IPS mode to drop packets inline.</p>
      </div>

      {/* Mode toggle */}
      <div style={{ background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px" }}>
        <p style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:2 }}>Detection mode</p>
        <p style={{ fontSize:12, color:"var(--text3)", marginBottom:16 }}>IDS = monitor only. IPS = actively block threats via iptables.</p>
        <div style={{ display:"flex", gap:12, marginBottom:14 }}>
          {(["IDS","IPS"] as const).map(m => {
            const isActive = status !== null && (ipsOn ? m==="IPS" : m==="IDS");
            const c = m==="IPS" ? "var(--red)" : "var(--green)";
            return (
              <button key={m} onClick={() => toggleMode(m)} disabled={modeChanging || isActive || status === null}
                style={{
                  flex:1, padding:"16px 12px", borderRadius:"var(--r2)",
                  border:`2px solid ${isActive ? c : "var(--border2)"}`,
                  background: isActive ? (m==="IPS" ? "rgba(255,71,87,0.08)" : "rgba(0,229,160,0.08)") : "var(--bg3)",
                  cursor: modeChanging || isActive || status === null ? "not-allowed" : "pointer",
                  transition:"all 0.2s", textAlign:"center",
                  boxShadow: isActive ? `0 0 20px ${m==="IPS" ? "rgba(255,71,87,0.15)" : "rgba(0,229,160,0.15)"}` : "none",
                }}>
                <div style={{
                  width:10, height:10, borderRadius:"50%", background: isActive ? c : "var(--text3)",
                  boxShadow: isActive ? `0 0 8px ${c}` : "none",
                  margin:"0 auto 8px",
                }} />
                <div style={{ fontSize:14, fontWeight:700, color: isActive ? c : "var(--text3)" }}>{m}</div>
                <div style={{ fontSize:11, color:"var(--text3)", marginTop:3 }}>{m==="IPS"?"Block inline":"Log & alert only"}</div>
              </button>
            );
          })}
        </div>
        <div style={{
          fontSize:12, padding:"10px 14px", borderRadius:"var(--r)",
          background: ipsOn ? "rgba(255,71,87,0.06)" : "rgba(0,229,160,0.05)",
          border:`1px solid ${ipsOn ? "rgba(255,71,87,0.2)" : "rgba(0,229,160,0.15)"}`,
          color:"var(--text2)",
        }}>
          {ipsOn
            ? "⚠️ IPS active — matched threats are dropped by iptables in the sensor container."
            : "ℹ️ IDS mode — traffic is inspected and logged. Threats trigger alerts and emails but are not blocked."}
        </div>
      </div>

      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:18 }}>
        {/* Block an IP */}
        <div style={{ background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px", display:"flex", flexDirection:"column", gap:14 }}>
          <h2 style={{ fontSize:13, fontWeight:700, color:"var(--text)" }}>Block an IP</h2>
          <div>
            <label style={{ fontSize:11, color:"var(--text3)", display:"block", marginBottom:5, textTransform:"uppercase", letterSpacing:"0.05em" }}>IP address *</label>
            <input value={ipInput} onChange={e=>setIpInput(e.target.value)} placeholder="e.g. 192.168.1.100"
              onKeyDown={e=>e.key==="Enter"&&doBlock()}
              style={{ ...inp, fontFamily:"var(--mono)" }}
              onFocus={e=>(e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
              onBlur={e=>(e.target as HTMLInputElement).style.borderColor="var(--border2)"} />
          </div>
          <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:10 }}>
            <div>
              <label style={{ fontSize:11, color:"var(--text3)", display:"block", marginBottom:5, textTransform:"uppercase", letterSpacing:"0.05em" }}>Reason</label>
              <input value={reason} onChange={e=>setReason(e.target.value)} placeholder="Port scan detected"
                style={inp}
                onFocus={e=>(e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
                onBlur={e=>(e.target as HTMLInputElement).style.borderColor="var(--border2)"} />
            </div>
            <div>
              <label style={{ fontSize:11, color:"var(--text3)", display:"block", marginBottom:5, textTransform:"uppercase", letterSpacing:"0.05em" }}>Duration (min)</label>
              <input value={duration} onChange={e=>setDuration(e.target.value)} placeholder="blank = forever" type="number"
                style={inp}
                onFocus={e=>(e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
                onBlur={e=>(e.target as HTMLInputElement).style.borderColor="var(--border2)"} />
            </div>
          </div>
          <div style={{ display:"flex", alignItems:"center", gap:12 }}>
            <button onClick={doBlock} disabled={blocking||!ipInput.trim()} style={{
              padding:"9px 18px", borderRadius:"var(--r)", border:"none",
              background: blocking||!ipInput.trim() ? "var(--bg3)" : "var(--red)",
              color: blocking||!ipInput.trim() ? "var(--text3)" : "#fff",
              fontSize:13, fontWeight:700, cursor: blocking||!ipInput.trim() ? "not-allowed" : "pointer",
              transition:"all 0.15s", fontFamily:"var(--font)",
              boxShadow: !blocking&&ipInput.trim() ? "0 0 12px rgba(255,71,87,0.3)" : "none",
            }}>{blocking?"Blocking…":"🚫 Block IP"}</button>
            {msg && <span style={{ fontSize:12, color:msg.startsWith("✅")?"var(--green)":"var(--red)" }}>{msg}</span>}
          </div>
        </div>

        {/* How blocking works */}
        <div style={{ background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px" }}>
          <h2 style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:16 }}>How blocking works</h2>
          <div style={{ display:"flex", flexDirection:"column", gap:12 }}>
            {[
              ["1","Click Block IP","or Suricata fires a DROP rule in IPS mode"],
              ["2","Backend writes the IP","to /var/log/suricata/blocked_ips.txt (shared Docker volume)"],
              ["3","Sensor blocker daemon","reads the file every 5s and runs iptables -I INPUT -s IP -j DROP"],
              ["4","All packets dropped","at kernel level — they never reach your app"],
            ].map(([step,title,desc])=>(
              <div key={step} style={{ display:"flex", gap:12 }}>
                <span style={{
                  width:22, height:22, borderRadius:"50%",
                  background:"var(--bg3)", border:"1px solid var(--border2)",
                  fontSize:11, color:"var(--cyan)", display:"flex",
                  alignItems:"center", justifyContent:"center", flexShrink:0, marginTop:1,
                  fontWeight:700,
                }}>{step}</span>
                <div>
                  <p style={{ fontSize:12, fontWeight:600, color:"var(--text2)" }}>{title}</p>
                  <p style={{ fontSize:11, color:"var(--text3)", marginTop:2, lineHeight:1.5 }}>{desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Blocked IPs */}
      <div style={{ background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", overflow:"hidden" }}>
        <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"12px 20px", borderBottom:"1px solid var(--border)", background:"var(--bg3)" }}>
          <h2 style={{ fontSize:13, fontWeight:700, color:"var(--text)" }}>
            Blocked IPs <span style={{ color:"var(--text3)", fontWeight:400, marginLeft:6 }}>{status?.blocked_count ?? 0}</span>
          </h2>
          <button onClick={load} style={{ fontSize:12, color:"var(--text3)", background:"transparent", border:"none", cursor:"pointer", transition:"color 0.1s" }}
            onMouseEnter={e=>(e.currentTarget.style.color="var(--cyan)")}
            onMouseLeave={e=>(e.currentTarget.style.color="var(--text3)")}>↻ Refresh</button>
        </div>
        {loading ? (
          <p style={{ textAlign:"center", color:"var(--text3)", padding:"32px 0", fontSize:13 }}>Loading…</p>
        ) : status === null ? (
          <div style={{ padding:"40px 0", textAlign:"center" }}>
            <p style={{ color:"var(--red)", fontSize:13 }}>Could not reach firewall API.</p>
            <p style={{ color:"var(--text3)", fontSize:11, marginTop:4 }}>Check that the backend container is running.</p>
          </div>
        ) : status.blocked_ips.length === 0 ? (
          <div style={{ padding:"40px 0", textAlign:"center" }}>
            <p style={{ color:"var(--text3)", fontSize:13 }}>No IPs blocked yet.</p>
            <p style={{ color:"var(--text3)", fontSize:11, marginTop:4 }}>Block an IP above or click "Block IP" on any alert.</p>
          </div>
        ) : (
          <div>
            {status.blocked_ips.map((b: BlockedIP) => (
              <div key={b.ip} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"12px 20px", borderBottom:"1px solid var(--border)" }}>
                <div>
                  <p style={{ fontSize:13, fontFamily:"var(--mono)", color:"var(--red)", fontWeight:600 }}>{b.ip}</p>
                  <p style={{ fontSize:12, color:"var(--text3)", marginTop:2 }}>{b.reason}</p>
                  <p style={{ fontSize:11, color:"var(--text3)", marginTop:1 }}>
                    by {b.blocked_by} · {new Date(b.blocked_at * 1000).toLocaleString()}
                    {b.duration_minutes && ` · ${b.duration_minutes}min`}
                  </p>
                </div>
                <button onClick={() => doUnblock(b.ip)} style={{
                  fontSize:12, color:"var(--text3)", border:"1px solid var(--border2)",
                  padding:"5px 12px", borderRadius:"var(--r)", background:"transparent",
                  cursor:"pointer", transition:"all 0.15s", fontFamily:"var(--font)",
                }}
                onMouseEnter={e=>{(e.currentTarget.style.borderColor="var(--green)");(e.currentTarget.style.color="var(--green)");}}
                onMouseLeave={e=>{(e.currentTarget.style.borderColor="var(--border2)");(e.currentTarget.style.color="var(--text3)");}}>Unblock</button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
