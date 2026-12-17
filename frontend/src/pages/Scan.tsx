import { useState } from "react";
import { scanIP, fetchSensorHealth, ScanResult } from "@/lib/api";

type ScanType = "quick"|"full"|"ping"|"traceroute"|"dns";
const OPTS: { value: ScanType; label: string; desc: string }[] = [
  { value:"quick",      label:"Quick",      desc:"Top 100 ports" },
  { value:"full",       label:"Full",       desc:"All 65535 ports" },
  { value:"ping",       label:"Ping",       desc:"Host discovery" },
  { value:"traceroute", label:"Traceroute", desc:"Path analysis" },
  { value:"dns",        label:"DNS",        desc:"Name resolution" },
];

export default function Scan() {
  const [ip, setIp]           = useState("");
  const [scanType, setScanType] = useState<ScanType>("quick");
  const [output, setOutput]   = useState("");
  const [loading, setLoading] = useState(false);
  const [health, setHealth]   = useState<Record<string,unknown>|null>(null);
  const [error, setError]     = useState("");

  const doScan = async () => {
    if (!ip.trim()) return;
    setLoading(true); setOutput(""); setError("");
    try {
      const r: ScanResult = await scanIP(ip.trim(), scanType);
      setOutput(r.output || r.error || "No output");
    } catch (e: any) {
      setError(e.response?.data?.detail || "Scan failed — check sensor container");
    } finally { setLoading(false); }
  };

  const checkHealth = async () => {
    try { setHealth(await fetchSensorHealth() as Record<string,unknown>); }
    catch { setHealth({ error: "Could not reach sensor" }); }
  };

  const card: React.CSSProperties = {
    background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px",
  };

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:18, height:"100%", boxSizing:"border-box", overflow:"auto" }}>
      <div>
        <h1 style={{ fontSize:18, fontWeight:700, color:"var(--text)", letterSpacing:"-0.02em" }}>Active Scan</h1>
        <p style={{ fontSize:12, color:"var(--text3)", marginTop:2 }}>Nmap engine — proxied through sensor container</p>
      </div>

      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:18, flex:1 }}>

        {/* Left column */}
        <div style={{ display:"flex", flexDirection:"column", gap:14 }}>

          {/* Sensor status */}
          <div style={card}>
            <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom: health ? 14 : 0 }}>
              <div>
                <div style={{ fontSize:13, fontWeight:700, color:"var(--text)" }}>Sensor status</div>
                <div style={{ fontSize:11, color:"var(--text3)", marginTop:2 }}>netshield-sensor container health</div>
              </div>
              <button onClick={checkHealth} style={{
                padding:"7px 16px", borderRadius:"var(--r)", border:"1px solid var(--border2)",
                background:"transparent", color:"var(--text2)", fontSize:12, cursor:"pointer",
                transition:"all 0.15s", fontFamily:"var(--font)",
              }}
              onMouseEnter={e=>{(e.currentTarget.style.borderColor="var(--cyan)");(e.currentTarget.style.color="var(--cyan)");}}
              onMouseLeave={e=>{(e.currentTarget.style.borderColor="var(--border2)");(e.currentTarget.style.color="var(--text2)");}}>
                Ping sensor
              </button>
            </div>
            {health && (
              <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
                {[["Container", String(health.container)], ...Object.entries((health.tools as Record<string,string>) || {})].map(([k,v]) => (
                  <div key={k} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"4px 0", borderBottom:"1px solid var(--border)" }}>
                    <span style={{ fontSize:12, color:"var(--text2)" }}>{k}</span>
                    <span style={{
                      fontSize:11, fontFamily:"var(--mono)", fontWeight:600,
                      color: v==="running" ? "var(--green)" : v==="stopped" ? "var(--orange)" : v==="not installed" ? "var(--text3)" : "var(--red)",
                    }}>{v}</span>
                  </div>
                ))}
                {health.error && <div style={{ fontSize:12, color:"var(--red)" }}>✕ {String(health.error)}</div>}
              </div>
            )}
          </div>

          {/* Container IPs */}
          <div style={card}>
            <div style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:4 }}>Find container IPs</div>
            <p style={{ fontSize:12, color:"var(--text2)", marginBottom:14, lineHeight:1.6 }}>Use these to discover target IPs on the Docker network.</p>
            <div style={{ display:"flex", flexDirection:"column", gap:10 }}>
              {[
                { label:"Get backend IP", cmd:"docker inspect netshield-backend | grep IPAddress" },
                { label:"Scan subnet",    cmd:"docker exec netshield-sensor nmap -sn 172.20.0.0/16" },
              ].map(({ label, cmd }) => (
                <div key={cmd} style={{ background:"var(--bg3)", borderRadius:"var(--r)", padding:"10px 14px", border:"1px solid var(--border)" }}>
                  <div style={{ fontSize:10, color:"var(--text3)", marginBottom:4, textTransform:"uppercase", letterSpacing:"0.04em" }}>{label}</div>
                  <code style={{ fontSize:12, color:"var(--cyan)", fontFamily:"var(--mono)" }}>{cmd}</code>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right column */}
        <div style={{ display:"flex", flexDirection:"column", gap:14 }}>
          <div style={card}>
            <div style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:16 }}>Scan configuration</div>

            {/* Scan type pills */}
            <div style={{ display:"flex", gap:6, marginBottom:18, flexWrap:"wrap" }}>
              {OPTS.map(o => (
                <button key={o.value} onClick={() => setScanType(o.value)} style={{
                  padding:"8px 14px", borderRadius:"var(--r)", fontSize:12, cursor:"pointer", transition:"all 0.15s",
                  border: `1px solid ${scanType===o.value ? "var(--cyan)" : "var(--border2)"}`,
                  background: scanType===o.value ? "rgba(0,212,255,0.08)" : "transparent",
                  color: scanType===o.value ? "var(--cyan)" : "var(--text2)",
                  fontWeight: scanType===o.value ? 700 : 400, fontFamily:"var(--font)",
                  boxShadow: scanType===o.value ? "0 0 10px rgba(0,212,255,0.1)" : "none",
                }}>
                  {o.label}
                  <span style={{ display:"block", fontSize:10, color: scanType===o.value ? "rgba(0,212,255,0.6)" : "var(--text3)", marginTop:2 }}>{o.desc}</span>
                </button>
              ))}
            </div>

            {/* IP input + fire */}
            <div style={{ display:"flex", gap:10 }}>
              <input
                value={ip} onChange={e => setIp(e.target.value)}
                onKeyDown={e => e.key==="Enter" && doScan()}
                placeholder="Target IP — e.g. 172.20.0.5"
                style={{
                  flex:1, padding:"10px 14px",
                  background:"var(--bg3)", border:"1px solid var(--border2)",
                  borderRadius:"var(--r)", color:"var(--text)", fontSize:13,
                  fontFamily:"var(--mono)", outline:"none", transition:"border-color 0.15s",
                }}
                onFocus={e => (e.target as HTMLInputElement).style.borderColor="var(--cyan)"}
                onBlur={e => (e.target as HTMLInputElement).style.borderColor="var(--border2)"}
              />
              <button onClick={doScan} disabled={loading||!ip.trim()} style={{
                padding:"10px 20px", borderRadius:"var(--r)", border:"none",
                background: loading||!ip.trim() ? "var(--bg3)" : "var(--cyan)",
                color: loading||!ip.trim() ? "var(--text3)" : "#070b0f",
                fontSize:13, fontWeight:700, cursor: loading||!ip.trim() ? "not-allowed" : "pointer",
                transition:"all 0.15s", fontFamily:"var(--font)",
                boxShadow: !loading&&ip.trim() ? "0 0 14px rgba(0,212,255,0.3)" : "none",
              }}>
                {loading ? "Scanning…" : "⚡ Fire"}
              </button>
            </div>

            {error && (
              <div style={{ marginTop:12, padding:"10px 12px", background:"rgba(255,71,87,0.07)", border:"1px solid rgba(255,71,87,0.22)", borderRadius:"var(--r)", fontSize:12, color:"var(--red)" }}>{error}</div>
            )}
          </div>

          {output && (
            <div style={{ ...card, flex:1, display:"flex", flexDirection:"column" }}>
              <div style={{ fontSize:10, color:"var(--text3)", marginBottom:10, fontFamily:"var(--mono)", textTransform:"uppercase", letterSpacing:"0.05em" }}>nmap output // {ip}</div>
              <pre style={{
                flex:1, fontSize:12, color:"var(--text)", fontFamily:"var(--mono)",
                whiteSpace:"pre-wrap", margin:0, lineHeight:1.7, overflow:"auto",
                background:"var(--bg)", padding:"14px", borderRadius:"var(--r)", border:"1px solid var(--border)",
              }}>{output}</pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
