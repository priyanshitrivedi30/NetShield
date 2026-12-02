import { useEffect, useState, useCallback } from "react";
import { fetchAlerts, acknowledgeAlert, scanAlertTarget, NetworkEvent, ScanResult } from "@/lib/api";
import EventRow from "@/components/EventRow";

// Problem 10: map protocol numbers to human names
const PROTO_MAP: Record<string, string> = {
  "1":"ICMP","6":"TCP","17":"UDP","47":"GRE",
  "50":"ESP","58":"ICMPv6","89":"OSPF","132":"SCTP",
};
function protoName(p: string | number | undefined): string {
  if (!p) return "—";
  const s = String(p);
  return PROTO_MAP[s] ?? s.toUpperCase();
}

const SEV_OPTS = ["critical","high","medium","low"];
const SRC_OPTS = ["suricata","tshark"];   // zeek removed
const SEV_COLOR: Record<string,string> = { critical:"#ff4757",high:"#ff8c42",medium:"#4d9fff",low:"#00e5a0" };

function Chip({ label, active, color, onClick }: { label: string; active: boolean; color: string; onClick: () => void }) {
  return (
    <button onClick={onClick} style={{
      padding: "4px 12px", borderRadius: "var(--r)", fontSize: 12, cursor: "pointer",
      border: `1px solid ${active ? color : "var(--border2)"}`,
      background: active ? `${color}18` : "transparent",
      color: active ? color : "var(--text3)",
      fontWeight: active ? 600 : 400, transition: "all 0.12s",
      fontFamily: "var(--font)",
    }}>{label}</button>
  );
}

export default function Alerts() {
  const [alerts, setAlerts]     = useState<NetworkEvent[]>([]);
  const [selected, setSelected] = useState<NetworkEvent|null>(null);
  const [severity, setSeverity] = useState("");
  const [source, setSource]     = useState("");
  const [loading, setLoading]   = useState(true);
  const [scanResult, setScan]   = useState<ScanResult|null>(null);
  const [scanning, setScanning] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    const p: Record<string, string> = {};
    if (severity) p.severity = severity;
    if (source) p.source = source;
    fetchAlerts(p).then(setAlerts).finally(() => setLoading(false));
  }, [severity, source]);

  useEffect(() => { load(); }, [load]);

  const ack = async (id: string) => {
    await acknowledgeAlert(id);
    setAlerts(p => p.map(a => a.id===id ? {...a,acknowledged:true} : a));
    if (selected?.id===id) setSelected(s => s ? {...s,acknowledged:true} : s);
  };

  const doScan = async (a: NetworkEvent) => {
    setScanning(true); setScan(null);
    try { setScan(await scanAlertTarget(a.id,"quick")); } finally { setScanning(false); }
  };

  return (
    <div style={{ display: "flex", height: "100%", overflow: "hidden" }}>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", minWidth: 0, overflow: "hidden" }}>
        <div style={{
          padding: "12px 20px", borderBottom: "1px solid var(--border)",
          background: "var(--bg2)", display: "flex", alignItems: "center",
          gap: 8, flexShrink: 0, flexWrap: "wrap",
        }}>
          <h1 style={{ fontSize: 16, fontWeight: 700, color: "var(--text)", marginRight: 8, letterSpacing: "-0.01em" }}>Alerts</h1>
          <div style={{ display: "flex", gap: 5 }}>
            <Chip label="All" active={!severity} color="var(--cyan)" onClick={() => setSeverity("")} />
            {SEV_OPTS.map(s => <Chip key={s} label={s[0].toUpperCase()+s.slice(1)} active={severity===s} color={SEV_COLOR[s]} onClick={() => setSeverity(s===severity?"":s)} />)}
          </div>
          <div style={{ width: 1, height: 18, background: "var(--border2)", margin: "0 4px" }} />
          <div style={{ display: "flex", gap: 5 }}>
            {SRC_OPTS.map(s => <Chip key={s} label={s} active={source===s} color="var(--cyan)" onClick={() => setSource(s===source?"":s)} />)}
          </div>
          <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 12, color: "var(--text3)", fontFamily: "var(--mono)" }}>{alerts.length} records</span>
            <button onClick={load} style={{
              padding: "5px 12px", borderRadius: "var(--r)", border: "1px solid var(--border2)",
              background: "transparent", color: "var(--text2)", fontSize: 12, cursor: "pointer",
              transition: "all 0.12s", fontFamily: "var(--font)",
            }}>↻ Refresh</button>
          </div>
        </div>

        <div style={{
          display: "grid", gridTemplateColumns: "90px 90px 1fr 75px 200px 70px 90px",
          padding: "6px 20px", borderBottom: "1px solid var(--border)",
          fontSize: 10, color: "var(--text3)", fontWeight: 600, textTransform: "uppercase",
          letterSpacing: "0.06em", background: "var(--bg2)", flexShrink: 0, gap: 6,
        }}>
          <span>Severity</span><span>Source</span><span>Connection</span>
          <span>Proto</span><span>Event</span><span>ML</span><span style={{textAlign:"right"}}>Time</span>
        </div>

        <div style={{ flex: 1, overflowY: "auto" }}>
          {loading
            ? <div style={{ display:"flex", alignItems:"center", justifyContent:"center", height:120, color:"var(--text3)", fontSize:13 }}>Loading…</div>
            : alerts.length === 0
              ? <div style={{ display:"flex", flexDirection:"column", alignItems:"center", justifyContent:"center", height:200, gap:10 }}>
                  <p style={{ color:"var(--text3)", fontSize:14 }}>No threats detected</p>
                  <code style={{ fontSize:12, color:"var(--cyan)", fontFamily:"var(--mono)", background:"var(--bg3)", padding:"6px 14px", borderRadius:"var(--r)", border:"1px solid var(--border2)" }}>
                    docker exec netshield-sensor nmap -sT netshield-backend
                  </code>
                </div>
              : alerts.map(a => <EventRow key={a.id} event={a} onClick={() => { setSelected(a); setScan(null); }} />)
          }
        </div>
      </div>

      {selected && (
        <div style={{
          width: 420, borderLeft: "1px solid var(--border)",
          background: "var(--bg2)", display: "flex", flexDirection: "column",
          overflow: "hidden", flexShrink: 0,
        }}>
          <div style={{
            display: "flex", alignItems: "center", justifyContent: "space-between",
            padding: "12px 18px", borderBottom: "1px solid var(--border)", flexShrink: 0,
            background: "var(--bg3)",
          }}>
            <span style={{ fontSize: 14, fontWeight: 700, color: "var(--text)" }}>Alert detail</span>
            <button onClick={() => setSelected(null)} style={{
              background:"transparent", border:"none", cursor:"pointer",
              color:"var(--text3)", fontSize: 20, lineHeight:1, padding:"0 4px",
            }}
            onMouseEnter={e => (e.currentTarget.style.color = "var(--red)")}
            onMouseLeave={e => (e.currentTarget.style.color = "var(--text3)")}
            >×</button>
          </div>

          <div style={{ flex: 1, overflowY: "auto", padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ background:"var(--bg3)", borderRadius:"var(--r2)", padding:14, border:"1px solid var(--border)" }}>
              {([
                ["ID",       selected.id.slice(0,12)+"…"],
                ["Time",     (() => { try { const _d = new Date(selected.timestamp); return isNaN(_d.getTime()) || _d.getFullYear() < 2000 ? "—" : _d.toLocaleString(); } catch { return "—"; } })()],
                ["Source",   selected.source],
                ["Severity", selected.severity],
                ["Protocol", protoName(selected.protocol)],
                ["Src IP",   selected.src_ip],
                ["Dst IP",   selected.dst_ip],
                ["Src port", selected.src_port],
                ["Dst port", selected.dst_port],
              ] as [string, string|number|undefined][])
                .filter(([,v]) => v!=null)
                .map(([k,v]) => (
                  <div key={k} style={{ display:"flex", gap:12, marginBottom:7, fontSize:12, alignItems:"flex-start" }}>
                    <span style={{ width:68, flexShrink:0, color:"var(--text3)", fontSize:11, paddingTop:1 }}>{k}</span>
                    <span style={{
                      color: k==="Severity" ? (SEV_COLOR[String(v)] || "var(--text)") : "var(--text)",
                      fontFamily: ["Src IP","Dst IP","ID"].includes(k) ? "var(--mono)" : "inherit",
                      fontSize:12, wordBreak:"break-all", fontWeight: k==="Severity" ? 600 : 400,
                    }}>{String(v)}</span>
                  </div>
                ))}
            </div>

            {selected.alert_data?.signature && (
              <div style={{ background:"rgba(255,71,87,0.06)", border:"1px solid rgba(255,71,87,0.2)", borderRadius:"var(--r)", padding:12 }}>
                <div style={{ fontSize:10, fontWeight:700, color:"var(--red)", marginBottom:6, textTransform:"uppercase", letterSpacing:"0.07em" }}>Suricata signature</div>
                <div style={{ fontSize:12, color:"var(--text)" }}>{selected.alert_data.signature}</div>
                {selected.alert_data.category && <div style={{ fontSize:11, color:"var(--text2)", marginTop:4 }}>{selected.alert_data.category}</div>}
              </div>
            )}

            {selected.ml_scores?.anomaly_score != null && (
              <div style={{ background:"rgba(0,212,255,0.05)", border:"1px solid rgba(0,212,255,0.15)", borderRadius:"var(--r)", padding:12 }}>
                <div style={{ fontSize:10, fontWeight:700, color:"var(--cyan)", marginBottom:10, textTransform:"uppercase", letterSpacing:"0.07em" }}>Anomaly Detector</div>
                <div style={{ display:"flex", justifyContent:"space-between", marginBottom:6, fontSize:12 }}>
                  <span style={{ color:"var(--text2)" }}>Anomaly score</span>
                  <span style={{ fontWeight:700, color: selected.ml_scores.anomaly_score>0.7 ? "var(--red)" : "var(--cyan)" }}>
                    {(selected.ml_scores.anomaly_score*100).toFixed(1)}%
                  </span>
                </div>
                <div style={{ height:4, borderRadius:2, background:"var(--bg3)", overflow:"hidden", marginBottom:8 }}>
                  <div style={{
                    height:"100%", borderRadius:2,
                    width:`${selected.ml_scores.anomaly_score*100}%`,
                    background: selected.ml_scores.anomaly_score>0.7 ? "var(--red)" : "var(--cyan)",
                    transition:"width 0.4s ease",
                  }} />
                </div>
                <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:6, fontSize:11, color:"var(--text3)" }}>
                  <span>Isolation Forest: <b style={{color:"var(--text2)"}}>{((selected.ml_scores.isolation_forest_score||0)*100).toFixed(1)}%</b></span>
                  <span>IP Baseline: <b style={{color:"var(--text2)"}}>{((selected.ml_scores.ip_baseline_score||0)*100).toFixed(1)}%</b></span>
                  <span>Conn/min: <b style={{color:"var(--text2)"}}>{selected.ml_scores.conn_rate_per_min?.toFixed(1)}</b></span>
                  <span>Ports/min: <b style={{color:"var(--text2)"}}>{selected.ml_scores.unique_ports_per_min?.toFixed(1)}</b></span>
                </div>
              </div>
            )}

            {selected.ml_scores?.status === "warming_up" && (
              <div style={{ background:"rgba(255,140,66,0.06)", border:"1px solid rgba(255,140,66,0.2)", borderRadius:"var(--r)", padding:12, fontSize:12, color:"var(--orange)" }}>
                🧠 ML warming up — {selected.ml_scores.progress}/1000 events collected
              </div>
            )}

            <div style={{ display:"flex", gap:8 }}>
              {!selected.acknowledged && (
                <button onClick={() => ack(selected.id)} style={{
                  flex:1, padding:"8px", borderRadius:"var(--r)",
                  border:"1px solid rgba(0,229,160,0.3)", background:"rgba(0,229,160,0.07)",
                  color:"var(--green)", fontSize:13, cursor:"pointer", fontWeight:600, fontFamily:"var(--font)",
                }}>✓ Acknowledge</button>
              )}
              <button onClick={() => doScan(selected)} disabled={scanning||!selected.src_ip} style={{
                flex:1, padding:"8px", borderRadius:"var(--r)",
                border:"1px solid rgba(0,212,255,0.3)", background:"rgba(0,212,255,0.06)",
                color:"var(--cyan)", fontSize:13, cursor:scanning||!selected.src_ip?"not-allowed":"pointer",
                fontWeight:600, opacity:scanning||!selected.src_ip?0.5:1, fontFamily:"var(--font)",
              }}>{scanning ? "Scanning…" : "⚡ Scan IP"}</button>
            </div>

            {scanResult && (
              <div style={{ background:"var(--bg)", border:"1px solid var(--border)", borderRadius:"var(--r)", padding:12 }}>
                <div style={{ fontSize:10, color:"var(--text3)", marginBottom:8, fontFamily:"var(--mono)" }}>nmap // {scanResult.target_ip}</div>
                <pre style={{ fontSize:11, color:"var(--text)", fontFamily:"var(--mono)", whiteSpace:"pre-wrap", margin:0, lineHeight:1.7, maxHeight:240, overflowY:"auto" }}>{scanResult.output||scanResult.error}</pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
