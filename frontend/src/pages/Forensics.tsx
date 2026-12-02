import { useState } from "react";
import { uploadPcap } from "@/lib/api";

export default function Forensics() {
  const [file, setFile] = useState<File|null>(null);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [drag, setDrag] = useState(false);

  const upload = async () => {
    if (!file) return;
    setLoading(true); setError("");
    try { setResult(await uploadPcap(file)); }
    catch (e: any) { setError(e.response?.data?.detail || "Upload failed — check sensor container"); }
    finally { setLoading(false); }
  };

  const card: React.CSSProperties = {
    background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px",
  };

  return (
    <div style={{ padding:"20px 24px", display:"flex", flexDirection:"column", gap:18, height:"100%", boxSizing:"border-box", overflow:"auto" }}>
      <div>
        <h1 style={{ fontSize:18, fontWeight:700, color:"var(--text)", letterSpacing:"-0.02em" }}>Forensics</h1>
        <p style={{ fontSize:12, color:"var(--text3)", marginTop:2 }}>PCAP analysis engine — replay captures for offline analysis</p>
      </div>

      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:18, flex:1 }}>

        {/* Left — file upload */}
        <div style={{ display:"flex", flexDirection:"column", gap:14 }}>
          <div
            onClick={() => document.getElementById("pcap-in")?.click()}
            onDrop={e => { e.preventDefault(); setDrag(false); setFile(e.dataTransfer.files[0]); }}
            onDragOver={e => { e.preventDefault(); setDrag(true); }}
            onDragLeave={() => setDrag(false)}
            style={{
              border: `2px dashed ${drag ? "var(--cyan)" : "var(--border2)"}`,
              borderRadius:"var(--r2)", padding:"48px 24px", textAlign:"center",
              cursor:"pointer", transition:"all 0.2s",
              background: drag ? "rgba(0,212,255,0.04)" : "var(--bg2)",
              boxShadow: drag ? "0 0 24px rgba(0,212,255,0.08)" : "none",
              flex: result ? undefined : 1,
            }}>
            <input id="pcap-in" type="file" accept=".pcap,.pcapng,.cap" style={{ display:"none" }}
              onChange={e => setFile(e.target.files?.[0] || null)} />
            <div style={{ fontSize:40, marginBottom:16, filter:"drop-shadow(0 0 12px rgba(0,212,255,0.3))" }}>{file ? "📦" : "📂"}</div>
            {file ? (
              <>
                <p style={{ fontSize:14, fontWeight:600, color:"var(--text)", marginBottom:4 }}>{file.name}</p>
                <p style={{ fontSize:12, color:"var(--text2)" }}>{(file.size/1024).toFixed(1)} KB — ready for analysis</p>
              </>
            ) : (
              <>
                <p style={{ fontSize:14, fontWeight:500, color:"var(--text2)", marginBottom:4 }}>Drop .pcap / .pcapng file here</p>
                <p style={{ fontSize:12, color:"var(--text3)" }}>or click to browse</p>
              </>
            )}
          </div>

          {file && (
            <button onClick={upload} disabled={loading} style={{
              padding:"10px 20px", borderRadius:"var(--r)", border:"none",
              background: loading ? "var(--bg3)" : "var(--green)",
              color: loading ? "var(--text3)" : "#070b0f",
              fontSize:13, fontWeight:700, cursor: loading ? "not-allowed" : "pointer",
              transition:"all 0.15s", fontFamily:"var(--font)",
              boxShadow: !loading ? "0 0 14px rgba(0,229,160,0.25)" : "none",
            }}>{loading ? "Analysing…" : "Analyse PCAP"}</button>
          )}

          {error && (
            <div style={{ padding:"10px 14px", background:"rgba(255,71,87,0.07)", border:"1px solid rgba(255,71,87,0.22)", borderRadius:"var(--r)", fontSize:12, color:"var(--red)" }}>{error}</div>
          )}

          {result && (
            <div style={card}>
              <div style={{ fontSize:11, fontWeight:700, color:"var(--text3)", marginBottom:10, textTransform:"uppercase", letterSpacing:"0.06em" }}>Analysis result</div>
              <pre style={{ fontSize:12, color:"var(--text)", fontFamily:"var(--mono)", whiteSpace:"pre-wrap", margin:0, lineHeight:1.7 }}>{JSON.stringify(result,null,2)}</pre>
            </div>
          )}
        </div>

        {/* Right — manual replay + supported formats */}
        <div style={{ display:"flex", flexDirection:"column", gap:14 }}>
          <div style={card}>
            <div style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:4 }}>Manual PCAP replay</div>
            <p style={{ fontSize:12, color:"var(--text2)", marginBottom:16, lineHeight:1.6 }}>
              Copy a capture file directly into the sensor container and replay it. Suricata will analyse the traffic in real time and generate alerts in the dashboard.
            </p>
            <div style={{ display:"flex", flexDirection:"column", gap:10 }}>
              {[
                { step:"1", label:"Copy PCAP to sensor",  cmd:"docker cp capture.pcap netshield-sensor:/tmp/capture.pcap" },
                { step:"2", label:"Replay via tcpreplay", cmd:"docker exec netshield-sensor tcpreplay --intf1 eth0 /tmp/capture.pcap" },
                { step:"3", label:"Watch alerts appear",  cmd:"docker exec netshield-sensor tail -f /var/log/suricata/eve.json" },
              ].map(({ step, label, cmd }) => (
                <div key={step} style={{ background:"var(--bg3)", borderRadius:"var(--r)", padding:"12px 14px", border:"1px solid var(--border)", display:"flex", gap:12, alignItems:"flex-start" }}>
                  <span style={{
                    width:22, height:22, borderRadius:"50%",
                    background:"var(--bg4)", border:"1px solid var(--border2)",
                    display:"flex", alignItems:"center", justifyContent:"center",
                    fontSize:11, color:"var(--cyan)", flexShrink:0, fontWeight:700,
                  }}>{step}</span>
                  <div style={{ minWidth:0 }}>
                    <div style={{ fontSize:11, color:"var(--text3)", marginBottom:4, textTransform:"uppercase", letterSpacing:"0.04em" }}>{label}</div>
                    <code style={{ fontSize:12, color:"var(--cyan)", fontFamily:"var(--mono)", wordBreak:"break-all" }}>{cmd}</code>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div style={card}>
            <div style={{ fontSize:13, fontWeight:700, color:"var(--text)", marginBottom:12 }}>Supported formats</div>
            <div style={{ display:"flex", gap:8, flexWrap:"wrap" }}>
              {[".pcap", ".pcapng", ".cap"].map(f => (
                <span key={f} style={{
                  padding:"5px 12px", background:"var(--bg3)", border:"1px solid var(--border2)",
                  borderRadius:"var(--r)", fontSize:12, fontFamily:"var(--mono)", color:"var(--cyan)", fontWeight:500,
                }}>{f}</span>
              ))}
            </div>
            <p style={{ fontSize:12, color:"var(--text3)", marginTop:12, lineHeight:1.6 }}>
              Files are sent to the backend API which forwards them to the netshield-sensor container for processing by Suricata and tshark.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
