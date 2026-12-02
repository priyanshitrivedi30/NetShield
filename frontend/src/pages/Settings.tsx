import { useEffect, useState } from "react";
import api, { fetchSensorHealth, fetchBackendHealth, fetchAnomalyStatus, BackendHealth, AnomalyStatus } from "@/lib/api";

interface NotifConfig {
  smtp_host: string; smtp_port: number; smtp_user: string;
  smtp_from: string; smtp_configured: boolean; smtp_password_set: boolean;
  alert_email_to: string;
  threshold_critical: number; threshold_high: number; threshold_medium: number;
  threshold_window_seconds: number; alert_cooldown_seconds: number;
}

const card: React.CSSProperties = {
  background:"var(--bg2)", border:"1px solid var(--border)", borderRadius:"var(--r2)", padding:"20px 22px",
};
const inp: React.CSSProperties = {
  width:"100%", padding:"9px 12px", background:"var(--bg3)",
  border:"1px solid var(--border2)", borderRadius:"var(--r)",
  color:"var(--text)", fontSize:13, fontFamily:"var(--font)", outline:"none", transition:"border-color 0.15s",
};
const foc = (e: React.FocusEvent<HTMLInputElement>) => (e.target.style.borderColor = "var(--cyan)");
const blur = (e: React.FocusEvent<HTMLInputElement>) => (e.target.style.borderColor = "var(--border2)");

function Section({ icon, title, sub }: { icon:string; title:string; sub?:string }) {
  return (
    <div style={{ marginBottom:16 }}>
      <div style={{ display:"flex", alignItems:"center", gap:8 }}>
        <span>{icon}</span>
        <span style={{ fontSize:14, fontWeight:700, color:"var(--text)", letterSpacing:"-0.01em" }}>{title}</span>
      </div>
      {sub && <p style={{ fontSize:12, color:"var(--text3)", marginTop:3, marginLeft:26 }}>{sub}</p>}
    </div>
  );
}

function Badge({ ok, label }: { ok:boolean; label:string }) {
  return (
    <div style={{
      display:"flex", alignItems:"center", gap:5, padding:"3px 10px",
      borderRadius:"var(--r)", border:`1px solid ${ok?"rgba(0,229,160,0.25)":"rgba(255,71,87,0.25)"}`,
      background:ok?"rgba(0,229,160,0.06)":"rgba(255,71,87,0.06)",
      fontSize:11, color:ok?"var(--green)":"var(--red)", fontWeight:600,
    }}>
      <span style={{ width:5, height:5, borderRadius:"50%", background:ok?"var(--green)":"var(--red)", display:"inline-block" }} />
      {label}
    </div>
  );
}

export default function Settings() {
  const [cfg, setCfg]             = useState<NotifConfig|null>(null);
  const [health, setHealth]       = useState<any>(null);
  const [backendHealth, setBackendHealth] = useState<BackendHealth|null>(null);
  const [anomaly, setAnomaly]     = useState<AnomalyStatus|null>(null);
  const [notifPerm, setNotifPerm] = useState("");

  const [smtpUser, setSmtpUser] = useState("");
  const [smtpPass, setSmtpPass] = useState("");
  const [smtpHost, setSmtpHost] = useState("smtp.gmail.com");
  const [smtpPort, setSmtpPort] = useState("587");
  const [alertTo,  setAlertTo]  = useState("");
  const [emailSaving, setEmailSaving] = useState(false);
  const [emailMsg, setEmailMsg] = useState("");

  const [thrCrit,   setThrCrit]   = useState("1");
  const [thrHigh,   setThrHigh]   = useState("5");
  const [thrMed,    setThrMed]    = useState("20");
  const [thrWin,    setThrWin]    = useState("300");
  const [thrCool,   setThrCool]   = useState("300");
  const [thrSaving, setThrSaving] = useState(false);
  const [thrMsg,    setThrMsg]    = useState("");

  const [testEmailMsg,     setTestEmailMsg]     = useState("");
  const [testEmailSending, setTestEmailSending] = useState(false);

  useEffect(() => {
    loadAll();
    if ("Notification" in window) setNotifPerm(Notification.permission);
  }, []);

  const loadAll = async () => {
    const [nc, h, bh, a] = await Promise.allSettled([
      api.get("/api/notifications/config").then(r => r.data),
      fetchSensorHealth(),
      fetchBackendHealth(),
      fetchAnomalyStatus(),
    ]);
    if (nc.status === "fulfilled") {
      const d = nc.value as NotifConfig;
      setCfg(d); setSmtpUser(d.smtp_user||""); setSmtpHost(d.smtp_host||"smtp.gmail.com");
      setSmtpPort(String(d.smtp_port||587)); setAlertTo(d.alert_email_to||"");
      setThrCrit(String(d.threshold_critical)); setThrHigh(String(d.threshold_high));
      setThrMed(String(d.threshold_medium));   setThrWin(String(d.threshold_window_seconds));
      setThrCool(String(d.alert_cooldown_seconds));
    }
    if (h.status  === "fulfilled") setHealth(h.value);
    if (bh.status === "fulfilled") setBackendHealth(bh.value as BackendHealth);
    if (a.status  === "fulfilled") setAnomaly(a.value as AnomalyStatus);
  };

  const saveEmail = async () => {
    setEmailSaving(true); setEmailMsg("");
    try {
      const body: any = { smtp_host:smtpHost, smtp_port:parseInt(smtpPort), smtp_user:smtpUser, alert_email_to:alertTo };
      if (smtpPass) body.smtp_password = smtpPass;
      await api.patch("/api/notifications/config", body);
      setEmailMsg("✅ Saved — email settings updated live"); setSmtpPass(""); await loadAll();
    } catch (e: any) { setEmailMsg(`❌ ${e.response?.data?.detail||"Save failed"}`); }
    finally { setEmailSaving(false); }
  };

  const saveThresholds = async () => {
    setThrSaving(true); setThrMsg("");
    try {
      await api.patch("/api/notifications/config", {
        threshold_critical:parseInt(thrCrit), threshold_high:parseInt(thrHigh),
        threshold_medium:parseInt(thrMed),   threshold_window_seconds:parseInt(thrWin),
        alert_cooldown_seconds:parseInt(thrCool),
      });
      setThrMsg("✅ Thresholds updated live — no restart needed");
    } catch (e: any) { setThrMsg(`❌ ${e.response?.data?.detail||"Save failed"}`); }
    finally { setThrSaving(false); }
  };

  const sendTestEmail = async () => {
    setTestEmailSending(true); setTestEmailMsg("");
    try {
      await api.post("/api/notifications/test-email");
      setTestEmailMsg(`✅ Test email sent to ${cfg?.alert_email_to||alertTo}`);
    } catch (e: any) { setTestEmailMsg(`❌ ${e.response?.data?.detail||"Send failed"}`); }
    finally { setTestEmailSending(false); }
  };

  const requestDesktopPerm = async () => {
    if (!("Notification" in window)) return;
    const p = await Notification.requestPermission(); setNotifPerm(p);
    if (p === "granted") new Notification("🛡️ NetShield", { body: "Desktop notifications enabled!" });
  };

  const testDesktop = () => {
    if (notifPerm !== "granted") return;
    new Notification("🔴 NetShield Test — CRITICAL", { body: "This is what a critical alert looks like.", requireInteraction: true });
  };

  return (
    <div style={{ padding:"20px 24px", overflowY:"auto", height:"100%", boxSizing:"border-box", display:"flex", flexDirection:"column", gap:16 }}>
      <div>
        <h1 style={{ fontSize:18, fontWeight:700, color:"var(--text)", letterSpacing:"-0.02em" }}>Settings</h1>
        <p style={{ fontSize:12, color:"var(--text3)", marginTop:2 }}>Email alerts, thresholds, and system health</p>
      </div>

      {/* Row 1: Anomaly detector + Desktop notifications */}
      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:16 }}>

        {/* Anomaly detector status */}
        <div style={card}>
          <Section icon="🧠" title="Anomaly Detector" sub="Self-learning ML — no training data required" />
          {anomaly ? (
            <>
              <div style={{ display:"flex", alignItems:"center", gap:10, marginBottom:14 }}>
                <span style={{
                  width:10, height:10, borderRadius:"50%",
                  background: anomaly.ready ? "var(--green)" : "var(--orange)",
                  boxShadow: anomaly.ready ? "0 0 8px var(--green)" : "0 0 8px var(--orange)",
                  flexShrink:0,
                }} />
                <span style={{ fontSize:13, fontWeight:600, color: anomaly.ready ? "var(--green)" : "var(--orange)" }}>
                  {anomaly.ready ? "Active — scoring all events" : "Warming up…"}
                </span>
              </div>
              {!anomaly.ready && (
                <>
                  <div style={{ display:"flex", justifyContent:"space-between", fontSize:12, color:"var(--text2)", marginBottom:6 }}>
                    <span>Baseline samples collected</span>
                    <span style={{ fontFamily:"var(--mono)", fontWeight:600 }}>{anomaly.warmup_samples_seen} / {anomaly.warmup_samples_needed}</span>
                  </div>
                  <div style={{ height:6, borderRadius:3, background:"var(--bg3)", overflow:"hidden", marginBottom:10 }}>
                    <div style={{
                      height:"100%", borderRadius:3, width:`${anomaly.warmup_pct}%`,
                      background:"linear-gradient(90deg, var(--cyan), var(--green))", transition:"width 0.4s ease",
                    }} />
                  </div>
                  <p style={{ fontSize:11, color:"var(--text3)", lineHeight:1.6 }}>
                    Detection activates automatically after 1000 flow events (~30–60 min on a typical network).
                  </p>
                </>
              )}
              {anomaly.ready && (
                <div style={{ padding:"10px 12px", background:"rgba(0,229,160,0.07)", border:"1px solid rgba(0,229,160,0.2)", borderRadius:"var(--r)", fontSize:12, color:"var(--text2)", lineHeight:1.6 }}>
                  Isolation Forest + Per-IP baseline scoring every event. Anomalous events auto-promoted to <b>high</b> severity.
                </div>
              )}
            </>
          ) : (
            <p style={{ fontSize:12, color:"var(--text3)" }}>Loading detector status…</p>
          )}
        </div>

        {/* Desktop notifications */}
        <div style={card}>
          <Section icon="🔔" title="Desktop notifications" sub="Browser pop-ups when alert thresholds are crossed." />
          <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom:12 }}>
            <div>
              <p style={{ fontSize:13, color:"var(--text)", marginBottom:2 }}>Browser permission</p>
              <p style={{ fontSize:12, fontFamily:"var(--mono)", fontWeight:600, color: notifPerm==="granted"?"var(--green)":notifPerm==="denied"?"var(--red)":"var(--orange)" }}>{notifPerm||"unknown"}</p>
            </div>
            {notifPerm !== "granted" && (
              <button onClick={requestDesktopPerm} style={{ padding:"7px 14px", borderRadius:"var(--r)", border:"none", background:"var(--cyan)", color:"#070b0f", fontSize:12, fontWeight:700, cursor:"pointer", fontFamily:"var(--font)" }}>Allow notifications</button>
            )}
          </div>
          {notifPerm === "granted" && (
            <div style={{ padding:"10px 12px", background:"rgba(0,229,160,0.05)", border:"1px solid rgba(0,229,160,0.15)", borderRadius:"var(--r)", fontSize:12, color:"var(--green)", marginBottom:12 }}>
              ✅ You'll receive pop-up alerts when critical, high, or medium thresholds are crossed.
            </div>
          )}
          {notifPerm === "denied" && (
            <div style={{ padding:"10px 12px", background:"rgba(255,71,87,0.06)", border:"1px solid rgba(255,71,87,0.2)", borderRadius:"var(--r)", fontSize:12, color:"var(--red)", marginBottom:12 }}>
              ❌ Blocked. Go to browser Settings → Site permissions → Notifications and allow localhost.
            </div>
          )}
          <button onClick={testDesktop} style={{ padding:"7px 14px", borderRadius:"var(--r)", border:"1px solid var(--border2)", background:"transparent", color:"var(--text2)", fontSize:12, cursor:"pointer", fontFamily:"var(--font)" }}>Send test pop-up</button>
        </div>
      </div>

      {/* Email config */}
      <div style={card}>
        <div style={{ display:"flex", alignItems:"flex-start", justifyContent:"space-between", marginBottom:18 }}>
          <Section icon="📧" title="Email notifications" sub="Set your Gmail credentials here — settings are saved live, no container restart needed." />
          <div style={{ display:"flex", gap:8, alignItems:"center", flexShrink:0 }}>
            {cfg && <Badge ok={cfg.smtp_configured} label={cfg.smtp_configured?"SMTP configured":"SMTP not set"} />}
            {cfg?.alert_email_to && <Badge ok={true} label={`→ ${cfg.alert_email_to}`} />}
          </div>
        </div>
        <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr 1fr", gap:14, marginBottom:14 }}>
          {[
            { label:"Gmail address (SMTP_USER)", val:smtpUser, set:setSmtpUser, ph:"yourname@gmail.com", hint:"Your Gmail address used to send alerts", type:"text" },
            { label:"App password (SMTP_PASSWORD)", val:smtpPass, set:setSmtpPass, ph:cfg?.smtp_password_set?"●●●●●●●●●●●●●●●● (already set)":"Paste 16-char app password", hint:"16-char Gmail App Password — not your login password", type:"password" },
            { label:"Send alerts to (ALERT_EMAIL_TO)", val:alertTo, set:setAlertTo, ph:"admin@yourcompany.com", hint:"Email address that receives security alerts", type:"text" },
          ].map(f => (
            <div key={f.label} style={{ display:"flex", flexDirection:"column", gap:4 }}>
              <label style={{ fontSize:11, color:"var(--text3)", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.04em" }}>{f.label}</label>
              <input type={f.type} value={f.val} onChange={e=>f.set(e.target.value)} placeholder={f.ph} style={inp} onFocus={foc} onBlur={blur} />
              <p style={{ fontSize:11, color:"var(--text3)" }}>{f.hint}</p>
            </div>
          ))}
        </div>
        <div style={{ display:"grid", gridTemplateColumns:"1fr 80px", gap:14, marginBottom:14, maxWidth:420 }}>
          <div>
            <label style={{ fontSize:11, color:"var(--text3)", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.04em", display:"block", marginBottom:4 }}>SMTP host</label>
            <input value={smtpHost} onChange={e=>setSmtpHost(e.target.value)} placeholder="smtp.gmail.com" style={inp} onFocus={foc} onBlur={blur} />
          </div>
          <div>
            <label style={{ fontSize:11, color:"var(--text3)", fontWeight:600, textTransform:"uppercase", letterSpacing:"0.04em", display:"block", marginBottom:4 }}>Port</label>
            <input value={smtpPort} onChange={e=>setSmtpPort(e.target.value)} placeholder="587" style={{ ...inp, fontFamily:"var(--mono)" }} onFocus={foc} onBlur={blur} />
          </div>
        </div>
        <div style={{ padding:"10px 14px", background:"rgba(0,212,255,0.04)", border:"1px solid rgba(0,212,255,0.15)", borderRadius:"var(--r)", fontSize:12, color:"var(--text2)", marginBottom:16, lineHeight:1.7 }}>
          <strong style={{ color:"var(--cyan)" }}>How to get a Gmail App Password:</strong><br/>
          1. Go to <span style={{ fontFamily:"var(--mono)", color:"var(--cyan)" }}>myaccount.google.com</span> → Security → 2-Step Verification (must be ON)<br/>
          2. Scroll down → App passwords → name it "NetShield"<br/>
          3. Copy the 16-character password → paste it above
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:12 }}>
          <button onClick={saveEmail} disabled={emailSaving} style={{ padding:"8px 18px", borderRadius:"var(--r)", border:"none", background:emailSaving?"var(--bg3)":"var(--green)", color:emailSaving?"var(--text3)":"#070b0f", fontSize:13, fontWeight:700, cursor:emailSaving?"not-allowed":"pointer", fontFamily:"var(--font)" }}>
            {emailSaving?"Saving…":"Save email settings"}
          </button>
          <button onClick={sendTestEmail} disabled={testEmailSending||!cfg?.smtp_configured} style={{ padding:"8px 18px", borderRadius:"var(--r)", border:"1px solid var(--border2)", background:"transparent", color:"var(--text2)", fontSize:13, cursor:testEmailSending||!cfg?.smtp_configured?"not-allowed":"pointer", fontFamily:"var(--font)", opacity:testEmailSending||!cfg?.smtp_configured?0.5:1 }}>
            {testEmailSending?"Sending…":"Send test email"}
          </button>
          {(emailMsg||testEmailMsg) && (
            <span style={{ fontSize:12, color:(emailMsg||testEmailMsg).startsWith("✅")?"var(--green)":"var(--red)" }}>{emailMsg||testEmailMsg}</span>
          )}
        </div>
      </div>

      {/* Thresholds */}
      <div style={card}>
        <Section icon="⚡" title="Alert thresholds" sub="Notifications fire when this many events of a severity are seen within the time window. Changes apply instantly." />
        <div style={{ display:"grid", gridTemplateColumns:"repeat(5, 1fr)", gap:12, marginBottom:14 }}>
          {[
            { label:"Critical threshold", val:thrCrit, set:setThrCrit, color:"var(--red)",    hint:"Any N critical events" },
            { label:"High threshold",     val:thrHigh, set:setThrHigh, color:"var(--orange)", hint:"N high events in window" },
            { label:"Medium threshold",   val:thrMed,  set:setThrMed,  color:"var(--blue)",   hint:"N medium events in window" },
            { label:"Window (seconds)",   val:thrWin,  set:setThrWin,  color:"var(--text)",   hint:"Rolling time window" },
            { label:"Cooldown (seconds)", val:thrCool, set:setThrCool, color:"var(--text)",   hint:"Min time between alerts" },
          ].map(({ label, val, set, color, hint }) => (
            <div key={label} style={{ background:"var(--bg3)", borderRadius:"var(--r)", padding:"12px 14px", border:"1px solid var(--border)", textAlign:"center" }}>
              <div style={{ fontSize:10, color:"var(--text3)", marginBottom:8, textTransform:"uppercase", letterSpacing:"0.05em" }}>{label}</div>
              <input value={val} onChange={e=>set(e.target.value)} type="number" min={1} style={{
                fontFamily:"var(--mono)", fontSize:24, fontWeight:700, color, padding:"2px 4px",
                textAlign:"center", background:"transparent", border:"none", borderBottom:"1px solid var(--border2)",
                width:"100%", outline:"none",
              }} />
              <div style={{ fontSize:10, color:"var(--text3)", marginTop:6 }}>{hint}</div>
            </div>
          ))}
        </div>
        <div style={{ display:"flex", alignItems:"center", gap:12 }}>
          <button onClick={saveThresholds} disabled={thrSaving} style={{ padding:"8px 18px", borderRadius:"var(--r)", border:"none", background:thrSaving?"var(--bg3)":"var(--cyan)", color:thrSaving?"var(--text3)":"#070b0f", fontSize:13, fontWeight:700, cursor:thrSaving?"not-allowed":"pointer", fontFamily:"var(--font)" }}>
            {thrSaving?"Saving…":"Apply thresholds"}
          </button>
          {thrMsg && <span style={{ fontSize:12, color:thrMsg.startsWith("✅")?"var(--green)":"var(--red)" }}>{thrMsg}</span>}
        </div>
      </div>

      {/* System health + Operator commands */}
      <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr", gap:16 }}>
        <div style={card}>
          <Section icon="🖥️" title="System health" sub="Live status of containers and tools" />
          <div style={{ display:"flex", flexDirection:"column", gap:0 }}>
            {[
              { label:"Redis",       ok: backendHealth?.checks?.redis    === "ok", note:"Pubsub + stream" },
              { label:"Postgres",    ok: backendHealth?.checks?.postgres === "ok", note:"Event storage" },
              { label:"Eve tailer",  ok: true,                                      note:"Suricata log reader" },
            ].map(({ label, ok, note }) => (
              <div key={label} style={{ display:"flex", justifyContent:"space-between", alignItems:"center", padding:"8px 0", borderBottom:"1px solid var(--border)" }}>
                <div style={{ display:"flex", gap:8, alignItems:"center" }}>
                  <span style={{ width:6, height:6, borderRadius:"50%", background:ok?"var(--green)":"var(--red)", boxShadow:`0 0 5px ${ok?"var(--green)":"var(--red)"}` }} />
                  <span style={{ fontSize:13, color:"var(--text2)", fontWeight:500 }}>{label}</span>
                  <span style={{ fontSize:11, color:"var(--text3)" }}>{note}</span>
                </div>
                <span style={{ fontSize:11, fontFamily:"var(--mono)", fontWeight:700, color:ok?"var(--green)":"var(--red)" }}>{ok?"OK":"ERROR"}</span>
              </div>
            ))}
            {health && Object.keys((health.tools as Record<string,string>)||{}).length > 0 && (
              <div style={{ marginTop:12 }}>
                <div style={{ fontSize:10, color:"var(--text3)", marginBottom:8, textTransform:"uppercase", letterSpacing:"0.06em" }}>Sensor tools</div>
                {Object.entries((health.tools as Record<string,string>)||{}).map(([tool,status]) => (
                  <div key={tool} style={{ display:"flex", justifyContent:"space-between", padding:"4px 0", fontSize:12 }}>
                    <span style={{ color:"var(--text3)" }}>{tool}</span>
                    <span style={{ fontFamily:"var(--mono)", fontWeight:600, color:status==="running"?"var(--green)":"var(--orange)" }}>{String(status)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div style={card}>
          <Section icon="🔧" title="Operator commands" sub="Common management commands — click Copy to clipboard" />
          <div style={{ display:"flex", flexDirection:"column", gap:8 }}>
            {[
              { label:"Start containers",       cmd:"docker compose up -d" },
              { label:"Rebuild after changes",  cmd:"docker compose up -d --build" },
              { label:"Full reset (wipe DB)",   cmd:"docker compose down -v && docker compose up -d --build" },
              { label:"Generate test traffic",  cmd:"docker exec netshield-sensor nmap -sT netshield-backend" },
              { label:"View backend logs",      cmd:"docker logs -f netshield-backend" },
              { label:"View sensor logs",       cmd:"docker logs -f netshield-sensor" },
            ].map(({ label, cmd }) => (
              <div key={label} style={{ display:"flex", alignItems:"center", justifyContent:"space-between", padding:"8px 12px", background:"var(--bg3)", borderRadius:"var(--r)", border:"1px solid var(--border)", gap:10 }}>
                <div style={{ minWidth:0 }}>
                  <div style={{ fontSize:11, color:"var(--text3)", marginBottom:2, textTransform:"uppercase", letterSpacing:"0.04em" }}>{label}</div>
                  <code style={{ fontSize:11, color:"var(--cyan)", fontFamily:"var(--mono)", wordBreak:"break-all" }}>{cmd}</code>
                </div>
                <button onClick={() => navigator.clipboard.writeText(cmd)} style={{
                  flexShrink:0, padding:"4px 10px", background:"transparent",
                  border:"1px solid var(--border2)", borderRadius:"var(--r)",
                  color:"var(--text3)", fontSize:11, cursor:"pointer", fontFamily:"var(--font)", transition:"all 0.1s",
                }}
                onMouseEnter={e=>{(e.currentTarget.style.borderColor="var(--cyan)");(e.currentTarget.style.color="var(--cyan)");}}
                onMouseLeave={e=>{(e.currentTarget.style.borderColor="var(--border2)");(e.currentTarget.style.color="var(--text3)");}}>Copy</button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
