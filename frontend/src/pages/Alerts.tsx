import { useCallback, useEffect, useMemo, useState } from "react";
import { fetchAlerts, updateAlert, setAlertStatus, lookupReputation, downloadFile, fetchAlertHistory, Alert } from "@/lib/api";
import AlertTable from "@/components/AlertTable";

const input: React.CSSProperties = { background: "var(--bg3)", color: "var(--text)", border: "1px solid var(--border2)", borderRadius: 6, padding: "7px 10px", fontSize: 13 };

export default function Alerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [period, setPeriod] = useState("all");
  const [fromDate, setFromDate] = useState("");
  const [toDate, setToDate] = useState("");
  const [status, setStatus] = useState("");
  const [hideAcked, setHideAcked] = useState(false);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [notes, setNotes] = useState("");
  const [history, setHistory] = useState<Awaited<ReturnType<typeof fetchAlertHistory>>>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    const params: Record<string, string | number | boolean> = { limit: 1000 };
    if (severity) params.severity = severity;
    if (search.trim()) params.search = search.trim();
    if (hideAcked) params.acknowledged = false;
    if (status) params.status = status;
    if (period === "custom") {
      if (fromDate) params.since = new Date(`${fromDate}T00:00:00`).toISOString();
      if (toDate) params.until = new Date(`${toDate}T23:59:59.999`).toISOString();
    } else if (period !== "all") {
      const since = new Date();
      since.setDate(since.getDate() - (period === "today" ? 1 : Number(period)));
      params.since = since.toISOString();
    }
    fetchAlerts(params).then((a) => { setAlerts(a); setError(""); })
      .catch(() => setError("Could not load alerts."))
      .finally(() => setLoading(false));
  }, [severity, search, period, fromDate, toDate, status, hideAcked]);

  useEffect(() => { load(); const id = setInterval(load, 5000); return () => clearInterval(id); }, [load]);

  const openAlert = (alert: Alert) => { setSelected(alert); setNotes(alert.notes ?? ""); setHistory([]); fetchAlertHistory(alert.id).then(setHistory).catch(() => setHistory([])); };
  const save = async (changes: { acknowledged?: boolean; notes?: string }) => {
    if (!selected) return;
    const updated = await updateAlert(selected.id, changes);
    setSelected(updated); load();
  };
  const exportCsv = () => {
    const cols = ["id", "timestamp", "severity", "status", "rule_id", "signature", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "notes"];
    const quote = (v: unknown) => {
      let value = String(v ?? "");
      if (/^[\s\u0000-\u001f]*[=+@-]/.test(value)) value = `'${value}`;
      return `"${value.replaceAll('"', '""')}"`;
    };
    const rows = alerts.map((a) => [a.id, a.timestamp, a.severity, a.status, a.alert_data?.signature_id, a.alert_data?.signature ?? a.event_type, a.src_ip, a.src_port, a.dst_ip, a.dst_port, a.protocol, a.notes]);
    const blob = new Blob([[cols, ...rows].map((row) => row.map(quote).join(",")).join("\r\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob); const link = document.createElement("a");
    link.href = url; link.download = "netshield-alerts.csv"; link.click(); URL.revokeObjectURL(url);
  };

  const selectedSignature = useMemo(() => selected?.alert_data?.signature || selected?.event_type, [selected]);
  return (
    <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 16 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <h1 style={{ fontSize: 20, fontWeight: 700, marginRight: "auto" }}>Alerts <span style={{ color: "var(--text3)", fontSize: 13, fontWeight: 400 }}>({alerts.length})</span></h1>
        <input aria-label="Search alerts" placeholder="Search IP, signature, ID…" value={search} onChange={(e) => setSearch(e.target.value)} style={{ ...input, width: 230 }} />
        <select aria-label="Date range" value={period} onChange={(e) => setPeriod(e.target.value)} style={input}>
          <option value="all">All time</option><option value="today">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="custom">Custom dates</option>
        </select>
        {period === "custom" && <><input aria-label="From date" type="date" value={fromDate} onChange={(e) => setFromDate(e.target.value)} style={input} /><input aria-label="To date" type="date" value={toDate} onChange={(e) => setToDate(e.target.value)} style={input} /></>}
        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} style={input}>
          <option value="">All severities</option>{["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select aria-label="Alert status" value={status} onChange={(e) => setStatus(e.target.value)} style={input}><option value="">All statuses</option><option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False Positive</option></select>
        <label style={{ fontSize: 13, color: "var(--text2)", display: "flex", gap: 6, alignItems: "center" }}><input type="checkbox" checked={hideAcked} onChange={(e) => setHideAcked(e.target.checked)} /> Hide acknowledged</label>
        <button onClick={exportCsv} disabled={!alerts.length} style={{ ...input, cursor: alerts.length ? "pointer" : "not-allowed", color: "var(--cyan)" }}>Export CSV</button>
      </div>
      {error && <p style={{ color: "var(--red)", fontSize: 13 }}>{error}</p>}
      <div style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: 10, overflowX: "auto" }}>
        {loading ? <p style={{ padding: 24, color: "var(--text3)" }}>Loading…</p> : <AlertTable alerts={alerts} onAck={(id) => updateAlert(id, { acknowledged: true }).then(load)} onSelect={openAlert} />}
      </div>
      {selected && <div role="dialog" aria-modal="true" aria-labelledby="detail-title" onClick={() => setSelected(null)} style={{ position: "fixed", inset: 0, zIndex: 5, background: "#000a", display: "grid", placeItems: "center", padding: 20 }}>
        <section onClick={(e) => e.stopPropagation()} style={{ width: "min(680px, 100%)", maxHeight: "90vh", overflowY: "auto", padding: 22, background: "var(--bg2)", border: "1px solid var(--border2)", borderRadius: 12, display: "grid", gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center" }}><h2 id="detail-title" style={{ marginRight: "auto", fontSize: 18 }}>{selectedSignature}</h2><button onClick={() => setSelected(null)} style={input}>Close</button></div>
          <dl style={{ display: "grid", gridTemplateColumns: "140px 1fr", gap: 8, fontSize: 13 }}>
            {[["Alert ID", selected.id], ["Time", new Date(selected.timestamp).toLocaleString()], ["Severity", selected.severity], ["Source", `${selected.src_ip ?? "—"}${selected.src_port ? `:${selected.src_port}` : ""}`], ["Destination", `${selected.dst_ip ?? "—"}${selected.dst_port ? `:${selected.dst_port}` : ""}`], ["Protocol", selected.protocol ?? "—"], ["Rule ID", selected.alert_data?.signature_id ?? "Not provided"], ["Category / reason", selected.alert_data?.category ?? "—"], ["Status", selected.status]].map(([k, v]) => <div key={k} style={{ display: "contents" }}><dt style={{ color: "var(--text3)" }}>{k}</dt><dd style={{ color: "var(--text)", overflowWrap: "anywhere" }}>{v}</dd></div>)}
          </dl>
          <label style={{ color: "var(--text2)", fontSize: 13 }}>Triage status<select value={selected.status} onChange={(e) => setAlertStatus(selected.id, e.target.value as Alert["status"]).then((a) => { setSelected(a); load(); })} style={{ ...input, display: "block", marginTop: 6 }}><option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False Positive</option></select></label>
          {selected.src_ip && <ReputationButton ip={selected.src_ip} />}
          <label style={{ color: "var(--text2)", fontSize: 13 }}>Analyst notes<textarea value={notes} maxLength={1024} onChange={(e) => setNotes(e.target.value)} placeholder="Record investigation findings…" style={{ ...input, display: "block", width: "100%", minHeight: 90, marginTop: 6, resize: "vertical" }} /></label>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}><span style={{ color: "var(--text3)", fontSize: 12 }}>{notes.length}/1024</span><div style={{ display: "flex", gap: 8 }}><button onClick={() => downloadFile(`/api/reports/alerts/${selected.id}.pdf`, `incident-${selected.id}.pdf`)} style={{ ...input, color: "var(--cyan)" }}>Incident PDF</button><button onClick={() => save({ notes })} style={input}>Save notes</button></div></div>
          <details><summary style={{ cursor: "pointer", color: "var(--text2)", fontSize: 13 }}>Raw rule data</summary><pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", padding: 12, color: "var(--text2)", fontSize: 12 }}>{JSON.stringify(selected.alert_data, null, 2)}</pre></details>
          <details><summary style={{ cursor: "pointer", color: "var(--text2)", fontSize: 13 }}>Protocol and geolocation details</summary><pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", padding: 12, color: "var(--text2)", fontSize: 12 }}>{JSON.stringify({ http: selected.http_data, dns: selected.dns_data, tls: selected.tls_data, source_geo: selected.geo_src, destination_geo: selected.geo_dst }, null, 2)}</pre></details>
          <details><summary style={{ cursor: "pointer", color: "var(--text2)", fontSize: 13 }}>Acknowledgement / status history ({history.length})</summary>{history.length ? history.map((item, i) => <p key={`${item.changed_at}-${i}`} style={{ padding: "6px 0", color: "var(--text2)", fontSize: 12 }}>{new Date(item.changed_at).toLocaleString()} · {item.username}: {item.from_status.replace("_", " ")} → {item.to_status.replace("_", " ")}</p>) : <p style={{ padding: 8, color: "var(--text3)", fontSize: 12 }}>No status changes recorded yet.</p>}</details>
        </section>
      </div>}
    </div>
  );
}

function ReputationButton({ ip }: { ip: string }) {
  const [result, setResult] = useState("");
  const check = async () => { try { const data = await lookupReputation(ip); setResult(data.available ? `VirusTotal: ${data.malicious} malicious, ${data.suspicious} suspicious` : data.message); } catch { setResult("Reputation lookup failed."); } };
  return <div><button onClick={check} style={input}>Check IP reputation</button>{result && <span style={{ marginLeft: 10, color: "var(--text2)", fontSize: 12 }}>{result}</span>}</div>;
}
