import { useEffect, useRef, useState } from "react";
import { BarChart, Bar, LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from "recharts";
import { fetchAlerts, fetchStats, fetchDailySummary, fetchAlertTrends, Alert, AlertStats } from "@/lib/api";
import AlertTable, { SEV_COLOR } from "@/components/AlertTable";

const SEVERITIES = ["critical", "high", "medium", "low"];

export default function Dashboard() {
  const [stats, setStats]   = useState<AlertStats | null>(null);
  const [recent, setRecent] = useState<Alert[]>([]);
  const [error, setError]   = useState("");
  const [daily, setDaily] = useState<Awaited<ReturnType<typeof fetchDailySummary>> | null>(null);
  const [trend, setTrend] = useState<{ time: string; count: number }[]>([]);
  const [trendPeriod, setTrendPeriod] = useState<"24h" | "7d">("24h");
  const [notifications, setNotifications] = useState(typeof Notification !== "undefined" && Notification.permission === "granted");
  const seenIds = useRef<Set<string> | null>(null);

  useEffect(() => {
    const load = () =>
      Promise.all([fetchStats(), fetchAlerts({ limit: 10 }), fetchDailySummary(), fetchAlertTrends(trendPeriod)])
        .then(([s, a, summary, trends]) => {
          setStats(s); setRecent(a); setDaily(summary); setTrend(trends.points); setError("");
          if (seenIds.current) {
            const fresh = a.filter((alert) => !seenIds.current?.has(alert.id));
            if (notifications && fresh.length) new Notification("NetShield: new alert", { body: fresh.map((item) => item.alert_data?.signature || item.event_type).join(", ") });
          }
          seenIds.current = new Set(a.map((item) => item.id));
        })
        .catch(() => setError("Could not load data from the backend."));
    load();
    const id = setInterval(load, 5000);          // simple polling, no websockets
    return () => clearInterval(id);
  }, [notifications, trendPeriod]);

  const chart = SEVERITIES.map((s) => ({ name: s, count: stats?.by_severity?.[s] ?? 0 }));

  return (
    <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 24 }}>
      <h1 style={{ fontSize: 20, fontWeight: 700 }}>Dashboard</h1>
      <button onClick={async () => { if (typeof Notification === "undefined") return; const permission = await Notification.requestPermission(); setNotifications(permission === "granted"); }} style={{ alignSelf: "flex-start", background: "transparent", color: "var(--cyan)", border: "1px solid var(--border2)", borderRadius: 6, padding: "6px 10px", cursor: "pointer" }}>{notifications ? "Browser notifications enabled" : "Enable alert notifications"}</button>
      {error && <p style={{ color: "var(--red)", fontSize: 13 }}>{error}</p>}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 12 }}>
        <Card label="Total alerts" value={stats?.total ?? 0} color="var(--cyan)" />
        {SEVERITIES.map((s) => (
          <Card key={s} label={s} value={stats?.by_severity?.[s] ?? 0} color={SEV_COLOR[s]} />
        ))}
      </div>

      <section style={panel}>
        <h2 style={h2}>Alerts by severity</h2>
        <div style={{ height: 220 }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chart}>
              <XAxis dataKey="name" stroke="#7a9ab8" fontSize={12} />
              <YAxis allowDecimals={false} stroke="#7a9ab8" fontSize={12} />
              <Tooltip contentStyle={{ background: "#0c1117", border: "1px solid #243649" }} />
              <Bar dataKey="count">
                {chart.map((d) => <Cell key={d.name} fill={SEV_COLOR[d.name]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section style={panel}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}><h2 style={{ ...h2, marginRight: "auto" }}>Alert trend</h2>{(["24h", "7d"] as const).map((period) => <button key={period} onClick={() => setTrendPeriod(period)} style={{ background: trendPeriod === period ? "var(--cyan-dim)" : "transparent", color: trendPeriod === period ? "var(--cyan)" : "var(--text2)", border: "1px solid var(--border2)", borderRadius: 5, padding: "4px 9px", cursor: "pointer" }}>{period === "24h" ? "24 hours" : "7 days"}</button>)}</div>
        <div style={{ height: 220 }}><ResponsiveContainer width="100%" height="100%"><LineChart data={trend}><XAxis dataKey="time" stroke="#7a9ab8" fontSize={11} /><YAxis allowDecimals={false} stroke="#7a9ab8" fontSize={12} /><Tooltip contentStyle={{ background: "#0c1117", border: "1px solid #243649" }} /><Line type="monotone" dataKey="count" stroke="var(--cyan)" strokeWidth={2} dot={false} /></LineChart></ResponsiveContainer></div>
      </section>

      <section style={panel}>
        <h2 style={h2}>Top source IPs</h2>
        {Object.entries(stats?.top_source_ips ?? {}).length ? Object.entries(stats?.top_source_ips ?? {}).map(([ip, count]) => (
          <div key={ip} style={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid var(--border)", padding: "7px 2px", fontFamily: "var(--mono)", fontSize: 13 }}><span>{ip}</span><span style={{ color: "var(--cyan)" }}>{count} alerts</span></div>
        )) : <p style={{ color: "var(--text3)", fontSize: 13 }}>No source IP data yet.</p>}
      </section>

      <section style={{ ...panel, display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(230px,1fr))", gap: 18 }}>
        <div><h2 style={h2}>Protocol distribution</h2>{Object.entries(stats?.by_protocol ?? {}).length ? Object.entries(stats?.by_protocol ?? {}).map(([proto, count]) => <Metric key={proto} label={protocolName(proto)} count={count} />) : <p style={{ color: "var(--text3)" }}>No protocol data yet.</p>}</div>
        <div><h2 style={h2}>Top targeted ports</h2>{Object.entries(stats?.top_destination_ports ?? {}).length ? Object.entries(stats?.top_destination_ports ?? {}).map(([port, count]) => <Metric key={port} label={`Port ${port}`} count={count} />) : <p style={{ color: "var(--text3)" }}>No destination port data yet.</p>}</div>
        <div><h2 style={h2}>Daily security summary · {daily?.date ?? "—"}</h2><Metric label="Alerts today" count={daily?.total_alerts ?? 0} />{daily?.common_attacks.slice(0, 3).map((a) => <Metric key={a.signature} label={a.signature} count={a.count} />)}<p style={{ color: "var(--text3)", fontSize: 12, marginTop: 6 }}>Top sources: {daily?.top_source_ips.slice(0,3).map((x) => x.ip).join(", ") || "—"}</p></div>
      </section>

      <section style={panel}><h2 style={h2}>Alert timeline</h2>{recent.length ? <div style={{ borderLeft: "1px solid var(--border3)", marginLeft: 6, paddingLeft: 14 }}>{[...recent].reverse().map((alert) => <div key={alert.id} style={{ position: "relative", padding: "2px 0 12px", display: "grid", gridTemplateColumns: "160px 1fr auto", gap: 10, fontSize: 12 }}><span style={{ position: "absolute", width: 7, height: 7, borderRadius: "50%", background: SEV_COLOR[alert.severity], left: -18, top: 7 }} /><span style={{ color: "var(--text3)" }}>{new Date(alert.timestamp).toLocaleString()}</span><span>{alert.alert_data?.signature || alert.event_type}</span><span style={{ color: "var(--text2)", fontFamily: "var(--mono)" }}>{alert.src_ip ?? "—"}</span></div>)}</div> : <p style={{ color: "var(--text3)" }}>No alerts to show.</p>}</section>

      <section style={panel}>
        <h2 style={{ ...h2, padding: "16px 16px 0" }}>Latest alerts</h2>
        <AlertTable alerts={recent} />
      </section>
    </div>
  );
}

function protocolName(value: string) { return ({ "6": "TCP", "17": "UDP", "1": "ICMP" } as Record<string, string>)[value] ?? value.toUpperCase(); }
function Metric({ label, count }: { label: string; count: number }) { return <div style={{ display: "flex", justifyContent: "space-between", gap: 10, padding: "5px 0", borderBottom: "1px solid var(--border)", fontSize: 13 }}><span style={{ color: "var(--text2)" }}>{label}</span><b style={{ color: "var(--cyan)" }}>{count}</b></div>; }

function Card({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div style={{ ...panel, padding: 16 }}>
      <div style={{ fontSize: 11, color: "var(--text3)", textTransform: "uppercase", letterSpacing: "0.06em" }}>{label}</div>
      <div style={{ fontSize: 28, fontWeight: 700, color, marginTop: 4 }}>{value}</div>
    </div>
  );
}

const panel: React.CSSProperties = {
  background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: 10, padding: 16,
};
const h2: React.CSSProperties = { fontSize: 14, fontWeight: 600, marginBottom: 12, color: "var(--text2)" };
