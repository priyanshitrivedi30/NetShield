import { useEffect, useState, useRef } from "react";
import { fetchStats, AlertStats } from "@/lib/api";
import { useLiveEvents } from "@/hooks/useLiveEvents";
import EventRow from "@/components/EventRow";
import AlertBanner from "@/components/AlertBanner";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, AreaChart, Area } from "recharts";
import { NetworkEvent } from "@/lib/api";

const SEV_COLORS: Record<string, string> = {
  critical: "#ff4757", high: "#ff8c42", medium: "#4d9fff", low: "#00e5a0",
};

// Problem 10: protocol number → name map
const PROTO_MAP: Record<string, string> = {
  "1": "ICMP", "6": "TCP", "17": "UDP", "47": "GRE",
  "50": "ESP", "58": "ICMPv6", "89": "OSPF", "132": "SCTP",
};
export function protoName(p: string | number | undefined): string {
  if (!p) return "—";
  const s = String(p);
  return PROTO_MAP[s] || s.toUpperCase();
}

function eventSummary(e: NetworkEvent): string {
  if (e.alert_data?.signature) return `Suricata: ${e.alert_data.signature}`;
  if (e.dns_data?.query)       return `DNS: query for ${e.dns_data.query}`;
  if (e.http_data?.uri)        return `HTTP ${e.http_data.method ?? ""} ${e.http_data.uri}`;
  return `${e.source.toUpperCase()}: ${e.event_type} — ${e.src_ip ?? "?"} → ${e.dst_ip ?? "?"}`;
}

const SPARK_LEN = 30;

const CustomTooltip = ({ active, payload }: any) => {
  if (active && payload?.length) {
    return (
      <div style={{ background: "var(--bg3)", border: "1px solid var(--border2)", borderRadius: "var(--r)", padding: "6px 10px", fontSize: 11, color: "var(--text)" }}>
        {payload[0].name}: <strong>{payload[0].value}</strong>
      </div>
    );
  }
  return null;
};

export default function Dashboard() {
  const { events, connected, lastPush, dismissPush, epsHistory } = useLiveEvents();
  const [stats, setStats] = useState<AlertStats | null>(null);
  const [tick, setTick] = useState(0);
  const spark = epsHistory.map((v, i) => ({ i, v })); // Problem 9: use real eps history

  useEffect(() => {
    fetchStats().then(setStats).catch(() => {});
    const iv = setInterval(() => fetchStats().then(setStats).catch(() => {}), 15_000);
    return () => clearInterval(iv);
  }, []);

  useEffect(() => {
    const id = setInterval(() => setTick(t => (events.length > 0 ? (t + 1) % events.length : 0)), 4000);
    return () => clearInterval(id);
  }, [events.length]);

  const sevData  = stats ? Object.entries(stats.by_severity).map(([name, value]) => ({ name, value })) : [];
  const srcData  = stats ? Object.entries(stats.by_source).map(([name, value]) => ({ name, value })) : [];
  const typeData = stats ? Object.entries(stats.by_event_type).map(([name, value]) => ({ name, value })) : [];

  const tickerMsg = events.length > 0
    ? eventSummary(events[tick % events.length])
    : "Sensor is listening — no events yet";

  const latestEps = epsHistory[epsHistory.length - 1];

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", overflow: "hidden" }}>
      {lastPush && <AlertBanner push={lastPush} onDismiss={dismissPush} />}

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "20px 24px 0", flexShrink: 0 }}>
        <div>
          <h1 style={{ fontSize: 18, fontWeight: 700, color: "var(--text)", letterSpacing: "-0.02em" }}>Threat Overview</h1>
          <p style={{ fontSize: 12, color: "var(--text3)", marginTop: 2 }}>Real-time network intrusion detection</p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ width: 8, height: 8, borderRadius: "50%", background: connected ? "var(--green)" : "var(--red)", boxShadow: connected ? "0 0 8px var(--green)" : "0 0 8px var(--red)", display: "inline-block" }} />
          <span style={{ fontSize: 12, fontWeight: 600, color: connected ? "var(--green)" : "var(--red)" }}>
            {connected ? "Stream live" : "Reconnecting"}
          </span>
        </div>
      </div>

      <div style={{ flex: 1, overflowY: "auto", padding: "16px 24px", display: "flex", flexDirection: "column", gap: 16 }}>

        {/* Ticker */}
        <div style={{ display: "flex", alignItems: "center", gap: 12, background: "rgba(255,71,87,0.06)", border: "1px solid rgba(255,71,87,0.2)", borderLeft: "3px solid var(--red)", borderRadius: "var(--r)", padding: "8px 14px" }}>
          <span style={{ background: "var(--red)", color: "#fff", fontSize: 10, fontWeight: 700, padding: "2px 7px", borderRadius: 4, textTransform: "uppercase", letterSpacing: "0.08em", flexShrink: 0 }}>Live Feed</span>
          <span style={{ fontSize: 13, color: "var(--text2)", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{tickerMsg}</span>
          <span style={{ fontSize: 11, color: "var(--text3)", flexShrink: 0, fontFamily: "var(--mono)" }}>{new Date().toLocaleTimeString("en-US", { hour12: false })}</span>
        </div>

        {/* Stat cards */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14 }}>
          {[
            { label: "Total threats",  val: stats?.total ?? 0,                 color: "var(--text)",   sub: "All events",       accent: "var(--cyan)" },
            { label: "Critical",       val: stats?.by_severity?.critical ?? 0, color: "var(--red)",    sub: "Immediate action", accent: "var(--red)" },
            { label: "High risk",      val: stats?.by_severity?.high ?? 0,     color: "var(--orange)", sub: "Needs review",     accent: "var(--orange)" },
            { label: "Events in feed", val: events.length,                     color: "var(--blue)",   sub: "Live buffer",      accent: "var(--blue)" },
          ].map(c => (
            <div key={c.label} style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderTop: `2px solid ${c.accent}`, borderRadius: "var(--r2)", padding: "16px 18px", position: "relative", overflow: "hidden" }}>
              <div style={{ position: "absolute", top: 0, right: 0, width: 60, height: 60, background: c.accent, opacity: 0.04, borderRadius: "0 var(--r2) 0 100%" }} />
              <p style={{ fontSize: 11, color: "var(--text3)", fontWeight: 500, textTransform: "uppercase", letterSpacing: "0.06em" }}>{c.label}</p>
              <p style={{ fontSize: 36, fontWeight: 700, fontFamily: "var(--mono)", marginTop: 4, color: c.color, lineHeight: 1 }}>{c.val.toLocaleString()}</p>
              <p style={{ fontSize: 11, color: "var(--text3)", marginTop: 6 }}>{c.sub}</p>
            </div>
          ))}
        </div>

        {/* Charts */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14 }}>
          {[
            { title: "Severity",    sub: "Alert count by level",  data: sevData,  color: (e: any) => SEV_COLORS[e.name] || "#6b7280" },
            { title: "Sources",     sub: "Which engine caught it", data: srcData,  color: () => "var(--cyan)" },
            { title: "Event types", sub: "By event category",     data: typeData, color: () => "var(--purple)" },
          ].map(chart => (
            <div key={chart.title} style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: "var(--r2)", padding: "16px 16px 12px" }}>
              <p style={{ fontSize: 13, fontWeight: 600, color: "var(--text)", marginBottom: 2 }}>{chart.title}</p>
              <p style={{ fontSize: 11, color: "var(--text3)", marginBottom: 12 }}>{chart.sub}</p>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={chart.data} barCategoryGap="38%">
                  <XAxis dataKey="name" tick={{ fontSize: 10, fill: "#3d5a78" }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 10, fill: "#3d5a78" }} axisLine={false} tickLine={false} width={20} />
                  <Tooltip content={<CustomTooltip />} cursor={{ fill: "rgba(255,255,255,0.02)" }} />
                  <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                    {chart.data.map((e, i) => <Cell key={i} fill={chart.color(e)} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ))}

          {/* Event rate sparkline — Problem 9 fixed */}
          <div style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: "var(--r2)", padding: "16px 16px 12px" }}>
            <p style={{ fontSize: 13, fontWeight: 600, color: "var(--text)", marginBottom: 2 }}>Event rate</p>
            <p style={{ fontSize: 11, color: "var(--text3)", marginBottom: 8 }}>Events per 2.5 s window</p>
            <p style={{ fontSize: 30, fontWeight: 700, fontFamily: "var(--mono)", color: "var(--green)", marginBottom: 8, lineHeight: 1 }}>
              {latestEps}<span style={{ fontSize: 13, fontWeight: 400, color: "var(--text3)", marginLeft: 4 }}>eps</span>
            </p>
            <ResponsiveContainer width="100%" height={66}>
              <AreaChart data={spark}>
                <defs>
                  <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#00e5a0" stopOpacity={0.25} />
                    <stop offset="100%" stopColor="#00e5a0" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <Area type="monotone" dataKey="v" stroke="#00e5a0" strokeWidth={1.5} fill="url(#g)" dot={false} />
                <Tooltip content={<CustomTooltip />} cursor={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live event stream */}
        <div style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: "var(--r2)", overflow: "hidden", display: "flex", flexDirection: "column", minHeight: 220 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 20px", borderBottom: "1px solid var(--border)", background: "var(--bg3)", flexShrink: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: connected ? "var(--green)" : "var(--text3)", boxShadow: connected ? "0 0 6px var(--green)" : "none" }} />
              <p style={{ fontSize: 13, fontWeight: 600, color: "var(--text)" }}>Live event stream</p>
            </div>
            <span style={{ fontSize: 11, color: "var(--text3)", fontFamily: "var(--mono)" }}>{events.length.toLocaleString()} buffered</span>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "90px 90px 1fr 70px 180px 65px 90px", padding: "6px 20px", borderBottom: "1px solid var(--border)", fontSize: 10, color: "var(--text3)", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.06em", background: "var(--bg2)", flexShrink: 0, gap: 6 }}>
            <span>Severity</span><span>Source</span><span>Connection</span>
            <span>Proto</span><span>Event</span><span>ML</span><span style={{ textAlign: "right" }}>Time</span>
          </div>

          <div style={{ overflowY: "auto", maxHeight: 280 }}>
            {events.length === 0 ? (
              <div style={{ padding: "48px 0", textAlign: "center", display: "flex", flexDirection: "column", alignItems: "center", gap: 10 }}>
                <p style={{ color: "var(--text3)", fontSize: 13 }}>No events — sensor is listening</p>
                <code style={{ fontSize: 12, color: "var(--cyan)", fontFamily: "var(--mono)", background: "var(--bg3)", padding: "6px 14px", borderRadius: "var(--r)", border: "1px solid var(--border2)" }}>
                  docker exec netshield-sensor nmap -sT netshield-backend
                </code>
              </div>
            ) : events.map(e => <EventRow key={e.id} event={e} />)}
          </div>
        </div>
      </div>
    </div>
  );
}
