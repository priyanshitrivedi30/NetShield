import { Alert } from "@/lib/api";

export const SEV_COLOR: Record<string, string> = {
  critical: "#ff4757", high: "#ff8c42", medium: "#4d9fff", low: "#00e5a0",
};

const PROTO: Record<string, string> = { "1": "ICMP", "6": "TCP", "17": "UDP" };

export function SeverityBadge({ severity }: { severity: string }) {
  const c = SEV_COLOR[severity] ?? SEV_COLOR.low;
  return (
    <span style={{
      color: c, border: `1px solid ${c}`, borderRadius: 4, padding: "1px 8px",
      fontSize: 11, fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.04em",
    }}>{severity}</span>
  );
}

const th: React.CSSProperties = {
  textAlign: "left", padding: "8px 12px", fontSize: 11, color: "var(--text3)",
  textTransform: "uppercase", letterSpacing: "0.06em", borderBottom: "1px solid var(--border2)",
};
const td: React.CSSProperties = {
  padding: "8px 12px", fontSize: 13, borderBottom: "1px solid var(--border)", color: "var(--text2)",
};

export default function AlertTable({ alerts, onAck, onSelect }: { alerts: Alert[]; onAck?: (id: string) => void; onSelect?: (alert: Alert) => void }) {
  if (alerts.length === 0) {
    return <p style={{ padding: 24, color: "var(--text3)", fontSize: 13 }}>No alerts yet.</p>;
  }
  return (
    <table style={{ width: "100%", borderCollapse: "collapse" }}>
      <thead>
        <tr>
          <th style={th}>Time</th><th style={th}>Severity</th><th style={th}>Status</th><th style={th}>Rule ID</th><th style={th}>Signature</th>
          <th style={th}>Source IP</th><th style={th}>Source port</th><th style={th}>Destination IP</th><th style={th}>Destination port</th><th style={th}>Proto</th>
          {onAck && <th style={th}></th>}
        </tr>
      </thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id} onClick={() => onSelect?.(a)} onKeyDown={(e) => { if (e.key === "Enter") onSelect?.(a); }} tabIndex={onSelect ? 0 : undefined} style={{ opacity: a.acknowledged ? 0.5 : 1, cursor: onSelect ? "pointer" : undefined }}>
            <td style={{ ...td, whiteSpace: "nowrap" }}>{new Date(a.timestamp).toLocaleString()}</td>
            <td style={td}><SeverityBadge severity={a.severity} /></td>
            <td style={{ ...td, textTransform: "capitalize" }}>{a.status.replace("_", " ")}</td>
            <td style={td}>{a.alert_data?.signature_id ?? "—"}</td>
            <td style={{ ...td, color: "var(--text)" }}>{a.alert_data?.signature || a.event_type}</td>
            <td style={{ ...td, fontFamily: "var(--mono)" }}>{a.src_ip ?? "—"}</td><td style={{ ...td, fontFamily: "var(--mono)" }}>{a.src_port ?? "—"}</td>
            <td style={{ ...td, fontFamily: "var(--mono)" }}>{a.dst_ip ?? "—"}</td><td style={{ ...td, fontFamily: "var(--mono)" }}>{a.dst_port ?? "—"}</td>
            <td style={td}>{a.protocol ? (PROTO[a.protocol] ?? a.protocol.toUpperCase()) : "—"}</td>
            {onAck && (
              <td style={td}>
                {!a.acknowledged && (
                  <button onClick={(e) => { e.stopPropagation(); onAck(a.id); }} style={{
                    fontSize: 12, padding: "3px 10px", borderRadius: 6, cursor: "pointer",
                    background: "transparent", color: "var(--cyan)", border: "1px solid var(--border2)",
                  }}>Acknowledge</button>
                )}
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
