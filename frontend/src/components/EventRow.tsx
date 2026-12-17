import { NetworkEvent } from "@/lib/api";
import { formatDistanceToNow } from "date-fns";

const SEV: Record<string, { dot: string; text: string; border: string; bg: string; label: string }> = {
  critical: { dot:"#ff4757", text:"#ff4757", border:"#ff4757", bg:"rgba(255,71,87,0.05)",  label:"Critical" },
  high:     { dot:"#ff8c42", text:"#ff8c42", border:"#ff8c42", bg:"rgba(255,140,66,0.05)", label:"High" },
  medium:   { dot:"#4d9fff", text:"#4d9fff", border:"#4d9fff", bg:"rgba(77,159,255,0.04)", label:"Medium" },
  low:      { dot:"#00e5a0", text:"#00e5a0", border:"#00e5a0", bg:"rgba(0,229,160,0.04)",  label:"Low" },
};

const SRC_COLOR: Record<string, string> = {
  suricata:"#00d4ff", zeek:"#a78bfa", tshark:"#fbbf24", ml_engine:"#00e5a0",
};

// Problem 10: map protocol numbers to names
const PROTO_MAP: Record<string, string> = {
  "1":"ICMP","6":"TCP","17":"UDP","47":"GRE",
  "50":"ESP","58":"ICMPv6","89":"OSPF","132":"SCTP",
};
function protoName(p: string | number | undefined): string {
  if (!p) return "—";
  const s = String(p);
  return PROTO_MAP[s] ?? s.toUpperCase();
}

export default function EventRow({ event, onClick }: { event: NetworkEvent; onClick?: () => void }) {
  const sev   = SEV[event.severity] ?? SEV.low;
  const label = event.alert_data?.signature || event.dns_data?.query || event.http_data?.uri || event.tls_data?.sni || event.event_type;

  return (
    <div
      onClick={onClick}
      style={{
        display: "grid",
        gridTemplateColumns: "90px 90px 1fr 70px 180px 65px 90px",
        alignItems: "center",
        gap: 6,
        padding: "7px 20px",
        borderBottom: "1px solid var(--border)",
        borderLeft: `2px solid ${sev.border}`,
        background: sev.bg,
        cursor: onClick ? "pointer" : "default",
        transition: "all 0.1s",
        animation: "fade-in 0.2s ease",
        fontSize: 12,
      }}
      onMouseEnter={e => onClick && ((e.currentTarget as HTMLDivElement).style.background = `${sev.bg.replace("0.05","0.12").replace("0.04","0.1")}`)}
      onMouseLeave={e => onClick && ((e.currentTarget as HTMLDivElement).style.background = sev.bg)}
    >
      <span style={{ display:"flex", alignItems:"center", gap:6, fontWeight:600, color:sev.text }}>
        <span style={{ width:6, height:6, borderRadius:"50%", background:sev.dot, boxShadow:`0 0 6px ${sev.dot}`, flexShrink:0 }} />
        {sev.label}
      </span>
      <span style={{ fontFamily:"var(--mono)", fontWeight:500, color:SRC_COLOR[event.source]??"var(--text2)", fontSize:11 }}>{event.source}</span>
      <span style={{ fontFamily:"var(--mono)", color:"var(--text2)", fontSize:11, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
        {event.src_ip ?? "—"}
        <span style={{ color:"var(--border3)", margin:"0 4px" }}>→</span>
        {event.dst_ip ?? "—"}
        {event.dst_port && <span style={{ color:"var(--text3)" }}>:{event.dst_port}</span>}
      </span>
      <span style={{ fontSize:10, fontFamily:"var(--mono)", color:"var(--text3)", background:"var(--bg3)", border:"1px solid var(--border2)", borderRadius:4, padding:"1px 5px", textTransform:"uppercase", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
        {protoName(event.protocol)}
      </span>
      <span style={{ color:"var(--text)", overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>{label}</span>
      <span style={{ fontFamily:"var(--mono)", textAlign:"right", color:event.ml_scores?.anomaly_score != null && event.ml_scores.anomaly_score > 0.7 ? "var(--red)" : "var(--text3)", fontWeight:500 }}>
        {event.ml_scores?.anomaly_score != null ? `${(event.ml_scores.anomaly_score * 100).toFixed(0)}%` : "—"}
      </span>
      <span style={{ color:"var(--text3)", textAlign:"right", fontFamily:"var(--mono)", fontSize:11, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
        {(() => {
          try {
            const d = new Date(event.timestamp);
            if (!event.timestamp || isNaN(d.getTime()) || d.getFullYear() < 2000) return "—";
            return formatDistanceToNow(d, { addSuffix: true });
          } catch { return "—"; }
        })()}
      </span>
    </div>
  );
}
