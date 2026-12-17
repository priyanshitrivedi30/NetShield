import { useEffect, useState } from "react";
import { PcapPacket, PcapReport, uploadPcap, downloadFile, fetchPcapHistory, fetchPcapPackets } from "@/lib/api";

const style: React.CSSProperties = { background: "var(--bg3)", color: "var(--text)", border: "1px solid var(--border2)", borderRadius: 6, padding: "8px 12px", fontSize: 13 };
const filtersStyle: React.CSSProperties = { ...style, minWidth: 120 };
const th: React.CSSProperties = { textAlign: "left", padding: "8px 10px", fontSize: 11, color: "var(--text3)", borderBottom: "1px solid var(--border2)", whiteSpace: "nowrap" };
const td: React.CSSProperties = { padding: "7px 10px", borderBottom: "1px solid var(--border)", fontSize: 12, color: "var(--text2)", whiteSpace: "nowrap" };

export default function Pcap() {
  const [file, setFile] = useState<File | null>(null); const [report, setReport] = useState<PcapReport | null>(null);
  const [history, setHistory] = useState<PcapReport[]>([]); const [packets, setPackets] = useState<PcapPacket[]>([]);
  const [packetTotal, setPacketTotal] = useState(0); const [offset, setOffset] = useState(0);
  const [ip, setIp] = useState(""); const [port, setPort] = useState(""); const [protocol, setProtocol] = useState(""); const [flags, setFlags] = useState("");
  const [busy, setBusy] = useState(false); const [error, setError] = useState("");

  const loadHistory = () => fetchPcapHistory().then(setHistory).catch(() => setHistory([]));
  useEffect(() => { loadHistory(); }, []);
  useEffect(() => {
    if (!report) return;
    const params: Record<string, string | number> = { offset, limit: 100 };
    if (ip.trim()) params.ip = ip.trim(); if (port && Number.isInteger(Number(port))) params.port = Number(port);
    if (protocol) params.protocol = protocol; if (flags.trim()) params.flags = flags.trim();
    fetchPcapPackets(report.id, params).then((result) => { setPackets(result.packets); setPacketTotal(result.total); }).catch(() => setPackets([]));
  }, [report?.id, ip, port, protocol, flags, offset]);

  const analyze = async () => {
    if (!file) return; setBusy(true); setError("");
    try { const result = await uploadPcap(file); setReport(result); setOffset(0); await loadHistory(); }
    catch (e: any) { setError(e.response?.data?.detail || "PCAP analysis failed."); }
    finally { setBusy(false); }
  };
  const download = (kind: "csv" | "pcap") => { if (report) return downloadFile(`/api/pcap/${report.id}/${kind}`, kind === "csv" ? "pcap-analysis.csv" : report.filename); };
  const chooseReport = (item: PcapReport) => { setReport(item); setOffset(0); setIp(""); setPort(""); setProtocol(""); setFlags(""); };

  return <div style={{ padding: 24, display: "grid", gap: 16 }}>
    <div><h1 style={{ fontSize: 20, fontWeight: 700 }}>PCAP Analyzer</h1><p style={{ color: "var(--text2)", marginTop: 6 }}>Upload a capture to inspect packets, endpoints, ports, protocols, and traffic heuristics. Limits: 10 MB and 100,000 packets.</p></div>
    <section style={panelStyle}><input type="file" accept=".pcap,.pcapng" onChange={(e) => setFile(e.target.files?.[0] ?? null)} style={{ color: "var(--text2)" }} /><button disabled={!file || busy} onClick={analyze} style={{ ...style, color: "var(--cyan)", cursor: "pointer" }}>{busy ? "Analyzing…" : "Analyze capture"}</button>{error && <p style={{ color: "var(--red)" }}>{error}</p>}</section>
    {history.length > 0 && <section style={panelStyle}><h2 style={h2}>Analysis history <span style={{ color: "var(--text3)", fontSize: 12, fontWeight: 400 }}>(kept until backend restart)</span></h2><div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>{history.map((item) => <button key={item.id} onClick={() => chooseReport(item)} style={{ ...style, color: report?.id === item.id ? "var(--cyan)" : "var(--text2)" }}>{item.filename} · {new Date(item.created_at).toLocaleString()}</button>)}</div></section>}
    {report && <>
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}><h2 style={{ marginRight: "auto" }}>{report.filename} · {report.packets_examined.toLocaleString()} packets</h2><button style={style} onClick={() => download("csv")}>Export results CSV</button><button style={style} onClick={() => download("pcap")}>Download PCAP</button></div>
      <section style={panelStyle}><b>Capture window:</b> <span style={{ color: "var(--text2)" }}>{report.first_seen ? new Date(report.first_seen).toLocaleString() : "—"} to {report.last_seen ? new Date(report.last_seen).toLocaleString() : "—"}</span></section>
      <section style={panelStyle}><b>Heuristic activity window:</b> <span style={{ color: "var(--text2)" }}>{report.suspicious_first_seen ? `${new Date(report.suspicious_first_seen).toLocaleString()} to ${new Date(report.suspicious_last_seen!).toLocaleString()}` : "No heuristic activity timestamps"}</span></section>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit,minmax(220px,1fr))", gap: 12 }}>
        <Panel title="Packet statistics">{Object.entries(report.packet_counts).map(([k,v]) => <Line key={k} label={k} value={v} />)}</Panel>
        <Panel title="Protocol analysis">{Object.entries(report.protocol_counts).map(([k,v]) => <Line key={k} label={k} value={v} />)}</Panel>
        <Panel title="Top source IPs (source occurrences)">{report.top_source_ips.map((r) => <Line key={r.ip} label={r.ip} value={r.packets} />)}</Panel>
        <Panel title="Top destination IPs (destination occurrences)">{report.top_destination_ips.map((r) => <Line key={r.ip} label={r.ip} value={r.packets} />)}</Panel>
        <Panel title="Top destination ports">{report.top_ports.map((r) => <Line key={r.port} label={r.port} value={r.packets} />)}</Panel>
        <Panel title="IP communication map">{report.communications.map((r) => <Line key={`${r.source}-${r.destination}`} label={`${r.source} → ${r.destination}`} value={r.packets} />)}</Panel>
      </div>
      <Panel title="Suspicious traffic heuristics"><p style={{ color: "var(--text3)", fontSize: 12, marginBottom: 8 }}>Review indicators in context; they do not establish malicious activity.</p>{report.suspicious_patterns.length ? report.suspicious_patterns.map((r) => <Line key={r.pattern} label={r.pattern} value={r.count} />) : <p style={{ color: "var(--text3)" }}>No heuristic patterns flagged.</p>}</Panel>
      <Panel title={`Packets (${packetTotal.toLocaleString()} matching)`}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
          <input aria-label="Filter by IP" placeholder="IP address" value={ip} onChange={(e) => { setIp(e.target.value); setOffset(0); }} style={filtersStyle} />
          <input aria-label="Filter by port" placeholder="Port" type="number" min="0" max="65535" value={port} onChange={(e) => { setPort(e.target.value); setOffset(0); }} style={filtersStyle} />
          <select aria-label="Filter by protocol" value={protocol} onChange={(e) => { setProtocol(e.target.value); setOffset(0); }} style={filtersStyle}><option value="">All protocols</option>{["TCP", "UDP", "ICMP", "OTHER", "NON-IP"].map((p) => <option key={p}>{p}</option>)}</select>
          <input aria-label="Filter by TCP flags" placeholder="TCP flags (e.g. S, SA)" value={flags} onChange={(e) => { setFlags(e.target.value); setOffset(0); }} style={filtersStyle} />
        </div>
        <div style={{ overflowX: "auto" }}><table style={{ width: "100%", borderCollapse: "collapse" }}><thead><tr>{["#", "Time", "Source IP", "Source port", "Destination IP", "Destination port", "Protocol", "TCP flags"].map((label) => <th style={th} key={label}>{label}</th>)}</tr></thead><tbody>{packets.map((packet) => <tr key={packet.number}><td style={td}>{packet.number}</td><td style={td}>{new Date(packet.timestamp).toLocaleString()}</td><td style={td}>{packet.src_ip}</td><td style={td}>{packet.src_port ?? "—"}</td><td style={td}>{packet.dst_ip}</td><td style={td}>{packet.dst_port ?? "—"}</td><td style={td}>{packet.protocol}</td><td style={td}>{packet.tcp_flags || "—"}</td></tr>)}</tbody></table></div>
        {report.packet_rows_truncated && <p style={{ color: "var(--text3)", fontSize: 12, marginTop: 8 }}>Packet table is limited to the first 5,000 IP packets. The summary statistics cover the analyzed capture.</p>}
        <div style={{ display: "flex", justifyContent: "space-between", marginTop: 12 }}><button disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 100))} style={style}>Previous</button><span style={{ color: "var(--text3)", alignSelf: "center", fontSize: 12 }}>{packetTotal ? offset + 1 : 0}–{Math.min(offset + 100, packetTotal)}</span><button disabled={offset + 100 >= packetTotal} onClick={() => setOffset(offset + 100)} style={style}>Next</button></div>
      </Panel>
    </>}
  </div>;
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) { return <section style={panelStyle}><h3 style={h2}>{title}</h3>{children}</section>; }
function Line({ label, value }: { label: string; value: number }) { return <div style={{ display: "flex", justifyContent: "space-between", gap: 10, padding: "5px 0", borderBottom: "1px solid var(--border)", fontSize: 13 }}><span style={{ color: "var(--text2)", overflowWrap: "anywhere" }}>{label}</span><b style={{ color: "var(--cyan)", marginLeft: 8 }}>{value}</b></div>; }
const panelStyle: React.CSSProperties = { background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: 10, padding: 16 };
const h2: React.CSSProperties = { color: "var(--text2)", fontSize: 14, marginBottom: 10 };
