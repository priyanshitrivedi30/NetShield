import csv
import io
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from collections import Counter

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, Query
from fastapi.responses import Response, StreamingResponse
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS
from scapy.utils import PcapReader

from api.auth import User, get_current_user

router = APIRouter()
MAX_UPLOAD = 10 * 1024 * 1024
MAX_PACKETS = 100_000
# Demo-sized reports are kept in memory until the backend restarts.
_reports: dict[str, dict] = {}


@router.post("")
async def analyze_pcap(file: UploadFile = File(...), user: User = Depends(get_current_user)):
    filename = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename((file.filename or "capture.pcap").replace("\\", "/")))[:120]
    if not filename:
        filename = "capture.pcap"
    if not filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(400, "Upload a .pcap or .pcapng file")
    content = await file.read(MAX_UPLOAD + 1)
    if len(content) > MAX_UPLOAD:
        raise HTTPException(413, "PCAP files are limited to 10 MB")
    if len(content) < 24:
        raise HTTPException(400, "File is too small to be a valid PCAP")

    totals = Counter(); source_ips = Counter(); destination_ips = Counter(); ports = Counter(); protocols = Counter()
    communications = Counter(); findings = Counter(); examined = 0; scanned_ports: dict[str, set[int]] = {}
    packet_rows: list[dict] = []; observed_times: list[datetime] = []; suspicious_times: list[datetime] = []
    try:
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=True) as temp:
            temp.write(content); temp.flush()
            reader = PcapReader(temp.name)
            for packet in reader:
                examined += 1
                if examined > MAX_PACKETS:
                    findings["Analysis stopped at the 100,000 packet safety limit"] += 1
                    break
                try:
                    stamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
                    if IP in packet:
                        ip = packet[IP]; src, dst = ip.src, ip.dst
                    elif IPv6 in packet:
                        ip = packet[IPv6]; src, dst = ip.src, ip.dst
                    else:
                        totals["non_ip"] += 1
                        if len(packet_rows) < 5000:
                            packet_rows.append({"number": examined, "timestamp": stamp.isoformat(), "src_ip": "—", "dst_ip": "—",
                                                "src_port": None, "dst_port": None, "protocol": "NON-IP", "tcp_flags": ""})
                        continue
                    totals["ip"] += 1; source_ips[src] += 1; destination_ips[dst] += 1; communications[(src, dst)] += 1
                    if not observed_times or stamp < observed_times[0]: observed_times.insert(0, stamp)
                    if not observed_times or stamp > observed_times[-1]: observed_times.append(stamp)
                    if TCP in packet:
                        proto = "TCP"; layer = packet[TCP]; flags = int(layer.flags)
                        if flags & 0x02 and not flags & 0x10:
                            findings[f"TCP SYN packets from {src}"] += 1
                            scanned_ports.setdefault(src, set()).add(int(layer.dport))
                            suspicious_times.append(stamp)
                    elif UDP in packet:
                        proto = "UDP"; layer = packet[UDP]
                    elif ICMP in packet:
                        proto = "ICMP"; layer = packet[ICMP]
                    else:
                        proto = "OTHER"; layer = None
                    protocols[proto] += 1
                    if len(packet_rows) < 5000:
                        tcp_flags = str(layer.flags) if proto == "TCP" else ""
                        packet_rows.append({"number": examined, "timestamp": stamp.isoformat(), "src_ip": src, "dst_ip": dst,
                                            "src_port": getattr(layer, "sport", None), "dst_port": getattr(layer, "dport", None),
                                            "protocol": proto, "tcp_flags": tcp_flags})
                    if layer and hasattr(layer, "dport"):
                        ports[str(layer.dport)] += 1
                        if layer.dport in (21, 23, 445, 3389):
                            findings[f"Traffic to sensitive port {layer.dport}"] += 1
                            suspicious_times.append(stamp)
                    if DNS in packet: protocols["DNS"] += 1
                    elif layer and hasattr(layer, "dport") and layer.dport == 80: protocols["HTTP (port 80)"] += 1
                    elif layer and hasattr(layer, "dport") and layer.dport == 443: protocols["TLS (port 443)"] += 1
                except Exception:
                    totals["unparsed"] += 1
            reader.close()
        for source, destinations in scanned_ports.items():
            if len(destinations) >= 20:
                findings[f"Possible port scan from {source} ({len(destinations)} destination ports)"] += 1
    except Exception as exc:
        raise HTTPException(400, "Could not parse this capture; verify it is a valid PCAP file") from exc

    report_id = str(uuid.uuid4())
    result = {"id": report_id, "filename": filename, "packets_examined": min(examined, MAX_PACKETS),
              "packet_counts": dict(totals), "protocol_counts": dict(protocols),
              "top_source_ips": [{"ip": k, "packets": v} for k, v in source_ips.most_common(10)],
              "top_destination_ips": [{"ip": k, "packets": v} for k, v in destination_ips.most_common(10)],
              "top_ports": [{"port": k, "packets": v} for k, v in ports.most_common(10)],
              "communications": [{"source": src, "destination": dst, "packets": count} for (src, dst), count in communications.most_common(20)],
              "first_seen": min(observed_times).isoformat() if observed_times else None,
              "last_seen": max(observed_times).isoformat() if observed_times else None,
              "suspicious_first_seen": min(suspicious_times).isoformat() if suspicious_times else None,
              "suspicious_last_seen": max(suspicious_times).isoformat() if suspicious_times else None,
              "packet_rows": packet_rows,
              "packet_rows_truncated": min(examined, MAX_PACKETS) > len(packet_rows),
              "created_at": datetime.now(timezone.utc).isoformat(),
              "suspicious_patterns": [{"pattern": k, "count": v} for k, v in findings.most_common(20)]}
    _reports[report_id] = {"owner": user.id, "content": content, "result": result}
    if len(_reports) > 20:
        _reports.pop(next(iter(_reports)))
    return {key: value for key, value in result.items() if key != "packet_rows"}


@router.get("")
async def analysis_history(user: User = Depends(get_current_user)):
    return [{key: value for key, value in report["result"].items() if key != "packet_rows"}
            for report in reversed(list(_reports.values())) if report["owner"] == user.id]


def _get_report(report_id: str, user: User) -> dict:
    report = _reports.get(report_id)
    if not report or report["owner"] != user.id:
        raise HTTPException(404, "PCAP analysis not found")
    return report


@router.get("/{report_id}/packets")
async def list_packets(
    report_id: str,
    ip: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    flags: str | None = None,
    search: str | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(get_current_user),
):
    rows = _get_report(report_id, user)["result"]["packet_rows"]
    selected = rows
    if ip: selected = [row for row in selected if ip in row["src_ip"] or ip in row["dst_ip"]]
    if port is not None: selected = [row for row in selected if port in (row["src_port"], row["dst_port"])]
    if protocol: selected = [row for row in selected if row["protocol"].lower() == protocol.lower()]
    if flags: selected = [row for row in selected if flags.lower() in row["tcp_flags"].lower()]
    if search:
        token = search.lower(); selected = [row for row in selected if token in str(row).lower()]
    total = len(selected)
    return {"total": total, "truncated": _get_report(report_id, user)["result"]["packet_rows_truncated"],
            "packets": selected[offset:offset + limit]}


@router.get("/{report_id}/pcap")
async def export_pcap(report_id: str, user: User = Depends(get_current_user)):
    report = _get_report(report_id, user)
    return Response(report["content"], media_type="application/vnd.tcpdump.pcap",
                    headers={"Content-Disposition": f'attachment; filename="{report["result"]["filename"]}"'})


@router.get("/{report_id}/csv")
async def export_analysis(report_id: str, user: User = Depends(get_current_user)):
    result = _get_report(report_id, user)["result"]
    stream = io.StringIO(); writer = csv.writer(stream)
    writer.writerow(["section", "name", "count"])
    for section in ("packet_counts", "protocol_counts"):
        for name, count in result[section].items(): writer.writerow([section, name, count])
    for row in result["top_source_ips"]: writer.writerow(["top_source_ips", row["ip"], row["packets"]])
    for row in result["top_destination_ips"]: writer.writerow(["top_destination_ips", row["ip"], row["packets"]])
    for row in result["top_ports"]: writer.writerow(["top_ports", row["port"], row["packets"]])
    for row in result["communications"]: writer.writerow(["communications", f'{row["source"]} -> {row["destination"]}', row["packets"]])
    for row in result["suspicious_patterns"]: writer.writerow(["suspicious", row["pattern"], row["count"]])
    writer.writerow(["packet", "timestamp", "source", "source_port", "destination", "destination_port", "protocol", "tcp_flags"])
    for row in result["packet_rows"]:
        writer.writerow(["packet", row["timestamp"], row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"], row["protocol"], row["tcp_flags"]])
    return StreamingResponse(iter([stream.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="pcap-analysis.csv"'})
