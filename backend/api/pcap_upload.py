"""
pcap_upload.py — Accept PCAP file uploads for offline forensic analysis.
Events are saved to PostgreSQL (so Alerts page and stats show them)
AND published to Redis (so dashboard live stream shows them).
"""

import os
from datetime import datetime, timezone
import io
import tarfile
import orjson
import uuid
from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, Request
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import get_current_user, User
from database import get_db
from models import NetworkEventModel

router = APIRouter()

MAX_UPLOAD_MB    = int(os.getenv("MAX_PCAP_UPLOAD_MB", "100"))
SENSOR_CONTAINER = os.getenv("SENSOR_CONTAINER_NAME", "netshield-sensor")
DOCKER_HOST      = os.getenv("DOCKER_HOST", "tcp://docker-proxy:2375")


def _get_client():
    import docker
    try:
        client = docker.DockerClient(base_url=DOCKER_HOST, timeout=10)
        client.ping()
        return client
    except Exception:
        pass
    try:
        client = docker.from_env()
        client.ping()
        return client
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Cannot connect to Docker daemon: {e}"
        )


def _get_sensor():
    client = _get_client()
    try:
        return client.containers.get(SENSOR_CONTAINER)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Sensor container not found: {e}")


def _copy_bytes_to_container(container, data: bytes, remote_path: str):
    filename = os.path.basename(remote_path)
    remote_dir = os.path.dirname(remote_path)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tar:
        info = tarfile.TarInfo(name=filename)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    tar_buf.seek(0)
    container.put_archive(remote_dir, tar_buf)


def _exec_in_container(container, cmd: list) -> tuple:
    result = container.exec_run(cmd, demux=False)
    output = result.output.decode("utf-8", errors="replace") if result.output else ""
    return result.exit_code, output


def _parse_timestamp(epoch) -> datetime:
    if epoch:
        try:
            return datetime.fromtimestamp(float(epoch), tz=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _first_int(layers: dict, *keys: str) -> Optional[int]:
    for k in keys:
        v = layers.get(k)
        if v:
            try:
                return int(v[0])
            except (ValueError, IndexError):
                pass
    return None


def _proto_from_layers(layers: dict) -> str:
    protos = (layers.get("frame.protocols") or [""])[0].lower()
    for p in ("http", "dns", "tls", "ssh", "ftp", "smtp", "tcp", "udp", "icmp"):
        if p in protos:
            return p
    return "unknown"


class PcapAnalysisResult(BaseModel):
    filename: str
    packets_analyzed: int
    events_extracted: int
    status: str
    message: Optional[str] = None


@router.post("/upload", response_model=PcapAnalysisResult)
async def upload_pcap(
    request: Request,
    file: UploadFile = File(...),
    _: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not file.filename or not file.filename.endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="File must be a .pcap, .pcapng, or .cap file")

    content = await file.read()
    if len(content) > MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File exceeds {MAX_UPLOAD_MB}MB limit")

    sensor = _get_sensor()
    suffix = os.path.splitext(file.filename)[1] or ".pcap"
    remote_path = f"/tmp/upload_{uuid.uuid4().hex[:8]}{suffix}"

    try:
        try:
            _copy_bytes_to_container(sensor, content, remote_path)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to copy file to sensor: {e}")

        exit_code, output = _exec_in_container(sensor, [
            "tshark", "-r", remote_path,
            "-T", "json",
            "-e", "ip.src", "-e", "ip.dst",
            "-e", "tcp.srcport", "-e", "tcp.dstport",
            "-e", "udp.srcport", "-e", "udp.dstport",
            "-e", "frame.protocols",
            "-e", "frame.time_epoch",
        ])

        _exec_in_container(sensor, ["rm", "-f", remote_path])

        packets = []
        if output.strip():
            try:
                packets = orjson.loads(output)
            except Exception:
                json_start = output.find("[")
                if json_start != -1:
                    try:
                        packets = orjson.loads(output[json_start:])
                    except Exception:
                        packets = []

        redis = request.app.state.redis
        events_saved = 0

        for pkt in packets[:500]:
            layers = pkt.get("_source", {}).get("layers", {})
            epoch  = layers.get("frame.time_epoch", [None])[0]
            ts     = _parse_timestamp(epoch)
            proto  = _proto_from_layers(layers)
            event_id = f"pcap-{uuid.uuid4().hex[:8]}"

            # ── Save to PostgreSQL so Alerts page and stats include it ──
            db_event = NetworkEventModel(
                id=event_id,
                timestamp=ts,
                source="tshark",
                event_type="pcap_upload",
                src_ip=(layers.get("ip.src") or [None])[0],
                dst_ip=(layers.get("ip.dst") or [None])[0],
                src_port=_first_int(layers, "tcp.srcport", "udp.srcport"),
                dst_port=_first_int(layers, "tcp.dstport", "udp.dstport"),
                protocol=proto,
                severity="low",
                acknowledged=False,
                ml_scores={},
                alert_data={"signature": f"PCAP upload: {file.filename}"},
            )
            db.add(db_event)

            # ── Publish to Redis for live dashboard stream ──
            payload = orjson.dumps({
                "id":         event_id,
                "timestamp":  ts.isoformat(),
                "source":     "tshark",
                "event_type": "pcap_upload",
                "src_ip":     db_event.src_ip,
                "dst_ip":     db_event.dst_ip,
                "src_port":   db_event.src_port,
                "dst_port":   db_event.dst_port,
                "protocol":   proto,
                "severity":   "low",
                "acknowledged": False,
                "ml_scores":  {},
                "alert_data": db_event.alert_data,
            }).decode()

            await redis.publish("nids:live", payload)
            await redis.xadd("nids:events", {"data": payload}, maxlen=5000, approximate=True)
            events_saved += 1

        # Commit all events to DB in one transaction
        await db.commit()

        return PcapAnalysisResult(
            filename=file.filename,
            packets_analyzed=len(packets),
            events_extracted=events_saved,
            status="ok",
            message=f"Analysed via sensor. {events_saved} events saved to DB and sent to dashboard.",
        )

    except HTTPException:
        raise
    except Exception as e:
        await db.rollback()
        raise HTTPException(status_code=500, detail=str(e))
