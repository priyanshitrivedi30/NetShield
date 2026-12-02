import asyncio
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from database import get_db
from models import NetworkEventModel
from api.auth import get_current_user, User

router = APIRouter()

class ScanRequest(BaseModel):
    target_ip: str
    scan_type: str = "quick"
    port: Optional[int] = None

class ScanResult(BaseModel):
    target_ip: str
    scan_type: str
    output: str
    error: Optional[str] = None

def _run(target: str, scan_type: str, port: Optional[int] = None) -> str:
    import sensor_client as sc
    if scan_type == "full":              return sc.on_demand_port_scan(target)
    elif scan_type == "ping":            return sc.on_demand_ping(target)
    elif scan_type == "traceroute":      return sc.on_demand_traceroute(target)
    elif scan_type == "banner" and port: return sc.on_demand_banner_grab(target, port)
    elif scan_type == "dns":             return sc.on_demand_dns_lookup(target)
    else:                                return sc.on_demand_quick_scan(target)

@router.post("/alert/{alert_id}", response_model=ScanResult)
async def scan_alert(alert_id: str, scan_type: str = "quick",
                     db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    r = await db.execute(select(NetworkEventModel).where(NetworkEventModel.id == alert_id))
    alert = r.scalar_one_or_none()
    if not alert: raise HTTPException(404, "Alert not found")
    if not alert.src_ip: raise HTTPException(400, "No source IP on this alert")
    try:
        output = await asyncio.to_thread(_run, alert.src_ip, scan_type)
        return ScanResult(target_ip=alert.src_ip, scan_type=scan_type, output=output)
    except RuntimeError as e:
        return ScanResult(target_ip=alert.src_ip, scan_type=scan_type, output="", error=str(e))

@router.post("/ip", response_model=ScanResult)
async def scan_ip(body: ScanRequest, user: User = Depends(get_current_user)):
    try:
        output = await asyncio.to_thread(_run, body.target_ip, body.scan_type, body.port)
        return ScanResult(target_ip=body.target_ip, scan_type=body.scan_type, output=output)
    except RuntimeError as e:
        return ScanResult(target_ip=body.target_ip, scan_type=body.scan_type, output="", error=str(e))

@router.get("/sensor-health")
async def sensor_health(user: User = Depends(get_current_user)):
    import sensor_client as sc
    return sc.sensor_health()
