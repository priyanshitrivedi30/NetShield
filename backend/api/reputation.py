import ipaddress

import httpx
from fastapi import APIRouter, Depends, HTTPException

from api.auth import User, get_current_user
from config import settings

router = APIRouter()


@router.get("/{ip}")
async def lookup_ip(ip: str, _: User = Depends(get_current_user)):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise HTTPException(400, "Invalid IP address") from exc
    if not address.is_global:
        return {"ip": str(address), "available": False, "message": "Reputation providers only return data for public IPs."}
    if not settings.virustotal_api_key:
        return {"ip": str(address), "available": False, "message": "Configure VIRUSTOTAL_API_KEY to enable reputation checks."}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.get(f"https://www.virustotal.com/api/v3/ip_addresses/{address}",
                                         headers={"x-apikey": settings.virustotal_api_key})
        if response.status_code == 404:
            return {"ip": str(address), "available": True, "malicious": 0, "suspicious": 0, "harmless": 0}
        response.raise_for_status()
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {"ip": str(address), "available": True, "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0)}
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 429:
            raise HTTPException(429, "Reputation provider rate limit reached") from exc
        raise HTTPException(502, "Reputation provider request failed") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "Reputation provider is unavailable") from exc
