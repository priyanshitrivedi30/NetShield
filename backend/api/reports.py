from io import BytesIO
import json
import textwrap

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import User, get_current_user
from database import get_db
from models import AlertStatusHistory, NetworkEventModel

router = APIRouter()


@router.get("/alerts/{alert_id}.pdf")
async def incident_report(alert_id: str, db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)):
    alert = (await db.execute(select(NetworkEventModel).where(NetworkEventModel.id == alert_id))).scalar_one_or_none()
    if not alert:
        raise HTTPException(404, "Alert not found")
    history = (await db.execute(select(AlertStatusHistory).where(AlertStatusHistory.alert_id == alert_id)
                                .order_by(AlertStatusHistory.changed_at.asc()))).scalars().all()
    data = BytesIO(); pdf = canvas.Canvas(data, pagesize=letter)
    width, height = letter; y = height - 54
    pdf.setTitle(f"NetShield Incident {alert.id}")
    pdf.setFont("Helvetica-Bold", 18); pdf.drawString(48, y, "NetShield Incident Report"); y -= 34
    fields = [("Alert ID", alert.id), ("Time", alert.timestamp.isoformat()),
              ("Severity", alert.severity), ("Status", alert.status),
              ("Signature", (alert.alert_data or {}).get("signature", alert.event_type)),
              ("Rule ID", (alert.alert_data or {}).get("signature_id", "Not provided")),
              ("Category", (alert.alert_data or {}).get("category", "Not provided")),
              ("Source", f"{alert.src_ip or '—'}:{alert.src_port or '—'}"),
              ("Destination", f"{alert.dst_ip or '—'}:{alert.dst_port or '—'}"),
              ("Protocol", alert.protocol or "—"), ("Sensor", alert.source),
              ("Detection evidence", json.dumps(alert.alert_data or {}, ensure_ascii=True)),
              ("Protocol metadata", json.dumps({"http": alert.http_data, "dns": alert.dns_data,
                                                "tls": alert.tls_data}, ensure_ascii=True))]
    pdf.setFont("Helvetica", 11)
    for label, value in fields:
        for line in textwrap.wrap(f"{label}: {value}", width=105) or [""]:
            pdf.drawString(48, y, line[:115]); y -= 15
            if y < 48:
                pdf.showPage(); y = height - 48; pdf.setFont("Helvetica", 10)
    y -= 8; pdf.setFont("Helvetica-Bold", 12); pdf.drawString(48, y, "Analyst notes"); y -= 20
    pdf.setFont("Helvetica", 10)
    for note_line in (alert.notes or "No notes recorded.").splitlines() or [""]:
        for line in textwrap.wrap(note_line, width=110) or [""]:
            pdf.drawString(48, y, line[:110]); y -= 15
            if y < 48:
                pdf.showPage(); y = height - 48; pdf.setFont("Helvetica", 10)
    if history:
        if y < 80: pdf.showPage(); y = height - 48
        pdf.setFont("Helvetica-Bold", 12); pdf.drawString(48, y, "Status history"); y -= 20
        pdf.setFont("Helvetica", 10)
        for item in history:
            line = f"{item.changed_at.isoformat()} · {item.username}: {item.from_status} -> {item.to_status}"
            pdf.drawString(48, y, line[:115]); y -= 15
            if y < 48: pdf.showPage(); y = height - 48; pdf.setFont("Helvetica", 10)
    pdf.save(); data.seek(0)
    return StreamingResponse(data, media_type="application/pdf",
                             headers={"Content-Disposition": f'attachment; filename="incident-{alert.id}.pdf"'})
