"""
anomaly_status.py — Read-only endpoint to expose anomaly detector state.

GET /api/anomaly/status
  Returns warmup progress, whether detection is live, and threshold config.
  Used by the dashboard to show an "ML Warming Up" / "ML Active" badge.
"""
from fastapi import APIRouter, Depends
from api.auth import get_current_user, User
from anomaly_detector import detector, WARMUP_SAMPLES, ANOMALY_ALERT_THRESHOLD, SIGMA_THRESHOLD

router = APIRouter()


@router.get("/status")
async def anomaly_status(user: User = Depends(get_current_user)):
    done, total = detector.warmup_progress
    return {
        "ready":                  detector.is_ready,
        "warmup_samples_seen":    done,
        "warmup_samples_needed":  total,
        "warmup_pct":             round(done / total * 100, 1),
        "anomaly_alert_threshold": ANOMALY_ALERT_THRESHOLD,
        "sigma_threshold":        SIGMA_THRESHOLD,
        "description": (
            "Anomaly detection active — scoring all events"
            if detector.is_ready
            else f"Warming up: collecting baseline ({done}/{total} flow events seen)"
        ),
    }
