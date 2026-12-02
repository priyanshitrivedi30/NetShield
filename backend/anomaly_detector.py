"""
anomaly_detector.py — Lightweight self-learning anomaly detector.

No pre-training or datasets needed. Works in two stages:

STAGE 1 — Warm-up (first WARMUP_SAMPLES flow events):
  Collects baseline statistics about your network's normal traffic.
  During this period all events pass through without anomaly scoring.
  Progress shown in logs: "Warming up: 423 / 1000"

STAGE 2 — Detection (after warm-up):
  Two complementary detectors run on every flow event:

  A) Isolation Forest (scikit-learn)
     - Trained once on the warm-up data, then updated incrementally
     - Detects globally unusual traffic patterns
     - Score 0.0–1.0 (higher = more anomalous)

  B) Per-IP Statistical Baseline
     - Tracks packets/sec, unique dst ports, connection rate per source IP
     - Flags when any metric is >SIGMA_THRESHOLD std deviations above learned mean
     - Catches targeted attacks from a single IP that look normal globally

Both scores are merged into a single anomaly_score (0.0–1.0) and written
into the event's ml_scores dict before it reaches the dispatcher.

Anomaly events that exceed ANOMALY_ALERT_THRESHOLD are promoted to
severity=high automatically if they were originally severity=low/medium.
"""
from __future__ import annotations

import asyncio
import collections
import math
import time
import threading
from typing import DefaultDict

import numpy as np
import structlog

log = structlog.get_logger()

# ── Tunables ──────────────────────────────────────────────────────────────────
WARMUP_SAMPLES        = 1000   # flow events to collect before detection starts
RETRAIN_EVERY         = 500    # re-fit Isolation Forest every N events after warmup
SIGMA_THRESHOLD       = 3.0    # std deviations above baseline = anomalous
ANOMALY_ALERT_THRESHOLD = 0.70 # combined score >= this promotes event severity
IF_CONTAMINATION      = 0.05   # expected fraction of anomalies (5%)
MAX_IP_HISTORY        = 300    # max events tracked per IP
IP_WINDOW_SECONDS     = 60     # rolling window for per-IP rate stats

# ── Feature extraction ────────────────────────────────────────────────────────

def _extract_features(event: dict) -> np.ndarray | None:
    """
    Extract a fixed-length numeric feature vector from a parsed eve.json event.
    Returns None if the event doesn't have enough data to be useful.

    Features (8 total):
      0  dst_port        — destination port (0 if missing)
      1  src_port        — source port (0 if missing)
      2  is_tcp          — 1 if TCP else 0
      3  is_udp          — 1 if UDP else 0
      4  is_icmp         — 1 if ICMP else 0
      5  hour_of_day     — 0–23 (captures time-of-day patterns)
      6  src_ip_octet3   — 3rd octet of src IP (subnet signal)
      7  dst_ip_octet3   — 3rd octet of dst IP
    """
    try:
        dst_port   = int(event.get("dst_port") or 0)
        src_port   = int(event.get("src_port") or 0)
        proto      = (event.get("protocol") or "").upper()
        is_tcp     = 1 if proto == "TCP"  else 0
        is_udp     = 1 if proto == "UDP"  else 0
        is_icmp    = 1 if "ICMP" in proto else 0

        # Time of day from ISO timestamp or current time
        ts = event.get("timestamp", "")
        try:
            hour = int(ts[11:13]) if len(ts) >= 13 else time.localtime().tm_hour
        except Exception:
            hour = time.localtime().tm_hour

        def _octet3(ip: str) -> int:
            try:
                parts = ip.split(".")
                return int(parts[2]) if len(parts) == 4 else 0
            except Exception:
                return 0

        src_o3 = _octet3(event.get("src_ip") or "")
        dst_o3 = _octet3(event.get("dst_ip") or "")

        return np.array([
            dst_port, src_port,
            is_tcp, is_udp, is_icmp,
            hour,
            src_o3, dst_o3,
        ], dtype=np.float32)

    except Exception:
        return None


# ── Per-IP statistical baseline ───────────────────────────────────────────────

class _IPStats:
    """Rolling statistics for a single source IP."""

    def __init__(self):
        self.timestamps: collections.deque = collections.deque(maxlen=MAX_IP_HISTORY)
        self.dst_ports:  collections.deque = collections.deque(maxlen=MAX_IP_HISTORY)
        # Learned baseline (updated incrementally with Welford's algorithm)
        self._n    = 0
        self._mean = np.zeros(2, dtype=np.float64)  # [conn_rate, unique_port_rate]
        self._M2   = np.zeros(2, dtype=np.float64)

    def record(self, event: dict):
        now = time.time()
        self.timestamps.append(now)
        self.dst_ports.append(int(event.get("dst_port") or 0))

    def current_rates(self) -> np.ndarray:
        """Return [connections/min, unique_ports/min] in the rolling window."""
        now = time.time()
        cutoff = now - IP_WINDOW_SECONDS
        recent_ts    = [t for t in self.timestamps if t >= cutoff]
        recent_ports = [p for t, p in zip(self.timestamps, self.dst_ports) if t >= cutoff]
        conn_rate       = len(recent_ts) / (IP_WINDOW_SECONDS / 60)
        unique_port_rate = len(set(recent_ports)) / (IP_WINDOW_SECONDS / 60)
        return np.array([conn_rate, unique_port_rate], dtype=np.float64)

    def update_baseline(self, rates: np.ndarray):
        """Welford online mean + variance update."""
        self._n += 1
        delta      = rates - self._mean
        self._mean += delta / self._n
        delta2     = rates - self._mean
        self._M2   += delta * delta2

    def sigma_score(self, rates: np.ndarray) -> float:
        """
        How many std deviations above baseline is this observation?
        Returns 0.0 during warm-up (< 30 samples).
        Normalised to 0–1 via sigmoid so it's comparable to IF score.
        """
        if self._n < 30:
            return 0.0
        variance = self._M2 / self._n
        std      = np.sqrt(np.maximum(variance, 1e-6))
        sigmas   = np.maximum((rates - self._mean) / std, 0.0)
        max_sigma = float(np.max(sigmas))
        # Sigmoid: maps sigma=3 → ~0.73, sigma=6 → ~0.95
        score = 1.0 / (1.0 + math.exp(-(max_sigma - SIGMA_THRESHOLD)))
        return round(min(score, 1.0), 4)


# ── Isolation Forest wrapper ──────────────────────────────────────────────────

class _IsolationForest:
    """Thread-safe wrapper around sklearn IsolationForest."""

    def __init__(self):
        self._model  = None
        self._lock   = threading.Lock()
        self._fitted = False

    def fit(self, X: np.ndarray):
        from sklearn.ensemble import IsolationForest
        model = IsolationForest(
            n_estimators=100,
            contamination=IF_CONTAMINATION,
            random_state=42,
            n_jobs=1,
        )
        model.fit(X)
        with self._lock:
            self._model  = model
            self._fitted = True
        log.info("anomaly.isolation_forest_fitted", n_samples=len(X))

    def score(self, x: np.ndarray) -> float:
        """Return anomaly score 0–1 (1 = most anomalous)."""
        with self._lock:
            if not self._fitted:
                return 0.0
            # decision_function: negative = anomalous, positive = normal
            raw = float(self._model.decision_function(x.reshape(1, -1))[0])
        # Normalise to 0–1: decision_function range is roughly -0.5 to +0.5
        score = 1.0 / (1.0 + math.exp(raw * 10))
        return round(min(max(score, 0.0), 1.0), 4)


# ── Main detector class ───────────────────────────────────────────────────────

class AnomalyDetector:
    """
    Self-learning anomaly detector. Call .score(event) on every eve.json event.
    Returns an enriched copy of the event with ml_scores populated.
    During warm-up, returns the event unchanged (ml_scores stays {}).
    """

    def __init__(self):
        self._warmup_buffer: list[np.ndarray] = []
        self._warmed_up  = False
        self._event_count = 0
        self._ip_stats: DefaultDict[str, _IPStats] = collections.defaultdict(_IPStats)
        self._iforest = _IsolationForest()
        self._lock = asyncio.Lock()

    @property
    def is_ready(self) -> bool:
        return self._warmed_up

    @property
    def warmup_progress(self) -> tuple[int, int]:
        return (len(self._warmup_buffer), WARMUP_SAMPLES)

    async def score(self, event: dict) -> dict:
        """
        Score one event. Returns event dict with ml_scores filled in.
        Safe to call from async context — CPU work is minimal (<1ms).
        """
        feat = _extract_features(event)
        src_ip = event.get("src_ip") or "unknown"

        async with self._lock:
            # ── Update per-IP stats (always, even during warmup) ──────────────
            self._ip_stats[src_ip].record(event)

            if not self._warmed_up:
                # ── Warm-up phase ─────────────────────────────────────────────
                if feat is not None:
                    self._warmup_buffer.append(feat)

                if len(self._warmup_buffer) >= WARMUP_SAMPLES:
                    # Kick off training in a thread so we don't block the event loop
                    X = np.array(self._warmup_buffer, dtype=np.float32)
                    loop = asyncio.get_event_loop()
                    await loop.run_in_executor(None, self._iforest.fit, X)
                    self._warmed_up = True
                    log.info(
                        "anomaly.warmup_complete",
                        samples=len(self._warmup_buffer),
                        message="Anomaly detection is now active",
                    )
                else:
                    if len(self._warmup_buffer) % 100 == 0:
                        log.info(
                            "anomaly.warming_up",
                            progress=f"{len(self._warmup_buffer)}/{WARMUP_SAMPLES}",
                        )
                # During warmup: return event with empty ml_scores
                return {**event, "ml_scores": {"status": "warming_up", "progress": len(self._warmup_buffer)}}

            # ── Detection phase ───────────────────────────────────────────────
            self._event_count += 1

            # A) Isolation Forest score
            if_score = self._iforest.score(feat) if feat is not None else 0.0

            # B) Per-IP statistical score
            ip_stat  = self._ip_stats[src_ip]
            rates    = ip_stat.current_rates()
            ip_score = ip_stat.sigma_score(rates)
            ip_stat.update_baseline(rates)

            # C) Combined score (weighted: IF 60%, IP stats 40%)
            combined = round(0.6 * if_score + 0.4 * ip_score, 4)

            ml_scores = {
                "anomaly_score":   combined,
                "isolation_forest_score": if_score,
                "ip_baseline_score": ip_score,
                "conn_rate_per_min": round(float(rates[0]), 2),
                "unique_ports_per_min": round(float(rates[1]), 2),
                "label": "anomaly" if combined >= ANOMALY_ALERT_THRESHOLD else "normal",
            }

            # Promote severity if anomaly score is high
            severity = event.get("severity", "low")
            if combined >= ANOMALY_ALERT_THRESHOLD and severity in ("low", "medium"):
                severity = "high"
                log.warning(
                    "anomaly.detected",
                    src_ip=src_ip,
                    score=combined,
                    if_score=if_score,
                    ip_score=ip_score,
                    conn_rate=rates[0],
                    unique_ports=rates[1],
                )

            # Periodic re-training to adapt to network changes
            if self._event_count % RETRAIN_EVERY == 0 and feat is not None:
                # Add this sample to buffer and retrain on last WARMUP_SAMPLES events
                self._warmup_buffer.append(feat)
                if len(self._warmup_buffer) > WARMUP_SAMPLES:
                    self._warmup_buffer = self._warmup_buffer[-WARMUP_SAMPLES:]
                X = np.array(self._warmup_buffer, dtype=np.float32)
                loop = asyncio.get_event_loop()
                asyncio.create_task(loop.run_in_executor(None, self._iforest.fit, X))
                log.info("anomaly.retraining", n_events=self._event_count)

            return {**event, "severity": severity, "ml_scores": ml_scores}


# ── Module-level singleton — import this in eve_tailer.py ────────────────────
detector = AnomalyDetector()
