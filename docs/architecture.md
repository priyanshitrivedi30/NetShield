# NetShield Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────┐
│                      Sensor Layer                        │
│  Suricata (EVE JSON) │ Zeek (JSON logs) │ tshark (PCAP) │
└──────────────────────────┬──────────────────────────────┘
                           │ raw log files
┌──────────────────────────▼──────────────────────────────┐
│                     Pipeline Layer                       │
│  consumer.py → normalizer.py → enricher.py → Redis      │
└──────────────────────────┬──────────────────────────────┘
                           │ NetworkEvent (unified schema)
┌──────────────────────────▼──────────────────────────────┐
│                      ML Engine                           │
│  Isolation Forest │ XGBoost │ LSTM → ensemble.py        │
└──────────────────────────┬──────────────────────────────┘
                           │ scored events
┌──────────────────────────▼──────────────────────────────┐
│                   FastAPI Backend                        │
│  REST API │ WebSocket stream │ dispatcher │ PostgreSQL   │
└──────────────────────────┬──────────────────────────────┘
                           │ JSON / WebSocket
┌──────────────────────────▼──────────────────────────────┐
│                  React Frontend                          │
│  Dashboard │ Alerts │ Forensics │ Settings               │
└─────────────────────────────────────────────────────────┘
```

## Data Flow

1. **Suricata** writes `eve.json` every event (alert, flow, dns, http, tls, ssh)
2. **Zeek** writes per-protocol JSON logs (conn.log, dns.log, http.log, ssl.log)
3. **tshark** captures rolling PCAPs for forensic replay
4. **consumer.py** tails all log files, calls normalizer → enricher, publishes to Redis
5. **ML engine** subscribes to `nids:live`, scores each event with 3 models, publishes to `nids:scored`
6. **Backend** serves scored events via REST API and WebSocket fan-out
7. **Dispatcher** reads `nids:scored:stream`, delivers webhooks to registered subscriptions
8. **React dashboard** connects via WebSocket for live event feed

## Redis Keys

| Key | Type | Description |
|-----|------|-------------|
| `nids:events` | Stream | All normalized events (capped 100k) |
| `nids:live` | PubSub | Live event fan-out channel |
| `nids:scored:stream` | Stream | ML-scored events (capped 50k) |
| `nids:scored` | PubSub | Live scored event channel |

## NetworkEvent Schema

Every sensor normalizes to `NetworkEvent` (see `pipeline/schemas.py`):

```json
{
  "id": "uuid",
  "timestamp": "2024-01-15T12:34:56Z",
  "source": "suricata|zeek|tshark",
  "event_type": "alert|flow|dns|http|tls|ssh",
  "src_ip": "1.2.3.4",
  "dst_ip": "5.6.7.8",
  "src_port": 54321,
  "dst_port": 443,
  "protocol": "tls",
  "community_id": "1:abc123==",
  "src_geo": { "country": "US", "asn": "AS15169", "org": "Google" },
  "severity": "high",
  "alert": { "signature_id": 2027757, "signature": "ET MALWARE ...", "severity": 1 },
  "ml": {
    "anomaly_score": 0.87,
    "signature_ml_score": 0.92,
    "label": "malicious",
    "confidence": 0.92
  }
}
```

## ML Models

### Isolation Forest
- **Type**: Unsupervised anomaly detection
- **Trains on**: All normal traffic (no labels needed)
- **Detects**: Traffic patterns never seen before
- **Output**: Anomaly score [0,1]

### XGBoost
- **Type**: Supervised binary classifier
- **Trains on**: NSL-KDD labeled dataset
- **Detects**: Known attack patterns with probability score
- **Output**: Malicious probability [0,1]
- **Used for**: Suricata alert triage (reduces false positives)

### LSTM
- **Type**: Sequence model (deep learning)
- **Trains on**: Per-flow feature sequences
- **Detects**: Attack patterns spanning multiple packets in a flow
- **Output**: Malicious probability [0,1]
- **Input**: Last 50 packets of a flow

### Ensemble Fusion
See `ml_engine/ensemble.py`. Weights depend on available signals:
- Alert present → XGBoost-weighted (50% XGB, 30% IF, 20% LSTM)
- Long flow → LSTM-weighted (40% LSTM, 40% IF, 20% XGB)
- Short flow → Anomaly-only (70% IF, 30% XGB)
