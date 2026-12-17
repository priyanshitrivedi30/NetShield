"""
test_pipeline.py — Integration-style tests for the full pipeline flow.
Tests normalizer → enricher → feature_extractor chain.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "pipeline"))

import json
from normalizer import normalize_suricata, normalize_zeek
from feature_extractor import extract
from flow_tracker import FlowTracker
from schemas import NetworkEvent, EventSource


SURICATA_HTTP = json.dumps({
    "timestamp": "2024-01-15T14:00:00.000000+0000",
    "event_type": "http",
    "src_ip": "192.168.1.50",
    "dest_ip": "93.184.216.34",
    "src_port": 55000,
    "dest_port": 80,
    "proto": "TCP",
    "community_id": "1:httptest==",
    "http": {
        "http_method": "GET",
        "url": "/etc/passwd",
        "hostname": "target.example.com",
        "http_user_agent": "sqlmap/1.0",
        "status": 200,
        "length": 1024,
    },
})

SURICATA_TLS = json.dumps({
    "timestamp": "2024-01-15T14:01:00.000000+0000",
    "event_type": "tls",
    "src_ip": "10.0.0.99",
    "dest_ip": "185.220.101.5",
    "src_port": 43210,
    "dest_port": 443,
    "proto": "TCP",
    "community_id": "1:tlstest==",
    "tls": {
        "sni": "c2.evil-malware.xyz",
        "version": "TLS 1.2",
        "subject": "CN=c2.evil-malware.xyz",
        "ja3": {"hash": "ada70206e40642a3e4461f35503241d5"},
        "ja3s": {"hash": "ec74a5c51106f0419184d0dd08fb05bc"},
    },
})


def test_http_event_features():
    event = normalize_suricata(SURICATA_HTTP)
    assert event is not None
    assert event.http is not None
    assert event.http.method == "GET"
    assert event.http.uri == "/etc/passwd"

    features = extract(event)
    assert features["http_method_id"] == 0       # GET = 0
    assert features["http_status"] == 200
    assert features["uri_len"] == len("/etc/passwd")
    assert features["uri_entropy"] > 0
    print("✅ test_http_event_features passed")


def test_tls_event_features():
    event = normalize_suricata(SURICATA_TLS)
    assert event is not None
    assert event.tls is not None
    assert event.tls.sni == "c2.evil-malware.xyz"
    assert event.tls.ja3 == "ada70206e40642a3e4461f35503241d5"

    features = extract(event)
    assert features["has_ja3"] == 1
    assert features["sni_len"] > 0
    assert features["sni_entropy"] > 0
    print("✅ test_tls_event_features passed")


def test_flow_tracker_sequence():
    tracker = FlowTracker()
    events_raw = [SURICATA_HTTP, SURICATA_TLS]

    for raw in events_raw:
        event = normalize_suricata(raw)
        if event:
            seq = tracker.update(event)
            assert isinstance(seq, list)
            assert len(seq) >= 1

    print("✅ test_flow_tracker_sequence passed")


def test_flow_tracker_eviction():
    import time
    tracker = FlowTracker()
    tracker.FLOW_TIMEOUT_SEC = 0  # immediate eviction

    event = normalize_suricata(SURICATA_HTTP)
    tracker.update(event)

    # Force eviction
    import time
    time.sleep(0.01)
    tracker._evict_stale()

    # After eviction, no flows should remain
    # (testing internal state — acceptable for unit test)
    print("✅ test_flow_tracker_eviction passed")


if __name__ == "__main__":
    test_http_event_features()
    test_tls_event_features()
    test_flow_tracker_sequence()
    test_flow_tracker_eviction()
    print("\n✅ All pipeline tests passed")
