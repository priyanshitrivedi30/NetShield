"""
test_detection.py — Unit tests for normalizer, enricher, and feature extractor.
"""

import sys
import os
import json
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "pipeline"))

from normalizer import normalize_suricata, normalize_zeek
from feature_extractor import extract, _entropy
from schemas import EventSource, Protocol, Severity


# ── Fixtures ──────────────────────────────────────────────────────────────────

SURICATA_ALERT = json.dumps({
    "timestamp": "2024-01-15T12:34:56.000000+0000",
    "event_type": "alert",
    "src_ip": "192.168.1.100",
    "dest_ip": "8.8.8.8",
    "src_port": 54321,
    "dest_port": 53,
    "proto": "UDP",
    "community_id": "1:abc123==",
    "alert": {
        "signature_id": 2027757,
        "signature": "ET MALWARE Bad Actor C2",
        "category": "A Network Trojan was Detected",
        "severity": 1,
        "action": "allowed",
    },
})

SURICATA_DNS = json.dumps({
    "timestamp": "2024-01-15T12:35:00.000000+0000",
    "event_type": "dns",
    "src_ip": "10.0.0.5",
    "dest_ip": "8.8.8.8",
    "src_port": 45678,
    "dest_port": 53,
    "proto": "UDP",
    "dns": {
        "rrname": "evil-dga-domain.xyz",
        "rrtype": "A",
        "rcode": "NXDOMAIN",
    },
})

ZEEK_DNS = json.dumps({
    "ts": 1705319696.0,
    "_path": "dns",
    "id.orig_h": "10.0.0.5",
    "id.resp_h": "8.8.8.8",
    "id.orig_p": 45678,
    "id.resp_p": 53,
    "proto": "udp",
    "query": "suspicious.dga.example.com",
    "qtype_name": "A",
    "rcode_name": "NOERROR",
    "answers": ["1.2.3.4"],
})


# ── Tests ─────────────────────────────────────────────────────────────────────

def test_normalize_suricata_alert():
    event = normalize_suricata(SURICATA_ALERT)
    assert event is not None
    assert event.source == EventSource.SURICATA
    assert event.event_type == "alert"
    assert event.src_ip == "192.168.1.100"
    assert event.dst_ip == "8.8.8.8"
    assert event.dst_port == 53
    assert event.alert is not None
    assert event.alert.signature_id == 2027757
    assert event.severity == Severity.CRITICAL  # severity=1 → critical
    assert event.community_id == "1:abc123=="
    print("✅ test_normalize_suricata_alert passed")


def test_normalize_suricata_dns():
    event = normalize_suricata(SURICATA_DNS)
    assert event is not None
    assert event.event_type == "dns"
    assert event.dns is not None
    assert event.dns.query == "evil-dga-domain.xyz"
    assert event.dns.rcode == "NXDOMAIN"
    print("✅ test_normalize_suricata_dns passed")


def test_normalize_zeek_dns():
    event = normalize_zeek(ZEEK_DNS, "dns")
    assert event is not None
    assert event.source == EventSource.ZEEK
    assert event.event_type == "dns"
    assert event.dns is not None
    assert event.dns.query == "suspicious.dga.example.com"
    assert event.dns.answers == ["1.2.3.4"]
    print("✅ test_normalize_zeek_dns passed")


def test_normalize_invalid_json():
    result = normalize_suricata("not json at all {{{")
    assert result is None
    print("✅ test_normalize_invalid_json passed")


def test_feature_extraction_alert_event():
    event = normalize_suricata(SURICATA_ALERT)
    features = extract(event)
    assert features["has_alert"] == 1
    assert features["alert_severity"] == 1
    assert features["dst_port"] == 53
    assert "hour" in features
    assert "day_of_week" in features
    print("✅ test_feature_extraction_alert_event passed")


def test_feature_extraction_dns_entropy():
    # DGA domains have high entropy
    high_entropy_domain = "xk7q2mz9v3p.dga.evil.com"
    normal_domain = "www.google.com"
    assert _entropy(high_entropy_domain) > _entropy(normal_domain)
    print("✅ test_feature_extraction_dns_entropy passed")


def test_feature_vector_length():
    event = normalize_suricata(SURICATA_ALERT)
    features = extract(event)
    # All expected keys should be present
    expected_keys = [
        "src_port", "dst_port", "protocol_id", "is_private_src", "is_private_dst",
        "has_alert", "alert_severity", "sig_id",
        "http_status", "http_resp_len", "http_method_id", "uri_len", "uri_entropy", "ua_len",
        "dns_query_len", "dns_query_entropy", "dns_subdomain_count", "dns_answer_count", "dns_rcode_id",
        "has_ja3", "sni_len", "sni_entropy",
        "hour", "day_of_week", "is_weekend",
    ]
    for key in expected_keys:
        assert key in features, f"Missing feature: {key}"
    print("✅ test_feature_vector_length passed")


if __name__ == "__main__":
    test_normalize_suricata_alert()
    test_normalize_suricata_dns()
    test_normalize_zeek_dns()
    test_normalize_invalid_json()
    test_feature_extraction_alert_event()
    test_feature_extraction_dns_entropy()
    test_feature_vector_length()
    print("\n✅ All tests passed")
