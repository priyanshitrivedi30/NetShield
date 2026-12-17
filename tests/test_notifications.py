"""
test_notifications.py — Tests for subscription matching and dispatch logic.
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

from api.dispatcher import _matches


class FakeSub:
    def __init__(self, min_severity="high", event_types=None, sources=None):
        self.min_severity = min_severity
        self.event_types = event_types or []
        self.sources = sources or []


def test_severity_filter_passes():
    sub = FakeSub(min_severity="high")
    event = {"severity": "critical", "event_type": "alert", "source": "suricata"}
    assert _matches(sub, event) is True
    print("✅ test_severity_filter_passes passed")


def test_severity_filter_blocks():
    sub = FakeSub(min_severity="high")
    event = {"severity": "low", "event_type": "flow", "source": "zeek"}
    assert _matches(sub, event) is False
    print("✅ test_severity_filter_blocks passed")


def test_event_type_filter():
    sub = FakeSub(min_severity="low", event_types=["alert"])
    assert _matches(sub, {"severity": "low", "event_type": "dns", "source": "zeek"}) is False
    assert _matches(sub, {"severity": "low", "event_type": "alert", "source": "suricata"}) is True
    print("✅ test_event_type_filter passed")


def test_source_filter():
    sub = FakeSub(min_severity="low", sources=["suricata"])
    assert _matches(sub, {"severity": "low", "event_type": "alert", "source": "zeek"}) is False
    assert _matches(sub, {"severity": "low", "event_type": "alert", "source": "suricata"}) is True
    print("✅ test_source_filter passed")


def test_empty_filters_match_all():
    sub = FakeSub(min_severity="low")  # no type/source filter
    event = {"severity": "medium", "event_type": "http", "source": "zeek"}
    assert _matches(sub, event) is True
    print("✅ test_empty_filters_match_all passed")


if __name__ == "__main__":
    test_severity_filter_passes()
    test_severity_filter_blocks()
    test_event_type_filter()
    test_source_filter()
    test_empty_filters_match_all()
    print("\n✅ All notification tests passed")
