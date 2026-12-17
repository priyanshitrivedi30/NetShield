"""Alerts API: auth required, filtering, stats, acknowledge."""
import asyncio
import json

from eve_tailer import handle_line


def _alert(sig, sev, ip):
    return json.dumps({
        "timestamp": "2026-06-06T06:05:03.404551+0000", "event_type": "alert",
        "src_ip": ip, "dest_ip": "10.0.0.9", "src_port": 1000, "dest_port": 80, "proto": "TCP",
        "alert": {"signature": sig, "severity": sev, "category": "x", "action": "allowed"},
    }) + "\n"


def _fill(lines):
    async def run():
        for line in lines:
            await handle_line(line)
    asyncio.run(run())


def test_alerts_require_login(client):
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts/stats").status_code == 401


def test_list_filter_stats_and_ack(client, token, session_factory):
    _fill([_alert("Scan", 3, "1.1.1.1"), _alert("SQLi", 1, "2.2.2.2"), _alert("XSS", 2, "3.3.3.3")])

    all_alerts = client.get("/api/alerts", headers=token).json()
    assert len(all_alerts) == 3

    crit = client.get("/api/alerts?severity=critical", headers=token).json()
    assert [a["alert_data"]["signature"] for a in crit] == ["SQLi"]

    stats = client.get("/api/alerts/stats", headers=token).json()
    assert stats["total"] == 3 and stats["by_severity"] == {"medium": 1, "critical": 1, "high": 1}

    r = client.patch(f"/api/alerts/{crit[0]['id']}", json={"acknowledged": True}, headers=token)
    assert r.status_code == 200 and r.json()["acknowledged"] is True
    assert len(client.get("/api/alerts?acknowledged=false", headers=token).json()) == 2
