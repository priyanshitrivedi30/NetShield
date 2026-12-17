"""eve.json parsing and storing."""
import asyncio
import json

from eve_tailer import handle_line, parse_eve_line, save_event

ALERT = json.dumps({
    "timestamp": "2026-06-06T06:05:03.404551+0000", "event_type": "alert",
    "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9", "src_port": 4444, "dest_port": 80,
    "proto": "TCP", "community_id": "1:abc=",
    "alert": {"signature_id": 9001020, "signature": "SQL Injection Attempt",
              "category": "Web Application Attack", "severity": 1, "action": "allowed"},
    "http": {"hostname": "backend", "url": "/?q=1+UNION+SELECT", "http_method": "GET", "status": 200},
}) + "\n"


def test_alert_is_parsed():
    e = parse_eve_line(ALERT)
    assert e["severity"] == "critical" and e["src_ip"] == "10.0.0.5" and e["dst_port"] == 80
    assert e["alert_data"]["signature"] == "SQL Injection Attempt"
    assert e["http_data"]["uri"] == "/?q=1+UNION+SELECT" and e["community_id"] == "1:abc="


def test_same_line_gives_same_id():
    assert parse_eve_line(ALERT)["id"] == parse_eve_line(ALERT)["id"]


def test_garbage_and_irrelevant_events_ignored():
    assert parse_eve_line("not json") is None
    assert parse_eve_line(json.dumps({"event_type": "stats"})) is None
    assert parse_eve_line(json.dumps({"event_type": "dns"})) is None


def test_alert_saved_once_even_if_read_twice(session_factory):
    async def run():
        await handle_line(ALERT)
        await handle_line(ALERT)                      # e.g. backend restarted and re-read the log
        from sqlalchemy import func, select
        from models import NetworkEventModel
        async with session_factory() as db:
            return (await db.execute(select(func.count()).select_from(NetworkEventModel))).scalar_one()
    assert asyncio.run(run()) == 1


def test_flow_events_are_not_stored(session_factory):
    flow = json.dumps({"event_type": "flow", "timestamp": "2026-06-06T06:05:03.404551+0000",
                       "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9", "proto": "TCP"}) + "\n"

    async def run():
        await handle_line(flow)
        from sqlalchemy import func, select
        from models import NetworkEventModel
        async with session_factory() as db:
            return (await db.execute(select(func.count()).select_from(NetworkEventModel))).scalar_one()
    assert asyncio.run(run()) == 0
