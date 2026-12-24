"""Feed pullers: the broker's decision feed and event-router's routing log.

The fakes answer in each service's real wire shape: the broker's
``GET /v1/feed`` returns ``{"records": [...], "next_after_seq": N}`` and
event-router's ``GET /events`` returns ``{"events": [...], "count": n}``.
"""

import json
import sqlite3
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.alerts import Alerter
from agentxdr.auth import add_token
from agentxdr.collector.feeds import FeedPuller
from agentxdr.collector.sources import fetch_broker_feed, fetch_router_log
from agentxdr.config import Config
from agentxdr.models import Consequence, Origin
from agentxdr.normalizer import from_broker_record, from_routing_row
from agentxdr.replay import replay_rows
from agentxdr.respond.verdicts import BrokerVerdict
from agentxdr.server import Plane, build_app


def decision(seq, did, instance="inv-1", verb="pay", amount=None, tainted=False, chain=(), classification="internal"):
    return {"kind": "decision", "seq": seq, "decision_id": did, "ts": f"2026-12-11T00:00:{seq:02d}Z",
            "principal": {"agent_class": "ap-clerk", "agent_version": "1", "agent_instance": instance,
                          "identity": {"scheme": "spiffe", "subject": "spiffe://x/ap", "verified": True}},
            "delegation_chain": list(chain), "surface": "a2a",
            "action": {"capability": "payments", "verb": verb},
            "resource": {"id": "inv:1", "classification": classification},
            "context": {"amount": amount, "tainted": tainted or None},
            "decision": "allow", "reason": "ok", "policy_version": "p1", "mode": "enforce", "pep": "gw"}


def routing_row(i, payload, correlation="trc_r", category="agent", type_="tool_call"):
    return {"id": i, "event_id": f"evt_{i}", "correlation_id": correlation, "category": category, "type": type_,
            "matched_rules": "[]", "consumers_targeted": "[]", "delivery_status": "[]", "routing_latency_ms": 1.0,
            "timestamp": f"2026-12-11T00:01:{i:02d}Z", "payload_json": json.dumps(payload) if payload is not None else None}


class FakeBroker:
    def __init__(self, records):
        self.records = records
        self.requests = []
        self.down = False

    def __call__(self, request):
        self.requests.append(request)
        if self.down:
            return httpx.Response(503)
        assert request.url.path == "/v1/feed"
        after = int(request.url.params["after_seq"])
        limit = int(request.url.params["limit"])
        page = [r for r in self.records if r["seq"] > after][:limit]
        return httpx.Response(200, content=json.dumps({"records": page, "next_after_seq": page[-1]["seq"] if page else after}))


class FakeRouter:
    def __init__(self, rows):
        self.rows = rows
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        assert request.url.path == "/events"
        after = int(request.url.params["after_id"])
        limit = int(request.url.params["limit"])
        page = [r for r in self.rows if r["id"] > after][:limit]
        return httpx.Response(200, content=json.dumps({"events": page, "count": len(page)}))


def client_for(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


# -- sources -------------------------------------------------------------------

def test_broker_feed_uses_after_seq_bearer_and_records_shape():
    fake = FakeBroker([decision(1, "d1"), decision(2, "d2")])
    records, nxt = fetch_broker_feed(client_for(fake), "http://broker.test/", "t0k", after_seq=0, limit=10)
    assert [r["decision_id"] for r in records] == ["d1", "d2"] and nxt == 2
    assert dict(fake.requests[0].url.params) == {"after_seq": "0", "limit": "10"}
    assert fake.requests[0].headers["authorization"] == "Bearer t0k"


def test_feed_without_its_list_is_an_error_not_an_empty_page():
    # The Phase-0 poller read a key the broker never sends and silently saw nothing.
    c = client_for(lambda r: httpx.Response(200, json={"events": []}))
    with pytest.raises(ValueError):
        fetch_broker_feed(c, "http://broker.test", None, 0)
    c = client_for(lambda r: httpx.Response(200, json={"records": []}))
    with pytest.raises(ValueError):
        fetch_router_log(c, "http://router.test", None, 0)


def test_router_log_uses_after_id_and_bearer():
    fake = FakeRouter([routing_row(5, {"kind": "tool_call"})])
    rows, nxt = fetch_router_log(client_for(fake), "http://router.test", "rt", after_id=4)
    assert nxt == 5 and rows[0]["event_id"] == "evt_5"
    assert fake.requests[0].url.params["after_id"] == "4"
    assert fake.requests[0].headers["authorization"] == "Bearer rt"


# -- mapping -------------------------------------------------------------------

def test_broker_decision_maps_to_a_tool_call_by_its_agent_instance():
    ev = from_broker_record(decision(3, "d3", amount="120.00", tainted=True, classification="secret"))
    assert ev.trace_id == "aab:inv-1" and ev.span_id == "d3" and ev.tool == "pay"
    assert ev.identity.agent_id == "inv-1" and ev.identity.token_id == "d3" and ev.identity.scope == "pay"
    assert ev.consequence == Consequence.financial and ev.origin == Origin.tool_content
    assert ev.data_sensitivity.value == "secret" and ev.emitter == "authz-broker"
    assert ev.fingerprint == "ap-clerk@1"


def test_untainted_decision_has_unknown_origin_and_no_amount_is_unlabeled():
    # The broker record says nothing about reversibility: without an amount the
    # step is unlabeled, never assumed read-only (DEC-07).
    ev = from_broker_record(decision(4, "d4"))
    assert ev.origin == Origin.unknown and ev.consequence is None


@pytest.mark.parametrize("kind", ["control", "observation"])
def test_non_decision_records_are_not_agent_steps(kind):
    assert from_broker_record({"kind": kind, "seq": 1, "decision_id": "c1", "ts": "2026-12-11T00:00:00Z"}) is None


def test_delegation_names_the_parent_decisions_agent():
    agents = {"d1": "planner-7"}
    ev = from_broker_record(decision(2, "d2", instance="worker-3", chain=["d1"]), agent_of=agents.get)
    assert ev.identity.delegated_by == "planner-7" and ev.parent_span_id == "d1"
    ev = from_broker_record(decision(3, "d3", instance="worker-3", chain=["d-unknown"]), agent_of=agents.get)
    assert ev.identity.delegated_by is None


def test_routing_row_maps_payload_and_records_event_router_as_emitter():
    ev = from_routing_row(routing_row(1, {"kind": "tool_call", "tool": "send_email", "origin": "tool_content",
                                          "consequence": "irreversible", "agent_id": "mailer"}))
    assert ev.trace_id == "trc_r" and ev.tool == "send_email" and ev.emitter == "event-router"
    assert ev.origin == Origin.tool_content and ev.consequence == Consequence.irreversible
    assert ev.identity.agent_id == "mailer"


# -- the puller ----------------------------------------------------------------

@pytest.fixture
def plane(tmp_path):
    return Plane(Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None))


def ledger_kinds(plane):
    return [r["kind"] for r in plane.ledger]


def test_puller_ingests_both_feeds_and_detects(plane, tmp_path):
    broker = FakeBroker([decision(i, f"d{i}") for i in range(1, 4)] + [{"kind": "control", "seq": 4,
                                                                           "decision_id": "c4", "ts": "2026-12-11T00:00:04Z"}])
    router = FakeRouter([routing_row(1, {"kind": "tool_call", "tool": "wire", "origin": "tool_content",
                                         "consequence": "financial", "token_id": "tok", "scope": "wire"})])
    puller = FeedPuller(plane.ingest, tmp_path / "feeds.json")
    puller.add_broker(client_for(broker), "http://broker.test", "b")
    puller.add_router(client_for(router), "http://router.test", "r")
    puller.run_once()
    st = puller.stats()
    assert st["broker"]["ingested"] == 3 and st["broker"]["ignored"] == 1 and st["broker"]["cursor"] == 4
    assert st["event_router"]["ingested"] == 1 and st["event_router"]["cursor"] == 1
    assert ledger_kinds(plane).count("agent_event") == 4
    # The tool-content financial step from event-router is a tier-1 injection-by-provenance.
    dets = [json.loads(r["body"])["payload"] for r in plane.ledger if r["kind"] == "detections"]
    assert any(d["signal"] == "indirect_injection" for rec in dets for d in rec["detections"])
    assert plane.ledger.verify(plane.key.public_hex()) is None


def test_cursor_survives_a_restart_so_nothing_is_ingested_twice(plane, tmp_path):
    broker = FakeBroker([decision(i, f"d{i}") for i in range(1, 3)])
    state = tmp_path / "feeds.json"
    p1 = FeedPuller(plane.ingest, state)
    p1.add_broker(client_for(broker), "http://broker.test", None)
    p1.run_once()
    assert json.loads(state.read_text()) == {"broker": 2}
    broker.records.append(decision(3, "d3"))
    p2 = FeedPuller(plane.ingest, state)  # a restart: a new puller over the same state file
    p2.add_broker(client_for(broker), "http://broker.test", None)
    p2.run_once()
    assert broker.requests[-2].url.params["after_seq"] == "2"
    assert ledger_kinds(plane).count("agent_event") == 3


def test_pages_until_drained(plane, tmp_path):
    broker = FakeBroker([decision(i, f"d{i}", instance=f"i{i}") for i in range(1, 251)])
    p = FeedPuller(plane.ingest, tmp_path / "feeds.json")
    p.add_broker(client_for(broker), "http://broker.test", None)
    p.run_once()
    assert p.stats()["broker"]["ingested"] == 250 and p.cursor("broker") == 250


def test_bad_rows_are_skipped_and_counted_not_fatal(plane, tmp_path):
    # An unknown enum fails to map; an empty payload is still a (default) step.
    router = FakeRouter([routing_row(1, {"origin": "martians"}), routing_row(2, None),
                         routing_row(3, {"kind": "tool_call"})])
    p = FeedPuller(plane.ingest, tmp_path / "feeds.json")
    p.add_router(client_for(router), "http://router.test", None)
    p.run_once()
    st = p.stats()["event_router"]
    assert st["skipped"] == 1 and st["ingested"] == 2 and st["cursor"] == 3 and st["errors"] == 0


def test_a_down_feed_is_counted_and_does_not_stop_the_other(plane, tmp_path):
    broker = FakeBroker([decision(1, "d1")])
    broker.down = True
    router = FakeRouter([routing_row(1, {"kind": "tool_call"})])
    p = FeedPuller(plane.ingest, tmp_path / "feeds.json")
    p.add_broker(client_for(broker), "http://broker.test", None)
    p.add_router(client_for(router), "http://router.test", None)
    p.run_once()
    st = p.stats()
    assert st["broker"]["errors"] == 1 and st["broker"]["last_error"] == "HTTPStatusError" and st["broker"]["cursor"] == 0
    assert st["event_router"]["ingested"] == 1
    broker.down = False
    p.run_once()
    assert p.stats()["broker"]["ingested"] == 1 and p.stats()["broker"]["last_error"] is None


def test_ingest_failure_keeps_the_cursor_before_the_failed_row(plane, tmp_path):
    broker = FakeBroker([decision(i, f"d{i}") for i in range(1, 4)])
    calls = []

    def flaky(event):
        calls.append(event.span_id)
        if event.span_id == "d2" and calls.count("d2") == 1:
            raise RuntimeError("disk full")
        return plane.ingest(event)

    p = FeedPuller(flaky, tmp_path / "feeds.json")
    p.add_broker(client_for(broker), "http://broker.test", None)
    p.run_once()
    assert p.cursor("broker") == 1 and p.stats()["broker"]["errors"] == 1
    p.run_once()
    assert calls == ["d1", "d2", "d2", "d3"] and p.cursor("broker") == 3
    assert ledger_kinds(plane).count("agent_event") == 3


def test_a_corrupt_cursor_file_starts_from_zero(plane, tmp_path):
    state = tmp_path / "feeds.json"
    state.write_text("{not json")
    p = FeedPuller(plane.ingest, state)
    assert p.cursor("broker") == 0


def test_server_starts_the_puller_and_reports_feeds_in_stats(tmp_path, monkeypatch):
    broker = FakeBroker([decision(1, "d1")])
    mock = client_for(broker)
    monkeypatch.setattr("agentxdr.server.httpx.Client", lambda **kw: mock)
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url="http://broker.test", broker_token="b",
                 feed_interval_s=0.05)
    rd = add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    with TestClient(app) as c:
        h = {"Authorization": f"Bearer {rd}"}
        for _ in range(100):
            feeds = c.get("/v1/stats", headers=h).json()["feeds"]
            if feeds["broker"]["ingested"] == 1:
                break
            import time
            time.sleep(0.02)
        assert feeds["broker"]["ingested"] == 1 and feeds["broker"]["cursor"] == 1
    assert app.state.plane.feeds._thread is None  # stopped with the app


def test_no_feed_configured_means_no_thread(tmp_path):
    app = build_app(Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None))
    with TestClient(app):
        assert app.state.plane.feeds._thread is None and app.state.plane.feeds.stats() == {}


def test_rows_at_or_below_the_cursor_are_never_ingested_again(plane, tmp_path):
    # A feed that ignores the cursor (or replays after its own restore) re-sends old rows.
    records = [decision(1, "d1"), decision(2, "d2")]
    replaying = lambda request: httpx.Response(200, json={"records": records, "next_after_seq": 2})
    p = FeedPuller(plane.ingest, tmp_path / "feeds.json")
    p.add_broker(client_for(replaying), "http://broker.test", None)
    p.run_once()
    p.run_once()
    assert ledger_kinds(plane).count("agent_event") == 2 and p.stats()["broker"]["ingested"] == 2


# -- a row that cannot be read ---------------------------------------------------------------

BAD = "x\ud800"  # a lone surrogate: JSON carries it, no signed record can


def _exfiltration(seq):
    row = decision(seq, f"d{seq}", classification="restricted", tainted=True)
    row["hold"] = {"sink_trust": "untrusted", "data_sensitivity": "sensitive"}  # what the broker's hold check sent
    return row


def _attack_after(name, bad):
    """Three rows of the feed ``name``: a harmless one, one that cannot be read, and an attack."""
    if name == "broker":
        rows = [decision(1, "d1"), decision(2, "d2"), _exfiltration(3)]
        if bad == "text":
            rows[1] = decision(2, "d2", instance=BAD)
        elif bad == "verb":
            rows[1] = decision(2, "d2", verb=BAD)
        else:
            rows[1] = {"kind": "decision", "seq": 2, "decision": 7}
        return FakeBroker(rows)
    attack = {"kind": "tool_call", "tool": "wire", "origin": "tool_content", "consequence": "financial",
              "token_id": "tok", "scope": "wire"}
    rows = [routing_row(1, {"kind": "tool_call"}), routing_row(2, {"kind": "tool_call"}), routing_row(3, attack)]
    if bad == "text":
        rows[1] = routing_row(2, {"kind": "tool_call"}, correlation=BAD)
    elif bad == "verb":
        rows[1] = routing_row(2, {"kind": "tool_call", "span_id": BAD})
    else:
        rows[1] = routing_row(2, {"kind": "tool_call", "origin": "martians"})
    return FakeRouter(rows)


def _puller(plane, tmp_path, name, source, ingest=None, clock=None):
    p = FeedPuller(ingest or (lambda e: plane.ingest(e, inline=False)), tmp_path / "feeds.json",
                   verdict=plane.record_verdict, unreadable=plane.record_unreadable_rows, clock=clock or time.time)
    (p.add_broker if name == "broker" else p.add_router)(client_for(source), "http://feed.test", None)
    plane.feeds = p
    return p


def _payloads(plane, kind):
    return [json.loads(r["body"])["payload"] for r in plane.ledger if r["kind"] == kind]


@pytest.mark.parametrize("name", ["broker", "event_router"])
@pytest.mark.parametrize("bad", ["text", "verb", "mapping"])
def test_an_unreadable_row_is_reported_and_the_attack_after_it_is_seen(plane, tmp_path, caplog, name, bad):
    # The row was tried again on every pull, so nothing after it was ever read.
    p = _puller(plane, tmp_path, name, _attack_after(name, bad))
    p.run_once()
    st = p.stats()[name]
    assert (st["cursor"], st["ingested"], st["skipped"], st["unreadable"], st["errors"]) == (3, 2, 1, 1, 0), st
    assert st["last_error"] is None
    signals = [d["signal"] for rec in _payloads(plane, "detections") for d in rec["detections"]]
    assert {"broker": "exfiltration", "event_router": "indirect_injection"}[name] in signals  # the attack in row 3
    # The row has a signed record and an alert of its own, naming the feed and the place, not the content.
    skip, = _payloads(plane, "feed_skip")
    assert (skip["feed"], skip["count"], skip["first"], skip["last"]) == (name, 1, [2], 2) and skip["errors"]
    alert, = [a for a in _payloads(plane, "alert") if a["signals"] == ["unreadable_feed_row"]]
    assert alert["severity"] == "medium" and plane.alerter.counters["alerts"] >= 2
    label = {"broker": "broker_feed", "event_router": "router_feed"}[name]
    check, = [c for c in plane.health()["checks"] if c["name"] == label]
    assert "1 unreadable row skipped, last at 2" in check["detail"], check
    public, = [c for c in plane.health(counts=False)["checks"] if c["name"] == label]
    assert "unreadable rows skipped" in public["detail"] and "2" not in public["detail"]
    assert f"{name} skipped" in caplog.text
    assert plane.ledger.verify(plane.key.public_hex()) is None
    p.run_once()  # not reported again
    assert len(_payloads(plane, "feed_skip")) == 1


def test_an_unreadable_verdict_does_not_stop_the_broker_feed(plane, tmp_path):
    verdict = {"kind": "control", "seq": 1, "decision_id": "c1", "ts": "2026-12-11T00:00:01Z"}
    p = _puller(plane, tmp_path, "broker", FakeBroker([verdict, _exfiltration(2)]))
    p._feeds[0].mapper = lambda rec, real=p._feeds[0].mapper: (
        BrokerVerdict.model_construct(decision_id=BAD) if rec["seq"] == 1 else real(rec))
    p._verdict = lambda v: plane.ledger.append("verdict", {"decision_id": v.decision_id})
    p.run_once()
    assert p.cursor("broker") == 2 and p.stats()["broker"]["unreadable"] == 1
    assert _payloads(plane, "detections")


@pytest.mark.parametrize("where", ["step", "report"])
def test_a_ledger_that_does_not_write_still_holds_the_feed(plane, tmp_path, where):
    """Only the row's own content skips it: with a full disk no step may be passed over."""
    full = [True]

    def ingest(event):
        if full[0] and where == "step":
            raise sqlite3.OperationalError("database or disk is full")
        return plane.ingest(event, inline=False)

    rows = _attack_after("broker", "text")
    p = _puller(plane, tmp_path, "broker", rows, ingest)
    if where == "report":
        real, plane.ledger.append = plane.ledger.append, lambda kind, payload: (
            (_ for _ in ()).throw(sqlite3.OperationalError("full")) if full[0] and kind == "feed_skip" else real(kind, payload))
    p.run_once()
    assert p.cursor("broker") == (0 if where == "step" else 1) and p.stats()["broker"]["errors"] == 1
    assert p.stats()["broker"]["unreadable"] == 0
    full[0] = False
    p.run_once()
    st = p.stats()["broker"]
    assert (st["cursor"], st["ingested"], st["unreadable"]) == (3, 2, 1)


def test_the_alert_of_an_unreadable_row_can_be_triaged_and_the_ledger_replays(tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    token = add_token(cfg.tokens_path, "op", ["operator", "auditor", "analyst"])
    c, h = TestClient(build_app(cfg)), {"Authorization": f"Bearer {token}"}
    plane = c.app.state.plane
    _puller(plane, tmp_path, "event_router", _attack_after("event_router", "text")).run_once()
    alert, = [a for a in c.get("/v1/alerts", headers=h).json()["alerts"] if a["signals"] == ["unreadable_feed_row"]]
    r = c.post("/v1/cases", json={"title": "t", "alert_ids": [alert["alert_id"]]}, headers=h)
    assert r.status_code == 200, r.text
    case = r.json()["case"]["case_id"]
    assert c.get(f"/v1/cases/{case}", headers=h).status_code == 200
    assert c.get(f"/v1/cases/{case}/export", headers=h).status_code == 200
    assert c.get("/v1/feed", headers=h).status_code == 200
    rows = [dict(r) for r in plane.ledger]
    assert replay_rows(rows, plane.key.public_hex()).reproduced


# -- many of them: few records and alerts, and none for events that are not ours ----------------

def _broken(i):
    return routing_row(i, {"kind": "tool_call"}, correlation=BAD)


def _notices(plane):
    alerts = [a for a in _payloads(plane, "alert") if a["signals"] == ["unreadable_feed_row"]]
    skips = _payloads(plane, "feed_skip")
    assert len(alerts) == len(skips)
    return [(a["severity"], s["count"], s["first"], s["last"]) for a, s in zip(alerts, skips)]


def test_unreadable_rows_are_one_notice_at_the_start_and_then_one_summary_an_hour(plane, tmp_path, caplog):
    now, router = [1_000_000.0], FakeRouter([_broken(1)])
    p = _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0])
    p.run_once()
    assert _notices(plane) == [("medium", 1, [1], 1)]
    for i in range(2, 10):  # one every six minutes: not many in a short time
        now[0] += 360
        router.rows.append(_broken(i))
        p.run_once()
    assert len(_notices(plane)) == 1 and p.stats()["event_router"]["unreadable"] == 9
    assert caplog.text.count("skipped record at id") == 9  # the log keeps every row
    now[0] += 720  # an hour after the first notice, without a new row
    p.run_once()
    assert _notices(plane)[1:] == [("medium", 8, [2, 3, 4, 5, 6], 9)]
    now[0] += 7200
    p.run_once()
    assert len(_notices(plane)) == 2  # nothing new, nothing said
    router.rows.append(_broken(10))
    p.run_once()
    assert _notices(plane)[2:] == [("medium", 1, [10], 10)]  # it starts again


def test_many_unreadable_rows_in_a_short_time_are_high_at_once_and_still_few_records(plane, tmp_path):
    now, router = [1_000_000.0], FakeRouter([_broken(i) for i in range(1, 1501)])
    p = _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0])
    p.run_once()
    assert _notices(plane) == [("medium", 1, [1], 1), ("high", 19, [2, 3, 4, 5, 6], 20)]
    assert p.stats()["event_router"]["unreadable"] == 1500
    now[0] += 3600
    p.run_once()
    assert _notices(plane)[2:] == [("high", 1480, [21, 22, 23, 24, 25], 1500)]
    assert len(_payloads(plane, "feed_skip")) == 3


def test_a_flood_right_after_an_hourly_summary_does_not_wait_for_the_next(plane, tmp_path):
    now, router = [1_000_000.0], FakeRouter([_broken(1)])
    p = _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0])
    p.run_once()
    now[0] += 60
    router.rows += [_broken(i) for i in range(2, 40)]
    p.run_once()
    assert [n[0] for n in _notices(plane)] == ["medium", "high"]


def test_a_restart_neither_loses_the_rows_not_yet_reported_nor_reports_again(plane, tmp_path):
    now, router = [1_000_000.0], FakeRouter([_broken(i) for i in range(1, 6)])
    _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0]).run_once()
    now[0] += 60
    p = _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0])  # a new start
    p.run_once()
    assert len(_notices(plane)) == 1 and p.cursor("event_router") == 5
    now[0] += 3600
    p.run_once()
    assert _notices(plane)[1:] == [("medium", 4, [2, 3, 4, 5], 5)]
    # 0.4.9 keeps whole numbers from this file and ignores the rest, so the way back finds its place.
    data = json.loads((tmp_path / "feeds.json").read_text())
    assert {k: v for k, v in data.items() if isinstance(v, int)} == {"event_router": 5}


@pytest.mark.parametrize("notices", [7, [], {"event_router": 7}, {"event_router": {"count": "x", "first": 3}},
                                     {"event_router": {"sent": 9e99, "sent_high": 9e99, "flood": False, "count": 0,
                                                       "first": [], "last": 0, "errors": []}},
                                     {"event_router": {"sent": 0, "sent_high": 0, "flood": False, "count": 1,
                                                       "first": [1], "last": 1, "errors": [[]]}}])
def test_a_damaged_notice_state_does_not_stop_the_feed_or_silence_it(plane, tmp_path, notices):
    (tmp_path / "feeds.json").write_text(json.dumps({"event_router": 1, "notices": notices}))
    p = _puller(plane, tmp_path, "event_router", FakeRouter([_broken(1), _broken(2)]))
    p.run_once()
    assert p.cursor("event_router") == 2 and _notices(plane) == [("medium", 1, [2], 2)]


@pytest.mark.parametrize("text", ["[]", "7", "null", '"x"', "[" * 100_000], ids=["list", "number", "null", "text", "too deep"])
def test_a_cursor_file_that_is_not_an_object_starts_from_the_beginning(plane, tmp_path, caplog, text):
    (tmp_path / "feeds.json").write_text(text)
    p = _puller(plane, tmp_path, "event_router", FakeRouter([_broken(1), _broken(2)]))
    assert "unreadable cursor file" in caplog.text
    p.run_once()
    assert p.cursor("event_router") == 2 and json.loads((tmp_path / "feeds.json").read_text())["event_router"] == 2


def test_a_summary_the_ledger_did_not_take_is_kept(plane, tmp_path):
    now, router = [1_000_000.0], FakeRouter([_broken(1), _broken(2)])
    p = _puller(plane, tmp_path, "event_router", router, clock=lambda: now[0])
    p.run_once()
    real = plane.ledger.append
    plane.ledger.append = lambda kind, payload: (_ for _ in ()).throw(sqlite3.OperationalError("full"))
    now[0] += 3600
    p.run_once()
    assert p.stats()["event_router"]["errors"] == 1
    plane.ledger.append = real
    p.run_once()
    assert _notices(plane)[1:] == [("medium", 1, [2], 2)] and p.stats()["event_router"]["last_error"] is None


NOT_OURS = [{"origin": "github"}, {"consequence": "high"}, {"tool": {"name": "a"}}, {"scope": ["a"]}, ["a"], "text", None]
ORDINARY = [{"action": "opened", "repository": {"full_name": "a/b"}}, {"ref": "refs/heads/main", "commits": []},
            {"agent_id": 7}, {"action": {"type": "x"}}, {"session_id": 12}, {"type": "order.created", "id": 3}]


def test_events_of_other_senders_raise_no_alert(plane, tmp_path, caplog):
    """Well-formed, with one of our field names for something else, or no object at all: counted and logged only."""
    rows = [{**routing_row(i, {}), "payload_json": json.dumps(x)} for i, x in enumerate(NOT_OURS + ORDINARY, 1)]
    p = _puller(plane, tmp_path, "event_router", FakeRouter(rows))
    p.run_once()
    st = p.stats()["event_router"]
    assert (st["cursor"], st["foreign"], st["skipped"], st["unreadable"], st["ingested"]) == (13, 7, 7, 0, 6), st
    assert caplog.text.count("skipped record at id") == 7
    assert not _payloads(plane, "feed_skip") and not _payloads(plane, "alert")


@pytest.mark.parametrize("row", [
    {"payload_json": '{"origin": '}, {"payload_json": "[" * 200_000}, {"payload_json": '{"origin": ' + "9" * 5000 + "}"},
    {"payload_json": '{"origin": "\\ud800"}'}, {"payload_json": '{"origin": "github"}', "type": BAD},
    {"payload_json": '{"origin": "github"}', "category": 7},
    {"payload_json": '{"kind": "tool_call", "origin": "github"}'}, {"payload_json": '{"span_kind": "llm", "scope": ["a"]}'},
    {"payload_json": '{"bulletproof.scope": ["a"]}'}, {"payload_json": '{"gen_ai.agent.id": "a", "origin": "github"}'}])
def test_a_broken_row_or_a_broken_step_is_not_taken_for_another_sender(plane, tmp_path, row):
    p = _puller(plane, tmp_path, "event_router", FakeRouter([{**routing_row(1, {}), **row}]))
    p.run_once()
    st = p.stats()["event_router"]
    assert (st["unreadable"], st["foreign"]) == (1, 0), st
    assert _notices(plane) == [("medium", 1, [1], 1)]


def test_a_feed_that_answers_again_without_new_rows_is_well_again(plane, tmp_path):
    router = FakeRouter([routing_row(1, {"kind": "tool_call"})])
    p = _puller(plane, tmp_path, "event_router", router)
    p.run_once()
    fetch, p._feeds[0].fetch = p._feeds[0].fetch, lambda c: (_ for _ in ()).throw(ValueError("down"))
    p.run_once()
    assert p.stats()["event_router"]["last_error"] == "ValueError"
    p._feeds[0].fetch = fetch
    p.run_once()
    assert p.stats()["event_router"]["last_error"] is None


def test_an_attack_after_a_flood_of_unreadable_rows_reaches_a_webhook_that_was_stalled(tmp_path):
    back, got = threading.Event(), []

    def hook(request):
        back.wait(30)
        got.append(json.loads(request.content)["payload"]["signals"])
        return httpx.Response(200)

    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    plane = build_app(cfg).state.plane
    plane.alerter = Alerter("high", "http://hook.test", client=httpx.Client(transport=httpx.MockTransport(hook)))
    attack = {"kind": "tool_call", "tool": "wire", "origin": "tool_content", "consequence": "financial",
              "token_id": "tok", "scope": "wire"}
    _puller(plane, tmp_path, "event_router",
            FakeRouter([_broken(i) for i in range(1, 1501)] + [routing_row(1501, attack)])).run_once()
    assert plane.alerter.counters["alerts_dropped"] == 0
    back.set()
    plane.alerter.drain(20)
    assert any("indirect_injection" in s for s in got), got
    assert len(got) == 3  # the start, the flood, the attack


@pytest.mark.parametrize("error", [ValueError, KeyError, TypeError])
@pytest.mark.parametrize("where", ["graph", "engine"])
def test_a_fault_of_the_node_is_not_taken_for_an_unreadable_row(plane, tmp_path, monkeypatch, error, where):
    """The Memgraph driver raises a plain ValueError when its host is gone. The step has to wait for its detection."""
    part, name = {"graph": (plane.graph, "add_event"), "engine": (plane.engine, "evaluate")}[where]
    p = _puller(plane, tmp_path, "broker", FakeBroker([_exfiltration(1)]))
    with monkeypatch.context() as m:
        m.setattr(part, name, lambda *a, **k: (_ for _ in ()).throw(error("Cannot resolve address")))
        p.run_once()
        st = p.stats()["broker"]
        assert (st["cursor"], st["unreadable"], st["skipped"], st["errors"]) == (0, 0, 0, 1), st
        assert not _payloads(plane, "feed_skip")
        check, = [c for c in plane.health()["checks"] if c["name"] == "broker_feed"]
        assert check["status"] == "degraded"
    p.run_once()
    assert p.cursor("broker") == 1
    assert "exfiltration" in [d["signal"] for rec in _payloads(plane, "detections") for d in rec["detections"]]


def test_a_broker_record_that_comes_through_a_router_raises_no_alert(plane, tmp_path):
    """The broker can send its ledger records to a router (AAB_SIEM_URL); its principal is an object, ours is text."""
    p = _puller(plane, tmp_path, "event_router", FakeRouter([routing_row(1, decision(1, "d1"), category="authz")]))
    p.run_once()
    assert (p.stats()["event_router"]["foreign"], p.stats()["event_router"]["unreadable"]) == (1, 0)
    assert not _payloads(plane, "alert")
