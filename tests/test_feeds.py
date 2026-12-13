"""Feed pullers: the broker's decision feed and event-router's routing log.

The fakes answer in each service's real wire shape: the broker's
``GET /v1/feed`` returns ``{"records": [...], "next_after_seq": N}`` and
event-router's ``GET /events`` returns ``{"events": [...], "count": n}``.
"""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.collector.feeds import FeedPuller
from agentxdr.collector.sources import fetch_broker_feed, fetch_router_log
from agentxdr.config import Config
from agentxdr.models import Consequence, Origin
from agentxdr.normalizer import from_broker_record, from_routing_row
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
        return httpx.Response(200, json={"records": page, "next_after_seq": page[-1]["seq"] if page else after})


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
        return httpx.Response(200, json={"events": page, "count": len(page)})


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
