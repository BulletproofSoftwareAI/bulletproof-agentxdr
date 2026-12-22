"""POST /v1/check: the broker's pre-decision hold check, recorded once.

The broker asks before it decides, then this node reads the decision from the
broker feed. The check answers the hold question without recording a step, so
each broker decision is one agent_event (from the feed); the check itself is a
signed ``check`` record. The feed record carries the consequence label and the
data-flow facts the broker sent, so detection on the recorded step sees them.
"""

import json

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.models import Consequence, Sensitivity, SinkTrust
from agentxdr.normalizer import from_broker_record
from agentxdr.server import build_app


def check_body(span="dcn_1", **payload):
    p = {"kind": "tool_call", "span_id": span, "tool": "get", "agent_id": "inv-1", "token_id": span,
         "scope": "get", "origin": "unknown", **payload}
    return {"category": "agent", "type": "tool_call", "source": "authz-broker",
            "timestamp": "2026-12-13T00:00:00Z", "correlation_id": "aab:inv-1", "payload": p}


def broker_record(did="dcn_1", context=None, hold=None, classification="internal"):
    rec = {"kind": "decision", "seq": 1, "decision_id": did, "ts": "2026-12-13T00:00:01Z",
           "principal": {"agent_class": "ap", "agent_version": "1", "agent_instance": "inv-1",
                         "identity": {"scheme": "did", "subject": "did:key:z", "verified": True}},
           "action": {"capability": "db.read", "verb": "get"},
           "resource": {"id": "r", "classification": classification}, "context": context or {},
           "decision": "allow", "reason": "within grant"}
    if hold is not None:
        rec["hold"] = hold
    return rec


@pytest.fixture
def node(tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    ing = add_token(cfg.tokens_path, "broker", ["ingest"])
    rd = add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    return app, TestClient(app), {"Authorization": f"Bearer {ing}"}, {"Authorization": f"Bearer {rd}"}


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")


def kinds(app):
    return [r["kind"] for r in app.state.plane.ledger]


# -- the check ------------------------------------------------------------

def test_check_holds_without_recording_a_step(node, enforce):
    app, client, ing, rd = node
    r = client.post("/v1/check", json=check_body(), headers=ing).json()
    assert r["disposition"]["action"] == "hold" and r["disposition"]["reasons"] == ["unlabeled_tool_call"]
    assert kinds(app) == ["ledger_owner", "check", "hold"]  # no agent_event
    check = json.loads(list(app.state.plane.ledger)[1]["body"])["payload"]
    assert check["span_id"] == "dcn_1" and check["consequence"] is None and check["disposition"]["action"] == "hold"
    holds = client.get("/v1/holds", headers=rd).json()["holds"]
    assert len(holds) == 1 and holds[0]["record_id"] == r["record_id"]
    counters = client.get("/v1/stats", headers=rd).json()["counters"]
    assert counters["checked"] == 1 and counters["held"] == 1


def test_check_holds_exfiltration(node, enforce):
    _, client, ing, _ = node
    r = client.post("/v1/check", json=check_body(consequence="read_only", sink_trust="untrusted",
                                                 data_sensitivity="secret"), headers=ing).json()
    assert r["disposition"]["action"] == "hold" and r["disposition"]["reasons"] == ["exfiltration"]
    assert [d["signal"] for d in r["detections"]] == ["exfiltration"]


def test_check_lets_a_labeled_read_only_call_through(node, enforce):
    app, client, ing, _ = node
    r = client.post("/v1/check", json=check_body(consequence="read_only"), headers=ing).json()
    assert r["disposition"]["action"] == "allow" and kinds(app) == ["ledger_owner", "check"]


def test_check_in_shadow_never_holds(node):
    _, client, ing, _ = node
    r = client.post("/v1/check", json=check_body(), headers=ing).json()
    assert r["disposition"]["action"] == "allow" and r["disposition"]["would_hold"] is True


def test_check_raises_no_alert_and_touches_no_session_state(node, enforce):
    app, client, ing, rd = node
    for i in range(10):
        client.post("/v1/check", json=check_body(span=f"dcn_{i}", sink_trust="untrusted",
                                                 data_sensitivity="secret"), headers=ing)
    assert client.get("/v1/alerts", headers=rd).json()["alerts"] == []
    assert "agent_event" not in kinds(app)


def test_check_needs_the_ingest_role(node):
    _, client, ing, rd = node
    assert client.post("/v1/check", json=check_body()).status_code == 401
    assert client.post("/v1/check", json=check_body(), headers=rd).status_code == 403


def test_check_refuses_a_malformed_event(node):
    _, client, ing, _ = node
    assert client.post("/v1/check", json=check_body(consequence="catastrophic"), headers=ing).status_code == 422


def test_check_then_feed_records_the_decision_once(node, enforce):
    app, client, ing, rd = node
    client.post("/v1/check", json=check_body(consequence="read_only"), headers=ing)
    app.state.plane.feeds._ingest(from_broker_record(broker_record(context={"consequence": "read_only"},
                                                                   hold={"hold": False, "reasons": []})))
    assert kinds(app).count("agent_event") == 1 and kinds(app).count("check") == 1


# -- the feed record carries the broker's labels ---------------------------

def test_feed_record_reads_the_consequence_label():
    assert from_broker_record(broker_record(context={"consequence": "irreversible"})).consequence == Consequence.irreversible
    assert from_broker_record(broker_record(context={"consequence": "read_only"})).consequence == Consequence.read_only
    assert from_broker_record(broker_record()).consequence is None


def test_an_amount_still_makes_it_financial():
    ev = from_broker_record(broker_record(context={"amount": "5.00", "consequence": "read_only"}))
    assert ev.consequence == Consequence.financial


def test_an_unknown_label_is_unlabeled_not_refused():
    # The broker validates the label; a value this release does not know is unlabeled (held), never dropped.
    assert from_broker_record(broker_record(context={"consequence": "future_class"})).consequence is None


def test_feed_record_uses_the_data_flow_the_broker_sent():
    ev = from_broker_record(broker_record(classification="restricted",
                                          hold={"hold": True, "reasons": ["exfiltration"],
                                                "sink_trust": "untrusted", "data_sensitivity": "secret"}))
    assert ev.sink_trust == SinkTrust.untrusted and ev.data_sensitivity == Sensitivity.secret


def test_feed_record_without_the_check_keeps_the_classification():
    ev = from_broker_record(broker_record(classification="internal"))
    assert ev.sink_trust is None and ev.data_sensitivity == Sensitivity.internal
    # A broker that ran the check but sent no sensitivity (an unmapped label) sends none here either.
    ev = from_broker_record(broker_record(classification="restricted", hold={"hold": False, "data_sensitivity": None}))
    assert ev.data_sensitivity is None


def test_feed_record_raises_exfiltration_from_the_broker_data_flow(node, enforce):
    app, client, _, rd = node
    rec = broker_record(classification="restricted", context={"consequence": "read_only"},
                        hold={"hold": True, "reasons": ["exfiltration"], "sink_trust": "untrusted",
                              "data_sensitivity": "secret"})
    app.state.plane.feeds._ingest(from_broker_record(rec))
    dets = [json.loads(r["body"])["payload"] for r in app.state.plane.ledger if r["kind"] == "detections"]
    assert any(d["signal"] == "exfiltration" for rec in dets for d in rec["detections"])
    assert len(client.get("/v1/alerts", headers=rd).json()["alerts"]) == 1
