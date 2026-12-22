"""DEC-07: in enforce mode, unlabeled tool calls are held for a verdict like
irreversible ones; financial steps and exfiltration are held too. Shadow mode
(the default) never holds and records what it would have held."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.detect import Engine, Judge
from agentxdr.graph import InMemoryGraph
from agentxdr.models import AgentEvent, Consequence, Identity, SpanKind
from agentxdr.normalizer import from_broker_record, from_otel_span, from_router_event
from agentxdr.respond.hold import REASONS, decide, hold_reasons
from agentxdr.server import build_app
from agentxdr._core.wire import RouterEvent

FAKE_AWS = "AKIA" + "Q" * 16  # assembled so scanners do not flag the test file


def ev(*, kind="tool_call", consequence=None, tool="search", content=None):
    attrs = {"gen_ai.operation.name": "execute_tool"}
    if content is not None:
        attrs["gen_ai.tool.call.arguments"] = content
    return AgentEvent(trace_id="trc_h", span_id="spn_h", ts="2026-12-13T00:00:00Z", kind=SpanKind(kind),
                      identity=Identity(agent_id="agent-h", token_id="tok_h"), consequence=consequence,
                      tool=tool, attrs=attrs, emitter="test")


# -- the model and normalizers no longer assume read_only -----------------

def test_model_default_is_unlabeled_not_read_only():
    assert ev().consequence is None


def test_otel_span_without_a_consequence_is_unlabeled():
    span = {"context": {"trace_id": "t", "span_id": "s"}, "start_time": "2026-12-13T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "rm"}}
    assert from_otel_span(span).consequence is None
    span["attributes"]["bulletproof.consequence"] = "read_only"
    assert from_otel_span(span).consequence == Consequence.read_only


def test_router_event_without_a_consequence_is_unlabeled():
    event = RouterEvent(category="agent", type="tool_call", source="hooks", timestamp="2026-12-13T00:00:00Z",
                        payload={"kind": "tool_call", "tool": "rm"})
    assert from_router_event(event).consequence is None


@pytest.mark.parametrize("build", [
    lambda: from_otel_span({"attributes": {"bulletproof.consequence": "catastrophic"}}),
    lambda: from_router_event(RouterEvent(category="a", type="t", source="s", timestamp="x",
                                          payload={"consequence": "catastrophic"})),
])
def test_an_unknown_consequence_value_is_still_refused(build):
    with pytest.raises(ValueError):
        build()


def test_broker_decision_without_amount_is_unlabeled_with_amount_is_financial():
    base = {"kind": "decision", "decision_id": "d1", "ts": "2026-12-13T00:00:00Z",
            "principal": {"agent_class": "c", "agent_version": "1", "agent_instance": "i"},
            "action": {"verb": "delete"}, "context": {}}
    assert from_broker_record(base).consequence is None
    assert from_broker_record({**base, "context": {"amount": 5}}).consequence == Consequence.financial


# -- the hold rule --------------------------------------------------------

def test_unlabeled_tool_call_is_held_in_enforce_mode():
    d = decide(ev(), [], enforce=True)
    assert d.held and d.action == "hold" and d.mode == "enforce" and d.inline
    assert d.reasons == ["unlabeled_tool_call"]


def test_unlabeled_tool_call_is_only_reported_in_shadow_mode():
    d = decide(ev(), [], enforce=False)
    assert not d.held and d.action == "allow" and d.mode == "shadow" and d.would_hold
    assert d.reasons == ["unlabeled_tool_call"]


@pytest.mark.parametrize("consequence", ["irreversible", "financial"])
def test_irreversible_and_financial_are_held(consequence):
    d = decide(ev(consequence=consequence), [], enforce=True)
    assert d.held and d.reasons == [consequence]


@pytest.mark.parametrize("consequence", ["read_only", "reversible"])
def test_labeled_read_only_and_reversible_proceed(consequence):
    d = decide(ev(consequence=consequence), [], enforce=True)
    assert not d.held and not d.would_hold and d.reasons == []


def test_exfiltration_is_held_even_on_a_read_only_step():
    d = decide(ev(consequence="read_only"), ["exfiltration", "secret_in_content"], enforce=True)
    assert d.held and d.reasons == ["exfiltration"]


def test_other_detections_alone_do_not_hold():
    assert hold_reasons(ev(consequence="read_only"), ["secret_in_content", "runaway_loop"]) == []


@pytest.mark.parametrize("kind", ["llm", "reason", "plan", "retrieval", "memory_read", "tool_result"])
def test_an_unlabeled_step_that_is_not_a_tool_call_is_not_held(kind):
    assert hold_reasons(ev(kind=kind), []) == []


def test_reasons_are_fixed_codes_in_a_fixed_order():
    d = decide(ev(consequence="financial"), ["exfiltration"], enforce=True)
    assert d.reasons == ["financial", "exfiltration"] and set(d.reasons) <= set(REASONS)


def test_a_step_read_from_a_feed_is_never_reported_as_held():
    d = decide(ev(), [], enforce=True, inline=False)
    assert not d.held and d.would_hold and d.inline is False and d.mode == "enforce"


def test_judge_is_told_a_step_is_unlabeled(monkeypatch):
    calls = []

    def handler(request):
        calls.append(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": '{"verdict":"benign","reasons":[],"confidence":10}'}, "prompt_eval_count": 900})

    eng = Engine(graph=InMemoryGraph(),
                 judge=Judge("http://judge.test", "m", client=httpx.Client(transport=httpx.MockTransport(handler))))
    # A credential pattern makes the step risky enough to judge.
    eng.evaluate(ev(content=f"key {FAKE_AWS}"))
    assert calls and "consequence: unlabeled" in calls[0]["messages"][1]["content"]


# -- the node -------------------------------------------------------------

def _span(span_id, consequence=None, **extra):
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "rm", "bulletproof.token_id": "tok_1",
             "bulletproof.origin": "user", **extra}
    if consequence is not None:
        attrs["bulletproof.consequence"] = consequence
    return {"context": {"trace_id": "trc_n", "span_id": span_id}, "start_time": "2026-12-13T00:00:00Z",
            "attributes": attrs}


@pytest.fixture
def node(tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    ing = add_token(cfg.tokens_path, "c", ["ingest"])
    rd = add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    return app, TestClient(app), {"Authorization": f"Bearer {ing}"}, {"Authorization": f"Bearer {rd}"}


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")


def test_enforce_holds_an_unlabeled_tool_call_and_records_it(node, enforce):
    _, client, ing, rd = node
    r = client.post("/v1/ingest/otel", json=_span("s1"), headers=ing).json()
    assert r["disposition"] == {"action": "hold", "mode": "enforce", "inline": True, "would_hold": True,
                                "reasons": ["unlabeled_tool_call"]}
    holds = client.get("/v1/holds", headers=rd).json()["holds"]
    assert len(holds) == 1 and holds[0]["record_id"] == r["record_id"] and holds[0]["action"] == "hold"
    assert holds[0]["agent_id"] == "unknown" and holds[0]["trace_id"] == "trc_n"
    assert client.get("/v1/stats", headers=rd).json()["counters"]["held"] == 1
    assert client.get("/v1/ledger/verify", headers=rd).json()["intact"] is True


def test_enforce_holds_exfiltration_on_a_labeled_read_only_call(node, enforce):
    _, client, ing, _ = node
    r = client.post("/v1/ingest/otel", json=_span("s2", "read_only", **{"bulletproof.sink_trust": "untrusted",
                                                                       "bulletproof.data_sensitivity": "secret"}),
                    headers=ing).json()
    assert r["disposition"]["action"] == "hold" and r["disposition"]["reasons"] == ["exfiltration"]


def test_enforce_lets_a_labeled_read_only_call_through_without_a_hold_record(node, enforce):
    _, client, ing, rd = node
    r = client.post("/v1/ingest/otel", json=_span("s3", "read_only"), headers=ing).json()
    assert r["disposition"]["action"] == "allow" and r["disposition"]["reasons"] == []
    assert client.get("/v1/holds", headers=rd).json()["holds"] == []


def test_router_ingest_holds_an_unlabeled_tool_call(node, enforce):
    _, client, ing, _ = node
    body = {"category": "agent", "type": "tool_call", "source": "hooks", "timestamp": "2026-12-13T00:00:00Z",
            "payload": {"kind": "tool_call", "tool": "rm", "origin": "user", "token_id": "tok_1"}}
    r = client.post("/v1/ingest/router", json=body, headers=ing).json()
    assert r["disposition"]["action"] == "hold" and r["disposition"]["reasons"] == ["unlabeled_tool_call"]


def test_shadow_is_the_default_and_never_holds(node, monkeypatch):
    monkeypatch.delenv("AGENTXDR_MODE", raising=False)
    monkeypatch.delenv("AGENTDR_MODE", raising=False)
    _, client, ing, rd = node
    r = client.post("/v1/ingest/otel", json=_span("s4"), headers=ing).json()
    assert r["disposition"] == {"action": "allow", "mode": "shadow", "inline": True, "would_hold": True,
                                "reasons": ["unlabeled_tool_call"]}
    holds = client.get("/v1/holds", headers=rd).json()["holds"]
    assert len(holds) == 1 and holds[0]["action"] == "allow" and holds[0]["would_hold"] is True
    counters = client.get("/v1/stats", headers=rd).json()["counters"]
    assert counters["would_hold"] == 1 and "held" not in counters


def test_a_feed_pulled_step_is_counted_but_not_held_or_recorded_as_a_hold(node, enforce):
    app, client, _, rd = node
    plane = app.state.plane
    record = {"kind": "decision", "decision_id": "d9", "ts": "2026-12-13T00:00:00Z",
              "principal": {"agent_class": "c", "agent_version": "1", "agent_instance": "i"},
              "action": {"verb": "delete"}, "context": {}}
    plane.feeds._ingest(from_broker_record(record))
    # It already happened, and the broker's pre-decision check records its hold.
    assert client.get("/v1/holds", headers=rd).json()["holds"] == []
    assert client.get("/v1/stats", headers=rd).json()["counters"]["feed_would_hold"] == 1


def test_holds_endpoint_needs_reader_role(node):
    _, client, ing, rd = node
    assert client.get("/v1/holds").status_code == 401
    assert client.get("/v1/holds", headers=ing).status_code == 403
    assert client.get("/v1/holds", headers=rd).status_code == 200
