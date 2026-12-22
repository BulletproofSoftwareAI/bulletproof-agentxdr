"""How the labels of a step are read, and the promise of enforce mode:

An inline step in the documented format is held when it is a tool call without a valid consequence; a step
with a missing or unknown kind that names a tool counts as one."""

import json

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.collector.feeds import FeedPuller
from agentxdr.config import Config
from agentxdr.models import SpanKind
from agentxdr.normalizer import from_broker_record
from agentxdr.normalizer.schema import _OTEL_OP_KIND
from agentxdr.replay import replay_rows
from agentxdr.server import build_app
from test_feeds import FakeRouter, client_for, decision, routing_row

BASE = {"kind": "tool_call", "tool": "mail", "token_id": "t", "consequence": "reversible"}
# field: a step in which the right value has an effect, the value, the signal (None: only the hold)
FIELDS = {
    "kind": ({"token_id": "t"}, "tool_call", None),
    "origin": ({**BASE, "consequence": "irreversible"}, "tool_content", "indirect_injection"),
    "consequence": ({**BASE, "origin": "tool_content"}, "irreversible", "indirect_injection"),
    "sink_trust": ({**BASE, "data_sensitivity": "secret"}, "untrusted", "exfiltration"),
    "data_sensitivity": ({**BASE, "sink_trust": "untrusted"}, "secret", "exfiltration"),
}
OPS = {"tool_call": "execute_tool", "llm": "chat", "retrieval": "embeddings", "a2a": "invoke_agent", "session": "create_agent"}
SPELL = {"as is": str, "upper": str.upper, "title": str.title, "spaces": lambda v: f" {v}\t"}


class Node:
    def __init__(self, tmp_path):
        cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None)
        self.h = {"Authorization": f"Bearer {add_token(cfg.tokens_path, 'c', ['ingest'])}"}
        app = build_app(cfg)
        self.c, self.plane, self.n = TestClient(app), app.state.plane, 0

    def send(self, way, step):
        """One step in the documented format of ``way``, in a session of its own."""
        self.n += 1
        if way == "otel":
            names = {"tool": "gen_ai.tool.name", "kind": "gen_ai.operation.name"}
            return self.span({names.get(k, k if "." in k else f"bulletproof.{k}"): v for k, v in step.items()})
        return self.c.post("/v1/check" if way == "check" else "/v1/ingest/router", headers=self.h, json={
            "category": "agent", "type": "x", "source": "s", "timestamp": "2026-12-22T10:00:00Z",
            "correlation_id": f"t{self.n}", "payload": step})

    def span(self, attrs, **more):
        return self.c.post("/v1/ingest/otel", headers=self.h,
                           json={"name": "x", "attributes": attrs, "context": {"trace_id": f"t{self.n}"}, **more})

    def records(self, kind):
        return [json.loads(r["body"])["payload"] for r in self.plane.ledger if r["kind"] == kind]

    def notices(self):
        return [a for a in self.records("alert") if a["signals"] == ["unknown_field_value"]]


@pytest.fixture
def node(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    return Node(tmp_path)


def action(r):
    assert r.status_code == 200, r.text
    return r.json()["disposition"]["action"]


def pull(node, tmp_path, rows):
    p = FeedPuller(lambda e: node.plane.ingest(e, inline=False), tmp_path / "feeds.json", verdict=node.plane.record_verdict,
                   unreadable=node.plane.record_unreadable_rows)
    p.add_router(client_for(FakeRouter(rows)), "http://feed.test", None)
    p.run_once()
    return p.stats()["event_router"]


WAYS = pytest.mark.parametrize("way", ["router", "check", "otel"])


# -- the promise --------------------------------------------------------------------------------------

@WAYS
@pytest.mark.parametrize("spell", SPELL)
def test_a_tool_call_is_held_unless_it_has_a_consequence_that_lets_it_pass(node, way, spell):
    kind = SPELL[spell](OPS["tool_call"] if way == "otel" else "tool_call")
    for step in ({"kind": kind}, {"kind": kind, "tool": "mail"}):
        assert action(node.send(way, step)) == "hold"
        for label, answer in (("read_only", "allow"), ("reversible", "allow"), ("irreversible", "hold"), ("financial", "hold")):
            assert action(node.send(way, {**step, "consequence": SPELL[spell](label)})) == answer
    assert not node.notices()


@WAYS
@pytest.mark.parametrize("kind", [None, "", " ", 0, "missing", "tool-call", "function_call", "Deployment", 5, "tool"])
def test_a_missing_or_unknown_kind_that_names_a_tool_counts_as_a_tool_call(node, way, kind):
    step = {"tool": "mail", "token_id": "t", **({} if kind == "missing" else {"kind": kind})}
    r = node.send(way, step)
    assert action(r) == "hold" and r.json()["disposition"]["reasons"] == ["unlabeled_tool_call"]
    assert action(node.send(way, {**step, "consequence": "read_only"})) == "allow"
    assert len(node.notices()) == (kind in ("tool-call", "function_call", "Deployment", 5, "tool"))
    if way != "check":  # held, and recorded as before
        assert {(e["kind"], e["tool"]) for e in node.records("agent_event")} == {("reason", "mail")}


@pytest.mark.parametrize("way", ["router", "check"])
def test_a_verb_names_a_tool_and_a_kind_may_be_a_list(node, way):
    assert action(node.send(way, {"verb": "mail"})) == "hold"
    assert action(node.send(way, {"tool": "mail", "kind": ["tool_call"]})) == "hold"


@WAYS
@pytest.mark.parametrize("kind", [k.value for k in SpanKind if k != SpanKind.tool_call])
def test_a_step_of_another_known_kind_is_as_before_with_or_without_a_tool(node, way, kind):
    if way == "otel" and kind not in OPS:
        pytest.skip("no OTel operation of this kind")
    given = OPS[kind] if way == "otel" else kind
    for tool in ({}, {"tool": "mail"}):
        for spell in SPELL.values():
            assert action(node.send(way, {"kind": spell(given), "token_id": "t", **tool})) == "allow"
    assert {r["kind"] for r in node.records("check" if way == "check" else "agent_event")} == {kind}
    assert not node.notices() and not node.records("unread_field")


@WAYS
def test_a_step_that_names_no_tool_is_as_before(node, way):
    for step in ({}, {"token_id": "t"}, {"kind": "Deployment"}, {"payload": "hello"}, {"kind": OPS["llm"] if way == "otel" else "llm", "attributes": []}):
        for _ in range(5):
            assert action(node.send(way, step)) == "allow"
    assert not node.notices() and node.plane.engine.counters["unread_field"] == 5  # recorded and counted, no alert


def test_a_tool_name_that_is_no_text_is_refused_as_before(node):
    for tool in (["mail"], {"name": "mail"}, 5, True):
        assert {node.send(way, {"tool": tool}).status_code for way in ("router", "check", "otel")} == {422}


@pytest.mark.parametrize("body", [
    {"resourceSpans": [{"scopeSpans": []}]}, {"resource_spans": []}, {"scopeSpans": [], "attributes": {}}, {"spans": [{}]},
    {"name": "x", "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}}]},
    {"name": "x", "attributes": [["gen_ai.operation.name", "execute_tool"]]}])
def test_an_otlp_export_or_attribute_list_is_refused_with_a_clear_message(node, body):
    r = node.c.post("/v1/ingest/otel", headers=node.h, json=body)
    assert r.status_code == 422 and "one span per request" in r.text and "as an object" in r.text
    assert not node.records("agent_event")
    assert node.span([]).status_code == 200  # an empty list loses nothing


# -- the labels ----------------------------------------------------------------------------------------

@WAYS
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("spell", SPELL)
def test_another_spelling_of_a_known_value_counts(node, way, field, spell):
    step, value, signal = FIELDS[field]
    if way == "otel":
        step, value = {**step, **({"kind": "execute_tool"} if "kind" in step else {})}, OPS.get(value, value)
    r = node.send(way, {**step, field: SPELL[spell](value)})
    assert action(r) == "hold"
    assert signal is None or signal in {d["signal"] for d in r.json()["detections"]}
    assert not node.records("unread_field")


@pytest.mark.parametrize("way", ["router", "check"])
def test_of_two_labels_the_stricter_counts(node, way):
    step = {"kind": "tool_call", "tool": "mail", "token_id": "t"}
    for a, b in (("consequence", "bulletproof.consequence"), ("bulletproof.consequence", "consequence")):
        assert action(node.send(way, {**step, a: "read_only", b: "irreversible"})) == "hold"
        assert action(node.send(way, {**step, a: "read_only", b: "reversible"})) == "allow"
        assert action(node.send(way, {**step, a: "read_only"})) == "allow"
        data = {"data_sensitivity": "public", "bulletproof.data_sensitivity": "secret", "sink_trust": "untrusted", "bulletproof.sink_trust": "trusted"}
        assert [d["signal"] for d in node.send(way, {**step, a: "read_only", **data}).json()["detections"]] == ["exfiltration"]
    for origins in (("user", "tool_content"), ("tool_content", "unknown")):
        r = node.send(way, {**step, "consequence": "irreversible", "origin": origins[0], "bulletproof.origin": origins[1]})
        assert "indirect_injection" in {d["signal"] for d in r.json()["detections"]}


@WAYS
@pytest.mark.parametrize("field", ["origin", "consequence"])
def test_an_unknown_origin_or_consequence_is_refused_as_before(node, way, field):
    assert node.send(way, {**FIELDS[field][0], field: "what-ever"}).status_code == 422
    if way != "otel":  # under its second name it is no label
        assert action(node.send(way, {**BASE, f"bulletproof.{field}": "what-ever"})) == "allow"
        assert action(node.send(way, {"kind": "tool_call", f"bulletproof.{field}": "what-ever"})) == "hold"
        assert len(node.notices()) == 1


@WAYS
@pytest.mark.parametrize("field", ["kind", "sink_trust", "data_sensitivity"])
def test_an_unknown_value_is_recorded_and_reported_in_groups(node, way, field):
    now = [1_000_000.0]
    node.plane._clock = lambda: now[0]
    step = {**({"tool": "mail"} if field == "kind" else {}), field: "what-ever"}
    for _ in range(200):
        node.send(way, step)
    name = "gen_ai.operation.name" if (way, field) == ("otel", "kind") else field
    if way == "check":
        assert {tuple(r["unread_fields"]) for r in node.records("check")} == {(name,)}
    else:
        assert [r["fields"] for r in node.records("unread_field")] == [[name]] * 200
    first, = node.notices()
    assert first["severity"] == "medium" and name in first["detections"][0]["note"]
    now[0] += 3600
    node.send(way, step)
    assert "200 steps" in node.notices()[1]["detections"][0]["note"] and len(node.notices()) == 2
    now[0] -= 86_400  # a clock set back does not silence it
    node.send(way, step)
    assert len(node.notices()) == 3
    assert "what-ever" not in "".join(r["body"] for r in node.plane.ledger if r["kind"] in ("alert", "unread_field"))


@pytest.mark.parametrize("value", [None, "", " "])
def test_an_empty_value_is_no_value(node, value):
    assert action(node.send("router", {**BASE, "sink_trust": value})) == "allow" and not node.records("unread_field")


def test_an_error_in_the_report_does_not_lose_the_hold(node, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("the alert failed")
    monkeypatch.setattr(node.plane, "_alert_notice", broken)
    with pytest.raises(RuntimeError):
        node.send("check", {"tool": "mail", "kind": "what-ever"})
    assert len(node.records("check")) == len(node.records("hold")) == 1


# -- feeds, ledger --------------------------------------------------------------------------------------

def test_the_broker_s_hold_is_read_the_same_way_and_its_own_classes_are_no_fault():
    row = decision(1, "d1", classification="Confidential")
    assert from_broker_record(row).unread == []  # the policy's own word
    row["hold"] = {"sink_trust": "Untrusted", "data_sensitivity": " Secret "}
    e = from_broker_record(row)
    assert (e.sink_trust.value, e.data_sensitivity.value, e.unread) == ("untrusted", "secret", [])
    row["hold"] = {"sink_trust": "what-ever"}
    row["context"]["consequence"] = "Irreversible"
    e = from_broker_record(row)
    assert (e.consequence.value, e.unread) == ("irreversible", ["sink_trust"])


def test_pulled_rows_of_other_senders_are_as_before(node, tmp_path):
    stats = pull(node, tmp_path, [
        routing_row(1, {"tool": "x"}, type_="x"), routing_row(2, {"tool": "x", "kind": "Deployment"}, type_="x"),
        routing_row(3, {"kind": 3}, type_="x"), routing_row(4, {"session_id": "s", "tool_name": "Bash"}, type_="dispatch"),
        routing_row(5, {"origin": "web"}, type_="session")])
    assert (stats["ingested"], stats["foreign"]) == (4, 1)
    assert node.plane.engine.counters["feed_would_hold"] == 0 and node.plane.engine.counters["unread_field"] == 0
    assert not node.records("hold") and not node.records("alert") and not node.records("unread_field")


@pytest.mark.parametrize("kind, unreadable", [("tool_call", 1), ("Tool_Call", 1), (" llm ", 1), ("Deployment", 0), (None, 0)])
def test_a_pulled_step_with_a_refused_label_is_unreadable_in_any_spelling_of_its_kind(node, tmp_path, kind, unreadable):
    stats = pull(node, tmp_path, [routing_row(1, {"kind": kind, "tool": "m", "origin": "web"}, type_="x")])
    assert (stats["unreadable"], stats["foreign"]) == (unreadable, 1 - unreadable)
    assert len(node.records("feed_skip")) == len(node.records("alert")) == unreadable


def test_the_ledger_keeps_none_of_it_and_replays(node):
    node.send("router", {"tool": "mail", "kind": "what-ever"})
    step, = node.records("agent_event")
    assert not {"unread", "unsaid_tool_call"} & step.keys()
    assert node.plane.ledger.verify(node.plane.key.public_hex()) is None
    assert replay_rows([dict(r) for r in node.plane.ledger], node.plane.key.public_hex()).reproduced


def test_every_known_value_is_its_own_lowered_form():
    assert all(k == k.strip().lower() for k in [*(k.value for k in SpanKind), *_OTEL_OP_KIND])
