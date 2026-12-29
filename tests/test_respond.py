"""C2.1: graduated playbooks. Alert-only standalone; contain at the broker only in
enforce mode with a broker link. Each playbook has a firing test and a
non-firing control."""

import hashlib
import json
import sqlite3
from collections import defaultdict

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.detect import Catalog
from agentxdr.respond.actions import Responder
from agentxdr.normalizer import from_broker_record
from agentxdr.respond.playbooks import (ACTIONS, BACKOFF_S, Link, PlaybookError, PlaybookRunner, Playbooks,
                                        attributable)
from agentxdr.server import build_app

CATALOG = Catalog.load()
PLAYBOOKS = Playbooks.load(CATALOG)
CONTAINING = {"contain-exfiltration": "exfiltration"}


class FakeResponder:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def contain(self, agent_class, reason):
        self.calls.append(("freeze", agent_class, reason))
        if self.fail:
            raise httpx.ConnectError("down")
        return {"shadow": False, "broker": {"decision_id": f"rec_freeze_{len(self.calls)}"}}

    def release(self, agent_class, reason):
        self.calls.append(("unfreeze", agent_class, reason))
        if self.fail:
            raise httpx.ConnectError("down")
        return {"broker": {"decision_id": f"rec_unfreeze_{len(self.calls)}"}}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def runner(responder=None, clock=None):
    records = []

    def append(kind, payload):
        records.append((kind, payload))
        return {"record_id": f"rec_{len(records)}"}

    counters = defaultdict(int)
    return (PlaybookRunner(PLAYBOOKS, Link(responder=responder), append, counters, clock=clock or Clock()),
            records, counters)


def det(signal, tiers=None):
    tier = CATALOG[signal].tier
    return {"signal": signal, "severity": CATALOG[signal].severity, "tier": tier, "tiers": tiers or [tier]}


def run(r, signals, *, mode="enforce", agent="agent-1", cls="class-1", alerted=True, verified=True, tiers=None):
    return r.run(record_id="rec_step", trace_id="trc_1", agent_id=agent, agent_class=cls, identity_verified=verified,
                 mode=mode, detections=[det(s, tiers) for s in signals], alerted=alerted)


# -- the content ----------------------------------------------------------

def test_every_catalog_detection_is_answered_by_a_playbook():
    covered = {s for pb in PLAYBOOKS.playbooks for s in pb.signals}
    assert covered == set(CATALOG.entries)


def test_only_exfiltration_contains_by_default():
    assert {pb.id for pb in PLAYBOOKS.playbooks if "contain" in pb.actions} == set(CONTAINING)
    assert all(pb.actions[0] == "alert" for pb in PLAYBOOKS.playbooks)


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["playbooks"][0].update(actions=["alert", "quarantine"]), "cannot run"),
    (lambda d: d["playbooks"][0].update(signals=["no_such_detection"]), "not in the detection catalog"),
    (lambda d: d["playbooks"][0].update(actions=["contain", "alert"]), "order of force"),
    (lambda d: d["playbooks"][0].update(actions=[]), "at least one action"),
    (lambda d: d["playbooks"].append(dict(d["playbooks"][0])), "duplicate"),
    (lambda d: d["playbooks"].pop(), "no playbook answers"),
    (lambda d: d.update(version=0), "version"),
    (lambda d: d["playbooks"][0].pop("signals"), "malformed"),
])
def test_bad_content_is_refused_at_load(tmp_path, mutate, message):
    import yaml
    from agentxdr.respond.playbooks import DEFAULT_PATH
    doc = yaml.safe_load(DEFAULT_PATH.read_text())
    mutate(doc)
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(PlaybookError, match=message):
        Playbooks.load(CATALOG, path)


def test_known_actions_are_alert_rollback_then_contain():
    # C2.4 added rollback, reversible, so before contain in order of force.
    assert ACTIONS == ("alert", "rollback", "contain")


# -- each playbook: a firing test and a non-firing control -----------------

@pytest.mark.parametrize("pb", PLAYBOOKS.playbooks, ids=lambda pb: pb.id)
def test_playbook_fires_on_its_signal(pb):
    r, records, _ = runner(FakeResponder())
    out = run(r, [pb.signals[0]])
    fired = [o for o in out if o["playbook"] == pb.id]
    assert len(fired) == 1
    assert [s["action"] for s in fired[0]["steps"]] == list(pb.actions)
    assert fired[0]["signals"] == [pb.signals[0]] and fired[0]["playbooks_version"] == PLAYBOOKS.version
    assert any(kind == "response" and p["playbook"] == pb.id for kind, p in records)


@pytest.mark.parametrize("pb", PLAYBOOKS.playbooks, ids=lambda pb: pb.id)
def test_playbook_does_not_fire_on_other_signals(pb):
    responder = FakeResponder()
    r, records, _ = runner(responder)
    others = [s for s in CATALOG.entries if s not in pb.signals]
    out = run(r, others)
    assert pb.id not in {o["playbook"] for o in out}
    assert pb.id not in {p["playbook"] for _, p in records}
    if pb.id in CONTAINING:
        # The control for containment: no alert-only signal freezes anyone.
        responder.calls.clear()
        alert_only = [s for s in others if s not in CONTAINING.values()]
        run(runner(responder)[0], alert_only)
        assert responder.calls == []


def test_no_detection_no_response():
    r, records, _ = runner(FakeResponder())
    assert run(r, []) == [] and records == []


# -- graduation: alert-only standalone, contain only with the link in enforce

def contain_step(out, playbook="contain-exfiltration"):
    return next(s for o in out if o["playbook"] == playbook for s in o["steps"] if s["action"] == "contain")


def test_enforce_with_a_link_freezes_the_acting_agent():
    responder = FakeResponder()
    r, _, counters = runner(responder)
    step = contain_step(run(r, ["exfiltration"]))
    # The class is what the broker bound the key to; the instance is a name the agent chose.
    assert step["outcome"] == "contained" and step["target"] == {"agent_class": "class-1"}
    assert step["agent_instance"] == "agent-1" and step["broker_record_id"] == "rec_freeze_1"
    assert responder.calls[0][:2] == ("freeze", "class-1") and "contain-exfiltration" in responder.calls[0][2]
    assert counters["contained"] == 1


def test_standalone_is_alert_only():
    r, _, counters = runner(None)
    step = contain_step(run(r, ["exfiltration"]))
    assert step["outcome"] == "not_acted" and step["why"] == ["no_broker_link"]
    assert counters["would_contain"] == 1 and counters["contained"] == 0


def test_shadow_never_calls_the_broker():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    step = contain_step(run(r, ["exfiltration"], mode="shadow"))
    assert step["outcome"] == "not_acted" and step["why"] == ["shadow"] and responder.calls == []


def test_shadow_without_a_link_names_both_reasons():
    r, _, _ = runner(None)
    assert contain_step(run(r, ["exfiltration"], mode="shadow"))["why"] == ["shadow", "no_broker_link"]


@pytest.mark.parametrize("agent", ["unknown", "unverified:agent-1", ""])
def test_an_unattributable_identity_is_never_frozen(agent):
    responder = FakeResponder()
    r, _, counters = runner(responder)
    step = contain_step(run(r, ["exfiltration"], agent=agent))
    assert step["outcome"] == "skipped" and step["why"] == ["unattributable_identity"]
    assert responder.calls == [] and counters["contain_skipped"] == 1
    assert not attributable(agent)


def test_an_identity_the_broker_did_not_verify_is_never_frozen():
    # A step posted to /v1/ingest/* names its agent in the body, unchecked.
    responder = FakeResponder()
    r, _, counters = runner(responder)
    step = contain_step(run(r, ["exfiltration"], verified=False))
    assert step["outcome"] == "skipped" and step["why"] == ["identity_not_verified"]
    assert responder.calls == [] and counters["contain_skipped"] == 1


def test_a_step_without_a_bound_class_is_never_frozen():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    step = contain_step(run(r, ["exfiltration"], cls=None))
    assert step["outcome"] == "skipped" and step["why"] == ["unattributable_identity"] and responder.calls == []


def test_a_class_longer_than_the_broker_accepts_is_skipped():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    step = contain_step(run(r, ["exfiltration"], cls="c" * 129, agent="a" * 300))
    assert step["outcome"] == "skipped" and step["why"] == ["identity_too_long"] and responder.calls == []
    assert len(step["target"]["agent_class"]) == 128 and len(step["agent_instance"]) == 200


def test_a_repeat_offender_is_frozen_again():
    # The broker's freeze is idempotent, and someone may have unfrozen it there.
    responder = FakeResponder()
    r, _, _ = runner(responder)
    run(r, ["exfiltration"])
    assert contain_step(run(r, ["exfiltration"]))["outcome"] == "contained"
    assert [c[0] for c in responder.calls] == ["freeze", "freeze"]


@pytest.mark.parametrize("tiers", [[2], [3]])
def test_only_a_tier_1_detection_on_the_step_contains(tiers):
    # Tier 2/3 rest on session state and judge input any ingest caller can feed.
    responder = FakeResponder()
    r, _, _ = runner(responder)
    step = contain_step(run(r, ["exfiltration"], tiers=tiers))
    assert step["outcome"] == "skipped" and step["why"] == ["evidence_not_deterministic"] and responder.calls == []
    assert contain_step(run(r, ["exfiltration"], tiers=[1, 3]))["outcome"] == "contained"


def test_a_failed_freeze_is_recorded_not_raised_and_backs_off():
    clock = Clock()
    responder = FakeResponder(fail=True)
    r, records, counters = runner(responder, clock)
    step = contain_step(run(r, ["exfiltration"]))
    assert step["outcome"] == "failed" and step["error"] == "ConnectError"
    assert r.link.last_ok is False and counters["contain_failed"] == 1
    assert "class-1" not in r.link.contained
    assert records[-1][0] == "response"
    assert step["pending"] is True and "class-1" in r.link.pending
    # Within the back-off window the broker is not called again; the freeze stays owed.
    clock.t += BACKOFF_S - 1
    step = contain_step(run(r, ["exfiltration"], cls="class-2"))
    assert step["error"] == "broker_backoff" and len(responder.calls) == 1
    assert set(r.link.pending) == {"class-1", "class-2"} and r.retry_pending("enforce") == []
    clock.t += 2
    # A node in shadow keeps what it owes but does not act on it.
    responder.fail = False
    assert r.retry_pending("shadow") == [] and len(responder.calls) == 1
    # After the window, in enforce, the owed freezes are retried, each as its own record.
    retried = r.retry_pending("enforce")
    assert [x["steps"][0]["outcome"] for x in retried] == ["contained", "contained"]
    assert r.link.pending == {} and r.link.contained == {"class-1", "class-2"} and r.link.failed_at is None
    assert records[-1][1]["retry"] is True


def test_retry_stops_at_the_first_failure_and_is_bounded():
    from agentxdr.respond.playbooks import RETRIES_PER_CALL
    clock = Clock()
    responder = FakeResponder(fail=True)
    r, _, _ = runner(responder, clock)
    for i in range(RETRIES_PER_CALL + 3):
        clock.t += BACKOFF_S + 1
        run(r, ["exfiltration"], cls=f"class-{i}")
    assert len(r.link.pending) == RETRIES_PER_CALL + 3
    clock.t += BACKOFF_S + 1
    before = len(responder.calls)
    assert len(r.retry_pending("enforce")) == 1 and len(responder.calls) == before + 1  # stopped at the failure
    clock.t += BACKOFF_S + 1
    responder.fail = False
    assert len(r.retry_pending("enforce")) == RETRIES_PER_CALL  # at most this many per call
    assert len(r.link.pending) == 3


def test_owed_freezes_are_capped(monkeypatch):
    import agentxdr.respond.playbooks as pbmod
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)
    r, _, counters = runner(FakeResponder(fail=True))
    for i in range(4):
        run(r, ["exfiltration"], cls=f"class-{i}")
    assert len(r.link.pending) == 2 and counters["pending_dropped"] == 2


def test_a_responder_that_did_not_call_the_broker_is_a_failure():
    class Shadow(FakeResponder):
        def contain(self, agent_class, reason):
            return {"shadow": True}

    r, _, _ = runner(Shadow())
    step = contain_step(run(r, ["exfiltration"]))
    assert step["outcome"] == "failed" and "class-1" not in r.link.contained


def test_containment_does_not_depend_on_the_alert_threshold():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    out = run(r, ["exfiltration"], alerted=False)
    assert out[0]["steps"][0] == {"action": "alert", "outcome": "below_threshold"}
    assert contain_step(out)["outcome"] == "contained"


def test_alert_step_says_whether_the_node_alerted():
    r, _, _ = runner(None)
    out = run(r, ["goal_drift"], alerted=False)
    assert out[0]["steps"] == [{"action": "alert", "outcome": "below_threshold"}]


def test_release_unfreezes_and_allows_containing_again():
    responder = FakeResponder()
    r, records, _ = runner(responder)
    run(r, ["exfiltration"])
    out = r.release("class-1", actor="oncall", reason="false positive")
    assert out["outcome"] == "released" and responder.calls[-1][:2] == ("unfreeze", "class-1")
    assert records[-1][1]["actor"] == "oncall" and records[-1][1]["steps"][0]["action"] == "release"
    assert contain_step(run(r, ["exfiltration"]))["outcome"] == "contained"


def test_release_without_a_link_is_refused():
    r, _, _ = runner(None)
    with pytest.raises(LookupError):
        r.release("class-1", actor="oncall", reason="")


def test_release_cancels_an_owed_freeze_without_calling_the_broker():
    responder = FakeResponder(fail=True)
    r, records, _ = runner(responder)
    run(r, ["exfiltration"])
    calls = len(responder.calls)
    out = r.release("class-1", actor="oncall", reason="false positive")
    assert out["outcome"] == "cancelled" and r.link.pending == {} and len(responder.calls) == calls
    fresh, _, _ = runner(FakeResponder())
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.link.pending == {}  # a cancelled freeze stays cancelled across a restart


def test_an_owed_freeze_from_a_playbook_that_no_longer_contains_is_dropped():
    r, records, _ = runner(FakeResponder(fail=True))
    run(r, ["exfiltration"])
    for _, p in records:
        p["playbook"] = "alert-goal-drift"  # as if the content changed since
    fresh, _, _ = runner(FakeResponder())
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.link.pending == {}


def test_release_of_an_agent_this_node_did_not_contain_is_refused():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    with pytest.raises(KeyError):
        r.release("frozen-by-someone-else", actor="oncall", reason="")
    assert responder.calls == []


def test_the_contained_set_is_rebuilt_from_response_records():
    r, records, _ = runner(FakeResponder())
    run(r, ["exfiltration"], cls="a")
    run(r, ["exfiltration"], cls="b")
    r.release("a", actor="oncall", reason="")
    fresh, _, _ = runner(FakeResponder())
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.link.contained == {"b"}


def test_a_pending_freeze_survives_a_restart():
    r, records, _ = runner(FakeResponder(fail=True))
    run(r, ["exfiltration"], cls="a")
    fresh, _, _ = runner(FakeResponder())
    fresh.restore(p for kind, p in records if kind == "response")
    assert set(fresh.link.pending) == {"a"}
    assert fresh.retry_pending("enforce")[0]["steps"][0]["outcome"] == "contained"


# -- the Responder speaks the broker's freeze shape -----------------------

def test_responder_sends_the_brokers_freeze_and_unfreeze_bodies():
    seen = []

    def handler(request):
        seen.append((request.url.path, json.loads(request.content), request.headers.get("authorization")))
        return httpx.Response(200, json={"record_id": "rec_b"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    resp = Responder("http://broker/", "op-token", enforce=True, client=client)
    assert resp.contain("class-1", "r")["broker"] == {"record_id": "rec_b"}
    resp.release("class-1", "x" * 600)
    assert seen[0] == ("/v1/freeze", {"agent_class": "class-1", "reason": "r"}, "Bearer op-token")
    assert seen[1][0] == "/v1/unfreeze" and len(seen[1][1]["reason"]) == 500
    assert not hasattr(resp, "step_up")  # step-up is the broker's escalation, recorded from its feed (C2.5)


@pytest.mark.parametrize("status", [401, 403, 422, 500])
def test_a_broker_error_status_is_a_failed_freeze_not_a_containment(status):
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(status, json={})))
    r, _, _ = runner(Responder("http://broker", "bad", enforce=True, client=client))
    step = contain_step(run(r, ["exfiltration"]))
    assert step["outcome"] == "failed" and step["error"] == "HTTPStatusError" and r.link.contained == set()


# -- through the node -----------------------------------------------------

def _exfil_span(agent="agent-x"):
    return {"context": {"trace_id": "trc_r", "span_id": "spn_r"}, "start_time": "2026-12-14T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                           "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1",
                           "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                           "bulletproof.data_sensitivity": "secret"}}


def broker_exfil(instance="agent-x", seq=1):
    """A broker decision record whose hold check sent secret data to an untrusted sink."""
    return {"kind": "decision", "seq": seq, "decision_id": f"dec_{seq}", "ts": "2026-12-14T00:00:00Z",
            "principal": {"agent_class": "research", "agent_version": "v1", "agent_instance": instance},
            "action": {"verb": "upload"}, "context": {"consequence": "reversible"},
            "hold": {"sink_trust": "untrusted", "data_sensitivity": "secret"}}


def node(tmp_path, monkeypatch, *, mode="enforce", contain_token="op", broker=True, status=200, tag=""):
    monkeypatch.setenv("AGENTXDR_MODE", mode)
    calls = []
    answer = [status]  # tests may change the broker's answer mid-test
    detail = [None]  # and the "detail" it sends with it

    def handler(request):
        if request.url.path == "/v1/feed":
            return httpx.Response(200, json={"records": []})
        calls.append((request.url.path, json.loads(request.content)))
        return httpx.Response(answer[0], json={"decision_id": f"rec_broker_{len(calls)}",
                                               **({"detail": detail[0]} if detail[0] else {})})

    node.answer = answer
    node.detail = detail

    cfg = Config(data_dir=tmp_path / "n", mode=mode, broker_url="http://broker" if broker else None,
                 broker_token=None, broker_contain_token=contain_token)
    tokens = {r: add_token(cfg.tokens_path, r + tag, [r]) for r in ("ingest", "auditor", "operator")}
    app = build_app(cfg, broker_client=httpx.Client(transport=httpx.MockTransport(handler)))
    return TestClient(app), {r: {"Authorization": f"Bearer {t}"} for r, t in tokens.items()}, calls


def step_up(headers, reason="cleared after review"):
    """The release's step-up: the caller's own token re-entered, and a typed reason."""
    return {"token": headers["Authorization"][len("Bearer "):], "reason": reason}


def feed_step(client, record):
    """What the broker feed puller does with one record."""
    return client.app.state.plane.ingest(from_broker_record(record), inline=False)


def test_node_contains_on_exfiltration_from_the_broker_feed(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch)
    r = feed_step(client, broker_exfil())
    assert "exfiltration" in {d["signal"] for d in r["detections"]}
    assert calls == [("/v1/freeze", {"agent_class": "research", "reason":
                                     f"agentxdr playbook contain-exfiltration on {r['record_id']} (instance agent-x)"})]
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    pb = next(x for x in resp if x["playbook"] == "contain-exfiltration")
    assert pb["record_id"] == r["record_id"] and pb["steps"][1]["outcome"] == "contained"
    assert pb["steps"][1]["broker_record_id"] == "rec_broker_1"
    assert client.get("/v1/ledger/verify", headers=h["auditor"]).json()["intact"] is True
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "ok" and health["containment"]["detail"].startswith("1 classes contained, 0 owed")


def test_an_ingest_token_cannot_freeze_anyone(tmp_path, monkeypatch):
    # An ingest client names agent-x in the body; it gets an alert, never a freeze.
    client, h, calls = node(tmp_path, monkeypatch)
    r = client.post("/v1/ingest/otel", json=_exfil_span(), headers=h["ingest"]).json()
    assert "exfiltration" in {d["signal"] for d in r["detections"]}
    router = {"category": "agent", "type": "tool_call", "source": "authz-broker", "timestamp": "2026-12-14T00:00:00Z",
              "payload": {"kind": "tool_call", "tool": "upload", "agent_id": "agent-x", "consequence": "reversible",
                          "sink_trust": "untrusted", "data_sensitivity": "secret"}}
    client.post("/v1/ingest/router", json=router, headers=h["ingest"])  # a spoofed broker source
    assert calls == []
    steps = [s for x in client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
             for s in x["steps"] if s["action"] == "contain"]
    assert steps and all(s["outcome"] == "skipped" and s["why"] == ["identity_not_verified"] for s in steps)


def test_a_router_feed_step_is_not_verified(tmp_path, monkeypatch):
    # The routing log's payload is whatever the event's sender wrote.
    from agentxdr.normalizer import from_routing_row
    client, h, calls = node(tmp_path, monkeypatch)
    row = {"id": 1, "category": "agent", "type": "tool_call", "timestamp": "2026-12-14T00:00:00Z",
           "payload_json": json.dumps({"kind": "tool_call", "tool": "upload", "agent_id": "agent-x",
                                       "consequence": "reversible", "sink_trust": "untrusted",
                                       "data_sensitivity": "secret"})}
    r = client.app.state.plane.ingest(from_routing_row(row), inline=False)
    assert "exfiltration" in {d["signal"] for d in r["detections"]}
    assert calls == []
    steps = [s for x in client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
             for s in x["steps"] if s["action"] == "contain"]
    assert steps and all(s["why"] == ["identity_not_verified"] for s in steps)


def test_router_feed_steps_never_count_as_verified_even_with_a_class(tmp_path, monkeypatch):
    # The emitter check is what keeps a feed step that is not the broker's out.
    from agentxdr.normalizer import from_routing_row
    client, h, calls = node(tmp_path, monkeypatch)
    row = {"id": 1, "category": "agent", "type": "tool_call", "timestamp": "2026-12-14T00:00:00Z",
           "payload_json": json.dumps({"kind": "tool_call", "tool": "upload", "agent_id": "agent-x",
                                       "consequence": "reversible", "sink_trust": "untrusted",
                                       "data_sensitivity": "secret"})}
    event = from_routing_row(row)
    event.identity.agent_class = "research"
    client.app.state.plane.ingest(event, inline=False)
    assert calls == []


def test_a_planted_delegation_cannot_get_a_verified_agent_frozen(tmp_path, monkeypatch):
    # An ingest caller flags "evil" high, asserts that evil delegated to agent-x,
    # then agent-x takes a consequential step through the broker.
    client, h, calls = node(tmp_path, monkeypatch)
    client.post("/v1/ingest/otel", json=_exfil_span(agent="evil"), headers=h["ingest"])
    span = _exfil_span(agent="agent-x")
    span["context"]["span_id"] = "spn_2"
    span["attributes"].update({"bulletproof.delegated_by": "evil", "bulletproof.sink_trust": "trusted",
                               "bulletproof.data_sensitivity": "public"})
    client.post("/v1/ingest/otel", json=span, headers=h["ingest"])
    rec = broker_exfil()
    rec.pop("hold")
    rec["context"] = {"consequence": "irreversible"}
    r = feed_step(client, rec)
    assert "multi_agent_cascade" in {d["signal"] for d in r["detections"]}  # the attack does raise the signal
    assert calls == []  # but it freezes no one


def test_an_unverified_broker_caller_is_not_frozen(tmp_path, monkeypatch):
    client, _, calls = node(tmp_path, monkeypatch)
    rec = broker_exfil()
    rec["principal"]["identity"] = {"verified": False}
    feed_step(client, rec)
    assert calls == []


def test_a_broker_refusing_the_freeze_degrades_health(tmp_path, monkeypatch):
    client, _, calls = node(tmp_path, monkeypatch, status=401)
    feed_step(client, broker_exfil())
    assert len(calls) == 1
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "degraded"


def test_node_without_a_containment_token_is_alert_only(tmp_path, monkeypatch):
    # The feed token (auditor) is never used to freeze: no contain token, no link.
    client, h, calls = node(tmp_path, monkeypatch, contain_token=None)
    feed_step(client, broker_exfil())
    assert calls == []
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    step = next(x for x in resp if x["playbook"] == "contain-exfiltration")["steps"][1]
    assert step == {"action": "contain", "target": {"agent_class": "research"}, "agent_instance": "agent-x",
                    "outcome": "not_acted", "why": ["no_broker_link"]}
    assert client.get("/v1/playbooks", headers=h["auditor"]).json()["containment_link"] is False


def test_node_in_shadow_does_not_freeze(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch, mode="shadow")
    feed_step(client, broker_exfil())
    assert calls == []


def test_release_endpoint_is_operator_only_and_calls_unfreeze(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch)
    body = {"agent_class": "research", "step_up": step_up(h["operator"], "cleared it")}
    assert client.post("/v1/release", json=body, headers=h["operator"]).status_code == 409  # not contained here
    feed_step(client, broker_exfil())
    assert client.post("/v1/release", json=body, headers=h["auditor"]).status_code == 403
    assert client.post("/v1/release", json=body).status_code == 401
    assert client.post("/v1/release", json={**body, "extra": 1}, headers=h["operator"]).status_code == 422
    r = client.post("/v1/release", json=body, headers=h["operator"])
    assert r.status_code == 200 and r.json()["outcome"] == "released"
    assert calls[-1] == ("/v1/unfreeze", {"agent_class": "research", "reason": "released by operator: cleared it"})


def test_a_restarted_node_still_knows_what_it_contained(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch)
    feed_step(client, broker_exfil())
    client2, h2, calls2 = node(tmp_path, monkeypatch, tag="-2")  # same data dir
    assert client2.app.state.plane.responses.link.contained == {"research"}
    r = client2.post("/v1/release", json={"agent_class": "research", "step_up": step_up(h2["operator"])},
                     headers=h2["operator"])
    assert r.status_code == 200 and calls2[-1][0] == "/v1/unfreeze"


STEP_UP_DETAIL = "step-up required: re-enter your own token and type a reason (step_up.token, step_up.reason)"


def test_a_broker_step_up_refusal_of_release_says_the_contain_token_must_be_responder_only(tmp_path, monkeypatch):
    # Brokers after 0.4.0 require step-up to unfreeze from any token holding operator;
    # AgentXDR cannot send one, so an operator contain token can freeze but not release.
    client, h, calls = node(tmp_path, monkeypatch)
    feed_step(client, broker_exfil())
    node.answer[0], node.detail[0] = 403, STEP_UP_DETAIL
    r = client.post("/v1/release", json={"agent_class": "research", "step_up": step_up(h["operator"])},
                    headers=h["operator"])
    assert r.status_code == 502 and calls[-1][0] == "/v1/unfreeze"
    detail = r.json()["detail"]
    assert "step-up required" in detail and "responder-only" in detail and "role responder" in detail
    assert STEP_UP_DETAIL not in detail  # a fixed message, not the broker's text
    plane = client.app.state.plane
    assert plane.responses.link.contained == {"research"}  # still frozen, and still releasable here
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "degraded"
    assert "responder-only" in health["containment"]["detail"]
    # Re-minted as responder-only, the release goes through and health recovers.
    node.answer[0], node.detail[0] = 200, None
    r = client.post("/v1/release", json={"agent_class": "research", "step_up": step_up(h["operator"])},
                    headers=h["operator"])
    assert r.status_code == 200
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "ok"


def test_a_broker_403_on_freeze_is_named_on_the_record_and_in_health(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch, status=403)
    node.detail[0] = "token lacks the required role"
    feed_step(client, broker_exfil())
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    step = next(x for x in resp if x["playbook"] == "contain-exfiltration")["steps"][1]
    assert step["outcome"] == "failed" and step["error"] == "HTTPStatusError"
    assert step["refused"] == "broker refused (403): the contain token lacks the role for this call"
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["detail"] == ("last broker freeze or unfreeze failed: " + step["refused"])


def test_a_non_403_broker_failure_names_no_refusal(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch, status=503)
    feed_step(client, broker_exfil())
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    step = next(x for x in resp if x["playbook"] == "contain-exfiltration")["steps"][1]
    assert "refused" not in step
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["detail"] == "last broker freeze or unfreeze failed"


def test_release_without_a_link_is_409(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch, broker=False)
    r = client.post("/v1/release", json={"agent_class": "a", "step_up": step_up(h["operator"])}, headers=h["operator"])
    assert r.status_code == 409


def test_playbooks_endpoint_lists_the_content(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch)
    doc = client.get("/v1/playbooks", headers=h["auditor"]).json()
    assert doc["version"] == PLAYBOOKS.version and doc["containment_link"] is True
    assert {p["id"] for p in doc["playbooks"]} == {pb.id for pb in PLAYBOOKS.playbooks}


def test_an_owed_freeze_is_retried_on_a_later_ingest(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch, status=503)
    plane = client.app.state.plane
    clock = Clock()
    plane.responses._clock = clock
    feed_step(client, broker_exfil())
    assert len(calls) == 1 and set(plane.responses.link.pending) == {"research"}
    node.answer[0] = 200
    clock.t += BACKOFF_S + 1
    client.post("/v1/ingest/otel", json=_exfil_span(agent="someone-else"), headers=h["ingest"])
    assert calls[-1][0] == "/v1/freeze" and calls[-1][1]["agent_class"] == "research"
    assert plane.responses.link.pending == {} and plane.responses.link.contained == {"research"}


def test_a_node_restarted_in_shadow_does_not_act_on_owed_freezes(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch, status=503)
    feed_step(client, broker_exfil())
    client2, h2, calls2 = node(tmp_path, monkeypatch, mode="shadow", tag="-2")
    assert set(client2.app.state.plane.responses.link.pending) == {"research"}
    client2.app.state.plane.responses._clock = lambda: 10 ** 9
    client2.post("/v1/ingest/otel", json=_exfil_span(agent="z"), headers=h2["ingest"])
    assert calls2 == []


@pytest.mark.parametrize("principal_identity, reason, detail", [
    ({"verified": False}, None, None),
    (None, True, "verified identity is not bound to this agent class"),
    (None, True, "agent card attests a different agent class"),
    (None, True, "agent version is not pinned in policy"),
])
def test_agent_class_is_set_only_for_a_caller_the_broker_bound(principal_identity, reason, detail):
    from agentxdr.normalizer.schema import BROKER_BINDING_REASON
    rec = broker_exfil()
    if principal_identity is not None:
        rec["principal"]["identity"] = principal_identity
    if reason is not None:
        rec["reason"], rec["detail"] = BROKER_BINDING_REASON, detail
    assert from_broker_record(rec).identity.agent_class is None
    assert from_broker_record(broker_exfil()).identity.agent_class == "research"


def _reopen(folder, mode="enforce", apps=None):
    """The node of ``node()`` started again on its data folder, and the calls its broker gets."""
    calls = []

    def handler(request):
        if request.url.path == "/v1/feed":
            return httpx.Response(200, json={"records": []})
        calls.append((request.url.path, json.loads(request.content)["agent_class"]))
        return httpx.Response(200, json={"decision_id": "rec_1"})

    cfg = Config(data_dir=folder, mode=mode, broker_url="http://broker", broker_token=None, broker_contain_token="op")
    app = build_app(cfg, broker_client=httpx.Client(transport=httpx.MockTransport(handler)))
    if apps is not None:
        apps.append(app)
    return app.state.plane, calls


def _alter(folder, seq, old, new, *, rehash=False):
    """Edit a stored body as an editor of the file can: still JSON, and with ``rehash`` with a hash that fits."""
    db = sqlite3.connect(folder / "ledger.db")
    db.execute("DROP TRIGGER records_no_update")
    body = db.execute("SELECT body FROM records WHERE seq = ?", (seq,)).fetchone()[0]
    assert old in body
    body = body.replace(old, new)
    db.execute("UPDATE records SET body = ? WHERE seq = ?", (body, seq))
    if rehash:
        db.execute("UPDATE records SET hash = ? WHERE seq = ?", ("sha256:" + hashlib.sha256(body.encode()).hexdigest(), seq))
    db.commit()
    db.close()


def _owe(plane, cls):
    body = {"record_id": "rec_x", "playbook": "contain-exfiltration", "steps": [
        {"action": "contain", "target": {"agent_class": cls}, "outcome": "failed", "pending": True}]}
    return plane.ledger.append("response", body)["seq"]


def test_an_altered_owed_freeze_is_not_sent_and_the_others_are(tmp_path, monkeypatch, capsys):
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    _owe(plane, "first")
    altered = _owe(plane, "owed-class")
    _owe(plane, "last")
    plane.ledger._db.close()
    _alter(tmp_path / "n", altered, "owed-class", "other-class")
    capsys.readouterr()
    plane, calls = _reopen(tmp_path / "n")
    err = capsys.readouterr().err
    plane.responses.retry_pending("enforce")
    assert calls == [("/v1/freeze", "first"), ("/v1/freeze", "last")]
    assert err.count("\n") == 1 and f"left out: {altered}." in err and "ledger.db" in err and "-class" not in err, err


def test_an_altered_owed_freeze_stays_left_out_once_later_records_are_chained_to_it(tmp_path, monkeypatch, capsys):
    """The node records on after the damage, so its own signature then stands over the altered record's hash."""
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    altered = _owe(plane, "owed-class")
    plane.ledger._db.close()
    _alter(tmp_path / "n", altered, "owed-class", "other-class", rehash=True)
    for _ in range(2):
        plane, _ = _reopen(tmp_path / "n")
        assert plane.responses.link.pending == {} and f"left out: {altered}." in capsys.readouterr().err
        plane.ledger.append("check", {"span_id": "s"})
        plane.ledger._db.close()


def test_an_altered_cancellation_leaves_the_signed_freeze_owed(tmp_path, monkeypatch, capsys):
    """Of the two, the record that can be trusted counts: the freeze is sent, and a person can lift it."""
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    _owe(plane, "a")
    plane.ledger._db.close()
    plane, _ = _reopen(tmp_path / "n")
    plane.responses.release("a", actor="oncall", reason="false positive")
    seq = plane.ledger.head()
    plane.ledger._db.close()
    assert _reopen(tmp_path / "n")[0].responses.link.pending == {}  # control: the cancellation counts
    assert capsys.readouterr().err == ""
    _alter(tmp_path / "n", seq, "false positive", "true positive")
    plane, _ = _reopen(tmp_path / "n")
    assert set(plane.responses.link.pending) == {"a"} and f"left out: {seq}." in capsys.readouterr().err


@pytest.mark.parametrize("body", [
    lambda b: b,
    lambda b: json.dumps(json.loads(b), indent=1),
    lambda b: b.replace('"kind":"response"', '"\\u006bind":"\\u0072esponse"'),
], ids=["as signed", "other spaces", "escapes"])
@pytest.mark.parametrize("kind", ["check", "Response"])
def test_a_response_whose_kind_column_was_altered_is_named(tmp_path, monkeypatch, capsys, kind, body):
    """Its content still says that it is a response, however it is written."""
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    _owe(plane, "first")
    altered = _owe(plane, "owed-class")
    plane.ledger.append("check", {"note": {"kind": "response"}})  # not one: only its content says so
    plane.ledger._db.close()
    db = sqlite3.connect(tmp_path / "n" / "ledger.db")
    db.execute("DROP TRIGGER records_no_update")
    stored = db.execute("SELECT body FROM records WHERE seq = ?", (altered,)).fetchone()[0]
    db.execute("UPDATE records SET kind = ?, body = ? WHERE seq = ?", (kind, body(stored), altered))
    db.commit()
    db.close()
    capsys.readouterr()
    plane, _ = _reopen(tmp_path / "n")
    err = capsys.readouterr().err
    assert set(plane.responses.link.pending) == {"first"}
    assert err.count("\n") == 1 and f"left out: {altered}." in err, err


@pytest.mark.parametrize("kind", ["check", "response"])
@pytest.mark.parametrize("note", ["response timeout", "timeout"])
def test_a_record_that_is_not_json_any_more_is_named_as_what_is_known_of_it(tmp_path, monkeypatch, capsys, kind, note):
    """A response if its column says so. Else unreadable: a word somewhere in its text does not make it one."""
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    _owe(plane, "first")
    damaged = plane.ledger.append(kind, {"note": note})["seq"]
    _owe(plane, "last")
    plane.ledger._db.close()
    capsys.readouterr()
    _alter(tmp_path / "n", damaged, "}", "")
    plane, _ = _reopen(tmp_path / "n")
    err = capsys.readouterr().err
    assert set(plane.responses.link.pending) == {"first", "last"}
    says = "1 response record(s) are not as this node signed them" if kind == "response" else "1 record(s) cannot be read"
    assert err.count("\n") == 1 and says in err and f"left out: {damaged}." in err, err


def test_a_record_that_cannot_be_read_does_not_hide_the_others(tmp_path, monkeypatch):
    _, h, _ = node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    kept = [_owe(plane, "a"), _owe(plane, "b")]
    damaged = _owe(plane, "c")
    plane.ledger._db.close()
    _alter(tmp_path / "n", damaged, "}", "")
    _reopen(tmp_path / "n", "shadow", apps := [])
    client = TestClient(apps[0])
    for limit, seqs in ((100, kept), (1, kept[-1:])):  # the damaged one does not use up the limit
        r = client.get(f"/v1/responses?limit={limit}", headers=h["auditor"])
        assert r.status_code == 200 and r.json()["owed"] == ["a", "b"]
        assert [x["seq"] for x in r.json()["responses"]] == seqs


def test_an_owed_freeze_that_no_longer_fits_at_start_is_counted_and_named(tmp_path, monkeypatch, capsys):
    """Without the altered cancellation, one class more is owed than the node keeps."""
    import agentxdr.respond.playbooks as pbmod
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    _owe(plane, "a")
    _owe(plane, "b")
    plane.ledger._db.close()
    plane, _ = _reopen(tmp_path / "n")
    plane.responses.release("a", actor="oncall", reason="false positive")
    seq = plane.ledger.head()
    _owe(plane, "c")
    plane.ledger._db.close()
    plane, _ = _reopen(tmp_path / "n")  # control: all that is owed fits
    assert set(plane.responses.link.pending) == {"b", "c"} and capsys.readouterr().err == ""
    plane.ledger._db.close()
    _alter(tmp_path / "n", seq, "false positive", "true positive")
    plane, _ = _reopen(tmp_path / "n")
    err = capsys.readouterr().err
    assert set(plane.responses.link.pending) == {"a", "b"} and plane.engine.counters["pending_dropped"] == 1
    assert err.count("\n") == 2 and "1 owed freeze(s)" in err and err.endswith(" docs/OPERATIONS.md): 'c'\n"), err
    plane.responses.release("a", actor="oncall", reason="false positive")
    plane.ledger._db.close()
    plane, _ = _reopen(tmp_path / "n")  # room again: only that start had left it out
    assert set(plane.responses.link.pending) == {"b", "c"}


def test_every_left_out_record_is_named(tmp_path, monkeypatch, capsys):
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    altered = [_owe(plane, f"owed-{i}") for i in range(12)]
    plane.ledger._db.close()
    db = sqlite3.connect(tmp_path / "n" / "ledger.db")
    db.execute("DROP TRIGGER records_no_update")
    db.execute("UPDATE records SET body = replace(body, 'owed-', 'other-') WHERE kind = 'response'")
    db.commit()
    db.close()
    capsys.readouterr()
    _reopen(tmp_path / "n")
    assert f"left out: {', '.join(map(str, altered))}." in capsys.readouterr().err


def test_an_owed_freeze_fits_again_when_a_later_record_makes_room(tmp_path, monkeypatch, capsys):
    import agentxdr.respond.playbooks as pbmod
    node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    for cls in "abc":
        _owe(plane, cls)
    plane.ledger.append("response", {"playbook": "contain-exfiltration", "steps": [
        {"action": "contain", "target": {"agent_class": "a"}, "outcome": "contained"}]})
    plane.ledger._db.close()
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)
    capsys.readouterr()
    plane, _ = _reopen(tmp_path / "n")
    assert set(plane.responses.link.pending) == {"b", "c"} and capsys.readouterr().err == ""


def test_the_way_out_for_a_freeze_that_did_not_fit(tmp_path, monkeypatch, capsys):
    """docs/OPERATIONS.md, "An altered response record": cancel in shadow mode, through the API."""
    import agentxdr.respond.playbooks as pbmod
    _, h, _ = node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    for cls in "abc":
        _owe(plane, cls)
    plane.ledger._db.close()
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)

    def start(mode):
        capsys.readouterr()
        plane, calls = _reopen(tmp_path / "n", mode, apps := [])
        return TestClient(apps[0]), plane, calls, capsys.readouterr().err

    def cancel(client, cls):
        r = client.post("/v1/release", json={"agent_class": cls, "step_up": step_up(h["operator"])}, headers=h["operator"])
        return r.status_code, r.json().get("outcome")

    def owed(client):
        return client.get("/v1/responses", headers=h["auditor"]).json()["owed"]

    client, plane, calls, err = start("shadow")
    assert owed(client) == ["a", "b"] and err.endswith(": 'c'\n")
    assert cancel(client, "a") == (200, "cancelled")  # makes room
    assert cancel(client, "c") == (409, None)  # not in this run: it was left out
    plane.ledger._db.close()
    client, plane, calls, err = start("shadow")
    assert owed(client) == ["b", "c"] and err == ""
    assert cancel(client, "c") == (200, "cancelled")
    assert owed(client) == ["b"]
    assert plane.responses.retry_pending("shadow") == [] and calls == []  # nothing was sent up to here
    plane.ledger._db.close()
    client, plane, calls, err = start("enforce")
    plane.responses.retry_pending("enforce")
    assert calls == [("/v1/freeze", "b")] and err == ""


def test_the_way_out_when_every_owed_freeze_is_still_needed(tmp_path, monkeypatch, capsys):
    """The same place, nothing to settle: enforce mode sends what was kept, and a sent freeze can be lifted."""
    import agentxdr.respond.playbooks as pbmod
    _, h, _ = node(tmp_path, monkeypatch)
    plane, _ = _reopen(tmp_path / "n")
    for cls in "abc":
        _owe(plane, cls)
    plane.ledger._db.close()
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)
    plane, calls = _reopen(tmp_path / "n", "enforce", apps := [])
    client = TestClient(apps[0])
    assert client.get("/v1/responses", headers=h["auditor"]).json()["owed"] == ["a", "b"] and calls == []  # idle
    assert client.post("/v1/ingest/otel", json=_exfil_span(), headers=h["ingest"]).status_code == 200
    assert sorted(calls) == [("/v1/freeze", "a"), ("/v1/freeze", "b")]
    state = client.get("/v1/responses", headers=h["auditor"]).json()
    assert state["owed"] == [] and sorted(state["contained"]) == ["a", "b"]
    plane.ledger._db.close()
    plane, calls = _reopen(tmp_path / "n", "shadow", apps := [])
    client = TestClient(apps[0])
    state = client.get("/v1/responses", headers=h["auditor"]).json()
    assert state["owed"] == ["c"] and sorted(state["contained"]) == ["a", "b"]
    r = client.post("/v1/release", json={"agent_class": "c", "step_up": step_up(h["operator"])}, headers=h["operator"])
    assert (r.status_code, r.json()["outcome"]) == (200, "cancelled") and calls == []
    r = client.post("/v1/release", json={"agent_class": "a", "step_up": step_up(h["operator"])}, headers=h["operator"])
    assert (r.status_code, r.json()["outcome"]) == (200, "released") and calls == [("/v1/unfreeze", "a")]
