"""C2.1: graduated playbooks. Alert-only standalone; contain at the broker only in
enforce mode with a broker link. Each playbook has a firing test and a
non-firing control."""

import json
from collections import defaultdict

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.detect import Catalog
from agentxdr.respond.actions import Responder
from agentxdr.respond.playbooks import ACTIONS, Link, PlaybookError, PlaybookRunner, Playbooks, attributable
from agentxdr.server import build_app

CATALOG = Catalog.load()
PLAYBOOKS = Playbooks.load(CATALOG)
CONTAINING = {"contain-exfiltration": "exfiltration", "contain-cascade": "multi_agent_cascade"}


class FakeResponder:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def contain(self, agent_instance, reason):
        self.calls.append(("freeze", agent_instance, reason))
        if self.fail:
            raise httpx.ConnectError("down")
        return {"shadow": False, "broker": {"record_id": f"rec_freeze_{len(self.calls)}"}}

    def release(self, agent_instance, reason):
        self.calls.append(("unfreeze", agent_instance, reason))
        if self.fail:
            raise httpx.ConnectError("down")
        return {"broker": {"record_id": f"rec_unfreeze_{len(self.calls)}"}}


def runner(responder=None):
    records = []

    def append(kind, payload):
        records.append((kind, payload))
        return {"record_id": f"rec_{len(records)}"}

    counters = defaultdict(int)
    return PlaybookRunner(PLAYBOOKS, Link(responder=responder), append, counters), records, counters


def det(signal):
    return {"signal": signal, "severity": CATALOG[signal].severity}


def run(r, signals, *, mode="enforce", agent="agent-1", alerted=True):
    return r.run(record_id="rec_step", trace_id="trc_1", agent_id=agent, mode=mode,
                 detections=[det(s) for s in signals], alerted=alerted)


# -- the content ----------------------------------------------------------

def test_every_catalog_detection_is_answered_by_a_playbook():
    covered = {s for pb in PLAYBOOKS.playbooks for s in pb.signals}
    assert covered == set(CATALOG.entries)


def test_only_exfiltration_and_cascade_contain_by_default():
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


def test_known_actions_are_alert_then_contain():
    assert ACTIONS == ("alert", "contain")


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
    assert step["outcome"] == "contained" and step["target"] == {"agent_instance": "agent-1"}
    assert step["broker_record_id"] == "rec_freeze_1"
    assert responder.calls[0][:2] == ("freeze", "agent-1") and "contain-exfiltration" in responder.calls[0][2]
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


def test_a_contained_agent_is_frozen_once():
    responder = FakeResponder()
    r, _, _ = runner(responder)
    run(r, ["exfiltration"])
    assert contain_step(run(r, ["multi_agent_cascade"]), "contain-cascade")["outcome"] == "already_contained"
    assert len(responder.calls) == 1


def test_a_failed_freeze_is_recorded_not_raised():
    r, records, counters = runner(FakeResponder(fail=True))
    step = contain_step(run(r, ["exfiltration"]))
    assert step["outcome"] == "failed" and step["error"] == "ConnectError"
    assert r.link.last_ok is False and counters["contain_failed"] == 1
    assert "agent-1" not in r.link.contained
    assert records[-1][0] == "response"


def test_alert_step_says_whether_the_node_alerted():
    r, _, _ = runner(None)
    out = run(r, ["goal_drift"], alerted=False)
    assert out[0]["steps"] == [{"action": "alert", "outcome": "below_threshold"}]


def test_release_unfreezes_and_allows_containing_again():
    responder = FakeResponder()
    r, records, _ = runner(responder)
    run(r, ["exfiltration"])
    out = r.release("agent-1", actor="oncall", reason="false positive")
    assert out["outcome"] == "released" and responder.calls[-1][:2] == ("unfreeze", "agent-1")
    assert records[-1][1]["actor"] == "oncall" and records[-1][1]["steps"][0]["action"] == "release"
    assert contain_step(run(r, ["exfiltration"]))["outcome"] == "contained"


def test_release_without_a_link_is_refused():
    r, _, _ = runner(None)
    with pytest.raises(LookupError):
        r.release("agent-1", actor="oncall", reason="")


# -- the Responder speaks the broker's freeze shape -----------------------

def test_responder_sends_the_brokers_freeze_and_unfreeze_bodies():
    seen = []

    def handler(request):
        seen.append((request.url.path, json.loads(request.content), request.headers.get("authorization")))
        return httpx.Response(200, json={"record_id": "rec_b"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    resp = Responder("http://broker/", "op-token", enforce=True, client=client)
    assert resp.contain("agent-1", "r")["broker"] == {"record_id": "rec_b"}
    resp.release("agent-1", "x" * 600)
    assert seen[0] == ("/v1/freeze", {"agent_instance": "agent-1", "reason": "r"}, "Bearer op-token")
    assert seen[1][0] == "/v1/unfreeze" and len(seen[1][1]["reason"]) == 500


# -- through the node -----------------------------------------------------

def _exfil_span(agent="agent-x"):
    return {"context": {"trace_id": "trc_r", "span_id": "spn_r"}, "start_time": "2026-12-14T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                           "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1",
                           "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                           "bulletproof.data_sensitivity": "secret"}}


def node(tmp_path, monkeypatch, *, mode="enforce", contain_token="op", broker=True):
    monkeypatch.setenv("AGENTXDR_MODE", mode)
    calls = []

    def handler(request):
        calls.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"record_id": f"rec_broker_{len(calls)}"})

    cfg = Config(data_dir=tmp_path / "n", mode=mode, broker_url="http://broker" if broker else None,
                 broker_token=None, broker_contain_token=contain_token)
    tokens = {r: add_token(cfg.tokens_path, r, [r]) for r in ("ingest", "auditor", "operator")}
    app = build_app(cfg, broker_client=httpx.Client(transport=httpx.MockTransport(handler)))
    return TestClient(app), {r: {"Authorization": f"Bearer {t}"} for r, t in tokens.items()}, calls


def test_node_contains_on_exfiltration_in_enforce_mode(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch)
    r = client.post("/v1/ingest/otel", json=_exfil_span(), headers=h["ingest"]).json()
    assert "exfiltration" in {d["signal"] for d in r["detections"]}
    assert calls == [("/v1/freeze", {"agent_instance": "agent-x",
                                     "reason": f"agentxdr playbook contain-exfiltration on {r['record_id']}"})]
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    pb = next(x for x in resp if x["playbook"] == "contain-exfiltration")
    assert pb["record_id"] == r["record_id"] and pb["steps"][1]["outcome"] == "contained"
    assert client.get("/v1/ledger/verify", headers=h["auditor"]).json()["intact"] is True
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "ok" and health["containment"]["detail"].startswith("1 contained")


def test_node_without_a_containment_token_is_alert_only(tmp_path, monkeypatch):
    # The feed token (auditor) is never used to freeze: no contain token, no link.
    client, h, calls = node(tmp_path, monkeypatch, contain_token=None)
    client.post("/v1/ingest/otel", json=_exfil_span(), headers=h["ingest"])
    assert calls == []
    resp = client.get("/v1/responses", headers=h["auditor"]).json()["responses"]
    step = next(x for x in resp if x["playbook"] == "contain-exfiltration")["steps"][1]
    assert step == {"action": "contain", "target": {"agent_instance": "agent-x"}, "outcome": "not_acted",
                    "why": ["no_broker_link"]}
    assert client.get("/v1/playbooks", headers=h["auditor"]).json()["containment_link"] is False


def test_node_in_shadow_does_not_freeze(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch, mode="shadow")
    client.post("/v1/ingest/otel", json=_exfil_span(), headers=h["ingest"])
    assert calls == []


def test_release_endpoint_is_operator_only_and_calls_unfreeze(tmp_path, monkeypatch):
    client, h, calls = node(tmp_path, monkeypatch)
    body = {"agent_instance": "agent-x", "reason": "cleared"}
    assert client.post("/v1/release", json=body, headers=h["auditor"]).status_code == 403
    assert client.post("/v1/release", json=body).status_code == 401
    assert client.post("/v1/release", json={**body, "extra": 1}, headers=h["operator"]).status_code == 422
    r = client.post("/v1/release", json=body, headers=h["operator"])
    assert r.status_code == 200 and r.json()["outcome"] == "released"
    assert calls[-1] == ("/v1/unfreeze", {"agent_instance": "agent-x", "reason": "released by operator: cleared"})


def test_release_without_a_link_is_409(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch, broker=False)
    r = client.post("/v1/release", json={"agent_instance": "a"}, headers=h["operator"])
    assert r.status_code == 409


def test_playbooks_endpoint_lists_the_content(tmp_path, monkeypatch):
    client, h, _ = node(tmp_path, monkeypatch)
    doc = client.get("/v1/playbooks", headers=h["auditor"]).json()
    assert doc["version"] == PLAYBOOKS.version and doc["containment_link"] is True
    assert {p["id"] for p in doc["playbooks"]} == {pb.id for pb in PLAYBOOKS.playbooks}
