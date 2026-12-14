"""C2.2: containment end to end against a real authz-broker node.

The broker here is the released broker's own app (control plane, ledger,
policy, HTTP routes and its AgentXDR hold check), run in process, and the two
nodes talk over HTTP through each other's ASGI apps. The loop is the real one:

1. the agent asks the broker to send restricted data to an untrusted sink; the
   broker's hold check asks AgentXDR (``POST /v1/check``), which holds it, so
   the broker escalates and records what it sent about the data flow;
2. AgentXDR pulls the broker's decision feed, detects the exfiltration on that
   broker-verified identity, and its playbook freezes the agent at the broker;
3. the agent's next, harmless ``/v1/decide`` is refused (``frozen``); release
   through AgentXDR restores it.

The negative control runs the same steps with the containment link removed,
and the same harmless call is allowed, so the refusal is the link's doing.

Needs the broker package (``pip install bulletproof-authz-broker``; CI installs
a pinned release). Without it the module is skipped, unless
``AGENTXDR_E2E_REQUIRED=1`` (CI), which makes a missing broker a failure.
"""

import hashlib
import json
import os
import time

import pytest
import yaml
from fastapi.testclient import TestClient

try:
    from aab.auth import ROLES as BROKER_ROLES
    from aab.auth import TokenEntry, TokenStore
    from aab.broker import CredentialBroker
    from aab.crypto import SigningKey, jws_sign_eddsa
    from aab.detection import HoldAdvisor
    from aab.engine import ControlPlane
    from aab.ledger import Ledger
    from aab.server import create_app
except ImportError:  # pragma: no cover - exercised only where the broker is absent
    if os.environ.get("AGENTXDR_E2E_REQUIRED") == "1":
        raise
    pytest.skip("authz-broker not installed (set AGENTXDR_E2E_REQUIRED=1 to fail instead)",
                allow_module_level=True)

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

# Brokers after 0.3.1 have a freeze-only `responder` role for AgentXDR's contain
# token and tie an instance name to the key that first used it; v0.3.1 has
# neither. CI runs this module against both (a release pin and a main pin).
NEW_BROKER = "responder" in BROKER_ROLES
BROKER_TOKENS = {"pep-secret": ("gateway", {"pep"}),
                 "op-secret": ("agentxdr-responder", {"responder"} if NEW_BROKER else {"operator"}),
                 "oncall-secret": ("oncall", {"operator"}),
                 # An operator token used as AgentXDR's contain token: what brokers after 0.4.0 refuse to release with.
                 "opcontain-secret": ("agentxdr-operator", {"operator"}),
                 "appr-secret": ("alice", {"approver"}),
                 "aud-secret": ("agentxdr-feed", {"auditor"})}
VERSION = "sha256:" + hashlib.sha256(b"agent definition v1").hexdigest()


class Agent:
    def __init__(self, agent_class="research", instance="research-1"):
        self.key = SigningKey.generate()
        self.agent_class = agent_class
        self.instance = instance

    def decide_body(self, *, classification="internal", reach="internal", consequence="read_only") -> dict:
        now = int(time.time())
        proof = jws_sign_eddsa(self.key, {"iss": self.key.did, "sub": self.key.did, "aud": "aab", "iat": now,
                                          "exp": now + 120, "agent_instance": self.instance})
        return {"principal": {"agent_class": self.agent_class, "agent_version": VERSION,
                              "agent_instance": self.instance,
                              "identity": {"scheme": "did", "subject": self.key.did, "proof": proof}},
                "delegation_chain": [], "action": {"capability": "db.read", "verb": "get"},
                "resource": {"id": "orders/1", "classification": classification},
                "context": {"reach": reach, "consequence": consequence}, "surface": "a2a"}


GRANT = {"capabilities": {"db.read": ["get"]}, "ceiling": "restricted", "reach": ["internal", "web:*.example.com"]}


@pytest.fixture
def broker(tmp_path):
    agent = Agent()
    other = Agent("payments", "payments-1")  # a second class, for the impersonation test
    policy = {"policy_version": "e2e.1", "classification_levels": ["public", "internal", "confidential", "restricted"],
              "agents": {"research": {"mode": "enforce", "identities": [agent.key.did], "grant": GRANT},
                         "payments": {"mode": "enforce", "identities": [other.key.did], "grant": GRANT}}}
    d = tmp_path / "broker"
    d.mkdir()
    (d / "policy.yaml").write_text(yaml.safe_dump(policy))
    key = SigningKey.generate()
    plane = ControlPlane(d / "policy.yaml", Ledger(d / "ledger.db", key, synchronous="NORMAL"), key,
                         CredentialBroker(allow_dev=True))
    tokens = TokenStore([TokenEntry(name, hashlib.sha256(tok.encode()).digest(), frozenset(roles))
                         for tok, (name, roles) in BROKER_TOKENS.items()])
    client = TestClient(create_app(plane, tokens))
    client.other_agent = other
    return client, plane, agent


def decide(broker_client, agent, **kw) -> dict:
    r = broker_client.post("/v1/decide", json=agent.decide_body(**kw), headers={"Authorization": "Bearer pep-secret"})
    assert r.status_code == 200, r.text
    return r.json()


def agentxdr_node(tmp_path, monkeypatch, broker, *, link: bool, tag: str = "", contain_token: str = "op-secret"):
    """An AgentXDR node in enforce mode that reads the broker's feed, wired as the broker's hold check."""
    broker_client, broker_plane, _ = broker
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "agentxdr", mode="enforce", broker_url=str(broker_client.base_url),
                 broker_token="aud-secret", broker_contain_token=contain_token if link else None)
    hdr = {r: add_token(cfg.tokens_path, r + tag, [r]) for r in ("ingest", "operator")}
    node = TestClient(build_app(cfg, broker_client=broker_client))
    broker_plane.hold_advisor = HoldAdvisor(str(node.base_url), hdr["ingest"], client=node)
    return node, {r: {"Authorization": f"Bearer {t}"} for r, t in hdr.items()}


def exfiltrate(broker_client, node, agent) -> dict:
    """The agent tries to send restricted data to an untrusted sink; AgentXDR then reads the feed."""
    held = decide(broker_client, agent, classification="restricted", reach="web:upload.example.com",
                  consequence="reversible")
    node.app.state.plane.feeds.run_once()
    return held


def test_contained_agent_is_refused_at_the_broker_and_release_restores_it(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=True)
    assert decide(broker_client, agent)["decision"] == "allow"  # harmless, and the hold check lets it through

    held = exfiltrate(broker_client, node, agent)
    assert (held["decision"], held["failed_axis"]) == ("escalate", "detection")
    responses = node.app.state.plane.records("response", 10)
    contain = [s for x in responses for s in x["steps"] if s["action"] == "contain"]
    assert contain and contain[0]["outcome"] == "contained", responses
    assert contain[0]["broker_record_id"]  # the broker's signed freeze record

    refused = decide(broker_client, agent)
    assert (refused["decision"], refused["reason"]) == ("deny", "frozen")
    freezes = broker_client.get("/v1/freezes", headers={"Authorization": "Bearer oncall-secret"}).json()
    assert agent.agent_class in str(freezes)

    op_token = h["operator"]["Authorization"][len("Bearer "):]
    r = node.post("/v1/release", json={"agent_class": agent.agent_class,
                                       "step_up": {"token": op_token, "reason": "cleared after review"}},
                  headers=h["operator"])
    assert r.status_code == 200, r.text
    assert decide(broker_client, agent)["decision"] == "allow"


def broker_requires_step_up_to_unfreeze(broker_client) -> bool:
    """Whether this broker refuses an operator token's unfreeze without a step-up (brokers after 0.4.0).

    Probed on a class nobody froze: the broker checks the step-up before anything else.
    """
    r = broker_client.post("/v1/unfreeze", json={"agent_class": "step-up-probe", "reason": "feature probe"},
                           headers={"Authorization": "Bearer oncall-secret"})
    return r.status_code == 403 and str(r.json().get("detail", "")).startswith("step-up required")


def test_an_operator_contain_token_cannot_release_on_a_broker_that_requires_step_up(tmp_path, monkeypatch, broker):
    # Brokers after 0.4.0 need step-up to unfreeze from any token holding operator; AgentXDR
    # cannot send one, so its contain token must be responder-only. With an operator token the
    # freeze still works, release fails with a message that says so, and the class stays frozen.
    broker_client, _, agent = broker
    if not broker_requires_step_up_to_unfreeze(broker_client):
        pytest.skip("this broker does not require step-up to unfreeze (0.4.0 and older)")
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=True, contain_token="opcontain-secret")
    exfiltrate(broker_client, node, agent)
    assert node.app.state.plane.responses.link.contained == {agent.agent_class}
    assert decide(broker_client, agent)["reason"] == "frozen"

    op_token = h["operator"]["Authorization"][len("Bearer "):]
    r = node.post("/v1/release", json={"agent_class": agent.agent_class,
                                       "step_up": {"token": op_token, "reason": "cleared after review"}},
                  headers=h["operator"])
    assert r.status_code == 502, r.text
    detail = r.json()["detail"]
    assert "step-up required" in detail and "responder-only" in detail and "role responder" in detail
    assert decide(broker_client, agent)["reason"] == "frozen"  # the broker kept it frozen...
    assert node.app.state.plane.responses.link.contained == {agent.agent_class}  # ...and AgentXDR knows it
    health = {c["name"]: c for c in node.get("/health").json()["checks"]}
    assert health["containment"]["status"] == "degraded" and "responder-only" in health["containment"]["detail"]


def test_negative_control_without_the_link_the_agent_is_not_refused(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, _ = agentxdr_node(tmp_path, monkeypatch, broker, link=False)
    held = exfiltrate(broker_client, node, agent)
    assert held["decision"] == "escalate"
    detections = [r for r in node.app.state.plane.records("detections", 10)]
    assert any(d["signal"] == "exfiltration" for r in detections for d in r["detections"])  # detected
    assert decide(broker_client, agent)["decision"] == "allow"  # but nothing contained it


@pytest.mark.skipif(NEW_BROKER, reason="brokers after 0.3.1 refuse another key's instance name (next test)")
def test_an_agent_naming_another_agents_instance_gets_only_its_own_class_frozen(tmp_path, monkeypatch, broker):
    # The broker binds a key to a class; agent_instance is a name the agent writes in
    # its own proof. "research" signs a request that names payments' instance.
    broker_client, _, agent = broker
    victim = broker_client.other_agent
    node, _ = agentxdr_node(tmp_path, monkeypatch, broker, link=True)
    impostor = Agent("research", victim.instance)
    impostor.key = agent.key  # research's own, bound key
    exfiltrate(broker_client, node, impostor)
    assert decide(broker_client, victim)["decision"] == "allow"  # the named instance's own class is untouched
    refused = decide(broker_client, agent)
    assert (refused["decision"], refused["reason"]) == ("deny", "frozen")  # the caller's class is frozen


@pytest.mark.skipif(not NEW_BROKER, reason="needs a broker that ties instance names to keys (after 0.3.1)")
def test_an_agent_naming_another_agents_instance_is_refused_and_filed_unverified(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    victim = broker_client.other_agent
    node, _ = agentxdr_node(tmp_path, monkeypatch, broker, link=True)
    assert decide(broker_client, victim)["decision"] == "allow"  # the victim's key uses its name first
    impostor = Agent("research", victim.instance)
    impostor.key = agent.key  # research's own, bound key, naming payments' instance
    refused = exfiltrate(broker_client, node, impostor)
    assert (refused["decision"], refused["reason"]) == ("deny", "identity not bound to agent class")
    # AgentXDR files the refused step under the label, not in the victim's session,
    # and contains nobody: the broker already refused it.
    feed_steps = [json.loads(r["body"])["payload"] for r in node.app.state.plane.ledger if r["kind"] == "agent_event"]
    assert any(s["identity"]["agent_id"] == "unverified:" + victim.instance for s in feed_steps)
    assert not [x for x in node.app.state.plane.records("response", 10) for s in x["steps"] if s["action"] == "contain"]
    assert decide(broker_client, victim)["decision"] == "allow"
    assert decide(broker_client, agent)["decision"] == "allow"


@pytest.mark.skipif(not NEW_BROKER, reason="needs the broker responder role (after 0.3.1)")
def test_the_responder_token_cannot_lift_an_operators_freeze(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=True)
    r = broker_client.post("/v1/freeze", json={"agent_class": agent.agent_class, "reason": "on-call"},
                           headers={"Authorization": "Bearer oncall-secret"})
    assert r.status_code == 200
    # AgentXDR did not freeze it, so its release refuses before calling the broker...
    op_token = h["operator"]["Authorization"][len("Bearer "):]
    body = {"agent_class": agent.agent_class, "step_up": {"token": op_token, "reason": "lift the on-call freeze"}}
    assert node.post("/v1/release", json=body, headers=h["operator"]).status_code == 409
    # ...and the broker would refuse the responder token anyway.
    r = broker_client.post("/v1/unfreeze", json={"agent_class": agent.agent_class},
                           headers={"Authorization": "Bearer op-secret"})
    assert r.status_code == 403
    assert decide(broker_client, agent)["reason"] == "frozen"


# --- C2.5: a person's verdict on a held step -----------------------------------


def _escalate_and_judge(broker_client, node, agent, *, approve: bool, note: str):
    held = exfiltrate(broker_client, node, agent)
    assert (held["decision"], held["failed_axis"]) == ("escalate", "detection")
    verb = "approve" if approve else "reject"
    r = broker_client.post(f"/v1/escalations/{held['escalation_id']}/{verb}", json={"note": note},
                           headers={"Authorization": "Bearer appr-secret"})
    assert r.status_code == 200, r.text
    node.app.state.plane.feeds.run_once()
    return held


def test_an_approved_hold_proceeds_and_the_verdict_is_recorded(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=False)
    held = _escalate_and_judge(broker_client, node, agent, approve=True, note="known partner upload")
    # The agent re-submits the same call with the approval and the broker lets it through.
    body = agent.decide_body(classification="restricted", reach="web:upload.example.com", consequence="reversible")
    body["context"]["approval_id"] = held["escalation_id"]
    r = broker_client.post("/v1/decide", json=body, headers={"Authorization": "Bearer pep-secret"}).json()
    assert r["decision"] == "allow"

    verdicts = node.get("/v1/verdicts", headers=h["operator"]).json()["verdicts"]
    assert len(verdicts) == 1
    v = verdicts[0]
    assert (v["verdict"], v["decision_id"], v["escalation_id"], v["human_actor"], v["note"]) == \
        ("approved", held["decision_id"], held["escalation_id"], "alice", "known partner upload")
    plane = node.app.state.plane
    check = plane.ledger.get(v["check_record_id"])
    assert check and json.loads(check["body"])["payload"]["span_id"] == held["decision_id"]
    hold = plane.ledger.get(v["hold_record_id"])
    assert json.loads(hold["body"])["payload"]["record_id"] == v["check_record_id"]
    assert v["broker_record_id"] and isinstance(v["broker_seq"], int)
    # The ledger order is hold, then its verdict; and it still verifies.
    seqs = {r["record_id"]: r["seq"] for r in plane.ledger}
    assert seqs[v["hold_record_id"]] < seqs[plane.records("verdict", 1)[0]["record_id"]]
    assert node.get("/v1/ledger/verify", headers=h["operator"]).json()["intact"]


def test_a_rejected_hold_stays_refused_and_the_verdict_is_recorded(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=False)
    held = _escalate_and_judge(broker_client, node, agent, approve=False, note="not a known sink")
    body = agent.decide_body(classification="restricted", reach="web:upload.example.com", consequence="reversible")
    body["context"]["approval_id"] = held["escalation_id"]
    r = broker_client.post("/v1/decide", json=body, headers={"Authorization": "Bearer pep-secret"}).json()
    assert r["decision"] == "deny"
    v = node.get("/v1/verdicts", headers=h["operator"]).json()["verdicts"]
    assert [(x["verdict"], x["decision_id"]) for x in v] == [("rejected", held["decision_id"])]
    assert v[0]["hold_record_id"]


def test_verdicts_are_recorded_once_across_a_feed_reread(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=False)
    _escalate_and_judge(broker_client, node, agent, approve=True, note="ok")
    plane = node.app.state.plane
    plane.feeds._cursors["broker"] = 0  # as if the cursor write was lost in a crash
    plane.feeds.run_once()
    assert len(node.get("/v1/verdicts", headers=h["operator"]).json()["verdicts"]) == 1
    # And a restarted node remembers what it recorded.
    node2, _ = agentxdr_node(tmp_path, monkeypatch, broker, link=False, tag="-2")
    node2.app.state.plane.feeds._cursors["broker"] = 0
    node2.app.state.plane.feeds.run_once()
    assert len(node2.app.state.plane.records("verdict", 10)) == 1


def test_negative_control_no_verdict_without_a_person(tmp_path, monkeypatch, broker):
    """A hold nobody decided, a freeze and a policy activation are not verdicts."""
    broker_client, _, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker, link=True)  # the freeze is a control record too
    exfiltrate(broker_client, node, agent)
    node.app.state.plane.feeds.run_once()
    plane = node.app.state.plane
    assert plane.records("hold", 10)  # held...
    assert plane.records("response", 10)  # ...and a freeze control record went through the feed
    assert node.get("/v1/verdicts", headers=h["operator"]).json()["verdicts"] == []
    assert plane.feeds.stats()["broker"]["verdicts"] == 0
