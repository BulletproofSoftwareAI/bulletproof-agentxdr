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
import os
import time

import pytest
import yaml
from fastapi.testclient import TestClient

try:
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

BROKER_TOKENS = {"pep-secret": ("gateway", {"pep"}), "op-secret": ("agentxdr-responder", {"operator"}),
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


def agentxdr_node(tmp_path, monkeypatch, broker, *, link: bool):
    """An AgentXDR node in enforce mode that reads the broker's feed, wired as the broker's hold check."""
    broker_client, broker_plane, _ = broker
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "agentxdr", mode="enforce", broker_url=str(broker_client.base_url),
                 broker_token="aud-secret", broker_contain_token="op-secret" if link else None)
    hdr = {r: add_token(cfg.tokens_path, r, [r]) for r in ("ingest", "operator")}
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
    freezes = broker_client.get("/v1/freezes", headers={"Authorization": "Bearer op-secret"}).json()
    assert agent.agent_class in str(freezes)

    r = node.post("/v1/release", json={"agent_class": agent.agent_class, "reason": "cleared"},
                  headers=h["operator"])
    assert r.status_code == 200, r.text
    assert decide(broker_client, agent)["decision"] == "allow"


def test_negative_control_without_the_link_the_agent_is_not_refused(tmp_path, monkeypatch, broker):
    broker_client, _, agent = broker
    node, _ = agentxdr_node(tmp_path, monkeypatch, broker, link=False)
    held = exfiltrate(broker_client, node, agent)
    assert held["decision"] == "escalate"
    detections = [r for r in node.app.state.plane.records("detections", 10)]
    assert any(d["signal"] == "exfiltration" for r in detections for d in r["detections"])  # detected
    assert decide(broker_client, agent)["decision"] == "allow"  # but nothing contained it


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
