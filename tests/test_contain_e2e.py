"""C2.2: containment end to end against a real authz-broker node.

The broker here is the released broker's own app (its control plane, ledger,
policy and HTTP routes), run in process; AgentXDR reaches it over HTTP through
the broker's ASGI app. After AgentXDR contains an agent, the agent's next
``/v1/decide`` is refused (``frozen``); after release it is allowed again. The
negative control runs the same steps with the containment link removed and
the same call is allowed, so the refusal is the link's doing.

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

BROKER_TOKENS = {"pep-secret": ("gateway", {"pep"}), "op-secret": ("agentxdr-responder", {"operator"})}
VERSION = "sha256:" + hashlib.sha256(b"agent definition v1").hexdigest()


class Agent:
    def __init__(self):
        self.key = SigningKey.generate()
        self.agent_class = "research"
        self.instance = "research-1"

    def decide_body(self) -> dict:
        now = int(time.time())
        proof = jws_sign_eddsa(self.key, {"iss": self.key.did, "sub": self.key.did, "aud": "aab", "iat": now,
                                          "exp": now + 120, "agent_instance": self.instance})
        return {"principal": {"agent_class": self.agent_class, "agent_version": VERSION,
                              "agent_instance": self.instance,
                              "identity": {"scheme": "did", "subject": self.key.did, "proof": proof}},
                "delegation_chain": [], "action": {"capability": "db.read", "verb": "get"},
                "resource": {"id": "orders/1", "classification": "internal"},
                "context": {"reach": "internal"}, "surface": "a2a"}


@pytest.fixture
def broker(tmp_path):
    agent = Agent()
    policy = {"policy_version": "e2e.1", "agents": {"research": {
        "mode": "enforce", "identities": [agent.key.did],
        "grant": {"capabilities": {"db.read": ["get"]}, "ceiling": "internal", "reach": ["internal"]}}}}
    d = tmp_path / "broker"
    d.mkdir()
    (d / "policy.yaml").write_text(yaml.safe_dump(policy))
    key = SigningKey.generate()
    plane = ControlPlane(d / "policy.yaml", Ledger(d / "ledger.db", key, synchronous="NORMAL"), key,
                         CredentialBroker(allow_dev=True))
    tokens = TokenStore([TokenEntry(name, hashlib.sha256(tok.encode()).digest(), frozenset(roles))
                         for tok, (name, roles) in BROKER_TOKENS.items()])
    client = TestClient(create_app(plane, tokens))
    return client, agent


def decide(broker_client, agent) -> dict:
    r = broker_client.post("/v1/decide", json=agent.decide_body(), headers={"Authorization": "Bearer pep-secret"})
    assert r.status_code == 200, r.text
    return r.json()


def agentxdr_node(tmp_path, monkeypatch, broker_client, *, link: bool):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "agentxdr", mode="enforce", broker_url=str(broker_client.base_url),
                 broker_token=None, broker_contain_token="op-secret" if link else None)
    hdr = {r: {"Authorization": f"Bearer {add_token(cfg.tokens_path, r, [r])}"} for r in ("ingest", "operator")}
    return TestClient(build_app(cfg, broker_client=broker_client)), hdr


def exfiltration_by(agent) -> dict:
    return {"context": {"trace_id": "trc_e2e", "span_id": "spn_e2e"}, "start_time": "2026-12-14T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                           "gen_ai.agent.id": agent.instance, "bulletproof.token_id": "tok_1",
                           "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                           "bulletproof.data_sensitivity": "secret"}}


def test_contained_agent_is_refused_at_the_broker_and_release_restores_it(tmp_path, monkeypatch, broker):
    broker_client, agent = broker
    assert decide(broker_client, agent)["decision"] == "allow"

    node, h = agentxdr_node(tmp_path, monkeypatch, broker_client, link=True)
    node.post("/v1/ingest/otel", json=exfiltration_by(agent), headers=h["ingest"]).raise_for_status()

    refused = decide(broker_client, agent)
    assert (refused["decision"], refused["reason"]) == ("deny", "frozen")
    freezes = broker_client.get("/v1/freezes", headers={"Authorization": "Bearer op-secret"}).json()
    assert agent.instance in str(freezes)

    r = node.post("/v1/release", json={"agent_instance": agent.instance, "reason": "cleared"},
                  headers=h["operator"])
    assert r.status_code == 200, r.text
    assert decide(broker_client, agent)["decision"] == "allow"


def test_negative_control_without_the_link_the_agent_is_not_refused(tmp_path, monkeypatch, broker):
    broker_client, agent = broker
    node, h = agentxdr_node(tmp_path, monkeypatch, broker_client, link=False)
    r = node.post("/v1/ingest/otel", json=exfiltration_by(agent), headers=h["ingest"]).json()
    assert "exfiltration" in {d["signal"] for d in r["detections"]}  # detected, but nothing to contain with
    assert decide(broker_client, agent)["decision"] == "allow"
