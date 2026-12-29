import hashlib

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import AuthConfigError, TokenStore, add_token
from agentxdr.config import Config
from agentxdr.server import build_app

EVENT = {
    "category": "agent", "type": "tool_call", "source": "orchestrator",
    "timestamp": "2026-12-10T00:00:00Z", "correlation_id": "trc_auth",
    "payload": {"kind": "tool_call", "tool": "read_file", "consequence": "read_only", "origin": "user"},
}


def _config(tmp_path):
    return Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)


@pytest.fixture
def node(tmp_path):
    cfg = _config(tmp_path)
    tokens = {
        "ingest": add_token(cfg.tokens_path, "collector", ["ingest"]),
        "auditor": add_token(cfg.tokens_path, "audit", ["auditor"]),
        "operator": add_token(cfg.tokens_path, "ops", ["operator"]),
    }
    return TestClient(build_app(cfg)), tokens


def _h(token):
    return {"Authorization": f"Bearer {token}"}


def test_public_endpoints_need_no_token(node):
    client, _ = node
    assert client.get("/health").status_code == 200
    assert client.get("/.well-known/agentxdr-node.json").status_code == 200
    assert client.get("/console").status_code == 200


@pytest.mark.parametrize("path", ["/v1/ingest/router", "/v1/ingest/otel"])
def test_ingest_without_token_is_401(node, path):
    client, _ = node
    r = client.post(path, json=EVENT)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_ingest_with_wrong_token_is_401(node):
    client, _ = node
    assert client.post("/v1/ingest/router", json=EVENT, headers=_h("adr_not-a-real-token")).status_code == 401


@pytest.mark.parametrize("who", ["auditor", "operator"])
def test_ingest_with_reader_role_is_403(node, who):
    client, tokens = node
    assert client.post("/v1/ingest/router", json=EVENT, headers=_h(tokens[who])).status_code == 403


def test_ingest_token_ingests_but_cannot_read(node):
    client, tokens = node
    r = client.post("/v1/ingest/router", json=EVENT, headers=_h(tokens["ingest"]))
    assert r.status_code == 200, r.text
    assert r.json()["seq"] == 2  # 1 says whose ledger it is
    assert client.get("/v1/feed", headers=_h(tokens["ingest"])).status_code == 403


@pytest.mark.parametrize("path", ["/v1/feed", "/v1/ledger/verify", "/v1/records/rec_x"])
def test_reads_require_reader_role(node, path):
    client, tokens = node
    assert client.get(path).status_code == 401
    for who in ("auditor", "operator"):
        assert client.get(path, headers=_h(tokens[who])).status_code in (200, 404)


def test_no_tokens_file_fails_closed(tmp_path):
    cfg = _config(tmp_path)
    assert not cfg.tokens_path.exists()
    client = TestClient(build_app(cfg))
    assert client.post("/v1/ingest/router", json=EVENT).status_code == 401
    assert client.post("/v1/ingest/router", json=EVENT, headers=_h("anything")).status_code == 401
    assert client.get("/v1/feed").status_code == 401


def test_tokens_file_holds_hashes_only(tmp_path):
    cfg = _config(tmp_path)
    token = add_token(cfg.tokens_path, "collector", ["ingest"])
    text = cfg.tokens_path.read_text()
    assert token not in text
    assert hashlib.sha256(token.encode()).hexdigest() in text
    assert cfg.tokens_path.stat().st_mode & 0o777 == 0o600


def test_add_token_rejects_duplicates_and_bad_roles(tmp_path):
    path = tmp_path / "tokens.yaml"
    add_token(path, "a", ["ingest"])
    with pytest.raises(AuthConfigError):
        add_token(path, "a", ["auditor"])
    with pytest.raises(AuthConfigError):
        add_token(path, "b", ["root"])
    with pytest.raises(AuthConfigError):
        add_token(path, "c", [])


def test_a_tokens_path_with_a_slash_at_its_end_is_loaded(tmp_path):
    add_token(tmp_path / "tokens.yaml", "a", ["auditor"])
    assert [e.name for e in TokenStore.load_or_empty(f"{tmp_path}/tokens.yaml/").entries] == ["a"]


def test_malformed_tokens_file_is_rejected(tmp_path):
    path = tmp_path / "tokens.yaml"
    path.write_text("tokens:\n  - name: x\n    sha256: nothex\n    roles: [ingest]\n")
    with pytest.raises(AuthConfigError):
        TokenStore.load(path)


def test_oversized_token_is_rejected(tmp_path):
    path = tmp_path / "tokens.yaml"
    add_token(path, "a", ["ingest"])
    assert TokenStore.load(path).authenticate("x" * 513) is None
