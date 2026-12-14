"""Console security baseline (admin consoles plan, Phase 0).

- Sign-in, sign-out and ledger export are signed ``console`` records naming the token.
- Only auditor and operator tokens may sign in to the console; ingest is refused.
- The idle limit comes from the node (AGENTXDR_CONSOLE_IDLE_MINUTES).
- Writes a browser marks as cross-site are refused; non-browser clients pass.
"""

import json

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config, parse_idle_minutes, parse_origins
from agentxdr.server import CROSS_SITE_REFUSED, build_app, cross_site_refusal

EVENT = {
    "category": "agent", "type": "tool_call", "source": "orchestrator",
    "timestamp": "2026-12-10T00:00:00Z", "correlation_id": "trc_console",
    "payload": {"kind": "tool_call", "tool": "read_file", "consequence": "read_only", "origin": "user"},
}


def _node(tmp_path, **cfg_kw):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None, **cfg_kw)
    toks = {
        "ingest": add_token(cfg.tokens_path, "collector", ["ingest"]),
        "auditor": add_token(cfg.tokens_path, "audit", ["auditor"]),
        "operator": add_token(cfg.tokens_path, "ops", ["operator"]),
    }
    client = TestClient(build_app(cfg))
    return client, toks


@pytest.fixture
def node(tmp_path):
    return _node(tmp_path)


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def console_records(client, tok):
    events = client.get("/v1/feed?limit=1000", headers=H(tok)).json()["events"]
    return [json.loads(e["body"])["payload"] for e in events if e["kind"] == "console"]


def verified(client, tok):
    return client.get("/v1/ledger/verify", headers=H(tok)).json()["intact"]


# --- sign-in, sign-out, whoami ------------------------------------------------------


@pytest.mark.parametrize("who,name", [("auditor", "audit"), ("operator", "ops")])
def test_signin_answers_who_and_is_recorded(node, who, name):
    c, t = node
    r = c.post("/v1/console/signin", headers=H(t[who]))
    assert r.status_code == 200, r.text
    assert r.json() == {"name": name, "roles": [who], "mode": "shadow", "idle_timeout_s": 900}
    recs = console_records(c, t["auditor"])
    assert recs[0] == {"event": "signin", "actor": name, "roles": [who]}
    assert verified(c, t["auditor"])


def test_ingest_cannot_sign_in(node):
    c, t = node
    assert c.post("/v1/console/signin", headers=H(t["ingest"])).status_code == 403
    assert c.post("/v1/console/signout", headers=H(t["ingest"])).status_code == 403
    assert console_records(c, t["auditor"]) == []


def test_whoami_any_role(node):
    c, t = node
    assert c.get("/v1/whoami", headers=H(t["ingest"])).json()["roles"] == ["ingest"]
    assert c.get("/v1/whoami").status_code == 401


@pytest.mark.parametrize("cause", ["user", "idle"])
def test_signout_records_its_cause(node, cause):
    c, t = node
    r = c.post("/v1/console/signout", json={"cause": cause}, headers=H(t["operator"]))
    assert r.status_code == 200
    recs = console_records(c, t["auditor"])
    assert recs == [{"event": "signout", "actor": "ops", "roles": ["operator"], "cause": cause}]


def test_signout_refuses_unknown_fields(node):
    c, t = node
    assert c.post("/v1/console/signout", json={"cause": "forced"}, headers=H(t["operator"])).status_code == 422
    assert c.post("/v1/console/signout", json={"actor": "x"}, headers=H(t["operator"])).status_code == 422


def test_signin_needs_a_token(node):
    c, _ = node
    assert c.post("/v1/console/signin").status_code == 401


def test_idle_limit_comes_from_the_node(tmp_path):
    c, t = _node(tmp_path, console_idle_s=120)
    assert c.post("/v1/console/signin", headers=H(t["auditor"])).json()["idle_timeout_s"] == 120


@pytest.mark.parametrize("value,seconds", [(None, 900), ("", 900), ("0", 0), ("5", 300)])
def test_parse_idle_minutes(value, seconds):
    assert parse_idle_minutes(value) == seconds


@pytest.mark.parametrize("value", ["-1", "1441", "x"])
def test_parse_idle_minutes_refuses(value):
    with pytest.raises(ValueError):
        parse_idle_minutes(value)


def test_parse_origins():
    assert parse_origins("http://a.example:8080, https://b.example") == frozenset({"http://a.example:8080", "https://b.example"})
    with pytest.raises(ValueError):
        parse_origins("http://a.example/path")


# --- export ----------------------------------------------------------------------------


def test_export_is_recorded_and_verifiable(node):
    c, t = node
    assert c.post("/v1/ingest/router", json=EVENT, headers=H(t["ingest"])).status_code == 200
    r = c.get("/v1/ledger/export", headers=H(t["auditor"]))
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ndjson")
    rows = [json.loads(line) for line in r.text.splitlines()]
    assert [row["seq"] for row in rows] == list(range(1, len(rows) + 1))
    last = json.loads(rows[-1]["body"])
    assert last["kind"] == "console" and last["payload"] == {"event": "export", "actor": "audit", "roles": ["auditor"]}
    # Each exported row keeps its chain link and signature.
    for prev, row in zip(rows, rows[1:]):
        assert row["prev_hash"] == prev["hash"]
    assert all(row["signature"] for row in rows)
    assert verified(c, t["auditor"])


def test_export_needs_a_reader(node):
    c, t = node
    assert c.get("/v1/ledger/export").status_code == 401
    assert c.get("/v1/ledger/export", headers=H(t["ingest"])).status_code == 403
    assert console_records(c, t["auditor"]) == []


# --- cross-site writes --------------------------------------------------------------------


def test_cross_site_write_is_refused_before_auth(node):
    c, t = node
    for site in ("cross-site", "same-site"):
        r = c.post("/v1/console/signin", headers={**H(t["operator"]), "Sec-Fetch-Site": site})
        assert r.status_code == 403 and r.json()["detail"].startswith(CROSS_SITE_REFUSED)
    r = c.post("/v1/release", json={"agent_class": "x", "reason": "y"}, headers={"Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403
    assert console_records(c, t["auditor"]) == []


def test_ingest_clients_are_not_affected(node):
    # Negative control for over-blocking: no browser headers, as from a collector or the broker.
    c, t = node
    assert c.post("/v1/ingest/router", json=EVENT, headers=H(t["ingest"])).status_code == 200


def test_same_origin_and_matching_origin_pass(node):
    c, t = node
    assert c.post("/v1/console/signin", headers={**H(t["auditor"]), "Sec-Fetch-Site": "same-origin"}).status_code == 200
    assert c.post("/v1/console/signin", headers={**H(t["auditor"]), "Origin": "http://testserver"}).status_code == 200
    assert c.post("/v1/console/signin", headers={**H(t["auditor"]), "Origin": "http://evil.example"}).status_code == 403


def test_configured_origin_passes(tmp_path):
    c, t = _node(tmp_path, console_origins=frozenset({"http://dash.example:8080"}))
    hdr = {**H(t["auditor"]), "Origin": "http://dash.example:8080", "Sec-Fetch-Site": "same-site"}
    assert c.post("/v1/console/signin", headers=hdr).status_code == 200


def test_cross_site_reads_pass(node):
    c, t = node
    assert c.get("/v1/stats", headers={**H(t["auditor"]), "Sec-Fetch-Site": "cross-site"}).status_code == 200


@pytest.mark.parametrize("headers,refused", [
    ({}, False), ({"origin": "http://h:1"}, False), ({"origin": "http://h:2"}, True),
    ({"origin": "null"}, True), ({"origin": "http://h:1/x"}, True), ({"sec-fetch-site": "none"}, False),
])
def test_cross_site_refusal_rules(headers, refused):
    hdrs = {"host": "h:1", **headers}
    assert (cross_site_refusal("POST", hdrs, frozenset()) is not None) is refused
