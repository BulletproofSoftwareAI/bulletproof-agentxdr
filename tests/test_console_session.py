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
    events = client.get("/v1/feed?limit=1000&include_console=true", headers=H(tok)).json()["events"]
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


@pytest.mark.parametrize("cause", ["user", "idle", "unload", "error"])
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


# --- review fixes: normalizing, flooding, feed, paging ---------------------------------------


@pytest.mark.parametrize("host,origin,refused", [
    ("h", "http://H", False),                 # case
    ("h", "http://h:80", False),              # default port, http
    ("h:443", "https://h", False),            # default port, https
    ("[::1]:8701", "http://[::1]:8701", False),
    ("h:8701", "http://h:8702", True),        # a different port is a different origin
    ("h", "https://h:80", True),              # :80 is not https's default
])
def test_origin_matching_is_normalized(host, origin, refused):
    assert (cross_site_refusal("POST", {"host": host, "origin": origin}, frozenset()) is not None) is refused


def test_configured_origins_are_normalized(tmp_path):
    assert parse_origins("HTTPS://Dash.Example:443") == frozenset({"https://dash.example"})
    c, t = _node(tmp_path, console_origins=parse_origins("https://dash.example:443"))
    hdr = {**H(t["auditor"]), "Origin": "https://DASH.example", "Sec-Fetch-Site": "same-site"}
    assert c.post("/v1/console/signin", headers=hdr).status_code == 200


def test_repeated_signin_and_signout_are_recorded_once(node):
    # A read-only token must not be able to flood the signed ledger.
    c, t = node
    for _ in range(5):
        assert c.post("/v1/console/signin", headers=H(t["auditor"])).status_code == 200
    first = c.post("/v1/console/signout", json={"cause": "user"}, headers=H(t["auditor"])).json()["recorded"]
    for _ in range(5):
        assert c.post("/v1/console/signout", json={"cause": "unload"}, headers=H(t["auditor"])).json()["recorded"] == first
    assert [r["event"] for r in console_records(c, t["auditor"])] == ["signin", "signout"]
    # Another token is recorded on its own.
    c.post("/v1/console/signin", headers=H(t["operator"]))
    assert [r["actor"] for r in console_records(c, t["auditor"])] == ["audit", "audit", "ops"]


def test_exports_are_spaced_per_token(node):
    c, t = node
    assert c.get("/v1/ledger/export", headers=H(t["auditor"])).status_code == 200
    assert c.get("/v1/ledger/export", headers=H(t["auditor"])).status_code == 429
    assert c.get("/v1/ledger/export", headers=H(t["operator"])).status_code == 200
    assert [r["event"] for r in console_records(c, t["auditor"])] == ["export", "export"]


def test_export_spacing_can_be_turned_off(tmp_path):
    c, t = _node(tmp_path, export_min_interval_s=0)
    for _ in range(3):
        assert c.get("/v1/ledger/export", headers=H(t["auditor"])).status_code == 200


def test_export_pages_through_a_large_ledger(tmp_path, monkeypatch):
    import agentxdr.server as server
    monkeypatch.setattr(server, "EXPORT_PAGE", 3)
    c, t = _node(tmp_path)
    for i in range(10):
        ev = {**EVENT, "correlation_id": f"trc_{i}"}
        assert c.post("/v1/ingest/router", json=ev, headers=H(t["ingest"])).status_code == 200
    rows = [json.loads(line) for line in c.get("/v1/ledger/export", headers=H(t["auditor"])).text.splitlines()]
    assert [row["seq"] for row in rows] == list(range(1, len(rows) + 1))
    assert json.loads(rows[-1]["body"])["payload"]["event"] == "export"
    for prev, row in zip(rows, rows[1:]):
        assert row["prev_hash"] == prev["hash"]


def test_feed_leaves_console_records_out_by_default(node):
    c, t = node
    assert c.post("/v1/ingest/router", json=EVENT, headers=H(t["ingest"])).status_code == 200
    c.post("/v1/console/signin", headers=H(t["auditor"]))
    kinds = {e["kind"] for e in c.get("/v1/feed?limit=1000", headers=H(t["auditor"])).json()["events"]}
    assert "console" not in kinds and kinds
    assert console_records(c, t["auditor"])  # still there when asked for
