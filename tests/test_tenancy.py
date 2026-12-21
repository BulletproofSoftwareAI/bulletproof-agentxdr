"""C3.3: multi-tenant (business-unit) deployment.

Done check: tenant A cannot read tenant B's sessions, alerts or ledger through any API.

The sweep below enumerates EVERY route the app serves (``app.routes``, not a list kept by
hand) and calls each one as each tenant, after all three tenants (the default one and two
business units) have sessions, alerts, triage, a case and console records of their own:

- no answer to one tenant holds another tenant's marker (its session ids, agent ids,
  notes) or any of its record, alert or case ids;
- a route given another tenant's id answers exactly as it does for an id that exists
  nowhere (same status, same body once the id is masked), so existence does not leak;
- no call by one tenant adds a record to another tenant's ledger;
- non-vacuity: each tenant does see its own sessions, alerts, case and ledger, and every
  plain GET route answers 200.

A GET route without path parameters is probed automatically. Any other route (path
parameters or a body) must have an entry in ``PROBES``, or the sweep fails, so a new
route cannot ship without a cross-tenant probe. Negative controls at the end: with the
tenant scoping reverted (every caller on one plane), with a new route that reads the
node's default plane, and with a new route that has no probe, the same sweep fails.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

import agentxdr.server as server_mod

from agentxdr._core.ids import new_id
from agentxdr.auth import AuthConfigError, TokenStore, add_token
from agentxdr.cli import main as cli_main
from agentxdr.config import Config
from agentxdr.server import Tenants, build_app
from agentxdr.siem import export_document, otlp_body, syslog_message
from agentxdr.tenancy import DEFAULT_TENANT, TenantIdError, check_tenant_id, graph_label_prefix

TENANTS = (DEFAULT_TENANT, "acme", "globex-emea")
ALL_ROLES = ["ingest", "auditor", "analyst", "operator"]


def H(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def _cfg(tmp_path) -> Config:
    # No export spacing: the sweep exports each ledger and case more than once.
    return Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None,
                  export_min_interval_s=0)


def _span(trace: str, span: str, agent: str, exfil: bool = True) -> dict[str, Any]:
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload" if exfil else "search",
             "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1", "bulletproof.consequence": "reversible"}
    if exfil:  # data_exfiltration, severity high: an alert
        attrs |= {"bulletproof.sink_trust": "untrusted", "bulletproof.data_sensitivity": "secret"}
    return {"context": {"trace_id": trace, "span_id": span}, "start_time": "2026-12-20T00:00:00Z",
            "attributes": attrs}


def _router_event(trace: str) -> dict[str, Any]:
    return {"category": "agent", "type": "tool_call", "source": "orchestrator",
            "timestamp": "2026-12-20T00:00:00Z", "correlation_id": trace,
            "payload": {"kind": "tool_call", "tool": "read_file", "consequence": "read_only", "origin": "user"}}


@dataclass
class Seed:
    tenant: str
    token: str
    marker: str
    trace_id: str
    agent_id: str
    alert_id: str = ""
    case_id: str = ""
    rollback_id: str = ""  # a memory rollback this tenant's plane holds (the linked default only)
    ids: set[str] = field(default_factory=set)  # every record id this tenant's API handed out

    def secrets(self) -> set[str]:
        """What must never reach another tenant: its marker and every id it was handed."""
        return {self.marker} | self.ids


def seed_tenant(client: TestClient, tenant: str, token: str) -> Seed:
    marker = f"zq{tenant.replace('-', '')}zq"
    s = Seed(tenant, token, marker, trace_id=f"trc-{marker}", agent_id=f"agent-{marker}")
    for body in (_span(s.trace_id, "spn-1", s.agent_id), _span(s.trace_id, "spn-2", s.agent_id, exfil=False)):
        r = client.post("/v1/ingest/otel", json=body, headers=H(token))
        assert r.status_code == 200, r.text
        s.ids.add(r.json()["record_id"])
    r = client.post("/v1/ingest/router", json=_router_event(f"rtr-{marker}"), headers=H(token))
    assert r.status_code == 200, r.text
    s.ids.add(r.json()["record_id"])
    r = client.post("/v1/check", json=_router_event(f"chk-{marker}"), headers=H(token))
    assert r.status_code == 200, r.text
    s.ids.add(r.json()["record_id"])
    alerts = client.get("/v1/alerts", headers=H(token)).json()["alerts"]
    mine = [a for a in alerts if a["trace_id"] == s.trace_id]
    assert len(mine) == 1, alerts
    s.alert_id = mine[0]["alert_id"]
    s.ids.add(s.alert_id)
    r = client.post(f"/v1/alerts/{s.alert_id}/triage", json={"status": "acknowledged", "note": f"seen {marker}"},
                    headers=H(token))
    assert r.status_code == 200, r.text
    s.ids |= {t["record_id"] for t in r.json()["triaged"]}
    r = client.post("/v1/cases", json={"title": f"case {marker}", "alert_ids": [s.alert_id],
                                       "trace_ids": [s.trace_id], "note": f"note {marker}"}, headers=H(token))
    assert r.status_code == 200, r.text
    s.case_id = r.json()["case"]["case_id"]
    s.ids.add(s.case_id)
    r = client.post(f"/v1/cases/{s.case_id}/notes", json={"text": f"more {marker}"}, headers=H(token))
    assert r.status_code == 200, r.text
    s.ids.add(r.json()["recorded"])
    assert client.post("/v1/console/signin", headers=H(token)).status_code == 200
    return s


def make_node(tmp_path, tenants=TENANTS) -> tuple[TestClient, dict[str, str], Config]:
    cfg = _cfg(tmp_path)
    tokens = {t: add_token(cfg.tokens_path, f"{t}-all", ALL_ROLES, tenant=t) for t in tenants}
    return TestClient(build_app(cfg)), tokens, cfg


def _ok_client() -> httpx.Client:
    # A broker and memory bridge stand-in that accepts every call (unfreeze, undo).
    return httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(200, json={"record_id": "brk_1", "restored": ["mem-1"], "audit_recorded": True})))


def make_linked_node(tmp_path) -> tuple[TestClient, dict[str, Seed], Config]:
    """All three tenants seeded, and the default tenant also holding what only its node links
    make: a contained agent class, a memory rollback and a broker verdict. Built, seeded, then
    restarted so the default plane restores that state from its ledger."""
    cfg = _cfg(tmp_path)
    cfg.broker_url, cfg.broker_contain_token = "http://broker.invalid", "contain-token"
    cfg.memory_url, cfg.memory_key, cfg.memory_rollback = "http://memory.invalid", "memory-key", True
    tokens = {t: add_token(cfg.tokens_path, f"{t}-all", ALL_ROLES, tenant=t) for t in TENANTS}
    client = TestClient(build_app(cfg, broker_client=_ok_client(), memory_client=_ok_client()))
    seeds = seed_all(client, tokens)
    d = seeds[DEFAULT_TENANT]
    d.rollback_id = f"mrb-{d.marker}"
    ledger = client.app.state.plane.ledger
    d.ids.add(ledger.append("response", {"playbook": "contain-exfiltration", "record_id": d.alert_id, "steps": [
        {"action": "contain", "target": {"agent_class": d.agent_id}, "outcome": "contained"}]})["record_id"])
    d.ids.add(ledger.append("response", {"playbook": "rollback-memory-poisoning", "record_id": d.alert_id, "steps": [
        {"action": "rollback", "rollback_id": d.rollback_id, "outcome": "rolled_back", "retired": ["mem-1"]}]})["record_id"])
    d.ids.add(ledger.append("verdict", {"verdict": "approved", "broker_record_id": f"brk-{d.marker}",
                                        "decision_id": f"dcn-{d.marker}", "agent_class": d.agent_id})["record_id"])
    client = TestClient(build_app(cfg, broker_client=_ok_client(), memory_client=_ok_client()))
    plane = client.app.state.plane
    assert d.agent_id in plane.responses.link.contained and d.rollback_id in plane.responses.memory.rolled_back
    return client, seeds, cfg


def seed_all(client: TestClient, tokens: dict[str, str]) -> dict[str, Seed]:
    return {t: seed_tenant(client, t, tok) for t, tok in tokens.items()}


# --- probes ----------------------------------------------------------------------------

@dataclass
class Probe:
    params: dict[str, str] = field(default_factory=dict)
    body: Any = None
    query: str = ""
    #: Ids of the OTHER tenant this probe names; the existence oracle swaps each for an id
    #: that exists nowhere and expects the same answer.
    foreign: tuple[str, ...] = ()


def _step_up(me: Seed) -> dict[str, str]:
    return {"token": me.token, "reason": "cross-tenant probe of this route"}


ProbeBuilder = Callable[[Seed, Seed], list[Probe]]

#: Every route that a GET without path parameters cannot probe: how to call it as tenant
#: ``me`` while naming tenant ``other``'s ids wherever the route takes one.
PROBES: dict[tuple[str, str], ProbeBuilder] = {
    ("POST", "/v1/ingest/router"): lambda me, o: [Probe(body=_router_event(f"probe-{me.marker}"))],
    ("POST", "/v1/ingest/otel"): lambda me, o: [Probe(body=_span(f"probe-{me.marker}", "spn-p", me.agent_id))],
    ("POST", "/v1/check"): lambda me, o: [Probe(body=_router_event(f"probe-{me.marker}"))],
    ("GET", "/v1/records/{record_id}"): lambda me, o: [
        Probe(params={"record_id": i}, foreign=(i,)) for i in sorted(o.ids)],
    ("POST", "/v1/alerts/triage"): lambda me, o: [
        Probe(body={"status": "false_positive", "alert_ids": [o.alert_id]}, foreign=(o.alert_id,)),
        Probe(body={"status": "false_positive", "alert_ids": [me.alert_id, o.alert_id]}, foreign=(o.alert_id,))],
    ("POST", "/v1/alerts/{alert_id}/triage"): lambda me, o: [
        Probe(params={"alert_id": o.alert_id}, body={"status": "false_positive"}, foreign=(o.alert_id,))],
    ("POST", "/v1/release"): lambda me, o: [
        Probe(body={"agent_class": o.agent_id, "step_up": _step_up(me)}, foreign=(o.agent_id,))],
    ("POST", "/v1/memory/rollbacks/{rollback_id}/undo"): lambda me, o: [
        Probe(params={"rollback_id": o.rollback_id or o.case_id}, body={"step_up": _step_up(me)},
              foreign=(o.rollback_id or o.case_id,))],
    ("POST", "/v1/cases"): lambda me, o: [
        Probe(body={"title": "probe", "alert_ids": [o.alert_id]}, foreign=(o.alert_id,)),
        Probe(body={"title": "probe", "trace_ids": [o.trace_id]}, foreign=(o.trace_id,))],
    ("GET", "/v1/cases/{case_id}"): lambda me, o: [Probe(params={"case_id": o.case_id}, foreign=(o.case_id,))],
    ("POST", "/v1/cases/{case_id}/notes"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"text": "probe"}, foreign=(o.case_id,))],
    ("POST", "/v1/cases/{case_id}/links"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"alert_ids": [me.alert_id]}, foreign=(o.case_id,)),
        Probe(params={"case_id": me.case_id}, body={"alert_ids": [o.alert_id]}, foreign=(o.alert_id,)),
        Probe(params={"case_id": me.case_id}, body={"trace_ids": [o.trace_id]}, foreign=(o.trace_id,))],
    ("POST", "/v1/cases/{case_id}/status"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"status": "closed"}, foreign=(o.case_id,))],
    ("GET", "/v1/cases/{case_id}/export"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, foreign=(o.case_id,))],
    ("POST", "/v1/console/signin"): lambda me, o: [Probe()],
    ("POST", "/v1/console/signout"): lambda me, o: [Probe(body={"cause": "user"})],
    ("GET", "/console/{asset}"): lambda me, o: [Probe(params={"asset": a}) for a in ("app.js", "kit.js", "console.css")],
}

#: Query string for the automatic GET probe: as much as each route will show.
GET_QUERY = "limit=1000&include_console=true"

#: Routes whose answer must show the caller's own data (the non-vacuity check).
OWN_DATA = {("GET", "/v1/feed"): "marker", ("GET", "/v1/alerts"): "marker", ("GET", "/v1/cases"): "marker",
            ("GET", "/v1/ledger/export"): "marker"}
#: Routes whose answer must name a business unit caller's own tenant.
NAMES_TENANT = {("GET", "/v1/whoami"), ("GET", "/v1/stats"), ("POST", "/v1/console/signin")}


def ledger_secrets(client: TestClient, s: Seed) -> set[str]:
    """Every record id and record hash in ``s``'s ledger, read through ``s``'s own API."""
    rows = [json.loads(x) for x in client.get("/v1/ledger/export", headers=H(s.token)).text.splitlines()]
    return {r["record_id"] for r in rows} | {r["hash"] for r in rows}


def routes(app) -> list[tuple[str, str]]:
    """Every (method, path) the app serves, straight from its router."""
    out = []
    for r in app.routes:
        for m in sorted(getattr(r, "methods", None) or ()):
            if m != "HEAD":
                out.append((m, r.path))
    return sorted(set(out))


def _absent_like(value: str) -> str:
    prefix = value.split("_", 1)[0] if re.fullmatch(r"[a-z]+_[0-9A-Z]{26}", value) else None
    return new_id(prefix) if prefix else f"absent-{secrets.token_hex(6)}"


def _swap(obj: Any, mapping: dict[str, str]) -> Any:
    if isinstance(obj, str):
        for a, b in mapping.items():
            obj = obj.replace(a, b)
        return obj
    if isinstance(obj, list):
        return [_swap(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: _swap(v, mapping) for k, v in obj.items()}
    return obj


def _strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for x in obj for s in _strings(x)]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    return []


def _call(client: TestClient, me: Seed, method: str, path: str, probe: Probe):
    url = path.format(**probe.params)
    if probe.query:
        url += "?" + probe.query
    kw: dict[str, Any] = {"headers": H(me.token)}
    if probe.body is not None:
        kw["json"] = probe.body
    return client.request(method, url, **kw)


def _scrubbed(resp, sent: list[str]) -> str:
    """The answer as text, without anything the request itself sent (an echo is no leak)."""
    text = resp.text + "\n" + json.dumps(dict(resp.headers))
    for s in sorted(set(sent), key=len, reverse=True):
        if len(s) >= 6:
            text = text.replace(s, "<SENT>")
    return text


def _masked(resp, ids: list[str]) -> tuple[int, str]:
    text = resp.text
    for i in ids:
        text = text.replace(i, "<ID>")
    return resp.status_code, text


def sweep(client: TestClient, seeds: dict[str, Seed], app) -> list[str]:
    """Call every route as every tenant; return each isolation failure found (empty = isolated)."""
    failures: list[str] = []
    tenants: Tenants = app.state.tenants
    # Every sign-in is recorded during the sweep (none coalesced), so one landing in the
    # wrong ledger shows.
    coalesce, server_mod.CONSOLE_RECORD_COALESCE_S = server_mod.CONSOLE_RECORD_COALESCE_S, 0.0
    try:
        _sweep(client, seeds, tenants, app, failures)
    finally:
        server_mod.CONSOLE_RECORD_COALESCE_S = coalesce
    return failures


def _sweep(client: TestClient, seeds: dict[str, Seed], tenants: Tenants, app, failures: list[str]) -> None:
    for me in seeds.values():
        others = [o for o in seeds.values() if o.tenant != me.tenant]
        hidden = {o.tenant: o.secrets() | ledger_secrets(client, o) for o in others}
        before = {o.tenant: tenants.get(o.tenant).ledger.head() for o in others}
        seen_own: dict[tuple[str, str], bool] = {}
        for method, path in routes(app):
            builder = PROBES.get((method, path))
            if builder is None:
                if method == "GET" and "{" not in path:
                    builder = lambda me_, o_: [Probe(query=GET_QUERY)]  # noqa: E731
                else:
                    failures.append(f"no cross-tenant probe for {method} {path}: add one to PROBES")
                    continue
            for other in others:
                for probe in builder(me, other):
                    resp = _call(client, me, method, path, probe)
                    sent = _strings(probe.body) + list(probe.params.values()) + [me.token]
                    text = _scrubbed(resp, sent)
                    for secret in sorted(hidden[other.tenant]):
                        if secret in text:
                            failures.append(f"{method} {path} as {me.tenant} shows {other.tenant}'s {secret!r}")
                    if (method, path) in NAMES_TENANT and me.tenant != DEFAULT_TENANT \
                            and resp.json().get("tenant") != me.tenant:
                        failures.append(f"{method} {path} as {me.tenant} does not name its tenant")
                    if me.tenant != DEFAULT_TENANT and resp.headers.get("content-type", "").startswith(
                            "application/json") and isinstance(resp.json(), dict):
                        # A business unit has no node links; the default tenant's must not show as its own.
                        for flag in ("containment_link", "memory_link"):
                            if resp.json().get(flag):
                                failures.append(f"{method} {path} as {me.tenant} shows the default's {flag}")
                    if method == "GET" and "{" not in path and resp.status_code != 200:
                        failures.append(f"{method} {path} as {me.tenant} answered {resp.status_code}, not 200")
                    if (method, path) in OWN_DATA:
                        seen_own[(method, path)] = seen_own.get((method, path), False) or me.marker in resp.text
                    if probe.foreign:
                        mapping = {f: _absent_like(f) for f in probe.foreign}
                        absent = Probe(params=_swap(probe.params, mapping), body=_swap(probe.body, mapping),
                                       query=probe.query)
                        r2 = _call(client, me, method, path, absent)
                        a = _masked(resp, list(mapping))
                        b = _masked(r2, list(mapping.values()))
                        if a != b:
                            failures.append(f"{method} {path} as {me.tenant}: {other.tenant}'s id answers {a}, "
                                            f"an unknown id answers {b}")
                        if 200 <= resp.status_code < 300:
                            failures.append(f"{method} {path} as {me.tenant} accepted {other.tenant}'s id "
                                            f"({resp.status_code})")
        for key, seen in seen_own.items():
            if not seen:
                failures.append(f"{key[0]} {key[1]} as {me.tenant} does not show its own data (vacuous)")
        for o in others:
            after = tenants.get(o.tenant).ledger.head()
            if after != before[o.tenant]:
                failures.append(f"calls as {me.tenant} added {after - before[o.tenant]} records to "
                                f"{o.tenant}'s ledger")


# --- the done check -------------------------------------------------------------------

def test_no_tenant_reads_another_tenants_sessions_alerts_or_ledger_through_any_route(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    app = client.app
    # Every protected route is in the sweep: nothing below /v1 is skipped.
    assert {p for _, p in routes(app) if p.startswith("/v1/")} >= {
        "/v1/feed", "/v1/alerts", "/v1/records/{record_id}", "/v1/ledger/export", "/v1/cases/{case_id}"}
    failures = sweep(client, seeds, app)
    assert failures == [], "\n".join(failures)


def test_no_tenant_reaches_the_default_tenants_containment_rollbacks_or_verdicts(tmp_path):
    """The same sweep with the default tenant's node links on and holding a contained class, a
    memory rollback and a verdict: no business unit can see, release or undo them."""
    client, seeds, _ = make_linked_node(tmp_path)
    d = seeds[DEFAULT_TENANT]
    # Non-vacuity: the default tenant itself sees all three.
    assert d.agent_id in client.get("/v1/responses", headers=H(d.token)).json()["contained"]
    assert d.rollback_id in client.get("/v1/memory/rollbacks", headers=H(d.token)).text
    assert f"brk-{d.marker}" in client.get("/v1/verdicts", headers=H(d.token)).text
    failures = sweep(client, seeds, client.app)
    assert failures == [], "\n".join(failures)
    acme = seeds["acme"]
    r = client.post("/v1/release", json={"agent_class": d.agent_id, "step_up": _step_up(acme)}, headers=H(acme.token))
    assert r.status_code == 409 and d.agent_id in client.get("/v1/responses", headers=H(d.token)).json()["contained"]


def test_each_tenant_sees_its_own_data_and_only_its_own(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    for t, s in seeds.items():
        feed = client.get("/v1/feed?limit=1000&include_console=true", headers=H(s.token)).json()["events"]
        traces = {json.loads(r["body"])["payload"].get("trace_id") for r in feed} - {None}
        assert s.trace_id in traces and not any(o.marker in tr for o in seeds.values() if o is not s for tr in traces)
        assert [a["alert_id"] for a in client.get("/v1/alerts", headers=H(s.token)).json()["alerts"]] == [s.alert_id]
        assert [c["case_id"] for c in client.get("/v1/cases", headers=H(s.token)).json()["cases"]] == [s.case_id]
        assert client.get(f"/v1/records/{s.alert_id}", headers=H(s.token)).status_code == 200
        lines = client.get("/v1/ledger/export", headers=H(s.token)).text.splitlines()
        assert {json.loads(x)["record_id"] for x in lines} >= s.ids
        for o in seeds.values():
            if o is s:
                continue
            assert client.get(f"/v1/records/{o.alert_id}", headers=H(s.token)).status_code == 404
            assert client.get(f"/v1/cases/{o.case_id}", headers=H(s.token)).status_code == 404
            assert client.get(f"/v1/cases/{o.case_id}/export", headers=H(s.token)).status_code == 404
            assert not ({json.loads(x)["record_id"] for x in lines} & o.ids)
        assert client.get("/v1/ledger/verify", headers=H(s.token)).json()["intact"] is True


def test_console_signin_is_tied_to_the_tokens_tenant(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    acme = client.post("/v1/console/signin", headers=H(tokens["acme"])).json()
    assert acme["tenant"] == "acme" and acme["name"] == "acme-all"
    assert client.get("/v1/whoami", headers=H(tokens["globex-emea"])).json()["tenant"] == "globex-emea"
    # The default tenant's answer keeps its single-tenant shape (no tenant field).
    assert "tenant" not in client.get("/v1/whoami", headers=H(tokens[DEFAULT_TENANT])).json()
    # The sign-in record lands in the signed-in tenant's ledger only.
    tenants = client.app.state.tenants
    assert [r["kind"] for r in tenants.get("acme").ledger] == ["console"]
    assert [r for r in tenants.default.ledger if r["kind"] == "console"] == []
    # A caller cannot pick a tenant: a tenant header or query is ignored.
    r = client.get("/v1/whoami?tenant=acme", headers={**H(tokens[DEFAULT_TENANT]), "X-Tenant": "acme"})
    assert "tenant" not in r.json()


def test_client_supplied_tenant_filters_are_ignored(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    me, other = seeds["acme"], seeds["globex-emea"]
    for path in ("/v1/feed", "/v1/alerts", "/v1/cases", "/v1/holds", "/v1/ledger/export"):
        r = client.get(f"{path}?tenant={other.tenant}&tenant_id={other.tenant}",
                       headers={**H(me.token), "X-Tenant": other.tenant, "X-AgentXDR-Tenant": other.tenant})
        assert r.status_code == 200 and other.marker not in r.text and other.alert_id not in r.text, path


# --- storage, defaults and restart -------------------------------------------------------

def test_storage_is_keyed_by_tenant_and_the_default_keeps_the_single_tenant_layout(tmp_path):
    client, tokens, cfg = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    assert cfg.tenant_ledger_path(DEFAULT_TENANT) == cfg.data_dir / "ledger.db" == cfg.ledger_path
    assert cfg.tenant_privacy_key_path(DEFAULT_TENANT) == cfg.privacy_key_path
    for t in ("acme", "globex-emea"):
        assert (cfg.data_dir / "tenants" / t / "ledger.db").is_file()
        assert (cfg.data_dir / "tenants" / t / "privacy.key").is_file()
        assert (cfg.data_dir / "tenants" / t).stat().st_mode & 0o077 == 0
    for t, s in seeds.items():
        db = sqlite3.connect(cfg.tenant_ledger_path(t))
        stored = " ".join(row[0] for row in db.execute("SELECT body FROM records"))
        db.close()
        assert s.marker in stored
        assert not any(o.marker in stored for o in seeds.values() if o is not s)
    # Each tenant's content hashes use its own privacy key.
    keys = {cfg.tenant_privacy_key_path(t).read_bytes() for t in TENANTS}
    assert len(keys) == len(TENANTS)


def test_tenant_data_survives_a_restart_and_stays_isolated(tmp_path):
    client, tokens, cfg = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    client2 = TestClient(build_app(cfg))
    for s in seeds.values():
        assert [c["case_id"] for c in client2.get("/v1/cases", headers=H(s.token)).json()["cases"]] == [s.case_id]
        tri = client2.get("/v1/alerts", headers=H(s.token)).json()["alerts"]
        assert [(a["alert_id"], a["triage"]["status"]) for a in tri] == [(s.alert_id, "escalated")]
    assert sweep(client2, seeds, client2.app) == []


def test_a_node_whose_tokens_name_no_tenant_is_single_tenant(tmp_path):
    cfg = _cfg(tmp_path)
    tok = add_token(cfg.tokens_path, "ops", ALL_ROLES)
    assert "tenant" not in cfg.tokens_path.read_text()
    assert TokenStore.load(cfg.tokens_path).entries[0].tenant == DEFAULT_TENANT
    client = TestClient(build_app(cfg))
    s = seed_tenant(client, DEFAULT_TENANT, tok)
    assert not (cfg.data_dir / "tenants").exists()
    assert [p.tenant for p in client.app.state.tenants.planes()] == [DEFAULT_TENANT]
    alert = json.loads(client.get(f"/v1/records/{s.alert_id}", headers=H(tok)).json()["body"])["payload"]
    assert "tenant" not in alert  # the single-tenant alert shape
    assert "tenant" not in client.get("/v1/stats", headers=H(tok)).json()
    assert [c["name"] for c in client.get("/health").json()["checks"]].count("tenant_ledgers") == 0


# --- tokens -------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "Acme", "a_b", "a.b", "../x", "-a", "a-", "a--b", "x" * 33, "a/b", 7, None])
def test_bad_tenant_ids_are_refused(tmp_path, bad):
    with pytest.raises(TenantIdError):
        check_tenant_id(bad)
    p = tmp_path / "tokens.yaml"
    p.write_text(yaml.safe_dump({"tokens": [{"name": "x", "sha256": "a" * 64, "roles": ["auditor"], "tenant": bad}]}))
    with pytest.raises(AuthConfigError):
        TokenStore.load(p)
    if isinstance(bad, str):
        with pytest.raises(AuthConfigError):
            add_token(tmp_path / "t2.yaml", "x", ["auditor"], tenant=bad)


@pytest.mark.parametrize("good", ["default", "acme", "bu-emea", "a", "0", "x" * 32, "a1-b2-c3"])
def test_good_tenant_ids_are_accepted(good):
    assert check_tenant_id(good) == good


def test_tokens_file_round_trips_tenants(tmp_path):
    p = tmp_path / "tokens.yaml"
    add_token(p, "a", ["auditor"])
    add_token(p, "b", ["auditor"], tenant="acme")
    add_token(p, "c", ["ingest"], tenant="bu-emea")
    doc = yaml.safe_load(p.read_text())["tokens"]
    assert [t.get("tenant") for t in doc] == [None, "acme", "bu-emea"]
    assert [e.tenant for e in TokenStore.load(p).entries] == [DEFAULT_TENANT, "acme", "bu-emea"]
    # A token name is unique across tenants (rate limits and console records key on it).
    with pytest.raises(AuthConfigError):
        add_token(p, "b", ["auditor"], tenant="other")


def test_cli_mints_a_tenant_token_and_verifies_a_tenant_ledger(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "node"))
    for v in ("AGENTXDR_STATE_ROOT", "AGENTXDR_TOKENS_FILE"):
        monkeypatch.delenv(v, raising=False)
    assert cli_main(["init", "node"]) == 0
    assert cli_main(["token", "create", "--name", "fin", "--role", "auditor", "--tenant", "finance"]) == 0
    assert "for tenant finance" in capsys.readouterr().out
    assert TokenStore.load(tmp_path / "node" / "tokens.yaml").entries[-1].tenant == "finance"
    with pytest.raises(SystemExit):
        cli_main(["token", "create", "--name", "bad", "--role", "auditor", "--tenant", "../x"])
    capsys.readouterr()
    # No ledger for the tenant yet: refused, not reported intact.
    assert cli_main(["verify-ledger", "--tenant", "finance"]) == 2
    cfg = Config.from_env()
    TestClient(build_app(cfg))  # the node opens the tenant's ledger at start
    assert cli_main(["verify-ledger", "--tenant", "finance"]) == 0
    assert cli_main(["verify-ledger"]) == 0
    assert "ledger intact" in capsys.readouterr().out


# --- alerts, SIEM, stats, health -------------------------------------------------------------

def test_a_business_units_alert_names_its_tenant_for_the_webhook_and_siem(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    rec = client.get(f"/v1/records/{seeds['acme'].alert_id}", headers=H(tokens["acme"])).json()
    alert = json.loads(rec["body"])["payload"]
    assert alert["tenant"] == "acme"
    doc = export_document(alert, rec)
    attrs = {a["key"]: a["value"] for a in
             otlp_body(doc, "h")["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]}
    assert attrs["agentxdr.tenant"] == {"stringValue": "acme"}
    assert b'tenant="acme"' in syslog_message(doc, "h", 16)
    d_rec = client.get(f"/v1/records/{seeds[DEFAULT_TENANT].alert_id}", headers=H(tokens[DEFAULT_TENANT])).json()
    d_doc = export_document(json.loads(d_rec["body"])["payload"], d_rec)
    assert "agentxdr.tenant" not in {a["key"] for a in
                                     otlp_body(d_doc, "h")["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]}
    assert b"tenant=" not in syslog_message(d_doc, "h", 16)


def test_stats_count_the_callers_tenant_only(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seed_tenant(client, "acme", tokens["acme"])
    acme = client.get("/v1/stats", headers=H(tokens["acme"])).json()
    glob = client.get("/v1/stats", headers=H(tokens["globex-emea"])).json()
    dflt = client.get("/v1/stats", headers=H(tokens[DEFAULT_TENANT])).json()
    assert acme["tenant"] == "acme" and acme["counters"]["alerts"] == 1
    assert glob["tenant"] == "globex-emea" and glob["counters"].get("alerts", 0) == 0
    assert dflt["counters"].get("alerts", 0) == 0 and "tenant" not in dflt
    assert acme["feeds"] == {} and glob["feeds"] == {}


def test_health_reports_tenant_ledgers_without_naming_them(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seed_all(client, tokens)
    doc = client.get("/health").json()
    line = [c for c in doc["checks"] if c["name"] == "tenant_ledgers"]
    assert line == [{"name": "tenant_ledgers", "status": "ok", "detail": "all readable"}]
    assert "acme" not in json.dumps(doc) and "globex" not in json.dumps(doc)


def test_a_business_unit_has_no_node_links(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    plane = client.app.state.tenants.get("acme")
    assert plane.responses.link.configured is False and plane.responses.memory.configured is False
    assert plane.feeds.stats() == {}
    assert plane.key is client.app.state.tenants.default.key
    assert plane.siem is client.app.state.tenants.default.siem


# --- Memgraph: one label prefix per tenant ----------------------------------------------------

def test_graph_label_prefixes_are_distinct_and_the_default_is_unchanged():
    assert graph_label_prefix(DEFAULT_TENANT) == "AgentDR"
    assert graph_label_prefix("acme") == "AgentDRT_acme_"
    assert graph_label_prefix("bu-emea") == "AgentDRT_bu_emea_"
    names = ["acme", "bu-emea", "buemea", "bu", "emea", "a-b-c", "ab-c", "a-bc"]
    assert len({graph_label_prefix(n) for n in names}) == len(names)
    with pytest.raises(TenantIdError):
        graph_label_prefix("x`) MATCH (n) DETACH DELETE n //")


class _FakeSession:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def run(self, query, **params):
        self.log.append(query)
        return [{"n": 1, "id": "a"}]


class _FakeDriver:
    def __init__(self, log):
        self.log = log

    def verify_connectivity(self):
        pass

    def session(self):
        return _FakeSession(self.log)

    def close(self):
        pass


@pytest.mark.parametrize("tenant", [DEFAULT_TENANT, "acme"])
def test_every_memgraph_query_uses_the_tenants_labels(monkeypatch, tenant):
    import types

    from agentxdr.graph.memgraph import MemgraphGraph
    from agentxdr.models import AgentEvent, Identity, SpanKind

    log: list[str] = []
    # A stand-in neo4j driver that records each query (the extra is not needed to run this).
    fake = types.ModuleType("neo4j")
    fake.GraphDatabase = types.SimpleNamespace(driver=lambda *a, **k: _FakeDriver(log))
    monkeypatch.setitem(sys.modules, "neo4j", fake)
    g = MemgraphGraph("bolt://fake", tenant=tenant)
    g.add_event(AgentEvent(trace_id="t", span_id="s", ts="2026-12-20T00:00:00Z", kind=SpanKind.tool_call,
                           identity=Identity(agent_id="b", delegated_by="a"), emitter="test"))
    g.bump_step("t", "k")
    g.mark_tainted(["d"])
    g.any_tainted(["d"])
    g.flag_agent("a")
    g.flagged_ancestors("b")
    labels = {m for q in log for m in re.findall(r":\s*([A-Za-z_]+)", q) if m.startswith("AgentDR")}
    prefix = graph_label_prefix(tenant)
    assert labels and all(lbl.startswith(prefix) for lbl in labels), labels
    if tenant != DEFAULT_TENANT:
        assert not labels & {"AgentDRAgent", "AgentDRStep", "AgentDRTainted", "AgentDREvent"}


# --- negative controls: the sweep fails when isolation is broken ---------------------------

def test_negative_control_one_shared_plane_fails_the_sweep(tmp_path, monkeypatch):
    """Revert the scoping (every caller gets the default tenant's plane, as before C3.3):
    the sweep must find leaks on the routes that show sessions, alerts and the ledger."""
    monkeypatch.setattr(Tenants, "plane_for", lambda self, caller: self.default)
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    failures = sweep(client, seeds, client.app)
    for path in ("/v1/feed", "/v1/alerts", "/v1/cases", "/v1/ledger/export", "/v1/records/{record_id}",
                 "/v1/cases/{case_id}", "/v1/cases/{case_id}/export"):
        assert any(f" {path} as " in f for f in failures), (path, failures[:5])


def test_negative_control_a_new_route_reading_the_default_plane_fails_the_sweep(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    app = client.app

    @app.get("/v1/sessions")  # a new route that forgot scoped(): it reads the node's default plane
    def sessions(limit: int = 100):
        return {"sessions": sorted({json.loads(r["body"])["payload"].get("trace_id") or ""
                                    for r in app.state.plane.ledger})}

    seeds = seed_all(client, tokens)
    failures = sweep(client, seeds, app)
    assert any("GET /v1/sessions as acme shows default's" in f for f in failures), failures[:5]


def test_negative_control_a_new_route_without_a_probe_fails_the_sweep(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    app = client.app

    @app.post("/v1/sessions/{trace_id}/tag")
    def tag(trace_id: str):
        return {"ok": True}

    seeds = seed_all(client, tokens)
    failures = sweep(client, seeds, app)
    assert "no cross-tenant probe for POST /v1/sessions/{trace_id}/tag: add one to PROBES" in failures


def test_negative_control_a_route_that_answers_differently_for_a_foreign_id_fails_the_sweep(tmp_path):
    """The existence oracle: a 403 for another tenant's id but 404 for an unknown one leaks."""
    client, tokens, _ = make_node(tmp_path)
    app = client.app
    seeds = seed_all(client, tokens)
    owners = {i: s.tenant for s in seeds.values() for i in s.ids}

    from fastapi import HTTPException

    @app.get("/v1/records/{record_id}/owner")
    def owner(record_id: str):
        raise HTTPException(403 if record_id in owners else 404, "no")

    PROBES[("GET", "/v1/records/{record_id}/owner")] = PROBES[("GET", "/v1/records/{record_id}")]
    try:
        failures = sweep(client, seeds, app)
    finally:
        del PROBES[("GET", "/v1/records/{record_id}/owner")]
    assert any("GET /v1/records/{record_id}/owner as acme: default's id answers (403" in f for f in failures), failures[:5]
