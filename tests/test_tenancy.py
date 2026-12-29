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

import functools
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, get_args

import httpx
import pytest
import yaml
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel

import agentxdr.server as server_mod

from agentxdr._core.crypto import SigningKey
from agentxdr._core.ids import new_id
from agentxdr._core.ledger import Ledger, read_rows, verify_rows
from agentxdr.auth import AuthConfigError, TokenStore, add_token
from agentxdr import cli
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
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    #: Ids of the OTHER tenant this probe names; the existence oracle swaps each for an id
    #: that exists nowhere and expects the same answer.
    foreign: tuple[str, ...] = ()


def _step_up(me: Seed) -> dict[str, str]:
    return {"token": me.token, "reason": "cross-tenant probe of this route"}


ProbeBuilder = Callable[[Seed, Seed], list[Probe]]

#: Every route that a GET without path parameters cannot probe: how to call it as tenant
#: ``me`` while naming tenant ``other``'s ids wherever the route takes one.
PROBES: dict[tuple[str, str], ProbeBuilder] = {
    # Each status filter too: a filtered branch reads the same tenant's data.
    ("GET", "/v1/alerts"): lambda me, o: [Probe(query=GET_QUERY)] + [
        Probe(query=f"{GET_QUERY}&status={st}") for st in ("new", "acknowledged", "false_positive", "escalated")],
    ("GET", "/v1/cases"): lambda me, o: [Probe(query=GET_QUERY)] + [
        Probe(query=f"{GET_QUERY}&status={st}") for st in ("open", "closed")],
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
    # The caller's own case too: a full answer must hold nothing of another tenant's.
    ("GET", "/v1/cases/{case_id}"): lambda me, o: [Probe(params={"case_id": o.case_id}, foreign=(o.case_id,)),
                                                   Probe(params={"case_id": me.case_id})],
    ("POST", "/v1/cases/{case_id}/notes"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"text": "probe"}, foreign=(o.case_id,))],
    ("POST", "/v1/cases/{case_id}/links"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"alert_ids": [me.alert_id]}, foreign=(o.case_id,)),
        Probe(params={"case_id": me.case_id}, body={"alert_ids": [o.alert_id]}, foreign=(o.alert_id,)),
        Probe(params={"case_id": me.case_id}, body={"trace_ids": [o.trace_id]}, foreign=(o.trace_id,))],
    ("POST", "/v1/cases/{case_id}/status"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, body={"status": "closed"}, foreign=(o.case_id,))],
    ("GET", "/v1/cases/{case_id}/export"): lambda me, o: [
        Probe(params={"case_id": o.case_id}, foreign=(o.case_id,)), Probe(params={"case_id": me.case_id})],
    ("POST", "/v1/console/signin"): lambda me, o: [Probe()],
    ("POST", "/v1/console/signout"): lambda me, o: [Probe(body={"cause": "user"})],
    ("GET", "/console/{asset}"): lambda me, o: [Probe(params={"asset": a}) for a in ("app.js", "kit.js", "console.css")],
}

#: Query string for the automatic GET probe: as much as each route will show.
GET_QUERY = "limit=1000&include_console=true"
#: The only query parameters a GET route may take and still be probed automatically. A
#: route taking any other (an id, a session, a filter) needs a PROBES entry.
AUTO_QUERY_PARAMS = {"limit", "include_console"}


def _query_params(app, method: str, path: str) -> set[str]:
    """Every query parameter the route reads, its dependencies' included."""
    names = set()
    for r in app.routes:
        if getattr(r, "path", None) == path and method in (getattr(r, "methods", None) or ()):
            stack = [r.dependant] if getattr(r, "dependant", None) else []
            while stack:
                d = stack.pop()
                names |= {q.alias or q.name for q in d.query_params}
                stack.extend(d.dependencies)
    return names


#: How an input read past FastAPI's parameters (a raw ``Request``) is named: no probe can be
#: shown to send it, so a route or dependency that takes one fails the sweep.
RAW_REQUEST = "raw request"


def _renamed(param) -> bool:
    """True when FastAPI reads the parameter under a validation alias other than the name the
    sweep knows it by."""
    return getattr(param.field_info, "validation_alias", None) not in (None, param.alias or param.name)


def _is_model(param) -> bool:
    """True for a query, header or cookie parameter that is a pydantic model: FastAPI reads the
    model's fields, not the parameter's name, so a probe cannot be matched to it by name."""
    stack = [param.field_info.annotation]
    while stack:
        t = stack.pop()
        if isinstance(t, type) and issubclass(t, BaseModel):
            return True
        stack.extend(get_args(t))
    return False


def _other_inputs(app, method: str, path: str) -> set[str]:
    """Every body, header (but the bearer token) and cookie input the route reads, its
    dependencies' included: a route with any needs a probe that sends them. A raw
    ``Request`` counts too, except in scoped() and role(), which read only the bearer; so does
    a plain Starlette route, whose handler gets nothing else, unless it is PUBLIC."""
    names = set()
    for r in app.routes:
        if getattr(r, "path", None) == path and method in (getattr(r, "methods", None) or ()):
            if getattr(r, "dependant", None) is None and (method, path) not in PUBLIC:
                names.add(RAW_REQUEST)
            stack = [r.dependant] if getattr(r, "dependant", None) else []
            while stack:
                d = stack.pop()
                names |= {f"body {p.alias or p.name}" for p in d.body_params}
                names |= {f"header {p.alias or p.name}" for p in d.header_params
                          if (p.alias or p.name).lower() != "authorization"}
                names |= {f"cookie {p.alias or p.name}" for p in d.cookie_params}
                names |= {f"model {p.name}" for p in (*d.query_params, *d.header_params, *d.cookie_params)
                          if _is_model(p)}
                names |= {f"validation alias of {p.name}" for p in
                          (*d.query_params, *d.header_params, *d.cookie_params, *d.body_params) if _renamed(p)}
                if ((d.request_param_name or d.http_connection_param_name)
                        and not (getattr(d.call, "__module__", "") == server_mod.__name__
                                 and getattr(d.call, "__qualname__", "").startswith(("scoped.<locals>.", "role.<locals>.")))):
                    names.add(RAW_REQUEST)
                stack.extend(d.dependencies)
    return names


def _keyed_body(app, method: str, path: str) -> bool:
    """True when the route's JSON body is an object keyed by parameter name: it has more than
    one body parameter (its dependencies' included), or one declared with ``embed``."""
    params = {}
    for r in app.routes:
        if getattr(r, "path", None) == path and method in (getattr(r, "methods", None) or ()):
            stack = [r.dependant] if getattr(r, "dependant", None) else []
            while stack:
                d = stack.pop()
                params.update({p.alias or p.name: p for p in d.body_params})
                stack.extend(d.dependencies)
    return len(params) > 1 or any(getattr(p.field_info, "embed", None) for p in params.values())


def _sent_inputs(probe: Probe, keyed_body: bool) -> set[str]:
    """The header, cookie and body inputs ``probe`` sends, named as :func:`_other_inputs` names
    them (header names in lower case: they match in any case). A body that is one parameter's
    value counts as ``body *``; what a probe puts in it is its author's to choose."""
    body = set()
    if probe.body is not None:
        body = {f"body {k}" for k in probe.body} if keyed_body and isinstance(probe.body, dict) else {"body *"}
    return {f"header {h.lower()}" for h in probe.headers} | {f"cookie {c}" for c in probe.cookies} | body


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
    """Every (method, path) the app serves, straight from its router. A route with no HTTP
    methods (a mount, a websocket) is listed as ``("?", path)``: the sweep has no probe for it,
    so it fails until it is given one. HEAD is listed only where no GET covers the path."""
    out = []
    for r in app.routes:
        methods = set(getattr(r, "methods", None) or ())
        if not methods:
            out.append(("?", getattr(r, "path", repr(r))))
            continue
        for m in sorted(methods):
            if m != "HEAD" or "GET" not in methods:
                out.append((m, r.path))
    return sorted(set(out))


#: The only routes that answer without a token (nothing tenant-specific in them). Every
#: other route is under /v1 and must take its plane from scoped().
PUBLIC = {("GET", "/health"), ("GET", "/.well-known/agentxdr-node.json"), ("GET", "/.well-known/agentdr-node.json"),
          ("GET", "/console"), ("GET", "/console/cases"), ("GET", "/console/{asset}"),
          ("GET", "/openapi.json"), ("GET", "/docs"), ("GET", "/docs/oauth2-redirect"), ("GET", "/redoc")}


def _uses_scoped(route) -> bool:
    """True when the route's dependencies include a scoped() dependency (its tenant plane)."""
    stack = list(getattr(getattr(route, "dependant", None), "dependencies", []))
    while stack:
        d = stack.pop()
        if getattr(d.call, "__qualname__", "").startswith("scoped.<locals>."):
            return True
        stack.extend(d.dependencies)
    return False


def structural_failures(client: TestClient) -> list[str]:
    """Each route is public (listed above) or a /v1 route that takes scoped() and answers
    401 without a token."""
    failures = []
    by_path = {}
    for r in client.app.routes:
        by_path.setdefault(getattr(r, "path", None), []).append(r)
    for method, path in routes(client.app):
        if (method, path) in PUBLIC:
            continue
        if method == "?" or not path.startswith("/v1/"):
            failures.append(f"{method} {path} is neither a listed public route nor a /v1 route")
            continue
        if not any(_uses_scoped(r) for r in by_path.get(path, []) if method in (getattr(r, "methods", None) or ())):
            failures.append(f"{method} {path} does not take its plane from scoped()")
        url = re.sub(r"\{[^}]+\}", "x", path)
        status = client.request(method, url).status_code
        if status != 401:
            failures.append(f"{method} {path} answered {status} without a token, not 401")
    return failures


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
    headers = {**probe.headers, **H(me.token)}
    if probe.cookies:  # on this request only: the client keeps no jar between probes
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in probe.cookies.items())
    kw: dict[str, Any] = {"headers": headers}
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


#: Headers that may differ between two equal answers (when they were sent, how long).
VOLATILE_HEADERS = {"date", "content-length"}
#: How a refusal of another tenant's id may answer: the unknown-id answer of that route.
REFUSED = {403, 404, 409}


def _masked(resp, ids: list[str]) -> tuple[int, str, str]:
    text = resp.text
    headers = json.dumps(sorted((k, v) for k, v in resp.headers.items() if k.lower() not in VOLATILE_HEADERS))
    for i in ids:
        text = text.replace(i, "<ID>")
        headers = headers.replace(i, "<ID>")
    return resp.status_code, text, headers


def _not_available(path: str, resp) -> bool:
    """Memory rollback is not available in this version: its routes give every tenant this one
    answer. The linked node of the tests has it on, so the sweep also covers their real answers."""
    return (path.startswith("/v1/memory/rollbacks") and resp.status_code == 501
            and resp.json() == {"detail": "memory rollback is not available in this version"})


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


class _Handlers:
    """Lists the routes whose own handler is called, past validation, its dependencies and the
    middleware, while the ``with`` block runs."""

    def __init__(self, app):
        self.ran: list[Any] = []
        self._routes = [r for r in app.routes if getattr(r, "dependant", None)]
        self._calls = [r.dependant.call for r in self._routes]
        self.paths = {(m, r.path) for r in self._routes for m in r.methods}

    def __enter__(self):
        for r, call in zip(self._routes, self._calls):
            r.dependant.call = self._noting(r, call)
        return self

    def __exit__(self, *exc):
        for r, call in zip(self._routes, self._calls):
            r.dependant.call = call

    def _noting(self, route, call):
        @functools.wraps(call)
        def noted(*args, **kwargs):
            self.ran.append(route)
            return call(*args, **kwargs)

        return noted

    def missed(self, method: str, path: str) -> bool:
        """True when the last call did not reach the handler of this very route (another route
        that answers the same URL does not count). Clears the list for the next call."""
        ran, self.ran = self.ran, []
        return (method, path) in self.paths and not any(r.path == path and method in r.methods for r in ran)


def _sweep(client: TestClient, seeds: dict[str, Seed], tenants: Tenants, app, failures: list[str]) -> None:
    with _Handlers(app) as handlers:
        _sweep_routes(client, seeds, tenants, app, failures, handlers)


def _sweep_routes(client: TestClient, seeds: dict[str, Seed], tenants: Tenants, app, failures: list[str],
                  handlers: _Handlers) -> None:
    for me in seeds.values():
        others = [o for o in seeds.values() if o.tenant != me.tenant]
        hidden = {o.tenant: o.secrets() | ledger_secrets(client, o) for o in others}
        before = {o.tenant: tenants.get(o.tenant).ledger.head() for o in others}
        seen_own: dict[tuple[str, str], bool] = {}
        for method, path in routes(app):
            builder = PROBES.get((method, path))
            if builder is None:
                if (method == "GET" and "{" not in path and _query_params(app, method, path) <= AUTO_QUERY_PARAMS
                        and not _other_inputs(app, method, path)):
                    builder = lambda me_, o_: [Probe(query=GET_QUERY)]  # noqa: E731
                else:
                    failures.append(f"no cross-tenant probe for {method} {path}: add one to PROBES")
                    continue
            extra = _query_params(app, method, path) - AUTO_QUERY_PARAMS
            for other in others:
                probes = builder(me, other)
                covered = {kv.split("=", 1)[0] for pr in probes for kv in pr.query.split("&") if kv}
                for q in sorted(extra - covered):
                    failures.append(f"the probes for {method} {path} never send its query parameter {q!r}")
                keyed = _keyed_body(app, method, path)
                sent_inputs = {name for pr in probes for name in _sent_inputs(pr, keyed)}
                for name in sorted(_other_inputs(app, method, path)):
                    if name == RAW_REQUEST:
                        failures.append(f"{method} {path} reads the raw request: declare its inputs as parameters")
                    elif name.startswith("model "):
                        failures.append(f"{method} {path} reads its inputs through the {name}: declare each one as a "
                                        "parameter of its own")
                    elif name.startswith("validation alias "):
                        failures.append(f"{method} {path} reads an input under the {name}: use alias")
                    elif name.startswith("body ") and (name if keyed else "body *") not in sent_inputs:
                        failures.append(f"the probes for {method} {path} never send its {name} input")
                    elif name.startswith("header ") and name.lower() not in sent_inputs or (
                            name.startswith("cookie ") and name not in sent_inputs):
                        failures.append(f"the probes for {method} {path} never send its {name} input")
                for probe in probes:
                    own_before = tenants.get(me.tenant).ledger.head()
                    handlers.ran.clear()
                    resp = _call(client, me, method, path, probe)
                    if handlers.missed(method, path):
                        # Refused by validation, a dependency or the middleware: it proves nothing.
                        failures.append(f"a probe for {method} {path} as {me.tenant} never reached the route "
                                        f"({resp.status_code})")
                    if probe.foreign:
                        if resp.status_code not in REFUSED and not _not_available(path, resp):
                            failures.append(f"{method} {path} as {me.tenant} answered {other.tenant}'s id with "
                                            f"{resp.status_code}, not 403, 404 or 409")
                        if tenants.get(me.tenant).ledger.head() != own_before:
                            failures.append(f"{method} {path} as {me.tenant} recorded something for "
                                            f"{other.tenant}'s id")
                    sent = (_strings(probe.body) + list(probe.params.values()) + list(probe.headers.values())
                            + list(probe.cookies.values()) + [me.token])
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
                    if (method == "GET" and "{" not in path and not probe.foreign and resp.status_code != 200
                            and not _not_available(path, resp)):
                        failures.append(f"{method} {path} as {me.tenant} answered {resp.status_code}, not 200")
                    if (method, path) in OWN_DATA:
                        seen_own[(method, path)] = seen_own.get((method, path), False) or me.marker in resp.text
                    if probe.foreign:
                        mapping = {f: _absent_like(f) for f in probe.foreign}
                        absent = Probe(params=_swap(probe.params, mapping), body=_swap(probe.body, mapping),
                                       query=_swap(probe.query, mapping), headers=_swap(probe.headers, mapping),
                                       cookies=_swap(probe.cookies, mapping))
                        r2 = _call(client, me, method, path, absent)
                        if handlers.missed(method, path):
                            failures.append(f"the unknown-id probe for {method} {path} as {me.tenant} never reached "
                                            f"the route ({r2.status_code})")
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


#: Plain GET routes whose answers record nothing; compared before and after another
#: tenant's activity (the ledger export records itself, so it is not one of them).
QUIET_QUERY = "limit=1000"


def quiet_snapshot(client: TestClient, me: Seed) -> dict[str, tuple[int, str]]:
    out = {}
    for method, path in routes(client.app):
        if method == "GET" and "{" not in path and path != "/v1/ledger/export":
            r = client.get(f"{path}?{QUIET_QUERY}", headers=H(me.token))
            out[path] = (r.status_code, r.text)
    return out


def aggregate_failures(client: TestClient, seeds: dict[str, Seed]) -> list[str]:
    """No answer to one tenant changes when another tenant works: no counts, sizes or
    states of another tenant's leak through (a count carries no marker or id)."""
    failures = []
    for me in seeds.values():
        before = quiet_snapshot(client, me)
        for other in seeds.values():
            if other is me:
                continue
            n = secrets.token_hex(3)
            for body in (_span(f"busy-{other.marker}-{n}", f"spn-b{n}", other.agent_id),
                         _span(f"busy-{other.marker}-{n}", f"spn-c{n}", other.agent_id, exfil=False)):
                assert client.post("/v1/ingest/otel", json=body, headers=H(other.token)).status_code == 200
            assert client.post("/v1/cases", json={"title": f"busy {n}", "trace_ids": [other.trace_id]},
                               headers=H(other.token)).status_code == 200
        after = quiet_snapshot(client, me)
        for path in sorted(before):
            if before[path] != after[path]:
                failures.append(f"GET {path} as {me.tenant} changed when other tenants worked")
    return failures


# --- the done check -------------------------------------------------------------------

def test_no_tenant_reads_another_tenants_sessions_alerts_or_ledger_through_any_route(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    app = client.app
    # Every protected route is in the sweep: nothing below /v1 is skipped.
    assert {p for _, p in routes(app) if p.startswith("/v1/")} >= {
        "/v1/feed", "/v1/alerts", "/v1/records/{record_id}", "/v1/ledger/export", "/v1/cases/{case_id}"}
    failures = structural_failures(client) + sweep(client, seeds, app) + aggregate_failures(client, seeds)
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
    failures = sweep(client, seeds, client.app) + aggregate_failures(client, seeds)
    assert failures == [], "\n".join(failures)
    plane = client.app.state.plane
    for t in ("acme", "globex-emea"):
        s = seeds[t]
        r = client.post("/v1/release", json={"agent_class": d.agent_id, "step_up": _step_up(s)}, headers=H(s.token))
        assert r.status_code == 409, r.text
        r = client.post(f"/v1/memory/rollbacks/{d.rollback_id}/undo", json={"step_up": _step_up(s)}, headers=H(s.token))
        assert r.status_code == 409, r.text
    assert d.agent_id in plane.responses.link.contained and d.rollback_id in plane.responses.memory.rolled_back
    assert d.agent_id in client.get("/v1/responses", headers=H(d.token)).json()["contained"]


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
    assert [r["kind"] for r in tenants.get("acme").ledger] == ["ledger_owner", "console"]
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

def test_a_business_units_alert_names_its_tenant_for_the_siem(tmp_path):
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
    # No counts on a node with tenants: the document is public.
    assert {c["name"]: c["detail"] for c in doc["checks"]}["ledger"] == "readable"
    assert not re.search(r"\d+ (records|classes|rollbacks)", json.dumps(doc))


def test_health_on_a_linked_node_with_tenants_has_no_counts(tmp_path):
    client, _, _ = make_linked_node(tmp_path)
    checks = {c["name"]: c["detail"] for c in client.get("/health").json()["checks"]}
    assert checks["ledger"] == "readable"
    assert checks["containment"].startswith("linked") and checks["memory_rollback"].startswith("linked")


def test_a_business_unit_has_no_node_links(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    plane = client.app.state.tenants.get("acme")
    assert plane.responses.link.configured is False and plane.responses.memory.configured is False
    assert plane.feeds.stats() == {}
    assert plane.key is client.app.state.tenants.default.key
    # Its own SIEM exporter: its own queue and counters.
    assert plane.siem is not client.app.state.tenants.default.siem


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
    prefix = graph_label_prefix(tenant)
    expected = {prefix + k for k in ("Agent", "Step", "Tainted", "Event")}
    assert len(log) >= 10
    for q in log:  # every statement names only this tenant's labels
        labels = set(re.findall(r"\(\w*:\s*(\w+)|:(\w+)\(", q))
        labels = {a or b for a, b in labels}
        assert labels and labels <= expected, (q, labels)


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

    @app.get("/v1/records/{record_id}/owner")
    def owner(record_id: str):
        raise HTTPException(403 if record_id in owners else 404, "no")

    PROBES[("GET", "/v1/records/{record_id}/owner")] = PROBES[("GET", "/v1/records/{record_id}")]
    try:
        failures = sweep(client, seeds, app)
    finally:
        del PROBES[("GET", "/v1/records/{record_id}/owner")]
    assert any("GET /v1/records/{record_id}/owner as acme: default's id answers (403" in f for f in failures), failures[:5]


# --- review round 1 -----------------------------------------------------------------------

def test_every_route_is_public_or_scoped_and_refuses_without_a_token(tmp_path):
    client, _, _ = make_node(tmp_path)
    assert structural_failures(client) == []


def test_negative_control_an_unscoped_count_route_fails_the_structural_and_aggregate_checks(tmp_path):
    """A route that leaks only a number (no marker, no id) of the default tenant's ledger."""
    client, tokens, _ = make_node(tmp_path)
    app = client.app

    @app.get("/v1/ledger/size")
    def size():
        return {"records": app.state.plane.ledger.head()}

    seeds = seed_all(client, tokens)
    st = structural_failures(client)
    assert "GET /v1/ledger/size does not take its plane from scoped()" in st
    assert "GET /v1/ledger/size answered 200 without a token, not 401" in st
    agg = aggregate_failures(client, seeds)
    assert "GET /v1/ledger/size as acme changed when other tenants worked" in agg


def test_negative_control_a_mount_fails_the_structural_check(tmp_path):
    from fastapi import FastAPI

    client, _, _ = make_node(tmp_path)
    client.app.mount("/sub", FastAPI())
    assert "? /sub is neither a listed public route nor a /v1 route" in structural_failures(client)


def test_negative_control_a_refusal_that_records_fails_the_sweep(tmp_path, monkeypatch):
    """A route that refuses another tenant's id with 404 but writes a record first."""
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    import agentxdr.server as srv

    real = srv.Plane.case

    def noisy_case(self, case_id):
        self.ledger.append("console", {"event": "probe"})
        return real(self, case_id)

    monkeypatch.setattr(srv.Plane, "case", noisy_case)
    failures = sweep(client, seeds, client.app)
    assert any("POST /v1/cases/{case_id}/notes as acme recorded something for default's id" in f
               for f in failures), failures[:5]


def test_same_token_hash_under_two_tenants_is_refused(tmp_path):
    p = tmp_path / "tokens.yaml"
    p.write_text(yaml.safe_dump({"tokens": [
        {"name": "a", "sha256": "b" * 64, "roles": ["auditor"]},
        {"name": "b", "sha256": "b" * 64, "roles": ["operator"], "tenant": "acme"}]}))
    with pytest.raises(AuthConfigError, match="two tenants"):
        TokenStore.load(p)


def test_same_token_hash_twice_in_one_tenant_still_loads(tmp_path):
    """A single-tenant tokens file that lists one token twice loads as before."""
    p = tmp_path / "tokens.yaml"
    p.write_text(yaml.safe_dump({"tokens": [
        {"name": "a", "sha256": "b" * 64, "roles": ["auditor"]},
        {"name": "b", "sha256": "b" * 64, "roles": ["operator"]}]}))
    assert [e.name for e in TokenStore.load(p).entries] == ["a", "b"]


def test_a_symlinked_tenant_folder_is_refused(tmp_path):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    add_token(cfg.tokens_path, "g", ["auditor"], tenant="globex")
    TestClient(build_app(cfg))  # creates both tenant folders
    acme = cfg.data_dir / "tenants" / "acme"
    os.rename(acme, tmp_path / "moved")
    os.symlink(cfg.data_dir / "tenants" / "globex", acme)  # acme's folder is globex's
    with pytest.raises(ValueError, match="symbolic link"):
        build_app(cfg)


def test_a_tenant_ledger_shared_with_another_tenant_is_refused(tmp_path):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    add_token(cfg.tokens_path, "g", ["auditor"], tenant="globex")
    TestClient(build_app(cfg))
    a = cfg.data_dir / "tenants" / "acme" / "ledger.db"
    os.unlink(a)
    os.link(cfg.data_dir / "tenants" / "globex" / "ledger.db", a)  # a hard link: one file, two names
    with pytest.raises(ValueError, match="has 2 hard links"):
        build_app(cfg)


def test_the_tenants_folder_and_each_tenant_folder_are_private(tmp_path):
    client, _, cfg = make_node(tmp_path)
    assert (cfg.data_dir / "tenants").stat().st_mode & 0o077 == 0


def test_a_tenant_folder_off_the_state_root_mount_is_refused(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (cfg.data_dir / "tenants").mkdir()
    monkeypatch.setenv("AGENTXDR_STATE_ROOT", str(cfg.data_dir))
    monkeypatch.setattr(Config, "tenant_dir", lambda self, t: outside / t if t != DEFAULT_TENANT else self.data_dir)
    with pytest.raises(ValueError, match="outside"):
        build_app(cfg)


def test_per_token_state_does_not_follow_a_name_into_another_tenant(tmp_path):
    """A token store swapped in (an embedding app) moves the name "ops" from acme to globex:
    globex's sign-out is recorded in globex's ledger, not answered with acme's record."""
    cfg = _cfg(tmp_path)
    tok_a = add_token(cfg.tokens_path, "ops", ALL_ROLES, tenant="acme")
    client = TestClient(build_app(cfg))
    acme_rec = client.post("/v1/console/signout", headers=H(tok_a)).json()["recorded"]
    other = tmp_path / "other.yaml"
    tok_g = add_token(other, "ops", ALL_ROLES, tenant="globex")
    client.app.state.tokens = TokenStore.load(other)
    rec = client.post("/v1/console/signout", headers=H(tok_g)).json()["recorded"]
    assert rec != acme_rec
    tenants = client.app.state.tenants
    assert tenants.get("globex").ledger.get(rec) is not None and tenants.get("acme").ledger.get(rec) is None


def test_a_business_units_alerts_never_go_to_the_node_wide_webhook(tmp_path):
    """The webhook is the operator's (it may be an event-router this node pulls, so a
    business unit's alert sent there could come back into the default ledger). A business
    unit's alert reaches its SIEM exporter and API; the default tenant's still goes out."""
    cfg = _cfg(tmp_path)
    cfg.alert_webhook = "http://127.0.0.1:9/hook"
    tokens = {t: add_token(cfg.tokens_path, f"{t}-all", ALL_ROLES, tenant=t) for t in TENANTS}
    client = TestClient(build_app(cfg))
    tenants = client.app.state.tenants
    sent: dict[str, list] = {t: [] for t in TENANTS}
    for t in TENANTS:
        tenants.get(t).alerter._q.put_nowait = sent[t].append  # what would be posted
    seeds = seed_all(client, tokens)
    assert [a["trace_id"] for a in sent[DEFAULT_TENANT]] == [seeds[DEFAULT_TENANT].trace_id]
    assert sent["acme"] == [] and sent["globex-emea"] == []
    assert tenants.get("acme").alerter.webhook is None and tenants.default.alerter.webhook == cfg.alert_webhook
    # The business unit's alert is still recorded and counted as its own.
    assert client.get("/v1/alerts", headers=H(tokens["acme"])).json()["alerts"]
    assert client.get("/v1/stats", headers=H(tokens["acme"])).json()["counters"]["alerts"] >= 1

def test_a_business_units_case_export_names_its_ledger(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    seeds = seed_all(client, tokens)
    doc = client.get(f"/v1/cases/{seeds['acme'].case_id}/export", headers=H(tokens["acme"])).json()
    assert "--ledger" in doc["verify"] and "tenants/acme/ledger.db" in doc["verify"]
    d = client.get(f"/v1/cases/{seeds[DEFAULT_TENANT].case_id}/export", headers=H(tokens[DEFAULT_TENANT])).json()
    assert "--ledger" not in d["verify"]


def test_negative_control_a_get_route_with_an_id_query_needs_a_probe(tmp_path):
    client, tokens, _ = make_node(tmp_path)
    app = client.app

    @app.get("/v1/session")
    def session(trace_id: str | None = None):
        return {"events": [r["record_id"] for r in app.state.plane.ledger
                           if trace_id and trace_id in r["body"]]}

    seeds = seed_all(client, tokens)
    assert "no cross-tenant probe for GET /v1/session: add one to PROBES" in sweep(client, seeds, app)


def test_correlation_state_is_per_tenant_over_http_ingest(tmp_path):
    """A flagged agent in one tenant does not make a delegate in another tenant a cascade,
    and a step count in one does not run up the other's (each tenant its own graph)."""
    client, tokens, _ = make_node(tmp_path)

    def step(tok, agent, span, parent=None, exfil=False):
        attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload" if exfil else "delete",
                 "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1",
                 "bulletproof.consequence": "reversible" if exfil else "irreversible"}
        if exfil:
            attrs |= {"bulletproof.sink_trust": "untrusted", "bulletproof.data_sensitivity": "secret"}
        if parent:
            attrs["bulletproof.delegated_by"] = parent
        body = {"context": {"trace_id": "trc-shared-name", "span_id": span}, "start_time": "2026-12-21T00:00:00Z",
                "attributes": attrs}
        r = client.post("/v1/ingest/otel", json=body, headers=H(tok))
        assert r.status_code == 200, r.text
        return {d["signal"] for d in r.json()["detections"]}

    assert "exfiltration" in step(tokens["acme"], "boss-x", "s1", exfil=True)  # high: boss-x flagged in acme
    assert "multi_agent_cascade" not in step(tokens["globex-emea"], "worker-x", "s2", parent="boss-x")
    assert "multi_agent_cascade" not in step(tokens[DEFAULT_TENANT], "worker-x", "s3", parent="boss-x")
    # Positive control: in acme itself the same delegate step is a cascade.
    assert "multi_agent_cascade" in step(tokens["acme"], "worker-x", "s4", parent="boss-x")
    planes = client.app.state.tenants.planes()
    assert len({id(p.graph) for p in planes}) == len(planes) == 3
    assert len({id(p.engine) for p in planes}) == 3


def test_each_tenant_plane_uses_its_own_memgraph_labels(tmp_path, monkeypatch):
    import types

    log: list[str] = []
    fake = types.ModuleType("neo4j")
    fake.GraphDatabase = types.SimpleNamespace(driver=lambda *a, **k: _FakeDriver(log))
    monkeypatch.setitem(sys.modules, "neo4j", fake)
    cfg = _cfg(tmp_path)
    cfg.memgraph_uri = "bolt://fake"
    for t in TENANTS:
        add_token(cfg.tokens_path, f"{t}-a", ["auditor"], tenant=t)
    client = TestClient(build_app(cfg))
    prefixes = {p.tenant: p.graph.prefix for p in client.app.state.tenants.planes()}
    assert prefixes == {t: graph_label_prefix(t) for t in TENANTS}


def test_siem_counters_and_queues_are_per_tenant(tmp_path):
    import socket as _socket

    sink = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", 0))
    try:
        cfg = _cfg(tmp_path)
        cfg.siem_syslog_url = f"udp://127.0.0.1:{sink.getsockname()[1]}"
        tokens = {t: add_token(cfg.tokens_path, f"{t}-all", ALL_ROLES, tenant=t) for t in TENANTS}
        client = TestClient(build_app(cfg))
        seed_tenant(client, "acme", tokens["acme"])
        for p in client.app.state.tenants.planes():
            p.siem.drain()
        stats = {t: client.get("/v1/stats", headers=H(tok)).json()["counters"] for t, tok in tokens.items()}
        sent = {t: sum(v for k, v in c.items() if k.startswith("siem_syslog") and k.endswith("sent"))
                for t, c in stats.items()}
        assert sent == {DEFAULT_TENANT: 0, "acme": 1, "globex-emea": 0}, stats
        sink.settimeout(2)
        assert b'tenant="acme"' in sink.recv(65535)
        sieMs = {id(p.siem) for p in client.app.state.tenants.planes()}
        assert len(sieMs) == 3
    finally:
        sink.close()


def test_health_shows_the_worst_tenants_dependency_without_naming_it(tmp_path):
    """Each tenant has its own judge client: one failing shows on the node's health."""
    cfg = _cfg(tmp_path)
    cfg.judge_url = "http://judge.invalid"
    for t in TENANTS:
        add_token(cfg.tokens_path, f"{t}-a", ["auditor"], tenant=t)
    client = TestClient(build_app(cfg))
    client.app.state.tenants.get("acme").engine.judge_ok = False
    doc = client.get("/health").json()
    judge = {c["name"]: c for c in doc["checks"]}["judge"]
    assert judge == {"name": "judge", "status": "degraded",
                     "detail": "last call failed; tier 3 is skipped until it answers"}
    assert doc["status"] == "degraded" and "acme" not in json.dumps(doc)


# --- review round 2 -----------------------------------------------------------------------

def _two_tenants(tmp_path):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    add_token(cfg.tokens_path, "g", ["auditor"], tenant="globex")
    TestClient(build_app(cfg))  # creates both tenants' folders and files
    return cfg


@pytest.mark.parametrize("name", ["ledger.db", "privacy.key"])
def test_a_tenant_file_hard_linked_to_a_retired_tenants_is_refused(tmp_path, name):
    """globex has no tokens any more, but its folder is still there: acme's file may not be
    the same file as globex's."""
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme" / name
    os.unlink(acme)
    os.link(cfg.data_dir / "tenants" / "globex" / name, acme)
    cfg.tokens_path.write_text(yaml.safe_dump({"tokens": [
        e for e in yaml.safe_load(cfg.tokens_path.read_text())["tokens"] if e.get("tenant") != "globex"]}))
    with pytest.raises(ValueError, match=f"tenant acme's {name} has 2 hard links"):
        build_app(cfg)


def test_a_tenant_key_hard_linked_to_the_default_tenants_is_refused(tmp_path):
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme" / "privacy.key"
    os.unlink(acme)
    os.link(cfg.data_dir / "privacy.key", acme)
    with pytest.raises(ValueError, match="tenant default's privacy.key has 2 hard links"):
        build_app(cfg)


def test_a_refused_tenant_opens_nothing(tmp_path, monkeypatch):
    import agentxdr.server as srv

    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme" / "ledger.db"
    os.unlink(acme)
    os.link(cfg.data_dir / "tenants" / "globex" / "ledger.db", acme)
    opened = []
    for name in ("Ledger", "ContentHasher"):
        real = getattr(srv, name)

        class Spy(real):
            def __init__(self, path, *a, **k):
                opened.append(Path(path).parent.name)
                super().__init__(path, *a, **k)

        if name == "Ledger":
            monkeypatch.setattr(srv, name, Spy)
        else:
            monkeypatch.setattr(real, "load_or_create", classmethod(
                lambda cls, path, _real=real.load_or_create: (opened.append(Path(path).parent.name), _real(path))[1]))
    with pytest.raises(ValueError, match="has 2 hard links"):
        build_app(cfg)
    assert opened and "acme" not in opened


def test_existing_tenant_folders_are_made_private(tmp_path):
    cfg = _two_tenants(tmp_path)
    for d in (cfg.data_dir / "tenants", cfg.data_dir / "tenants" / "acme"):
        os.chmod(d, 0o500)  # not 0700: the node must set it
    TestClient(build_app(cfg))
    for d in (cfg.data_dir / "tenants", cfg.data_dir / "tenants" / "acme", cfg.data_dir / "tenants" / "globex"):
        assert d.stat().st_mode & 0o777 == 0o700, d


def test_health_with_tenants_does_not_say_whether_the_judge_was_called(tmp_path):
    def judge_detail(path, tenant):
        cfg = _cfg(path)
        cfg.judge_url = "http://judge.invalid"
        if tenant:
            add_token(cfg.tokens_path, "a", ["auditor"], tenant=tenant)
        checks = TestClient(build_app(cfg)).get("/health").json()["checks"]
        return {c["name"]: c["detail"] for c in checks}["judge"]

    assert "not called yet" in judge_detail(tmp_path / "single", None)  # single-tenant: unchanged
    assert "not called yet" not in judge_detail(tmp_path / "multi", "acme")


def test_negative_control_a_query_parameter_from_a_dependency_needs_a_probe(tmp_path):
    from fastapi import Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app

    def trace_filter(trace_id: str | None = None) -> str | None:
        return trace_id

    @app.get("/v1/steps")
    def steps(trace_id: str | None = Depends(trace_filter)):
        return {"steps": [r["record_id"] for r in app.state.plane.ledger if trace_id and trace_id in r["body"]]}

    seeds = seed_all(client, tokens)
    assert "no cross-tenant probe for GET /v1/steps: add one to PROBES" in sweep(client, seeds, app)


# --- review round 3 -----------------------------------------------------------------------

def test_a_default_ledger_hard_linked_to_a_tenants_is_refused_before_anything_opens(tmp_path):
    cfg = _two_tenants(tmp_path)
    os.unlink(cfg.data_dir / "ledger.db")
    os.link(cfg.data_dir / "tenants" / "globex" / "ledger.db", cfg.data_dir / "ledger.db")
    cfg.tokens_path.write_text(yaml.safe_dump({"tokens": [
        e for e in yaml.safe_load(cfg.tokens_path.read_text())["tokens"] if e.get("tenant") != "globex"]}))
    with pytest.raises(ValueError, match="tenant default's ledger.db has 2 hard links"):
        build_app(cfg)


def test_verify_ledger_refuses_a_tenant_ledger_shared_with_another(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme" / "ledger.db"
    os.unlink(acme)
    os.link(cfg.data_dir / "tenants" / "globex" / "ledger.db", acme)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["verify-ledger", "--tenant", "acme"]) == 2
    assert "has 2 hard links" in capsys.readouterr().err


def test_negative_control_a_new_id_query_on_a_probed_route_needs_coverage(tmp_path):
    """/v1/alerts has probes; a new route with the same path's probes but an extra query
    parameter they never send fails."""
    client, tokens, _ = make_node(tmp_path)
    app = client.app

    @app.get("/v1/alerts/by-trace")
    def by_trace(limit: int = 10, include_console: bool = False, trace_id: str | None = None):
        return {"alerts": [r["record_id"] for r in app.state.plane.ledger if trace_id and trace_id in r["body"]]}

    PROBES[("GET", "/v1/alerts/by-trace")] = lambda me, o: [Probe(query=GET_QUERY)]
    try:
        seeds = seed_all(client, tokens)
        assert "the probes for GET /v1/alerts/by-trace never send its query parameter 'trace_id'" in \
            sweep(client, seeds, app)
    finally:
        del PROBES[("GET", "/v1/alerts/by-trace")]


# --- review round 5 -----------------------------------------------------------------------

def test_a_default_ledger_linked_to_a_renamed_tenant_file_is_refused(tmp_path):
    cfg = _two_tenants(tmp_path)
    old = cfg.data_dir / "tenants" / "globex" / "ledger.old"
    os.rename(cfg.data_dir / "tenants" / "globex" / "ledger.db", old)
    os.unlink(cfg.data_dir / "ledger.db")
    os.link(old, cfg.data_dir / "ledger.db")
    with pytest.raises(ValueError, match="tenant default's ledger.db has 2 hard links"):
        build_app(cfg)


def test_a_symlinked_default_ledger_is_refused_with_tenants_only(tmp_path):
    cfg = _two_tenants(tmp_path)
    real = cfg.data_dir / "elsewhere.db"
    os.rename(cfg.data_dir / "ledger.db", real)
    os.symlink(real, cfg.data_dir / "ledger.db")
    with pytest.raises(ValueError, match="symbolic link"):
        build_app(cfg)
    single = _cfg(tmp_path / "single")
    TestClient(build_app(single))
    os.rename(single.data_dir / "ledger.db", single.data_dir / "elsewhere.db")
    os.symlink(single.data_dir / "elsewhere.db", single.data_dir / "ledger.db")
    TestClient(build_app(single))  # a single-tenant node keeps working as before


# --- review round 6 -----------------------------------------------------------------------

def test_a_tenant_ledger_linked_to_a_nested_backup_is_refused(tmp_path):
    cfg = _two_tenants(tmp_path)
    backup = cfg.data_dir / "tenants" / "globex" / "old" / "2026"
    backup.mkdir(parents=True)
    acme = cfg.data_dir / "tenants" / "acme" / "ledger.db"
    os.link(acme, backup / "ledger.bak")
    with pytest.raises(ValueError, match="tenant acme's ledger.db has 2 hard links"):
        build_app(cfg)


def test_a_symlinked_default_ledger_is_refused_on_the_first_multi_tenant_start(tmp_path):
    """The upgrade from one tenant: tokens now name a business unit, but no tenant folder
    exists yet. The symlinked default ledger is refused before anything is created."""
    cfg = _cfg(tmp_path)
    tok = add_token(cfg.tokens_path, "ops", ALL_ROLES)
    TestClient(build_app(cfg))
    os.rename(cfg.data_dir / "ledger.db", cfg.data_dir / "elsewhere.db")
    os.symlink(cfg.data_dir / "elsewhere.db", cfg.data_dir / "ledger.db")
    TestClient(build_app(cfg)).get("/v1/whoami", headers=H(tok))  # single-tenant: unchanged
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    assert not (cfg.data_dir / "tenants").exists()
    opened = []
    real = server_mod.Plane.__init__

    def spy(self, *x, **kw):
        opened.append(kw.get("tenant", DEFAULT_TENANT))
        real(self, *x, **kw)

    server_mod.Plane.__init__ = spy
    try:
        with pytest.raises(ValueError, match="symbolic link"):
            build_app(cfg)
    finally:
        server_mod.Plane.__init__ = real
    assert opened == []  # refused before the default plane opened the linked ledger
    assert not (cfg.data_dir / "tenants" / "acme").exists()


# --- review round 7 -----------------------------------------------------------------------

def test_a_tenant_folder_that_is_another_tenants_folder_is_refused(tmp_path, monkeypatch):
    """A bind mount keeps the path and the link count: only the folder's identity shows it.
    Simulated by giving globex's folder acme's identity."""
    cfg = _two_tenants(tmp_path)
    acme, globex = (cfg.data_dir / "tenants" / t for t in ("acme", "globex"))
    real_stat = os.stat

    def fake_stat(p, *a, **kw):
        return real_stat(acme if Path(p) == globex else p, *a, **kw)

    monkeypatch.setattr("agentxdr.config.os.stat", fake_stat)
    with pytest.raises(ValueError, match="tenant (acme|globex)'s folder is the same folder as tenant (acme|globex)'s"):
        build_app(cfg)
    monkeypatch.undo()
    TestClient(build_app(cfg))  # negative control: the same node with real identities starts


def test_a_bind_mounted_ledger_is_refused(tmp_path, monkeypatch):
    """A file bind mount: one link, another tenant's identity."""
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme" / "ledger.db"
    real_stat = os.stat
    monkeypatch.setattr("agentxdr.config.os.stat",
                        lambda p, *a, **kw: real_stat(cfg.data_dir / "ledger.db" if Path(p) == acme else p, *a, **kw))
    with pytest.raises(ValueError, match="tenant (acme|default)'s ledger.db is the same file as tenant (default|acme)'s ledger.db"):
        build_app(cfg)


def test_the_first_business_unit_admitted_after_start_checks_the_default_ledger(tmp_path):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "ops", ALL_ROLES)
    TestClient(build_app(cfg))
    os.rename(cfg.data_dir / "ledger.db", cfg.data_dir / "elsewhere.db")
    os.symlink(cfg.data_dir / "elsewhere.db", cfg.data_dir / "ledger.db")
    client = TestClient(build_app(cfg))  # single-tenant: starts as before
    with pytest.raises(ValueError, match="symbolic link"):
        client.app.state.tenants.get("acme")
    assert not (cfg.data_dir / "tenants" / "acme").exists()


def test_verify_ledger_decides_multi_tenancy_from_the_tokens(tmp_path, capsys):
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "ops", ALL_ROLES)
    TestClient(build_app(cfg))
    os.rename(cfg.data_dir / "ledger.db", cfg.data_dir / "elsewhere.db")
    os.symlink(cfg.data_dir / "elsewhere.db", cfg.data_dir / "ledger.db")
    assert cli._verify_ledger(cfg) == 0  # single-tenant: verifiable as before
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    assert cli._verify_ledger(cfg) == 2
    assert "symbolic link" in capsys.readouterr().err


def test_a_linked_sqlite_side_file_is_refused(tmp_path):
    cfg = _two_tenants(tmp_path)
    side = cfg.data_dir / "tenants" / "acme" / "ledger.db-wal"
    side.write_bytes(b"")
    os.link(side, cfg.data_dir / "tenants" / "globex" / "stray")
    with pytest.raises(ValueError, match="tenant acme's ledger.db-wal has 2 hard links"):
        build_app(cfg)


def test_serve_warns_of_enforce_mode_with_business_units(tmp_path, monkeypatch, capsys):
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    cfg = _cfg(tmp_path)
    cfg.mode = "enforce"
    add_token(cfg.tokens_path, "ops", ALL_ROLES)
    assert cli._serve(cfg, "127.0.0.1", 0) == 0
    assert "business unit" not in capsys.readouterr().err  # negative control: one tenant
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    cli._serve(cfg, "127.0.0.1", 0)
    assert "enforce mode with 1 business unit(s)" in capsys.readouterr().err
    cfg.mode = "shadow"
    cli._serve(cfg, "127.0.0.1", 0)
    assert "business unit" not in capsys.readouterr().err



# --- review round 8 -----------------------------------------------------------------------

def _alert_for(client, token, trace):
    r = client.post("/v1/ingest/otel", json=_span(trace, "spn-x", f"agent-{trace}"), headers=H(token))
    assert r.status_code == 200, r.text
    mine = [a for a in client.get(f"/v1/alerts?{GET_QUERY}", headers=H(token)).json()["alerts"]
            if a["trace_id"] == trace]
    assert len(mine) == 1, mine
    return mine[0]["alert_id"]


def test_every_status_filter_lists_the_callers_own_records_only(tmp_path):
    """One distinguishable record per filtered branch and tenant; each answer must be
    exactly the caller's own, filter by filter (a branch reading another plane fails)."""
    client, tokens, _ = make_node(tmp_path)
    want: dict[str, dict[str, set[str]]] = {}
    for t, tok in tokens.items():
        s = seed_tenant(client, t, tok)
        r = client.post("/v1/cases", json={"title": f"closed {s.marker}", "trace_ids": [s.trace_id]}, headers=H(tok))
        closed = r.json()["case"]["case_id"]
        assert client.post(f"/v1/cases/{closed}/status", json={"status": "closed"},
                           headers=H(tok)).status_code == 200
        alerts = {st: _alert_for(client, tok, f"trc-{st}-{s.marker}")
                  for st in ("new", "acknowledged", "false_positive", "escalated")}
        for st, aid in alerts.items():
            if st != "new":
                r = client.post(f"/v1/alerts/{aid}/triage", json={"status": st}, headers=H(tok))
                assert r.status_code == 200, r.text
        want[t] = {"case:open": {s.case_id}, "case:closed": {closed},
                   **{f"alert:{st}": {aid} for st, aid in alerts.items()}}
    everyone = {t: set().union(*w.values()) for t, w in want.items()}
    for t, tok in tokens.items():
        theirs = set().union(*(ids for o, ids in everyone.items() if o != t))
        for key, ids in want[t].items():
            kind, st = key.split(":")
            body = client.get(f"/v1/{kind}s?{GET_QUERY}&status={st}", headers=H(tok)).json()
            got = {x[f"{kind}_id"] for x in body[f"{kind}s"]}
            assert ids <= got, (t, key, got)
            assert not got & theirs, (t, key, got & theirs)
            assert all((x["triage"] if kind == "alert" else x)["status"] == st for x in body[f"{kind}s"]), (t, key)


def test_a_tenant_key_that_is_the_node_key_is_refused(tmp_path, monkeypatch):
    """A file bind mount of the node key onto a tenant's privacy key: one link."""
    cfg = _two_tenants(tmp_path)
    pk = cfg.data_dir / "tenants" / "acme" / "privacy.key"
    real_stat = os.stat
    monkeypatch.setattr("agentxdr.config.os.stat",
                        lambda p, *a, **kw: real_stat(cfg.key_path if Path(p) == pk else p, *a, **kw))
    with pytest.raises(ValueError, match="tenant acme's privacy.key is the same file as the node key"):
        build_app(cfg)


def test_a_wal_shared_with_another_tenant_is_refused(tmp_path, monkeypatch):
    cfg = _two_tenants(tmp_path)
    a, g = (cfg.data_dir / "tenants" / t / "ledger.db-wal" for t in ("acme", "globex"))
    for f in (a, g):
        f.write_bytes(b"")
    real_stat = os.stat
    monkeypatch.setattr("agentxdr.config.os.stat",
                        lambda p, *x, **kw: real_stat(a if Path(p) == g else p, *x, **kw))
    with pytest.raises(ValueError, match="ledger.db-wal is the same file as tenant (acme|globex)'s ledger.db-wal"):
        build_app(cfg)


def test_tenant_folders_are_secured_before_the_identity_checks(tmp_path, monkeypatch):
    cfg = _two_tenants(tmp_path)
    for d in (cfg.data_dir / "tenants", cfg.data_dir / "tenants" / "acme"):
        os.chmod(d, 0o500)  # not 0700: the node must set it first
    seen = []
    real = Config._check_tenant_files_unshared

    def spy(self, tenant, *a, **kw):
        if tenant == "acme":
            seen.append(os.stat(self.tenant_dir(tenant)).st_mode & 0o777)
        return real(self, tenant, *a, **kw)

    monkeypatch.setattr(Config, "_check_tenant_files_unshared", spy)
    TestClient(build_app(cfg))
    assert seen == [0o500, 0o700]  # checked as found, then again once owner-only



# --- review round 9 -----------------------------------------------------------------------

def test_negative_control_a_get_route_with_a_header_input_needs_a_probe(tmp_path):
    """A scoped GET that selects records from an optional header is not auto-probed."""
    from fastapi import Depends, Header

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))

    @app.get("/v1/picked")
    def picked(s=reader, x_pick: str | None = Header(default=None)):
        return {"picked": x_pick}

    seeds = seed_all(client, tokens)
    failures: list[str] = []
    _sweep(client, seeds, app.state.tenants, app, failures)
    assert "no cross-tenant probe for GET /v1/picked: add one to PROBES" in failures
    assert _other_inputs(app, "GET", "/v1/alerts") == set()  # positive control: query-only


# --- the sweep sends every input a route reads, and reaches the route -----------------------

@pytest.mark.parametrize("kind", ["header", "cookie"])
def test_negative_control_a_probed_route_whose_header_or_cookie_is_never_sent_fails(tmp_path, kind):
    """A registered probe that leaves out a header or cookie its route reads proves nothing
    about it; one that sends it passes the check and catches the leak behind it."""
    from fastapi import Cookie, Depends, Header

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))

    def leak(pick):  # looks a record up in every tenant's ledger, whoever asks
        rows = [r for p in app.state.tenants.planes() for r in p.ledger if pick and r["record_id"] == pick]
        return {"picked": [r["hash"] for r in rows]}

    if kind == "header":
        @app.get("/v1/picked")
        def picked(s=reader, x_pick: str | None = Header(default=None)):
            return leak(x_pick)
        name, given = "header x-pick", lambda o: Probe(headers={"X-Pick": o.alert_id})
    else:
        @app.get("/v1/picked")
        def picked(s=reader, pick: str | None = Cookie(default=None)):
            return leak(pick)
        name, given = "cookie pick", lambda o: Probe(cookies={"pick": o.alert_id})

    missing = f"the probes for GET /v1/picked never send its {name} input"
    seeds = seed_all(client, tokens)
    try:
        PROBES[("GET", "/v1/picked")] = lambda me, o: [Probe()]
        assert missing in sweep(client, seeds, app)
        PROBES[("GET", "/v1/picked")] = lambda me, o: [given(o)]
        failures = sweep(client, seeds, app)
        assert missing not in failures
        assert any(f.startswith("GET /v1/picked as acme shows ") for f in failures), failures[:5]
    finally:
        del PROBES[("GET", "/v1/picked")]


def test_negative_control_a_route_that_reads_the_raw_request_fails_the_sweep(tmp_path):
    from fastapi import Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))

    @app.get("/v1/raw")
    def raw(request: Request, s=reader):
        return {"picked": request.headers.get("x-pick")}

    PROBES[("GET", "/v1/raw")] = lambda me, o: [Probe()]
    try:
        assert "GET /v1/raw reads the raw request: declare its inputs as parameters" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/raw")]


class _Picks(BaseModel):
    pick: str | None = None


@pytest.mark.parametrize("kind", ["query", "header", "cookie"])
def test_negative_control_a_route_that_reads_its_inputs_through_a_model_fails_the_sweep(tmp_path, kind):
    """FastAPI reads the model's fields, so a probe that sends the parameter's name sends nothing."""
    from fastapi import Cookie, Depends, Header, Query

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))
    source = {"query": Query, "header": Header, "cookie": Cookie}[kind]
    labels_default = source()

    def modelled(s=reader, labels=labels_default):
        return {"picked": labels.pick}

    modelled.__annotations__["labels"] = _Picks
    app.get("/v1/modelled")(modelled)
    sends_the_name = {"query": Probe(query="labels=x"), "header": Probe(headers={"labels": "x"}),
                      "cookie": Probe(cookies={"labels": "x"})}[kind]
    PROBES[("GET", "/v1/modelled")] = lambda me, o: [sends_the_name]
    try:
        assert "GET /v1/modelled reads its inputs through the model labels: declare each one as a parameter " \
            "of its own" in sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/modelled")]


def test_negative_control_a_probed_route_whose_body_is_never_sent_fails(tmp_path):
    from fastapi import Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    operator = Depends(server_mod.scoped("operator"))

    @app.post("/v1/optional")
    def optional(body: dict | None = None, s=operator):
        return {"picked": body}

    PROBES[("POST", "/v1/optional")] = lambda me, o: [Probe()]
    try:
        assert "the probes for POST /v1/optional never send its body body input" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("POST", "/v1/optional")]


@pytest.mark.parametrize("kind", ["query", "header", "cookie"])
def test_negative_control_an_input_read_under_a_validation_alias_fails_the_sweep(tmp_path, kind):
    from fastapi import Cookie, Depends, Header, Query

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))
    source = {"query": Query, "header": Header, "cookie": Cookie}[kind]
    renamed = source(default=None, validation_alias="x-selection")

    @app.get("/v1/renamed")
    def route(s=reader, pick: str | None = renamed):
        return {"picked": pick}

    PROBES[("GET", "/v1/renamed")] = lambda me, o: [
        Probe(query="pick=x", headers={"pick": "x"}, cookies={"pick": "x"})]
    try:
        assert "GET /v1/renamed reads an input under the validation alias of pick: use alias" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/renamed")]


@pytest.mark.parametrize("shape", ["two", "embedded"])
def test_negative_control_each_parameter_of_a_keyed_body_must_be_sent(tmp_path, shape):
    from fastapi import Body, Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    operator = Depends(server_mod.scoped("operator"))
    if shape == "two":
        @app.post("/v1/keyed")
        def keyed(s=operator, note: str | None = Body(default=None), record_id: str | None = Body(default=None)):
            return {"picked": record_id}
    else:
        @app.post("/v1/keyed")
        def keyed(s=operator, record_id: str | None = Body(default=None, embed=True)):
            return {"picked": record_id}

    missing = "the probes for POST /v1/keyed never send its body record_id input"
    seeds = seed_all(client, tokens)
    try:
        PROBES[("POST", "/v1/keyed")] = lambda me, o: [Probe(body={"note": "reviewed"})]
        assert missing in sweep(client, seeds, app)
        PROBES[("POST", "/v1/keyed")] = lambda me, o: [Probe(body={"note": "reviewed", "record_id": "x"})]
        assert sweep(client, seeds, app) == []  # positive control: both sent, nothing leaked
    finally:
        del PROBES[("POST", "/v1/keyed")]


def test_negative_control_a_probe_the_route_refuses_as_malformed_fails(tmp_path):
    """Two probes with one required key each cover both keys between them and run nothing."""
    from fastapi import Body, Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    operator = Depends(server_mod.scoped("operator"))

    @app.post("/v1/both")
    def both(s=operator, note: str = Body(), record_id: str = Body()):
        return {"picked": record_id}

    PROBES[("POST", "/v1/both")] = lambda me, o: [Probe(body={"note": "x"}), Probe(body={"record_id": "x"})]
    try:
        assert "a probe for POST /v1/both as acme never reached the route (422)" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("POST", "/v1/both")]


def test_negative_control_a_plain_starlette_route_fails_the_sweep(tmp_path):
    from starlette.responses import JSONResponse

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    app.add_route("/v1/plain", lambda request: JSONResponse({"picked": request.headers.get("x-pick")}))
    PROBES[("GET", "/v1/plain")] = lambda me, o: [Probe()]
    try:
        assert "GET /v1/plain reads the raw request: declare its inputs as parameters" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/plain")]


def test_negative_control_a_probe_another_route_answers_fails(tmp_path):
    """An earlier route that matches the same URL answers for the one being probed."""
    from fastapi import Depends

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))

    @app.get("/v1/parts/{name}")
    def part(name: str, s=reader):
        return {"part": name}

    @app.get("/v1/parts/current")
    def current(s=reader):
        return {"part": "current"}

    PROBES[("GET", "/v1/parts/{name}")] = lambda me, o: [Probe(params={"name": "any"})]
    try:
        failures = sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/parts/{name}")]
    assert "a probe for GET /v1/parts/current as acme never reached the route (200)" in failures
    assert not any("/v1/parts/{name}" in f for f in failures)


def test_negative_control_a_probe_the_middleware_refuses_fails(tmp_path):
    from fastapi import Depends, Header

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    operator = Depends(server_mod.scoped("operator"))

    @app.post("/v1/from")
    def sent_from(s=operator, origin: str | None = Header(default=None)):
        return {"from": origin}

    PROBES[("POST", "/v1/from")] = lambda me, o: [Probe(headers={"Origin": "https://elsewhere.invalid"})]
    try:
        assert "a probe for POST /v1/from as acme never reached the route (403)" in \
            sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("POST", "/v1/from")]


@pytest.mark.parametrize("scoped_lookup", [True, False], ids=["isolated", "tells-them-apart"])
@pytest.mark.parametrize("kind", ["header", "cookie"])
def test_a_get_that_takes_an_id_in_a_header_or_cookie_is_held_to_the_unknown_id_answer(tmp_path, kind, scoped_lookup):
    """Isolated: a foreign id and an unknown one both answer 404, and the sweep passes. Negative
    control: a route that answers 403 for another tenant's id and 404 for an unknown one fails."""
    from fastapi import Cookie, Depends, Header

    client, tokens, _ = make_node(tmp_path)
    app = client.app
    reader = Depends(server_mod.scoped(*server_mod.READER_ROLES))
    source = Header(default=None, alias="X-Pick") if kind == "header" else Cookie(default=None, alias="X-Pick")

    @app.get("/v1/picked")
    def picked(s=reader, pick: str | None = source):
        if any(r["record_id"] == pick for r in s.plane.ledger):
            return {"picked": pick}
        elsewhere = any(r["record_id"] == pick for p in app.state.tenants.planes() for r in p.ledger)
        raise HTTPException(403 if elsewhere and not scoped_lookup else 404, "no such record")

    def named(value, **kw):
        return Probe(headers={"X-Pick": value}, **kw) if kind == "header" else Probe(cookies={"X-Pick": value}, **kw)

    PROBES[("GET", "/v1/picked")] = lambda me, o: [named(o.alert_id, foreign=(o.alert_id,)), named(me.alert_id)]
    try:
        failures = sweep(client, seed_all(client, tokens), app)
    finally:
        del PROBES[("GET", "/v1/picked")]
    if scoped_lookup:
        assert failures == []
    else:
        assert any("GET /v1/picked as acme: default's id answers (403" in f for f in failures), failures[:5]


# --- tenant folders: owner, handle, platform ------------------------------------------------

def test_the_mode_is_set_on_the_folder_whose_owner_was_checked(tmp_path, monkeypatch):
    """The folder is swapped for a link after it was opened, as its owner is being checked."""
    cfg = _two_tenants(tmp_path)
    victim, acme = tmp_path / "victim", cfg.data_dir / "tenants" / "acme"
    victim.mkdir()
    os.chmod(victim, 0o500)
    os.chmod(acme, 0o600)  # readable, so it can be opened; not 0700 yet
    ino, real = acme.stat().st_ino, os.fstat

    def fstat(fd):
        st = real(fd)
        if st.st_ino == ino and not acme.is_symlink():
            os.rename(acme, tmp_path / "moved")
            os.symlink(victim, acme)
        return st

    monkeypatch.setattr("agentxdr.config.os.fstat", fstat)
    cfg._secure_tenant_dir("acme")
    assert acme.is_symlink() and victim.stat().st_mode & 0o777 == 0o500
    assert (tmp_path / "moved").stat().st_mode & 0o777 == 0o700


def test_a_plane_built_on_its_own_does_not_follow_a_swapped_tenant_folder(tmp_path):
    cfg = _two_tenants(tmp_path)
    key = build_app(cfg).state.tenants.default.key
    victim, acme = tmp_path / "victim", cfg.data_dir / "tenants" / "acme"
    victim.mkdir()
    os.chmod(victim, 0o500)
    os.rename(acme, tmp_path / "moved")
    os.symlink(victim, acme)
    with pytest.raises(ValueError, match="is a symbolic link"):
        server_mod.Plane(cfg, tenant="acme", key=key)
    assert victim.stat().st_mode & 0o777 == 0o500 and list(victim.iterdir()) == []


def test_checking_the_default_tenant_changes_nothing(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.data_dir.mkdir(parents=True)
    os.chmod(cfg.data_dir, 0o500)
    cfg.check_tenant(DEFAULT_TENANT, start=True)
    assert list(cfg.data_dir.iterdir()) == [] and cfg.data_dir.stat().st_mode & 0o777 == 0o500


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads a folder whatever its mode, and Windows has no owner")
@pytest.mark.parametrize("which,mode", [(w, m) for w in ("tenants", "tenants/acme") for m in (0o000, 0o300, 0o400, 0o600)])
def test_a_tenant_folder_the_node_cannot_read_is_refused_with_what_to_do(tmp_path, which, mode):
    cfg = _two_tenants(tmp_path)
    folder = cfg.data_dir / which
    os.chmod(folder, mode)
    with pytest.raises(ValueError, match="node's account can read; mode 0700"):
        build_app(cfg)
    os.chmod(folder, 0o700)
    TestClient(build_app(cfg))


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads a folder whatever its mode, and Windows has no owner")
@pytest.mark.parametrize("mode", [0o000, 0o100])  # 0o100: its files can be checked, but not listed
@pytest.mark.parametrize("which", ["tenants", "tenants/acme"])
def test_an_unreadable_folder_of_another_account_is_refused_with_its_owner(tmp_path, monkeypatch, which, mode):
    """The usual case: another account's folder is 0700, so the node cannot look inside."""
    cfg = _two_tenants(tmp_path)
    folder = cfg.data_dir / which
    foreign, real = folder.stat().st_ino, os.stat
    os.chmod(folder, mode)

    def stat(p, *a, **kw):
        st = real(p, *a, **kw)
        return os.stat_result([*st[:4], st.st_uid + 1, *st[5:10]]) if st.st_ino == foreign else st

    monkeypatch.setattr("agentxdr.config.os.stat", stat)
    try:
        with pytest.raises(ValueError, match="belongs to another account.*OPERATIONS.md"):
            build_app(cfg)
    finally:
        monkeypatch.undo()
        os.chmod(folder, 0o700)


@pytest.mark.parametrize("which", ["tenants", "acme"])
def test_a_tenant_folder_another_account_owns_is_refused_and_left_as_it_was(tmp_path, monkeypatch, which):
    cfg = _two_tenants(tmp_path)
    folders = {"tenants": cfg.data_dir / "tenants", "acme": cfg.data_dir / "tenants" / "acme"}
    os.chmod(folders[which], 0o500)
    foreign, real = folders[which].stat().st_ino, os.fstat

    def fstat(fd):  # this one folder belongs to another account
        st = real(fd)
        return os.stat_result([*st[:4], st.st_uid + 1, *st[5:10]]) if st.st_ino == foreign else st

    monkeypatch.setattr("agentxdr.config.os.fstat", fstat)
    with pytest.raises(ValueError, match="belongs to another account"):
        build_app(cfg)
    assert folders[which].stat().st_mode & 0o777 == 0o500
    monkeypatch.undo()
    TestClient(build_app(cfg))  # negative control: with its real owner the node starts
    assert folders[which].stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("which", ["tenants", "acme"])
def test_a_folder_swapped_for_a_link_after_the_checks_changes_nothing_elsewhere(tmp_path, which):
    """The permission change acts on the folder that was opened, never on what a link names."""
    cfg = _two_tenants(tmp_path)
    victim = tmp_path / "victim"
    victim.mkdir()
    os.chmod(victim, 0o500)
    folder = cfg.data_dir / "tenants" if which == "tenants" else cfg.data_dir / "tenants" / "acme"
    os.rename(folder, tmp_path / "moved")
    os.symlink(victim, folder)
    with pytest.raises(ValueError, match="cannot be opened as a folder"):
        cfg._secure_tenant_dir("acme")
    assert victim.stat().st_mode & 0o777 == 0o500 and list(victim.iterdir()) == []


def test_business_units_are_refused_where_folder_owners_cannot_be_checked(tmp_path, monkeypatch):
    """Native Windows has no os.geteuid: a clear refusal before any folder is made, and a
    single-tenant node still starts."""
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "ops", ALL_ROLES)
    monkeypatch.delattr(os, "geteuid", raising=False)
    TestClient(build_app(cfg))
    add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
    with pytest.raises(ValueError, match="not supported on this platform"):
        build_app(cfg)
    assert not (cfg.data_dir / "tenants").exists()
    # Said first: a file fault, here a linked ledger, is not what stops this node.
    (cfg.data_dir / "tenants" / "acme").mkdir(parents=True)
    (cfg.data_dir / "tenants" / "acme" / "ledger.db").touch()
    for ledger in (cfg.data_dir / "tenants" / "acme" / "ledger.db", cfg.data_dir / "ledger.db"):
        os.link(ledger, tmp_path / f"other-{ledger.parent.name}")
    with pytest.raises(ValueError, match="not supported on this platform"):
        build_app(cfg)


@pytest.mark.parametrize("fault", [None, "unreadable", "linked"])
def test_verify_ledger_refuses_a_tenant_where_folder_owners_cannot_be_checked(tmp_path, monkeypatch, capsys, fault):
    """The offline check says so first too, whatever else is wrong with the tenant's files."""
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme"
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["verify-ledger", "--tenant", "acme"]) == 0  # control: supported here
    if fault == "unreadable":
        os.chmod(acme, 0)
    elif fault == "linked":
        os.link(acme / "ledger.db", tmp_path / "other")
    shut_out = not os.access(acme, os.R_OK | os.X_OK)  # root is not, whatever the mode
    monkeypatch.delattr(os, "geteuid", raising=False)
    capsys.readouterr()
    try:
        assert cli_main(["verify-ledger", "--tenant", "acme"]) == 2
        assert "not supported on this platform" in capsys.readouterr().err
        # The default tenant's ledger still verifies, unless what it may share cannot be read.
        assert cli_main(["verify-ledger"]) == (2 if shut_out else 0)
    finally:
        os.chmod(acme, 0o700)


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="no mode keeps root out")
@pytest.mark.parametrize("what,mode,says", [
    ("", 0o000, "acme cannot be read"), ("", 0o400, "acme cannot be read"),
    ("ledger.db", 0o000, "ledger.db")])
def test_state_the_node_cannot_read_is_refused_with_a_reason(tmp_path, monkeypatch, capsys, what, mode, says):
    """A refusal that names the folder or file, not a traceback, offline and at start."""
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme"
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    os.chmod(acme / what, mode)
    try:
        capsys.readouterr()
        assert cli_main(["verify-ledger", "--tenant", "acme"]) == 2
        assert says in capsys.readouterr().err
        with pytest.raises(ValueError, match=says):
            build_app(cfg)
    finally:
        os.chmod(acme / what, 0o700)


no_mode_stops_root = pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="no mode keeps root out")


def _serve(cfg, monkeypatch, capsys) -> tuple[int, str]:
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    capsys.readouterr()
    return cli._serve(cfg, "127.0.0.1", 0), capsys.readouterr().err


@no_mode_stops_root
@pytest.mark.parametrize("units", [True, False], ids=["business units", "single tenant"])
@pytest.mark.parametrize("which", ["file", "folder"])
@pytest.mark.parametrize("tenant", [DEFAULT_TENANT, "acme"])
def test_a_ledger_that_does_not_take_a_write_stops_the_start(tmp_path, monkeypatch, capsys, tenant, which, units):
    """Such a node would start, answer /health `ok` and lose every event."""
    if tenant != DEFAULT_TENANT and not units:
        pytest.skip("no such tenant on that node")
    cfg = _two_tenants(tmp_path) if units else _cfg(tmp_path)
    if not units:
        add_token(cfg.tokens_path, "a", ["auditor"])
        build_app(cfg)
    ledger = cfg.tenant_ledger_path(tenant)
    before = ledger.read_bytes()
    assert _serve(cfg, monkeypatch, capsys)[0] == 0  # control, and the trial leaves nothing behind
    assert ledger.read_bytes() == before
    p = ledger if which == "file" else ledger.parent
    was = p.stat().st_mode & 0o777
    # A tenant's own folder is made 0700 at start: only what holds the default ledger can stay read-only.
    if which == "folder" and tenant != DEFAULT_TENANT:
        monkeypatch.setattr(os, "fchmod", lambda *a: None)
    os.chmod(p, 0o500 if which == "folder" else 0o400)
    try:
        code, err = _serve(cfg, monkeypatch, capsys)
    finally:
        os.chmod(p, was)
    assert code == 2 and err.count("\n") == 1, err
    assert f"error: {ledger} does not take a write" in err


def test_health_names_a_ledger_whose_write_failed_until_one_succeeds(tmp_path, capsys):
    client, tokens, _ = make_node(tmp_path)
    client = TestClient(client.app, raise_server_exceptions=False)

    def send(tenant):
        return client.post("/v1/ingest/otel", json=_span("trc_w", f"spn_{new_id('x')}", "agent"), headers=H(tokens[tenant])).status_code

    def health():
        r = client.get("/health")
        lines = {c["name"]: (c["status"], c["detail"]) for c in r.json()["checks"]}
        assert "acme" not in r.text  # public: a business unit is counted, not named
        return r.status_code, r.json()["status"], lines["ledger"], lines["tenant_ledgers"]

    fine = (200, "ok", ("ok", "readable"), ("ok", "all readable"))
    assert health() == fine
    for tenant, ledger, others in ((DEFAULT_TENANT, ("down", "the last write failed (OperationalError)"), ("ok", "all readable")),
                                   ("acme", ("ok", "readable"), ("down", "1 unreadable or not taking writes"))):
        db = client.app.state.tenants.get(tenant).ledger._db
        db.execute("PRAGMA query_only = ON")  # what a full or read-only disk does to a running node
        capsys.readouterr()
        assert send(tenant) == 500
        assert health() == (503, "down", ledger, others)
        assert f"{client.app.state.tenants.config.tenant_ledger_path(tenant)}: a record could not be written" in capsys.readouterr().err
        db.execute("PRAGMA query_only = OFF")
        assert health()[0] == 503  # not before a write succeeds
        assert send(tenant) == 200
        assert health() == fine


@no_mode_stops_root
@pytest.mark.parametrize("tenant", [DEFAULT_TENANT, "acme"])
def test_verify_ledger_only_reads(tmp_path, monkeypatch, capsys, tenant):
    """A ledger of an earlier release (fewer indexes) that cannot be written is checked, and stays as it is."""
    cfg = _two_tenants(tmp_path)
    ledger = cfg.tenant_ledger_path(tenant)
    db = sqlite3.connect(ledger)
    db.execute("DROP INDEX records_case")
    db.commit()
    db.close()
    before = ledger.read_bytes()
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    for mode in (0o600, 0o400):
        os.chmod(ledger, mode)
        os.chmod(cfg.tenant_privacy_key_path(tenant), 0)
        assert cli_main(["verify-ledger", "--tenant", tenant]) == 0, capsys.readouterr()
        assert ledger.read_bytes() == before


@no_mode_stops_root
@pytest.mark.parametrize("why", ["wal", "unreadable", "not a ledger", "unfinished write"])
def test_a_ledger_verify_ledger_did_not_read_is_never_called_intact(tmp_path, monkeypatch, capsys, why):
    cfg = _two_tenants(tmp_path)
    copy = tmp_path / "copy"
    copy.mkdir()
    ledger = copy / "ledger.db"
    ledger.write_bytes(cfg.ledger_path.read_bytes())
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["verify-ledger", "--file", str(ledger)]) == 0, capsys.readouterr()  # control
    if why == "wal":
        db = sqlite3.connect(ledger)
        db.execute("PRAGMA journal_mode = wal")
        db.close()  # a clean close removes -wal and -shm; reading it would make them again
    elif why == "unreadable":
        os.chmod(ledger, 0)
    elif why == "not a ledger":
        ledger.write_bytes(b"")
    else:  # what a killed node leaves: a journal that has to be rolled back by a writer
        code = ("import os, sqlite3, sys; db = sqlite3.connect(sys.argv[1]); db.execute('PRAGMA cache_size = 1'); "
                "db.execute('CREATE TABLE t(x)'); db.executemany('INSERT INTO t VALUES (?)', [('x' * 4000,)] * 200); os._exit(0)")
        subprocess.run([sys.executable, "-c", code, str(ledger)], check=True)
        assert (copy / "ledger.db-journal").stat().st_size > 0
    capsys.readouterr()
    there = sorted(os.listdir(copy))
    assert cli_main(["verify-ledger", "--file", str(ledger)]) == 2
    assert sorted(os.listdir(copy)) == there  # nothing written beside it
    out = capsys.readouterr()
    assert "intact" not in out.out and "was not checked" in out.err and "Traceback" not in out.err
    if why == "wal":
        assert "WAL mode" in out.err
    if why == "unfinished write":
        assert "unfinished write" in out.err


def test_a_ledger_switched_to_wal_while_it_is_opened_gets_no_files_beside_it(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "ledger.db").write_bytes(cfg.ledger_path.read_bytes())
    real = sqlite3.connect

    def switched_first(name, *a, **kw):
        if "mode=ro" in str(name):
            db = real(copy / "ledger.db")
            db.execute("PRAGMA journal_mode = wal")
            db.close()
        return real(name, *a, **kw)
    monkeypatch.setattr(sqlite3, "connect", switched_first)
    capsys.readouterr()
    assert cli_main(["verify-ledger", "--file", str(copy / "ledger.db")]) == 2
    assert os.listdir(copy) == ["ledger.db"] and "was not checked" in capsys.readouterr().err


def test_the_node_keeps_sqlites_rollback_journal(tmp_path):
    """docs/OPERATIONS.md says which journal mode a ledger has."""
    cfg = _two_tenants(tmp_path)
    db = sqlite3.connect(cfg.ledger_path)
    assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    db.close()


@no_mode_stops_root
def test_a_privacy_key_the_node_cannot_use_is_refused_by_name(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    key = cfg.tenant_privacy_key_path("acme")
    good = key.read_text()
    for spoil in (lambda: key.write_text("not hex"), lambda: key.write_text("ab"), lambda: os.chmod(key, 0)):
        spoil()
        code, err = _serve(cfg, monkeypatch, capsys)
        assert code == 2 and err.count("\n") == 1 and f"error: {key} cannot be used" in err, err
        assert "not hex" not in err
    os.chmod(key, 0o600)
    key.write_text(good)
    assert _serve(cfg, monkeypatch, capsys)[0] == 0


def test_a_folder_whose_mode_cannot_be_set_is_refused_by_name(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)

    def refuse(*a):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(os, "fchmod", refuse)
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and "tenants: its mode cannot be set to 0700: Operation not permitted" in err


def test_serve_prints_a_refusal_and_no_traceback(tmp_path, monkeypatch, capsys):
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: ran.append(1))
    cfg = _two_tenants(tmp_path)
    assert cli._serve(cfg, "127.0.0.1", 0) == 0 and ran == [1]  # control
    monkeypatch.delattr(os, "geteuid")
    capsys.readouterr()
    assert cli._serve(cfg, "127.0.0.1", 0) == 2
    assert "error: business units" in capsys.readouterr().err and ran == [1]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS access lists")
@pytest.mark.parametrize("which", ["tenants", "tenants/acme"])
def test_a_folder_refused_for_its_access_list_keeps_its_mode(tmp_path, which):
    cfg = _two_tenants(tmp_path)
    folder = cfg.data_dir / which
    os.chmod(folder, 0o500)
    subprocess.run(["/bin/chmod", "+a", "everyone allow add_file,delete_child", str(folder)], check=True)
    with pytest.raises(ValueError, match="access list"):
        build_app(cfg)
    assert folder.stat().st_mode & 0o777 == 0o500
    os.chmod(folder, 0o700)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS access lists")
@pytest.mark.parametrize("which", ["tenants", "tenants/acme"])
def test_a_macos_access_list_that_allows_an_account_is_refused(tmp_path, which):
    """Mode 0700 leaves it in place, so the account could still swap the tenant's files."""
    cfg = _two_tenants(tmp_path)
    folder = cfg.data_dir / which

    def acl(*args):
        subprocess.run(["/bin/chmod", *args, str(folder)], check=True)

    acl("+a", "everyone deny delete")  # takes access away: no reason to refuse
    build_app(cfg)
    acl("+a", "everyone allow add_file,delete_child")
    os.chmod(folder, 0o700)
    with pytest.raises(ValueError, match="access list.*chmod -N"):
        build_app(cfg)
    acl("-N")
    build_app(cfg)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS access lists")
def test_a_macos_access_list_inherited_by_a_new_tenant_folder_is_refused(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.data_dir.mkdir(parents=True)
    subprocess.run(["/bin/chmod", "+a", "everyone allow add_file,delete_child,directory_inherit", str(cfg.data_dir)],
                   check=True)
    with pytest.raises(ValueError, match="tenants has an access list"):
        cfg.check_tenant("acme", start=True)


@pytest.mark.parametrize("table", ["CREATE TABLE records (seq INTEGER, description TEXT)",
                                   "CREATE VIEW records AS SELECT 1 AS seq, 'x' AS record_id, 'x' AS ts, 'x' AS kind, "
                                   "'x' AS body, 'x' AS prev_hash, 'x' AS hash, 'x' AS signature WHERE 0",
                                   "CREATE TABLE other (x)"])
def test_a_database_that_is_no_ledger_is_never_called_intact(tmp_path, monkeypatch, capsys, table):
    """With no rows nothing in it is checked, so what it is has to be."""
    cfg = _two_tenants(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    empty = tmp_path / "empty.db"
    Ledger(empty, SigningKey.load(cfg.key_path))
    assert cli_main(["verify-ledger", "--file", str(empty)]) == 0  # control: a ledger with no record yet
    capsys.readouterr()
    other = tmp_path / "other.db"
    db = sqlite3.connect(other)
    db.execute(table)
    db.commit()
    db.close()
    assert cli_main(["verify-ledger", "--file", str(other)]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "was not checked" in out.err and "not a ledger" in out.err


@pytest.mark.parametrize("spoil", ["missing", "not a key"])
def test_verify_ledger_without_a_usable_node_key_is_not_checked(tmp_path, monkeypatch, capsys, spoil):
    cfg = _two_tenants(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    if spoil == "missing":
        cfg.key_path.unlink()
    else:
        cfg.key_path.write_text("something else")
    capsys.readouterr()
    assert cli_main(["verify-ledger", "--file", str(cfg.ledger_path)]) == 2  # 1 means a broken chain
    out = capsys.readouterr()
    assert out.out == "" and out.err.count("\n") == 1
    assert f"{cfg.ledger_path} was not checked: the node key {cfg.key_path} cannot be used" in out.err
    assert "something else" not in out.err


@pytest.mark.parametrize("tenant", [DEFAULT_TENANT, "acme"])
def test_a_ledger_another_process_holds_open_for_reading_stops_the_start(tmp_path, monkeypatch, capsys, tenant):
    """A reader lets an insert through and stops its commit, so the trial needs the commit's lock."""
    cfg = _two_tenants(tmp_path)
    ledger = cfg.tenant_ledger_path(tenant)
    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: real(*a, **{**kw, "timeout": 0.1}))
    reader = real(ledger, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM records").fetchone()
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and f"error: {ledger} does not take a write: database is locked" in err, err
    reader.execute("COMMIT")
    reader.close()
    assert _serve(cfg, monkeypatch, capsys)[0] == 0


def test_a_failed_write_is_kept_when_reporting_it_fails_too(tmp_path, monkeypatch):
    """stderr may be on the disk that is full, or a pipe nobody reads."""
    ledger = Ledger(tmp_path / "l.db", SigningKey.generate())

    class Closed:
        def write(self, *a):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            raise BrokenPipeError(32, "Broken pipe")
    ledger._db.execute("PRAGMA query_only = ON")
    monkeypatch.setattr(sys, "stderr", Closed())
    with pytest.raises(sqlite3.OperationalError, match="readonly"):  # the write's error, not the report's
        ledger.append("x", {})
    assert ledger.write_error == "OperationalError"


def test_health_counts_a_business_unit_admitted_later_whose_ledger_does_not_open(tmp_path):
    """Its plane never exists, so nothing but the failed attempt can show it."""
    cfg = _cfg(tmp_path)
    add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    client = TestClient(app, raise_server_exceptions=False)
    token = add_token(cfg.tokens_path, "b", ["auditor"], tenant="acme")
    app.state.tokens = TokenStore.load(cfg.tokens_path)
    ledger = cfg.tenant_ledger_path("acme")
    (cfg.data_dir / "tenants").mkdir(mode=0o700)
    ledger.parent.mkdir(mode=0o700)
    ledger.write_bytes(b"not a database, whoever opens it" * 40)
    assert client.get("/health").status_code == 200  # nobody has used it
    assert client.get("/v1/stats", headers=H(token)).status_code == 500
    r = client.get("/health")
    line = {c["name"]: c for c in r.json()["checks"]}["tenant_ledgers"]
    assert r.status_code == 503 and r.json()["status"] == "down" and r.json()["ok"] is False
    assert (line["status"], line["detail"]) == ("down", "1 unreadable or not taking writes")
    assert "acme" not in r.text  # public
    # One whose tokens are gone is nobody's outage.
    both, app.state.tokens = app.state.tokens, TokenStore([e for e in app.state.tokens.entries if e.tenant == DEFAULT_TENANT])
    assert client.get("/health").status_code == 200
    app.state.tokens = both
    assert client.get("/health").status_code == 503
    ledger.unlink()
    assert client.get("/v1/stats", headers=H(token)).status_code == 200
    assert client.get("/health").status_code == 200


def test_a_business_unit_admitted_later_says_which_records_it_left_out(tmp_path, capsys):
    cfg = _cfg(tmp_path)
    tokens = {t: add_token(cfg.tokens_path, t, ["auditor"], tenant=t) for t in (DEFAULT_TENANT, "acme")}
    app = build_app(cfg)
    ledger = app.state.tenants.get("acme").ledger
    seq = ledger.append("response", {"steps": []})["seq"]
    ledger._db.execute("DROP TRIGGER records_no_update")
    ledger._db.execute("UPDATE records SET signature = 'x' WHERE seq = ?", (seq,))
    ledger._db.commit()
    ledger.append("check", {})
    for plane in app.state.tenants.planes():
        plane.ledger._db.close()
    both = TokenStore.load(cfg.tokens_path)
    one = TokenStore([e for e in both.entries if e.tenant == DEFAULT_TENANT])
    app = build_app(cfg, tokens=one)
    assert "left out" not in capsys.readouterr().err
    app.state.tokens = both
    client = TestClient(app)
    for _ in range(2):  # said once
        client.get("/v1/stats", headers=H(tokens["acme"]))
    err = capsys.readouterr().err
    assert err.count(f"left out: {seq}.") == 1 and "acme" in err, err


def test_verify_ledger_changes_no_mode_and_lets_another_account_look(tmp_path, monkeypatch, capsys):
    """An administrator (root, say) checks a ledger the node's account owns."""
    cfg = _two_tenants(tmp_path)
    acme = cfg.data_dir / "tenants" / "acme"
    os.chmod(acme, 0o500)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    uid = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    capsys.readouterr()
    assert cli_main(["verify-ledger", "--tenant", "acme"]) == 0, capsys.readouterr()
    assert "ledger intact" in capsys.readouterr().out
    assert acme.stat().st_mode & 0o777 == 0o500
    with pytest.raises(ValueError, match="belongs to another account"):  # control: the node itself may not
        cfg.check_tenant("acme", start=True)
    os.chmod(acme, 0o700)


def test_the_module_exits_as_the_command_does(tmp_path):
    """`python -m agentxdr verify-ledger` said why and still exited 0, which means intact."""
    env = {**os.environ, "AGENTXDR_DATA_DIR": str(tmp_path / "n"), "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    r = subprocess.run([sys.executable, "-m", "agentxdr", "verify-ledger", "--file", str(tmp_path / "none.db")],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 2 and "was not checked" in r.stderr


THREE = (DEFAULT_TENANT, "acme", "globex")


def _alerts_in_each(tmp_path) -> Config:
    client, tokens, cfg = make_node(tmp_path, THREE)
    for tenant in THREE:
        r = client.post("/v1/ingest/otel", json=_span(f"trc_{tenant}", f"spn_{tenant}", "agent"), headers=H(tokens[tenant]))
        assert r.json()["alert"] is True
    return cfg


def _swap_in(cfg, source: str, target: str) -> None:
    """An independent copy (new file, right account, right mode) of one tenant's ledger in another's place."""
    body = cfg.tenant_ledger_path(source).read_bytes()
    cfg.tenant_ledger_path(target).unlink()
    cfg.tenant_ledger_path(target).write_bytes(body)


def _name(tenant: str) -> str:
    return "the default tenant" if tenant == DEFAULT_TENANT else f"business unit {tenant}"


@pytest.mark.parametrize("quiet", [False, True], ids=["with alerts", "owner record only"])
@pytest.mark.parametrize("source,target", [("acme", "globex"), ("globex", DEFAULT_TENANT), (DEFAULT_TENANT, "acme")])
def test_another_tenants_ledger_is_refused_by_name(tmp_path, monkeypatch, capsys, source, target, quiet):
    """One node key signs every ledger, so another tenant's is intact too; its signed records say whose it is."""
    if quiet and source == DEFAULT_TENANT:
        pytest.skip("the default ledger names nobody without an alert: see the next test")
    cfg = _two_tenants(tmp_path) if quiet else _alerts_in_each(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    for tenant in THREE:  # controls: each one's own
        assert cli_main(["verify-ledger", "--tenant", tenant]) == 0, capsys.readouterr()
    assert _serve(cfg, monkeypatch, capsys)[0] == 0
    copy = str(cfg.tenant_ledger_path(source))
    says = f" of {_name(source)}, not of {_name(target)}"
    assert cli_main(["verify-ledger", "--tenant", target, "--file", copy]) == 2  # before it is put in place
    out = capsys.readouterr()
    assert says in out.err and "intact" not in out.out
    _swap_in(cfg, source, target)
    assert cli_main(["verify-ledger", "--tenant", target]) == 2
    out = capsys.readouterr()
    assert says in out.err and "intact" not in out.out
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and err.count("\n") == 1 and says in err and str(cfg.tenant_ledger_path(target)) in err


def _rebuilt(cfg, tenant: str, *records: tuple[str, dict[str, Any]]) -> Path:
    """The tenant's ledger replaced by an intact one, signed by the node, with these records."""
    path = cfg.tenant_ledger_path(tenant)
    path.unlink()
    ledger = Ledger(path, SigningKey.load(cfg.key_path))
    for kind, payload in records:
        ledger.append(kind, payload)
    ledger._db.close()
    return path


OWNER, OTHER = ("ledger_owner", {"tenant": "acme"}), ("agent_event", {"x": 1})


@pytest.mark.parametrize("tenant,records,says", [
    ("acme", [OWNER, OTHER, OWNER], "record 3 is the owner record of business unit acme; only the first"),
    ("acme", [OTHER, OWNER], "record 2 is the owner record of business unit acme; only the first"),
    ("acme", [OWNER, ("alert", {"tenant": "globex"})], "record 2 is an alert of business unit globex, not of business unit acme"),
    ("acme", [OWNER, ("alert", {})], "record 2 is an alert of the default tenant, not of business unit acme"),
    ("acme", [("ledger_owner", {})], "record 1 is the owner record of the default tenant, not of business unit acme"),
    ("acme", [OTHER], "does not begin with an owner record"),
    ("acme", [OTHER, ("alert", {"tenant": "acme"})], "does not begin with an owner record"),
    ("acme", [("alert", {"tenant": "acme"}), OTHER], "does not begin with an owner record"),
    (DEFAULT_TENANT, [OWNER], "record 1 is the owner record of business unit acme, not of the default tenant"),
    (DEFAULT_TENANT, [OTHER, ("alert", {"tenant": "acme"})], "record 2 is an alert of business unit acme, not of the default tenant"),
])
def test_a_ledger_that_does_not_show_its_owner_as_it_should_is_refused(tmp_path, monkeypatch, capsys, tenant, records, says):
    cfg = _two_tenants(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    path = _rebuilt(cfg, tenant, *records)
    assert cli_main(["verify-ledger", "--tenant", tenant]) == 2
    out = capsys.readouterr()
    assert says in out.err and "intact" not in out.out
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and says in err and str(path) in err
    if "does not begin" in says:
        assert "a build from main from before this record" in err and "Move it out of the folder and keep it" in err
        path.rename(tmp_path / "kept.db")  # what it says to do
        assert _serve(cfg, monkeypatch, capsys)[0] == 0
    # Asked for no tenant, a file that contradicts itself is still refused.
    if says.startswith("record 2 is an alert") and records[0] is OWNER:
        assert cli_main(["verify-ledger", "--file", str(path)]) == 2


def test_an_empty_ledger_is_not_verified_as_a_units(tmp_path, monkeypatch, capsys):
    """The wrong backup, a default ledger of 0.4.x with nothing in it yet, was `ledger intact` for any unit."""
    cfg = _two_tenants(tmp_path)
    _rebuilt(cfg, DEFAULT_TENANT)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["verify-ledger", "--tenant", "acme", "--file", str(cfg.ledger_path)]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "does not begin with an owner record" in out.err
    assert cli_main(["verify-ledger", "--tenant", DEFAULT_TENANT, "--file", str(cfg.ledger_path)]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "is empty: ownership not shown" in out.err


def test_a_default_ledger_begins_with_its_owner_too_unless_it_has_records(tmp_path, monkeypatch, capsys):
    """One from a release has none and stays as it is: named once at the start of a node with units."""
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "new"))
    new = Config(data_dir=tmp_path / "new", mode="shadow", broker_url=None, broker_token=None)
    client = TestClient(build_app(new))
    assert [(r["seq"], r["kind"], json.loads(r["body"])["payload"]) for r in read_rows(new.ledger_path)] == \
        [(1, "ledger_owner", {"tenant": DEFAULT_TENANT})]
    token = add_token(new.tokens_path, "a", ["auditor"])
    client = TestClient(build_app(new))
    assert client.get("/v1/feed?include_console=true", headers=H(token)).json() == {"events": []}
    def records(app):
        return next(c["detail"] for c in TestClient(app).get("/health").json()["checks"] if c["name"] == "ledger")
    assert records(client.app) == "0 records"
    client.app.state.tenants.default.ledger.append(*OTHER)
    assert records(client.app) == "1 records"
    released = Config(data_dir=tmp_path / "released", mode="shadow", broker_url=None, broker_token=None)
    build_app(released)
    _rebuilt(released, DEFAULT_TENANT, OTHER)  # without the owner record every record counts
    assert records(build_app(released)) == "1 records"
    capsys.readouterr()
    assert cli_main(["verify-ledger", "--tenant", DEFAULT_TENANT]) == 0
    assert capsys.readouterr().err == ""

    cfg = _two_tenants(tmp_path / "old")
    path = _rebuilt(cfg, DEFAULT_TENANT, OTHER)
    before = [r["kind"] for r in read_rows(path)]
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 0 and [r["kind"] for r in read_rows(path)] == before
    assert err.count("nothing in") == 1 and f"warning: nothing in {path} shows whose it is" in err
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["verify-ledger", "--tenant", DEFAULT_TENANT]) == 0
    assert "nothing in it shows whose it is" in capsys.readouterr().err  # asked by name: it cannot be confirmed
    assert cli_main(["verify-ledger"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("state", ["unreadable", "not a key", "read-only folder"])
def test_a_node_key_that_cannot_be_used_is_one_error_line(tmp_path, monkeypatch, capsys, state):
    cfg = _cfg(tmp_path)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    if state != "read-only folder":
        cfg.key_path.write_text("x")
    if state == "unreadable":
        cfg.key_path.chmod(0)
    if state == "read-only folder":
        cfg.data_dir.chmod(0o500)
    if state != "not a key" and os.access(cfg.key_path if cfg.key_path.exists() else cfg.data_dir, os.R_OK | os.W_OK):
        pytest.skip("this account passes over file modes")
    try:
        code, err = _serve(cfg, monkeypatch, capsys)
    finally:
        cfg.data_dir.chmod(0o700)
    assert code == 2 and f"error: {cfg.key_path} cannot be used" in err and "Traceback" not in err


def test_a_ledger_in_use_is_checked_or_called_busy_and_never_broken(tmp_path, monkeypatch, capsys):
    cfg = _cfg(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    app = build_app(cfg)
    ledger = app.state.tenants.default.ledger
    stop, slowest = threading.Event(), [0.0]

    def write():
        while not stop.is_set():
            t = time.perf_counter()
            ledger.append("agent_event", {"x": "y" * 500})
            slowest[0] = max(slowest[0], time.perf_counter() - t)
    th = threading.Thread(target=write)
    th.start()
    try:
        codes = [cli_main(["verify-ledger"]) for _ in range(20)]
    finally:
        stop.set()
        th.join()
    err = capsys.readouterr().err
    assert "BROKEN" not in err and set(codes) <= {0, 2} and 0 in codes
    assert codes.count(2) == err.count("it is busy") and ledger.write_error is None
    assert slowest[0] < 4, "the check held the node's writes up"  # its own wait for a lock ends at 5 s

    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: real(*a, **{**kw, "timeout": 0.1}))
    other = real(cfg.ledger_path)
    other.execute("BEGIN EXCLUSIVE")
    assert cli_main(["verify-ledger"]) == 2
    other.rollback()
    other.close()
    out = capsys.readouterr()
    assert out.out == "" and "was not checked: it is busy, another process is writing to it; try again" in out.err


def _spliced(cfg, tenant: str, source: str) -> Path:
    """One tenant's ledger with another's later records put into it: each record is signed, the chain is not whole."""
    path = cfg.tenant_ledger_path(tenant)
    rows = [tuple(r) for r in read_rows(cfg.tenant_ledger_path(source)) if r["kind"] == "agent_event"]
    db = sqlite3.connect(path)
    top = db.execute("SELECT MAX(seq) FROM records").fetchone()[0]
    for n, r in enumerate(rows, 1):
        db.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?,?)", (top + n, *r[1:]))
    db.commit()
    db.close()
    return path


@pytest.mark.parametrize("tenant,source", [("acme", "globex"), (DEFAULT_TENANT, "acme")])
def test_a_node_with_business_units_serves_no_ledger_whose_chain_is_broken(tmp_path, monkeypatch, capsys, tenant, source):
    """Its owner record says nothing about records that are not chained to it."""
    cfg = _alerts_in_each(tmp_path)
    assert _serve(cfg, monkeypatch, capsys)[0] == 0
    path = _spliced(cfg, tenant, source)
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and err.count("\n") == 1 and f"error: {path}: the chain is broken at record" in err, err


def test_a_forged_owner_record_is_refused(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    path = cfg.tenant_ledger_path("acme")
    path.unlink()
    ledger = Ledger(path, SigningKey.generate())  # another key's signature
    ledger.append(*OWNER)
    ledger._db.close()
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 2 and "the chain is broken at record 1" in err


def test_a_single_tenant_node_still_starts_on_a_broken_chain_and_says_so(tmp_path, monkeypatch, capsys):
    """As before: it keeps recording, and the console and verify-ledger show the break."""
    cfg = _cfg(tmp_path)
    token = add_token(cfg.tokens_path, "all", ALL_ROLES)
    client = TestClient(build_app(cfg))
    client.post("/v1/ingest/otel", json=_span("trc_s", "spn_s", "agent"), headers=H(token))
    db = sqlite3.connect(cfg.ledger_path)
    db.executescript("DROP TRIGGER records_no_update; UPDATE records SET hash = 'sha256:0' WHERE seq = 1")
    db.close()
    client = TestClient(build_app(cfg))
    assert client.get("/v1/ledger/verify", headers=H(token)).json()["intact"] is False


def test_the_quick_chain_check_agrees_with_the_full_one(tmp_path):
    """It checks every hash and one signature, the last; that one covers the hashes before it."""
    key = SigningKey.generate()
    ledger = Ledger(tmp_path / "l.db", key)
    for n in range(6):
        ledger.append("x", {"n": n})
    good, pub = [dict(r) for r in ledger], key.public_hex()
    assert verify_rows(good, pub) is None and verify_rows(good, pub, head_only=True) is None
    assert verify_rows([], pub, head_only=True) is None
    for n in range(6):
        for column, value in (("body", good[n]["body"].replace('"n":', '"m":')), ("kind", "alert"), ("hash", good[n - 1]["hash"]),
                              ("prev_hash", "sha256:1"), ("seq", 9)):
            bad = [dict(r) for r in good]
            bad[n][column] = value
            assert verify_rows(bad, pub) is not None and verify_rows(bad, pub, head_only=True) is not None, (n, column)
    assert verify_rows(good[1:], pub, head_only=True) == 1
    for n in range(5):  # two records swapped, as they are and with their numbers put right
        a, b = good[n], good[n + 1]
        for pair in ([b, a], [{**b, "seq": a["seq"]}, {**a, "seq": b["seq"]}]):
            bad = [*good[:n], *pair, *good[n + 2:]]
            assert verify_rows(bad, pub) is not None and verify_rows(bad, pub, head_only=True) is not None, n
    # Records missing at the end: what is left is whole, and no check of the ledger alone can tell.
    assert verify_rows(good[:4], pub) is None and verify_rows(good[:4], pub, head_only=True) is None
    bad = [dict(r) for r in good]
    bad[5]["signature"] = good[4]["signature"]
    assert verify_rows(bad, pub, head_only=True) == 6


def test_nodes_that_make_a_fresh_data_dir_at_once_keep_one_set_of_keys(tmp_path):
    """Two real starts; each made its own key, and the ledger could be signed with the lost one."""
    code = ("import os, sys, time; from pathlib import Path; from agentxdr.config import Config; "
            "from agentxdr.server import build_app; from fastapi.testclient import TestClient\n"
            # Widen the time between looking for a key and saving one, so that a race always shows.
            "import types, agentxdr.privacy as privacy; from agentxdr._core.crypto import SigningKey; save = SigningKey.save\n"
            "SigningKey.save = lambda self, path: (time.sleep(0.3), save(self, path))[1]\n"
            "privacy.secrets = types.SimpleNamespace(token_bytes=lambda n: (time.sleep(0.3), os.urandom(n))[1])\n"
            "time.sleep(max(0, float(sys.argv[2]) - time.time()))\n"
            "app = build_app(Config(data_dir=Path(sys.argv[1]), mode='shadow', broker_url=None, broker_token=None))\n"
            "print(app.state.tenants.default.key.public_hex(), app.state.tenants.get('acme').collector._hasher._key.hex()[:8])")
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("AGENTXDR_", "AGENTDR_"))},
           "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    for n in range(3):
        cfg = _cfg(tmp_path / str(n))
        add_token(cfg.tokens_path, "a", ["auditor"], tenant="acme")
        at = str(time.time() + 3)
        nodes = [subprocess.Popen([sys.executable, "-c", code, str(cfg.data_dir), at], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) for _ in range(4)]
        out = [p.communicate(timeout=60) for p in nodes]
        assert [p.returncode for p in nodes] == [0] * 4, out
        assert len({o for o, _ in out}) == 1, "the nodes run on different keys"
        assert out[0][0].split()[0] == SigningKey.load(cfg.key_path).public_hex()
        assert cfg.key_path.stat().st_mode & 0o777 == 0o600 and cfg.key_path.stat().st_nlink == 1
        assert verify_rows(read_rows(cfg.tenant_ledger_path("acme")), SigningKey.load(cfg.key_path).public_hex()) is None


def test_a_unit_ledger_begins_with_its_owner_and_so_does_a_new_default_one(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    for _ in range(2):  # and a restart adds none
        assert [(r["seq"], r["kind"], json.loads(r["body"])["payload"]) for r in read_rows(cfg.tenant_ledger_path("acme"))] \
            == [(1, "ledger_owner", {"tenant": "acme"})]
        assert [(r["seq"], r["kind"], json.loads(r["body"])["payload"]) for r in read_rows(cfg.ledger_path)] \
            == [(1, "ledger_owner", {"tenant": DEFAULT_TENANT})]
        assert _serve(cfg, monkeypatch, capsys)[0] == 0
    assert cli_main(["verify-ledger", "--file", str(cfg.tenant_ledger_path("acme"))]) == 0
    assert "the ledger of business unit acme" in capsys.readouterr().err
    assert cli_main(["verify-ledger", "--file", str(cfg.ledger_path)]) == 0
    assert "the ledger of the default tenant" in capsys.readouterr().err


def test_a_crash_before_the_owner_record_is_kept_leaves_a_ledger_the_next_start_completes(tmp_path, monkeypatch, capsys):
    cfg = _two_tenants(tmp_path)
    path = cfg.tenant_ledger_path("acme")
    path.unlink()
    code = ("import os, sys; from pathlib import Path; from agentxdr._core.ledger import Ledger; "
            "from agentxdr._core.crypto import SigningKey; l = Ledger(Path(sys.argv[1]), SigningKey.load(Path(sys.argv[2]))); "
            "real = l._insert; l._insert = lambda *a: (real(*a), l._db.execute('PRAGMA cache_spill = 1'), os._exit(9)); "
            "l.begin('ledger_owner', {'tenant': 'acme'})")
    r = subprocess.run([sys.executable, "-c", code, str(path), str(cfg.key_path)],
                       env={**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])})
    assert r.returncode == 9 and path.exists()
    assert _serve(cfg, monkeypatch, capsys)[0] == 0
    assert [r["kind"] for r in read_rows(path)] == ["ledger_owner"]


def test_nodes_that_open_an_empty_ledger_at_once_write_one_owner_record(tmp_path):
    import threading
    key = SigningKey.generate()
    for n in range(10):
        path = tmp_path / f"{n}.db"
        ledgers = [Ledger(path, key) for _ in range(4)]  # a connection each, as separate nodes have
        gate, errors = threading.Barrier(4), []

        def go(ledger):
            gate.wait()
            try:
                ledger.begin("ledger_owner", {"tenant": "acme"})
            except Exception as err:  # noqa: BLE001
                errors.append(err)
        threads = [threading.Thread(target=go, args=(x,)) for x in ledgers]
        for x in threads:
            x.start()
        for x in threads:
            x.join()
        assert errors == [] and [r["seq"] for r in read_rows(path)] == [1]


def test_the_owner_record_is_no_event_to_anyone(tmp_path, monkeypatch, capsys):
    """It is in the export and the chain, and nowhere a user counts or forwards events."""
    sent = []  # watching from before the start, when the record is written
    monkeypatch.setattr("agentxdr.siem.SiemExporter.emit", lambda self, *a: sent.append(a))
    client, tokens, cfg = make_node(tmp_path)
    h = H(tokens["acme"])
    owner_id = read_rows(cfg.tenant_ledger_path("acme"))[0]["record_id"]

    def counters():
        return {k: v for k, v in client.get("/v1/stats", headers=h).json()["counters"].items() if v}
    assert counters() == {}
    assert client.get("/v1/feed", headers=h).json() == {"events": []}
    assert client.get("/v1/feed?include_console=true", headers=h).json() == {"events": []}
    for route in ("/v1/stats", "/v1/alerts", "/v1/cases", "/v1/holds", "/v1/responses", "/v1/verdicts", "/health"):
        r = client.get(route, headers=h)
        assert r.status_code == 200 and owner_id not in r.text and "ledger_owner" not in r.text, route
    assert sent == []
    client.post("/v1/ingest/otel", json=_span("trc_o", "spn_o", "agent"), headers=h)
    assert len(sent) == 1 and counters()["alerts"] == 1
    assert [e["kind"] for e in client.get("/v1/feed?limit=1000", headers=h).json()["events"]][0] == "agent_event"
    export = client.get("/v1/ledger/export", headers=h).text
    assert json.loads(export.splitlines()[0])["kind"] == "ledger_owner"  # without it the export would not verify
    assert client.get("/v1/ledger/verify", headers=h).json()["intact"] is True
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    capsys.readouterr()
    assert cli_main(["replay", "--ledger", str(cfg.tenant_ledger_path("acme")), "--json", "--unpinned"]) == 0, capsys.readouterr()
    assert len(json.loads(capsys.readouterr().out)["steps"]) == 1
