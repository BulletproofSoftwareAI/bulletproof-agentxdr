"""No error answer repeats what the caller sent: a request body may hold a token, re-entered
for a step-up or pasted into the wrong field.

Every ``/v1`` route that takes a body is called with a marker put in each place of a valid
body in turn (each value, each list item, an extra field's name and value at each level),
as the whole body, and in a body that is not JSON. No answer of 400 or more may hold the
marker, in its text or its headers. A new body route needs an entry in ``BODIES``.
"""

import copy
from typing import Any, Iterator

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

STEP_UP = {"token": "<token>", "reason": "a reason long enough"}
ROUTER = {"decision_id": "d-1", "agent_class": "agent-a", "category": "agent", "action": "tool_call",
          "context": {"trace_id": "t-1", "tool": "x"}}
SPAN = {"trace_id": "t-1", "span_id": "s-1", "name": "execute_tool x", "attributes": {"gen_ai.agent.id": "agent-a"}}
BODIES: dict[str, Any] = {
    "/v1/ingest/router": ROUTER,
    "/v1/check": ROUTER,
    "/v1/ingest/otel": SPAN,
    "/v1/alerts/triage": {"status": "acknowledged", "alert_ids": ["a", "b"], "note": "n"},
    "/v1/alerts/{alert_id}/triage": {"status": "acknowledged", "note": "n"},
    "/v1/release": {"agent_class": "agent-a", "step_up": STEP_UP},
    "/v1/memory/rollbacks/{rollback_id}/undo": {"step_up": STEP_UP},
    "/v1/cases": {"title": "t", "alert_ids": ["a"], "trace_ids": ["t-1"], "note": "n"},
    "/v1/cases/{case_id}/notes": {"text": "n"},
    "/v1/cases/{case_id}/links": {"alert_ids": ["a"], "trace_ids": ["t-1"]},
    "/v1/cases/{case_id}/status": {"status": "closed", "note": "n"},
    "/v1/console/signout": {"cause": "user"},
}


def placed(body: Any, marker: str) -> Iterator[Any]:
    """``body`` with ``marker`` in each of its places in turn."""
    yield marker
    if isinstance(body, dict):
        yield {**body, marker: 1}
        yield {**body, "extra": marker}
        for k, v in body.items():
            for changed in placed(v, marker):
                yield {**copy.deepcopy(body), k: changed}
    elif isinstance(body, list):
        yield [*body, marker]
        for i, v in enumerate(body):
            for changed in placed(v, marker):
                yield [*body[:i], changed, *body[i + 1:]]


@pytest.fixture()
def node(tmp_path):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None,
                 triage_per_minute=0, case_writes_per_minute=0)
    # Every role, so each request gets as far into its route as its body allows.
    token = add_token(cfg.tokens_path, "ops", ["ingest", "auditor", "analyst", "operator"])
    return TestClient(build_app(cfg), raise_server_exceptions=False), token


def _body_routes(app) -> set[str]:
    return {r.path for r in app.routes if getattr(r, "dependant", None) and r.dependant.body_params}


def test_every_route_that_takes_a_body_is_covered(node):
    client, _ = node
    assert _body_routes(client.app) == set(BODIES)


@pytest.mark.parametrize("path", sorted(BODIES))
def test_no_error_answer_repeats_what_a_body_held(node, path):
    client, token = node
    url = path.replace("{alert_id}", "rec_x").replace("{case_id}", "rec_x").replace("{rollback_id}", "rb_x")
    headers = {"Authorization": f"Bearer {token}"}
    refused = 0
    # The caller's own token, and a value that looks like nothing the node issues.
    for marker in (token, "SECRET-canary-value"):
        sent = [dict(json=b) for b in placed(BODIES[path], marker)]
        sent += [dict(content=t) for t in ('{"a": "%s"' % marker, marker, '{"%s"}' % marker)]
        sent += [dict(content='{"a": "%s"}' % marker, headers={"Content-Type": "text/plain"})]
        for kw in sent:
            r = client.post(url, **{**kw, "headers": {**headers, **kw.get("headers", {})}})
            assert r.status_code != 500, (path, kw.keys())
            if r.status_code >= 400:
                refused += 1
                assert marker not in r.text and marker not in str(r.headers), (path, r.status_code)
    assert refused, "no request was refused, so nothing was checked"
