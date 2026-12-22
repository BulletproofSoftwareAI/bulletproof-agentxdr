"""No error answer repeats what the caller sent: a request body may hold a token, re-entered
for a step-up or pasted into the wrong field.

Every ``/v1`` route that takes a body is called with a marker put in each place of a valid
body in turn (each value, each list item, an extra field's name and value at each level),
as the whole body, and in a body that is not JSON. No answer of 400 or more may hold the
marker, in its text or its headers. A new body route needs an entry in ``bodies``.
"""

import copy
import json
import re
from typing import Any, Iterator

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

SPAN = {"context": {"trace_id": "trc_1", "span_id": "spn_1"}, "start_time": "2026-12-14T00:00:00Z",
        "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                       "gen_ai.agent.id": "agent-x", "bulletproof.token_id": "tok_1",
                       "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                       "bulletproof.data_sensitivity": "secret"}}
ROUTER = {"category": "agent", "type": "tool_call", "source": "router", "timestamp": "2026-12-14T00:00:00Z",
          "payload": {"kind": "tool_call", "tool": "upload", "agent_id": "agent-x", "consequence": "reversible"}}


def bodies(token: str = "", alert: str = "", trace: str = "") -> dict[str, Any]:
    """A body each route accepts, naming an alert and a session that exist."""
    step_up = {"token": token, "reason": "a reason long enough"}
    return {
        "/v1/ingest/router": ROUTER,
        "/v1/check": ROUTER,
        "/v1/ingest/otel": SPAN,
        "/v1/alerts/triage": {"status": "acknowledged", "alert_ids": [alert, alert], "note": "n"},
        "/v1/alerts/{alert_id}/triage": {"status": "acknowledged", "note": "n"},
        "/v1/release": {"agent_class": "agent-a", "step_up": step_up},
        "/v1/memory/rollbacks/{rollback_id}/undo": {"step_up": step_up},
        "/v1/cases": {"title": "t", "alert_ids": [alert], "trace_ids": [trace], "note": "n"},
        "/v1/cases/{case_id}/notes": {"text": "n"},
        "/v1/cases/{case_id}/links": {"alert_ids": [alert], "trace_ids": [trace]},
        "/v1/cases/{case_id}/status": {"status": "closed", "note": "n"},
        "/v1/console/signout": {"cause": "user"},
    }


#: Accepted up to the link, which this node does not have (the linked cases are further down).
NOT_LINKED = {"/v1/release", "/v1/memory/rollbacks/{rollback_id}/undo"}
#: Refusals past validation that a changed body must also have reached.
REACHED = {
    "/v1/alerts/triage": ["alert_ids[0]", "alert_ids[1]"],
    "/v1/cases": ["alert_ids[0]", "alert_ids[1]", "trace_ids[0]", "trace_ids[1]"],
    "/v1/cases/{case_id}/links": ["alert_ids[0]", "alert_ids[1]", "trace_ids[0]", "trace_ids[1]"],
    "/v1/release": ["step-up"], "/v1/memory/rollbacks/{rollback_id}/undo": ["step-up"],
}


#: For each route, changes that refuse a request for a reason of their own, with the answer's
#: status: sent with the marker in every other place, so the refusal is not about the marker.
NO_STEP_UP = (403, {"step_up": {"token": "not-the-token"}}, {})
FAULTS: dict[str, list[tuple[int, dict[str, Any], dict[str, str]]]] = {
    "/v1/ingest/router": [(422, {"payload": 7}, {})],
    "/v1/check": [(422, {"payload": 7}, {})],
    "/v1/ingest/otel": [(422, {"context": 7}, {})],
    "/v1/alerts/triage": [(404, {"alert_ids": ["missing"]}, {}), (422, {"status": "bad"}, {})],
    "/v1/alerts/{alert_id}/triage": [(404, {}, {"alert_id": "missing"}), (422, {"status": "bad"}, {})],
    "/v1/release": [NO_STEP_UP],
    "/v1/memory/rollbacks/{rollback_id}/undo": [NO_STEP_UP],
    "/v1/cases": [(404, {"alert_ids": ["missing"]}, {}), (404, {"trace_ids": ["missing"]}, {})],
    "/v1/cases/{case_id}/notes": [(404, {}, {"case_id": "missing"})],
    "/v1/cases/{case_id}/links": [(404, {"alert_ids": ["missing"]}, {}), (404, {"trace_ids": ["missing"]}, {}),
                                  (404, {}, {"case_id": "missing"})],
    "/v1/cases/{case_id}/status": [(404, {}, {"case_id": "missing"}), (422, {"status": "bad"}, {})],
    "/v1/console/signout": [(422, {"cause": 7}, {})],
}


def faulty(body: Any, fault: Any) -> Any:
    """``body`` with ``fault`` laid over it, level by level."""
    if not (isinstance(body, dict) and isinstance(fault, dict)):
        return fault
    return {**body, **{k: faulty(body.get(k), v) for k, v in fault.items()}}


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
                 triage_per_minute=0, case_writes_per_minute=0,
                 memory_rollback=True)  # else its undo route answers 501 to everything, whatever it is sent
    # Every role, so each request gets as far into its route as its body allows.
    token = add_token(cfg.tokens_path, "ops", ["ingest", "auditor", "analyst", "operator"])
    return TestClient(build_app(cfg), raise_server_exceptions=False), token


def _body_routes(app) -> set[tuple[str, str]]:
    # body_field, not dependant.body_params: it counts a body that a dependency declares too.
    return {(m, r.path) for r in app.routes if getattr(r, "body_field", None) is not None for m in r.methods}


def test_a_body_declared_by_a_dependency_counts():
    app = FastAPI()

    def told(body: dict) -> dict:
        return body

    @app.post("/through-a-dependency")
    def through(b: dict = Depends(told)) -> dict:
        return b

    @app.post("/none")
    def none() -> None:
        return None

    assert _body_routes(app) == {("POST", "/through-a-dependency")}


def holds(r, text: str) -> bool:
    """Whether an answer holds ``text``: its body, or any header by its raw name and value
    (httpx prints ``Authorization`` values as ``[secure]``)."""
    return text in r.text or any(text.encode() in part for h in r.headers.raw for part in h)


def test_the_check_sees_every_header():
    for name in ("Authorization", "Proxy-Authorization", "X-Any"):
        assert holds(httpx.Response(400, headers={name: "Bearer canary"}), "canary")
    assert not holds(httpx.Response(400, headers={"X-Any": "other"}, text="other"), "canary")


def _seed(client, token) -> tuple[dict[str, Any], dict[str, str]]:
    """An alert, its session and an open case; the bodies naming them, and the ids for paths."""
    h = {"Authorization": f"Bearer {token}"}
    alert = client.post("/v1/ingest/otel", json=SPAN, headers=h).json()["alert"]
    assert alert, "the seeding span raised no alert"
    alert_id = client.get("/v1/alerts", headers=h).json()["alerts"][0]["alert_id"]
    case = client.post("/v1/cases", json={"title": "t"}, headers=h).json()["case"]["case_id"]
    return bodies(token, alert_id, "trc_1"), {"alert_id": alert_id, "case_id": case, "rollback_id": "rb_x"}


def test_every_route_that_takes_a_body_is_covered(node):
    client, _ = node
    assert _body_routes(client.app) == {("POST", path) for path in bodies()}


@pytest.mark.parametrize("path", sorted(bodies()))
def test_no_error_answer_repeats_what_a_body_held(node, path):
    client, token = node
    valid, ids = _seed(client, token)
    url = path.format(**ids)
    headers = {"Authorization": f"Bearer {token}"}
    # The body before any change is accepted, so each change is judged by what it changed.
    r = client.post(url, json=valid[path], headers=headers)
    assert r.status_code == (409 if path in NOT_LINKED else 200), r.text
    answers = []
    # The caller's own token, and a value that looks like nothing the node issues.
    for marker in (token, "SECRET-canary-value"):
        sent = [dict(json=b) for b in placed(valid[path], marker)]
        malformed = [dict(content=t, headers={"Content-Type": "application/json"})
                     for t in ('{"a": "%s"' % marker, marker, '{"%s"}' % marker)]
        sent += malformed + [{**m, "headers": {"Content-Type": "text/plain"}} for m in malformed]
        for kw in sent:
            r = client.post(url, **{**kw, "headers": {**headers, **kw.get("headers", {})}})
            assert r.status_code != 500, (path, kw.keys())
            if r.status_code >= 400:
                answers.append(r.text)
                assert not holds(r, marker), (path, r.status_code)
            if kw in malformed:
                assert r.status_code == 422 and r.json()["detail"][0]["type"] == "json_invalid", r.text
    assert answers, "no request was refused, so nothing was checked"
    for want in REACHED.get(path, []):
        assert any(want in a for a in answers), f"no refusal reached {want}"


@pytest.mark.parametrize("path", sorted(bodies()))
def test_a_refusal_for_one_field_repeats_no_other(node, path):
    """The secret in one place, the reason for the refusal in another."""
    client, token = node
    valid, ids = _seed(client, token)
    headers = {"Authorization": f"Bearer {token}"}
    for status, fault, other_ids in FAULTS[path]:
        url = path.format(**{**ids, **other_ids})
        r = client.post(url, json=faulty(valid[path], fault), headers=headers)
        assert r.status_code == status, (path, fault, r.text)
        for marker in (token, "SECRET-canary-value"):
            reached = 0
            for body in placed(valid[path], marker):
                if not isinstance(body, dict):
                    continue
                sent = faulty(body, fault)
                r = client.post(url, json=sent, headers=headers)
                assert 400 <= r.status_code < 500, (path, sent, r.text)
                reached += r.status_code == status and marker in json.dumps(sent)
                for secret in (marker, token):  # the token is sent with every request
                    assert not holds(r, secret), (path, fault, r.status_code)
            assert reached, f"{path}: no request with the marker was refused for {fault or other_ids}"


@pytest.mark.parametrize("context", ["text", 7, ["a"], None])
def test_a_span_whose_context_is_not_an_object_is_the_callers_error(node, context):
    client, token = node
    r = client.post("/v1/ingest/otel", json={**SPAN, "context": context}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 422 and r.json()["detail"] == "invalid event: TypeError"


def test_a_refusal_names_the_place_the_caller_sent(node):
    client, token = node
    valid, ids = _seed(client, token)
    h = {"Authorization": f"Bearer {token}"}
    known = ids["alert_id"]
    for url, extra in (("/v1/cases", {"title": "t"}), (f"/v1/cases/{ids['case_id']}/links", {}),
                       ("/v1/alerts/triage", {"status": "acknowledged"})):
        r = client.post(url, json={**extra, "alert_ids": [known, known, "missing"]}, headers=h)
        assert r.status_code == 404 and r.json()["detail"].startswith("no alert at alert_ids[2];"), (url, r.text)
    r = client.post("/v1/cases", json={"title": "t", "trace_ids": ["trc_1", "trc_1", "missing"]}, headers=h)
    assert r.status_code == 404 and r.json()["detail"].startswith("no session at trace_ids[2];")
    r = client.post("/v1/alerts/missing/triage", json={"status": "acknowledged"}, headers=h)
    assert r.status_code == 404 and r.json()["detail"] == "no such alert; nothing was recorded"


# The caller's input where a body alone does not reach: a linked broker or memory bridge
# that repeats all it was sent, a case that exists, and path and query values.

MARK = "canary-value-0123456789"


def _echo(status: int, asked: list) -> httpx.Client:
    """An upstream that refuses with everything it received, in each field a refusal may use."""
    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        got = " ".join([request.content.decode(), str(request.url), *request.headers.values()])
        # A reader that takes the text before the first colon as a name gets the marker itself.
        doc = {"detail": f"step-up required {got}", "error": f"{MARK}: {got}", "rollback_id": MARK}
        return httpx.Response(status, json=doc)
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 422, 429, 500, 503])
def test_a_broker_that_repeats_a_release_is_not_repeated(tmp_path, status):
    asked: list = []
    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url="http://broker", broker_token=None,
                 broker_contain_token="contain-credential")
    mine = add_token(cfg.tokens_path, "ops", ["operator"])
    client = TestClient(build_app(cfg, broker_client=_echo(status, asked)))
    client.app.state.plane.responses.link.contained.add(MARK)
    r = client.post("/v1/release", headers={"Authorization": f"Bearer {mine}"},
                    json={"agent_class": MARK, "step_up": {"token": mine, "reason": f"{MARK} reason"}})
    assert r.status_code == 502 and asked, r.text
    for sent in (MARK, mine, "contain-credential"):
        assert not holds(r, sent)


@pytest.mark.parametrize("status", [400, 401, 403, 409, 422, 429, 500, 503])
def test_a_bridge_that_repeats_an_undo_is_not_repeated(tmp_path, status):
    asked: list = []
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None,
                 memory_url="http://bridge", memory_key="bridge-credential", memory_rollback=True)
    mine = add_token(cfg.tokens_path, MARK, ["operator"])  # the caller's name is sent as the actor
    client = TestClient(build_app(cfg, memory_client=_echo(status, asked)))
    client.app.state.plane.responses.memory.rolled_back[MARK] = {"playbook": "p", "record_id": "r"}
    r = client.post(f"/v1/memory/rollbacks/{MARK}/undo", headers={"Authorization": f"Bearer {mine}"},
                    json={"step_up": {"token": mine, "reason": f"{MARK} reason"}})
    assert r.status_code == 502 and asked, r.text
    # A fixed text, or the fixed name for an error name it does not know.
    assert ("refused the key" if status in (401, 403) else f"http_{status}") in r.text
    for sent in (MARK, mine, "bridge-credential"):
        assert not holds(r, sent)


def test_a_case_that_exists_repeats_nothing_in_an_error(node):
    client, mine = node
    h = {"Authorization": f"Bearer {mine}"}
    made = client.post("/v1/cases", json={"title": "t"}, headers=h)
    assert made.status_code == 200, made.text
    case = made.json()["case"]["case_id"]
    r = client.post(f"/v1/cases/{case}/links", json={"trace_ids": [MARK]}, headers=h)
    assert r.status_code == 404 and not holds(r, MARK)
    assert client.post(f"/v1/cases/{case}/status", json={"status": "closed"}, headers=h).status_code == 200
    r = client.post(f"/v1/cases/{case}/notes", json={"text": MARK}, headers=h)
    assert r.status_code == 409 and not holds(r, MARK)


def test_an_id_that_is_not_text_utf8_can_hold_answers_422(node):
    client, mine = node
    h = {"Authorization": f"Bearer {mine}", "Content-Type": "application/json"}
    for ids in ('["\\ud800x"]', '[""]', '["' + "x" * 129 + '"]'):
        r = client.post("/v1/alerts/triage", content='{"status": "acknowledged", "alert_ids": %s}' % ids, headers=h)
        assert r.status_code == 422, (ids[:20], r.status_code, r.text)


@pytest.mark.parametrize("path,body", [
    ("/v1/alerts/triage", {"status": "acknowledged", "alert_ids": [MARK], "note": MARK}),
    ("/v1/alerts/{alert}/triage", {"status": "acknowledged", "note": MARK}),
    ("/v1/cases", {"title": MARK, "note": MARK}),
    ("/v1/cases/{case}/notes", {"text": MARK})])
def test_a_spent_write_limit_repeats_nothing(tmp_path, path, body):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None,
                 triage_per_minute=1, case_writes_per_minute=2)
    mine = add_token(cfg.tokens_path, "ops", ["ingest", "auditor", "analyst", "operator"])
    client = TestClient(build_app(cfg))
    _, ids = _seed(client, mine)
    h = {"Authorization": f"Bearer {mine}"}
    url = path.format(alert=MARK, case=ids["case_id"])
    answers = [client.post(url, json=body, headers=h) for _ in range(4)]
    assert answers[-1].status_code == 429, answers[-1].text
    for r in answers:
        if r.status_code >= 400:
            assert not holds(r, MARK) and not holds(r, mine)


def test_no_error_answer_repeats_a_path_or_query_value(node):
    client, mine = node
    h = {"Authorization": f"Bearer {mine}"}
    refused = set()
    for route in client.app.routes:
        if not getattr(route, "dependant", None):
            continue
        url = re.sub(r"\{[^}]+\}", MARK, route.path)
        for method in route.methods:
            body = {"json": copy.deepcopy(bodies().get(route.path, {}))} if method == "POST" else {}
            sent = [{}] + [{p.alias: MARK} for p in route.dependant.query_params]
            for params in sent:
                r = client.request(method, url, params=params, headers=h, **body)
                assert r.status_code != 500, (method, route.path)
                if r.status_code >= 400:
                    refused.add((route.path, tuple(params)))
                    assert not holds(r, MARK), (method, route.path, r.text)
    assert {("/v1/records/{record_id}", ()), ("/v1/cases/{case_id}", ()), ("/v1/feed", ("limit",)),
            ("/v1/alerts", ("status",))} <= refused
