"""Admin console plan, Phase 1 (C2.8): the analyst role, step-up on release, alert triage.

- ``analyst`` reads what an auditor reads and triages alerts; it cannot release.
- ``POST /v1/release`` needs a step-up: the caller's own token re-entered and a typed reason,
  checked on that request; the reason and actor are on the signed response record.
- Triage writes one signed ``triage`` record per alert; ``/v1/alerts`` shows the latest status.
"""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.normalizer import from_broker_record
from agentxdr.server import TRIAGE_BULK_MAX, build_app

ROLES_UNDER_TEST = ("ingest", "auditor", "analyst", "operator")


def _exfil_span(agent="agent-x", span="spn_1"):
    return {"context": {"trace_id": "trc_t", "span_id": span}, "start_time": "2026-12-14T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                           "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1",
                           "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                           "bulletproof.data_sensitivity": "secret"}}


def _broker_exfil(seq=1):
    return {"kind": "decision", "seq": seq, "decision_id": f"dec_{seq}", "ts": "2026-12-14T00:00:00Z",
            "principal": {"agent_class": "research", "agent_version": "v1", "agent_instance": "agent-x"},
            "action": {"verb": "upload"}, "context": {"consequence": "reversible"},
            "hold": {"sink_trust": "untrusted", "data_sensitivity": "secret"}}


@pytest.fixture
def node(tmp_path, monkeypatch):
    """An enforce-mode node with a mocked broker link and one token per role."""
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    calls = []

    def handler(request):
        if request.url.path == "/v1/feed":
            return httpx.Response(200, json={"records": []})
        calls.append((request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={"decision_id": f"rec_broker_{len(calls)}"})

    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url="http://broker", broker_token=None,
                 broker_contain_token="op")
    toks = {r: add_token(cfg.tokens_path, r, [r]) for r in ROLES_UNDER_TEST}
    toks["operator2"] = add_token(cfg.tokens_path, "operator2", ["operator"])
    client = TestClient(build_app(cfg, broker_client=httpx.Client(transport=httpx.MockTransport(handler))))
    client.calls = calls
    return client, toks


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def make_alerts(client, toks, n=1):
    for i in range(n):
        r = client.post("/v1/ingest/otel", json=_exfil_span(span=f"spn_{i}"), headers=H(toks["ingest"]))
        assert r.status_code == 200 and r.json()["alert"], r.text
    return [a["alert_id"] for a in client.get("/v1/alerts?limit=1000", headers=H(toks["auditor"])).json()["alerts"]]


def contain(client):
    """What the broker feed puller does with one decision record: the node freezes ``research``."""
    plane = client.app.state.plane
    plane.ingest(from_broker_record(_broker_exfil()), inline=False)
    assert plane.responses.link.contained == {"research"}


def payloads(client, tok, kind):
    events = client.get("/v1/feed?limit=1000", headers=H(tok)).json()["events"]
    return [json.loads(e["body"])["payload"] for e in events if e["kind"] == kind]


def release_body(tok, reason="cleared after review", agent_class="research"):
    return {"agent_class": agent_class, "step_up": {"token": tok, "reason": reason}}


# --- the analyst role ---------------------------------------------------------------


READS = ["/v1/feed", "/v1/alerts", "/v1/holds", "/v1/verdicts", "/v1/responses", "/v1/playbooks",
         "/v1/stats", "/v1/catalog", "/v1/ledger/verify", "/v1/whoami"]


@pytest.mark.parametrize("path", READS)
def test_analyst_reads_what_an_auditor_reads(node, path):
    c, t = node
    assert c.get(path, headers=H(t["auditor"])).status_code == 200
    assert c.get(path, headers=H(t["analyst"])).status_code == 200


def test_analyst_reads_records_and_exports_the_ledger(node):
    c, t = node
    rid = c.post("/v1/ingest/otel", json=_exfil_span(), headers=H(t["ingest"])).json()["record_id"]
    assert c.get(f"/v1/records/{rid}", headers=H(t["analyst"])).status_code == 200
    assert c.get("/v1/ledger/export", headers=H(t["analyst"])).status_code == 200


def test_every_read_route_admits_every_reader_role(node):
    # Guard: a new GET route under /v1 must take the reader dependency (or be listed here).
    c, t = node
    for route in c.app.routes:
        path = getattr(route, "path", "")
        if "GET" not in getattr(route, "methods", ()) or not path.startswith("/v1/") or "{" in path:
            continue
        if path == "/v1/ledger/export":
            continue  # rate-limited per token; covered above
        for who in ("auditor", "analyst", "operator"):
            # Memory rollback is not available in this version: its list says so, to every reader role.
            want = 501 if path == "/v1/memory/rollbacks" else 200
            assert c.get(path, headers=H(t[who])).status_code == want, (path, who)
        assert c.get(path).status_code == 401, path


def test_analyst_signs_in_to_the_console(node):
    c, t = node
    r = c.post("/v1/console/signin", headers=H(t["analyst"]))
    assert r.status_code == 200 and r.json()["roles"] == ["analyst"]
    events = c.get("/v1/feed?limit=1000&include_console=true", headers=H(t["auditor"])).json()["events"]
    assert {"event": "signin", "actor": "analyst", "roles": ["analyst"]} in [
        json.loads(e["body"])["payload"] for e in events if e["kind"] == "console"]
    assert c.post("/v1/console/signout", json={"cause": "user"}, headers=H(t["analyst"])).status_code == 200


def test_analyst_cannot_release_or_ingest(node):
    c, t = node
    contain(c)
    assert c.post("/v1/release", json=release_body(t["analyst"]), headers=H(t["analyst"])).status_code == 403
    assert c.post("/v1/release", json=release_body(t["auditor"]), headers=H(t["auditor"])).status_code == 403
    assert c.post("/v1/ingest/otel", json=_exfil_span(), headers=H(t["analyst"])).status_code == 403
    assert c.post("/v1/check", json={}, headers=H(t["analyst"])).status_code == 403
    assert c.app.state.plane.responses.link.contained == {"research"}


def test_analyst_token_can_be_minted(tmp_path, monkeypatch):
    from agentxdr.auth import TokenStore
    from agentxdr.cli import main

    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "d"))
    assert main(["token", "create", "--name", "a1", "--role", "analyst"]) == 0
    assert TokenStore.load(tmp_path / "d" / "tokens.yaml").entries[0].roles == {"analyst"}


# --- step-up on release -------------------------------------------------------------


def test_release_with_step_up_records_actor_and_reason(node):
    c, t = node
    contain(c)
    r = c.post("/v1/release", json=release_body(t["operator"], "  false positive, checked logs  "),
               headers=H(t["operator"]))
    assert r.status_code == 200 and r.json()["outcome"] == "released", r.text
    assert c.calls[-1] == ("/v1/unfreeze", {"agent_class": "research",
                                            "reason": "released by operator: false positive, checked logs"})
    rec = [p for p in payloads(c, t["auditor"], "response") if p.get("actor")][-1]
    assert rec["actor"] == "operator" and rec["reason"] == "false positive, checked logs" and rec["step_up"] is True
    raw = "\n".join(e["body"] for e in c.get("/v1/feed?limit=1000&include_console=true",
                                               headers=H(t["auditor"])).json()["events"])
    assert t["operator"] not in raw  # the re-entered token is never recorded
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["intact"]


@pytest.mark.parametrize("step_up,why", [
    (None, "step-up required"),
    ({"token": "", "reason": "a good reason"}, "step-up refused"),
    ({"token": "adr_not-a-token", "reason": "a good reason"}, "step-up refused"),
    ({"token": "OPERATOR", "reason": "short"}, "step-up refused"),
    ({"token": "OPERATOR", "reason": "      x       "}, "step-up refused"),
    ({"token": "OPERATOR", "reason": "y" * 501}, "step-up refused"),
    ({"token": "OPERATOR2", "reason": "a good reason"}, "step-up refused"),  # another valid operator token
    ({"token": "ANALYST", "reason": "a good reason"}, "step-up refused"),
    ({"token": 12345, "reason": "a good reason"}, "step-up refused"),
    ({"token": "OPERATOR"}, "step-up refused"),
    ({"token": "x" * 600, "reason": "a good reason"}, "step-up refused"),
])
def test_release_refuses_without_a_valid_step_up(node, step_up, why):
    c, t = node
    contain(c)
    if isinstance(step_up, dict) and isinstance(step_up.get("token"), str):
        step_up = {**step_up, "token": {"OPERATOR": t["operator"], "OPERATOR2": t["operator2"],
                                        "ANALYST": t["analyst"]}.get(step_up["token"], step_up["token"])}
    body = {"agent_class": "research", **({"step_up": step_up} if step_up is not None else {})}
    r = c.post("/v1/release", json=body, headers=H(t["operator"]))
    assert r.status_code == 403 and r.json()["detail"].startswith(why), r.text
    assert t["operator"] not in r.text and t["operator2"] not in r.text
    assert c.app.state.plane.responses.link.contained == {"research"}
    assert not [call for call in c.calls if call[0] == "/v1/unfreeze"]


def test_reason_length_bounds_are_inclusive(node):
    c, t = node
    contain(c)
    assert c.post("/v1/release", json=release_body(t["operator"], "1234567"), headers=H(t["operator"])).status_code == 403
    assert c.post("/v1/release", json=release_body(t["operator"], "12345678"), headers=H(t["operator"])).status_code == 200
    contain(c)
    assert c.post("/v1/release", json=release_body(t["operator"], "z" * 500), headers=H(t["operator"])).status_code == 200


def test_the_old_top_level_reason_is_refused_without_echoing_the_token(node):
    c, t = node
    contain(c)
    r = c.post("/v1/release", json={"agent_class": "research", "reason": "cleared"}, headers=H(t["operator"]))
    assert r.status_code == 403 and r.json()["detail"].startswith("step-up required")
    r = c.post("/v1/release", json={**release_body(t["operator"]), "reason": "cleared"}, headers=H(t["operator"]))
    assert r.status_code == 422 and "step_up.reason" in r.text
    # A malformed body answers 422 with no echo of what was sent (the re-entered token).
    r = c.post("/v1/release", json={"step_up": {"token": t["operator"], "reason": "a good reason"}},
               headers=H(t["operator"]))
    assert r.status_code == 422 and t["operator"] not in r.text
    r = c.post("/v1/release", json={**release_body(t["operator"]), "extra": t["operator"]}, headers=H(t["operator"]))
    assert r.status_code == 422 and t["operator"] not in r.text


def test_step_up_is_checked_before_the_release_acts(node):
    # Not contained: a valid step-up reaches the 409; an invalid one stops at 403 first.
    c, t = node
    assert c.post("/v1/release", json=release_body(t["operator"]), headers=H(t["operator"])).status_code == 409
    assert c.post("/v1/release", json=release_body(t["operator2"]), headers=H(t["operator"])).status_code == 403


# --- alert triage -------------------------------------------------------------------


def test_alerts_carry_their_triage_status(node):
    c, t = node
    (aid,) = make_alerts(c, t)
    a = c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"][0]
    assert a["alert_id"] == aid and a["triage"] == {"status": "new"}
    assert a["record_id"] != aid  # record_id stays the step the alert is about


@pytest.mark.parametrize("who", ["analyst", "operator"])
def test_triage_writes_a_signed_record(node, who):
    c, t = node
    (aid,) = make_alerts(c, t)
    r = c.post(f"/v1/alerts/{aid}/triage", json={"status": "acknowledged", "note": " looking into it "},
               headers=H(t[who]))
    assert r.status_code == 200, r.text
    (out,) = r.json()["triaged"]
    assert out["alert_id"] == aid and out["status"] == "acknowledged" and out["recorded"] is True
    rec = c.get(f"/v1/records/{out['record_id']}", headers=H(t["auditor"])).json()
    assert rec["kind"] == "triage" and rec["signature"]
    assert json.loads(rec["body"])["payload"] == {"alert_id": aid, "status": "acknowledged", "note": "looking into it",
                                                  "actor": who, "roles": [who], "previous_status": "new"}
    a = c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"][0]
    assert a["triage"]["status"] == "acknowledged" and a["triage"]["actor"] == who
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["intact"]


@pytest.mark.parametrize("who,code", [("auditor", 403), ("ingest", 403), (None, 401)])
def test_triage_needs_analyst_or_operator(node, who, code):
    c, t = node
    (aid,) = make_alerts(c, t)
    headers = H(t[who]) if who else {}
    assert c.post(f"/v1/alerts/{aid}/triage", json={"status": "acknowledged"}, headers=headers).status_code == code
    assert c.post("/v1/alerts/triage", json={"alert_ids": [aid], "status": "acknowledged"},
                  headers=headers).status_code == code
    assert payloads(c, t["auditor"], "triage") == []


@pytest.mark.parametrize("body", [
    {"status": "closed"}, {}, {"status": "acknowledged", "extra": 1},
    {"status": "acknowledged", "note": "n" * 1001}, {"status": "acknowledged", "note": 5},
])
def test_triage_body_is_validated(node, body):
    c, t = node
    (aid,) = make_alerts(c, t)
    assert c.post(f"/v1/alerts/{aid}/triage", json=body, headers=H(t["analyst"])).status_code == 422


def test_triage_of_an_unknown_alert_is_404(node):
    c, t = node
    (aid,) = make_alerts(c, t)
    assert c.post("/v1/alerts/rec_nope/triage", json={"status": "acknowledged"}, headers=H(t["analyst"])).status_code == 404
    # A record that exists but is not an alert is not triageable either.
    step = c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"][0]["record_id"]
    assert c.post(f"/v1/alerts/{step}/triage", json={"status": "acknowledged"}, headers=H(t["analyst"])).status_code == 404
    assert payloads(c, t["auditor"], "triage") == []


def test_triage_status_filter_and_repeat(node):
    c, t = node
    a1, a2, a3 = make_alerts(c, t, 3)
    for aid, st in ((a1, "false_positive"), (a2, "escalated")):
        assert c.post(f"/v1/alerts/{aid}/triage", json={"status": st}, headers=H(t["analyst"])).status_code == 200
    def ids(q):
        return [a["alert_id"] for a in c.get(f"/v1/alerts?{q}", headers=H(t["auditor"])).json()["alerts"]]
    assert ids("status=new") == [a3]
    assert ids("status=false_positive") == [a1]
    assert ids("status=escalated") == [a2]
    assert ids("status=acknowledged") == []
    assert c.get("/v1/alerts?status=bogus", headers=H(t["auditor"])).status_code == 422
    # The same status and note again is answered, not recorded again.
    r = c.post(f"/v1/alerts/{a1}/triage", json={"status": "false_positive"}, headers=H(t["analyst"]))
    assert r.json()["triaged"][0]["recorded"] is False
    assert len(payloads(c, t["auditor"], "triage")) == 2
    # Back to new is a recorded change too.
    assert c.post(f"/v1/alerts/{a1}/triage", json={"status": "new"}, headers=H(t["operator"])).status_code == 200
    assert ids("status=new") == [a1, a3]


def test_bulk_acknowledge_writes_one_record_per_alert(node):
    c, t = node
    ids = make_alerts(c, t, 3)
    r = c.post("/v1/alerts/triage", json={"alert_ids": ids + [ids[0]], "status": "acknowledged", "note": "batch"},
               headers=H(t["analyst"]))
    assert r.status_code == 200, r.text
    assert [x["alert_id"] for x in r.json()["triaged"]] == ids  # duplicates once
    recs = payloads(c, t["auditor"], "triage")
    assert sorted(p["alert_id"] for p in recs) == sorted(ids) and {p["note"] for p in recs} == {"batch"}
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["intact"]


def test_bulk_limits_and_unknown_ids(node):
    c, t = node
    (aid,) = make_alerts(c, t)
    too_many = [aid] * (TRIAGE_BULK_MAX + 1)
    assert c.post("/v1/alerts/triage", json={"alert_ids": too_many, "status": "acknowledged"},
                  headers=H(t["analyst"])).status_code == 422
    assert c.post("/v1/alerts/triage", json={"alert_ids": [], "status": "acknowledged"},
                  headers=H(t["analyst"])).status_code == 422
    # One unknown id: 404 and nothing is written, not even for the known one.
    r = c.post("/v1/alerts/triage", json={"alert_ids": [aid, "rec_nope"], "status": "acknowledged"},
               headers=H(t["analyst"]))
    assert r.status_code == 404 and payloads(c, t["auditor"], "triage") == []
    assert c.post("/v1/alerts/triage", json={"alert_ids": [aid] * TRIAGE_BULK_MAX, "status": "acknowledged"},
                  headers=H(t["analyst"])).status_code == 200


def test_triage_survives_a_restart(node, tmp_path, monkeypatch):
    c, t = node
    (aid,) = make_alerts(c, t)
    c.post(f"/v1/alerts/{aid}/triage", json={"status": "escalated"}, headers=H(t["analyst"]))
    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None)
    c2 = TestClient(build_app(cfg))
    a = c2.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"][0]
    assert a["triage"]["status"] == "escalated"


# --- responses: what is contained now -----------------------------------------------


def test_responses_list_what_is_contained(node):
    c, t = node
    doc = c.get("/v1/responses", headers=H(t["analyst"])).json()
    assert doc["contained"] == [] and doc["owed"] == [] and doc["containment_link"] is True
    contain(c)
    assert c.get("/v1/responses", headers=H(t["analyst"])).json()["contained"] == ["research"]


def test_holds_carry_their_own_id_for_verdict_links(node):
    c, t = node
    make_alerts(c, t)
    (h,) = c.get("/v1/holds", headers=H(t["analyst"])).json()["holds"]
    rec = c.get(f"/v1/records/{h['hold_id']}", headers=H(t["auditor"])).json()
    assert rec["kind"] == "hold"


# --- 422 answers never echo the body ------------------------------------------------


@pytest.mark.parametrize("path", ["/v1/release", "/v1/alerts/triage", "/v1/alerts/rec_x/triage"])
@pytest.mark.parametrize("body", [["SECRET-TOKEN-VALUE"], "SECRET-TOKEN-VALUE", 7])
def test_a_non_object_body_is_422_without_echoing_it(node, path, body):
    c, t = node
    r = c.post(path, json=body, headers=H(t["operator"]))
    assert r.status_code == 422, r.text
    assert "SECRET" not in r.text and '"input"' not in r.text and '"ctx"' not in r.text
    assert all(set(e) == {"loc", "type", "msg"} for e in r.json()["detail"])


def test_a_model_body_route_does_not_echo_its_input_either(node):
    c, t = node
    r = c.post("/v1/console/signout", json={"cause": "SECRET-TOKEN-VALUE"}, headers=H(t["auditor"]))
    assert r.status_code == 422 and "SECRET" not in r.text


# --- per-token triage limit -----------------------------------------------------------


def test_the_default_triage_limit_admits_normal_console_use():
    from agentxdr.config import DEFAULT_TRIAGE_PER_MINUTE
    # A full bulk acknowledge (200) and a full bulk re-status of the same alerts in one minute.
    assert DEFAULT_TRIAGE_PER_MINUTE >= 2 * TRIAGE_BULK_MAX
    assert Config(data_dir=None, mode="shadow", broker_url=None, broker_token=None).triage_per_minute \
        == DEFAULT_TRIAGE_PER_MINUTE


def test_triage_is_limited_per_token_and_a_refused_request_writes_nothing(tmp_path, monkeypatch):
    import time as _time

    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None, triage_per_minute=3)
    toks = {r: add_token(cfg.tokens_path, r, [r]) for r in ROLES_UNDER_TEST}
    c = TestClient(build_app(cfg))
    a1, a2, a3 = make_alerts(c, toks, 3)
    ok = c.post("/v1/alerts/triage", json={"alert_ids": [a1, a2, a1], "status": "acknowledged"},
                headers=H(toks["analyst"]))
    assert ok.status_code == 200  # two distinct alerts: 2 of 3
    over = c.post("/v1/alerts/triage", json={"alert_ids": [a2, a3], "status": "escalated"},
                  headers=H(toks["analyst"]))
    assert over.status_code == 429 and over.headers["retry-after"] == "60"
    assert len(payloads(c, toks["auditor"], "triage")) == 2  # nothing written for the refused request
    # The refused request was not charged: one more alert still fits.
    assert c.post(f"/v1/alerts/{a3}/triage", json={"status": "escalated"}, headers=H(toks["analyst"])).status_code == 200
    # Each alert counts, recorded or not: a repeat that writes nothing is still refused at the limit.
    assert c.post(f"/v1/alerts/{a3}/triage", json={"status": "escalated"}, headers=H(toks["analyst"])).status_code == 429
    # Another token has its own budget.
    assert c.post(f"/v1/alerts/{a1}/triage", json={"status": "new"}, headers=H(toks["operator"])).status_code == 200
    # A minute later the analyst's budget is back.
    real = _time.monotonic
    monkeypatch.setattr(_time, "monotonic", lambda: real() + 61)
    assert c.post(f"/v1/alerts/{a2}/triage", json={"status": "new"}, headers=H(toks["analyst"])).status_code == 200
