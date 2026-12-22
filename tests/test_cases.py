"""C2.6: case management. A case, its timeline from the ledger, notes, and an export that
verifies against the signed ledger (and fails with one altered record).

Every route has a firing test and a negative control: the role that may not, the unknown
id, the closed case, the altered export.
"""

import copy
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.cases import EXPORT_FORMAT, load_ledger_rows, records_digest, verify_case_export
from agentxdr.cli import main as cli_main
from agentxdr.config import Config
from agentxdr.server import build_app

ROLES_UNDER_TEST = ("ingest", "auditor", "analyst", "operator")


def _span(trace="trc_a", span="spn_1", agent="agent-x", exfil=True):
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload" if exfil else "search",
             "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1", "bulletproof.consequence": "reversible"}
    if exfil:
        attrs |= {"bulletproof.sink_trust": "untrusted", "bulletproof.data_sensitivity": "secret"}
    return {"context": {"trace_id": trace, "span_id": span}, "start_time": "2026-12-18T00:00:00Z", "attributes": attrs}


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def _cfg(tmp_path, **kw):
    return Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None, **kw)


@pytest.fixture
def node(tmp_path):
    cfg = _cfg(tmp_path)
    toks = {r: add_token(cfg.tokens_path, r, [r]) for r in ROLES_UNDER_TEST}
    return TestClient(build_app(cfg)), toks, cfg


def seed(c, t):
    """Two sessions: trc_a with an exfiltration alert and a clean step, trc_b with its own alert."""
    for body in (_span("trc_a", "spn_1"), _span("trc_a", "spn_2", exfil=False), _span("trc_b", "spn_3", agent="agent-y")):
        assert c.post("/v1/ingest/otel", json=body, headers=H(t["ingest"])).status_code == 200
    alerts = c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"]
    by_trace = {a["trace_id"]: a["alert_id"] for a in alerts}
    assert set(by_trace) == {"trc_a", "trc_b"}
    return by_trace


def head(c, t):
    return len(c.get("/v1/feed?limit=100000&include_console=true", headers=H(t["auditor"])).json()["events"])


def open_case(c, t, who="analyst", **body):
    body.setdefault("title", "Exfiltration from agent-x")
    r = c.post("/v1/cases", json=body, headers=H(t[who]))
    assert r.status_code == 200, r.text
    return r.json()


# --- open --------------------------------------------------------------------------


def test_analyst_opens_a_case_from_an_alert_and_the_alert_is_escalated(node):
    c, t, _ = node
    alerts = seed(c, t)
    r = open_case(c, t, alert_ids=[alerts["trc_a"]], note="looks like a real upload of secrets")
    case = r["case"]
    assert case["status"] == "open" and case["opened_by"] == "analyst" and case["alert_ids"] == [alerts["trc_a"]]
    rec = c.get(f"/v1/records/{case['case_id']}", headers=H(t["auditor"])).json()
    p = json.loads(rec["body"])["payload"]
    assert rec["kind"] == "case" and p["event"] == "open" and p["actor"] == "analyst" and p["roles"] == ["analyst"]
    tri = {a["alert_id"]: a["triage"] for a in c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"]}
    assert tri[alerts["trc_a"]]["status"] == "escalated" and tri[alerts["trc_a"]]["note"] == f"case {case['case_id']}"
    # Negative control: the alert not put on the case is untouched.
    assert tri[alerts["trc_b"]]["status"] == "new"
    assert c.get("/v1/cases", headers=H(t["auditor"])).json()["cases"] == [case]


def test_operator_opens_a_case_from_a_session(node):
    c, t, _ = node
    seed(c, t)
    case = open_case(c, t, who="operator", trace_ids=["trc_b"])["case"]
    assert case["trace_ids"] == ["trc_b"] and case["opened_by"] == "operator"


@pytest.mark.parametrize("who,code", [("auditor", 403), ("ingest", 403), (None, 401)])
def test_only_analyst_and_operator_open_cases(node, who, code):
    c, t, _ = node
    alerts = seed(c, t)
    before = head(c, t)
    r = c.post("/v1/cases", json={"title": "x", "alert_ids": [alerts["trc_a"]]}, headers=H(t[who]) if who else {})
    assert r.status_code == code
    assert head(c, t) == before


@pytest.mark.parametrize("body,code", [
    ({"title": "x", "alert_ids": ["rec_nope"]}, 404),
    ({"title": "x", "trace_ids": ["trc_never_seen"]}, 404),
    ({"title": "   "}, 422),
    ({"title": "x" * 201}, 422),
    ({"title": "x", "extra": 1}, 422),
    ({"title": "x", "alert_ids": ["a"] * 201}, 422),
])
def test_bad_or_unknown_case_input_records_nothing(node, body, code):
    c, t, _ = node
    seed(c, t)
    before = head(c, t)
    r = c.post("/v1/cases", json=body, headers=H(t["analyst"]))
    assert r.status_code == code, r.text
    assert head(c, t) == before
    assert c.get("/v1/cases", headers=H(t["auditor"])).json()["cases"] == []


def test_a_rejected_case_body_is_not_echoed(node):
    c, t, _ = node
    r = c.post("/v1/cases", json={"title": "x", "note": "y" * 5000, "secretish": "adr_not_a_real_token"},
               headers=H(t["analyst"]))
    assert r.status_code == 422 and "adr_not_a_real_token" not in r.text and "yyyy" not in r.text


def test_an_alert_id_must_be_an_alert_record(node):
    c, t, _ = node
    seed(c, t)
    step = c.get("/v1/feed", headers=H(t["auditor"])).json()["events"][0]["record_id"]
    r = c.post("/v1/cases", json={"title": "x", "alert_ids": [step]}, headers=H(t["analyst"]))
    assert r.status_code == 404


# --- timeline ------------------------------------------------------------------------


def test_timeline_is_the_sessions_records_and_the_cases_own(node):
    c, t, _ = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]])["case"]["case_id"]
    d = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()
    kinds = [e["kind"] for e in d["timeline"]]
    traces = {e["payload"].get("trace_id") for e in d["timeline"] if e["kind"] in ("agent_event", "alert", "hold")}
    # Both steps of trc_a, the detection and alert of its exfiltration, its hold, the
    # escalation triage, and the case's own open record, in ledger order.
    assert kinds.count("agent_event") == 2 and "detections" in kinds and "alert" in kinds
    assert "hold" in kinds and kinds[-2:] == ["case", "triage"], kinds
    assert traces == {"trc_a"}, "trc_b's records are not on this case"
    seqs = [e["seq"] for e in d["timeline"]]
    assert seqs == sorted(seqs) and d["total"] == len(seqs) and d["truncated"] is False


def test_linking_a_session_adds_its_records_once(node):
    c, t, _ = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]])["case"]["case_id"]
    before = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()["total"]
    r = c.post(f"/v1/cases/{cid}/links", json={"trace_ids": ["trc_b"]}, headers=H(t["analyst"]))
    assert r.status_code == 200 and r.json()["recorded"]
    d = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()
    assert d["case"]["trace_ids"] == ["trc_b"] and d["total"] > before
    assert "trc_b" in {e["payload"].get("trace_id") for e in d["timeline"]}
    # Repeating the link is answered and not recorded again.
    n = head(c, t)
    again = c.post(f"/v1/cases/{cid}/links", json={"trace_ids": ["trc_b"]}, headers=H(t["analyst"])).json()
    assert again["recorded"] is None and head(c, t) == n
    assert c.post(f"/v1/cases/{cid}/links", json={}, headers=H(t["analyst"])).status_code == 422


def test_timeline_limit_keeps_the_newest(node):
    c, t, _ = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]])["case"]["case_id"]
    d = c.get(f"/v1/cases/{cid}?limit=2", headers=H(t["auditor"])).json()
    assert len(d["timeline"]) == 2 and d["truncated"] is True and d["total"] > 2


def test_unknown_case_is_404(node):
    c, t, _ = node
    for path in ("/v1/cases/rec_nope", "/v1/cases/rec_nope/export"):
        assert c.get(path, headers=H(t["auditor"])).status_code == 404
    for path, body in (("notes", {"text": "x"}), ("links", {"trace_ids": ["x"]}), ("status", {"status": "closed"})):
        assert c.post(f"/v1/cases/rec_nope/{path}", json=body, headers=H(t["analyst"])).status_code == 404


# --- notes and status ----------------------------------------------------------------


def test_notes_are_signed_and_listed(node):
    c, t, _ = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]], note="first look")["case"]["case_id"]
    r = c.post(f"/v1/cases/{cid}/notes", json={"text": "  the sink is a paste site  "}, headers=H(t["operator"]))
    assert r.status_code == 200
    rec = c.get(f"/v1/records/{r.json()['recorded']}", headers=H(t["auditor"])).json()
    p = json.loads(rec["body"])["payload"]
    assert p == {"event": "note", "case_id": cid, "text": "the sink is a paste site", "actor": "operator",
                 "roles": ["operator"]}
    notes = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()["notes"]
    assert [(n["actor"], n["text"]) for n in notes] == [("analyst", "first look"), ("operator", "the sink is a paste site")]
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": "x"}, headers=H(t["auditor"])).status_code == 403
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": ""}, headers=H(t["analyst"])).status_code == 422


def test_a_closed_case_takes_no_notes_until_reopened(node):
    c, t, _ = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]])["case"]["case_id"]
    r = c.post(f"/v1/cases/{cid}/status", json={"status": "closed", "note": "contained and reviewed"},
               headers=H(t["analyst"]))
    assert r.status_code == 200 and r.json()["case"]["status"] == "closed"
    n = head(c, t)
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": "late"}, headers=H(t["analyst"])).status_code == 409
    assert c.post(f"/v1/cases/{cid}/links", json={"trace_ids": ["trc_b"]}, headers=H(t["analyst"])).status_code == 409
    assert head(c, t) == n
    # Closing again is not recorded twice.
    assert c.post(f"/v1/cases/{cid}/status", json={"status": "closed"}, headers=H(t["analyst"])).json()["recorded"] is None
    assert c.get("/v1/cases?status=closed", headers=H(t["auditor"])).json()["cases"][0]["case_id"] == cid
    assert c.get("/v1/cases?status=open", headers=H(t["auditor"])).json()["cases"] == []
    assert c.post(f"/v1/cases/{cid}/status", json={"status": "open"}, headers=H(t["analyst"])).status_code == 200
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": "reopened: more found"}, headers=H(t["analyst"])).status_code == 200
    notes = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()["notes"]
    assert [n["text"] for n in notes] == ["contained and reviewed", "reopened: more found"]
    assert c.post(f"/v1/cases/{cid}/status", json={"status": "archived"}, headers=H(t["analyst"])).status_code == 422


def test_cases_survive_a_restart(tmp_path):
    cfg = _cfg(tmp_path)
    t = {r: add_token(cfg.tokens_path, r, [r]) for r in ROLES_UNDER_TEST}
    c = TestClient(build_app(cfg))
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]])["case"]["case_id"]
    c.post(f"/v1/cases/{cid}/links", json={"trace_ids": ["trc_b"]}, headers=H(t["analyst"]))
    c.post(f"/v1/cases/{cid}/notes", json={"text": "kept"}, headers=H(t["analyst"]))
    c.post(f"/v1/cases/{cid}/status", json={"status": "closed"}, headers=H(t["analyst"]))
    before = c.get("/v1/cases", headers=H(t["auditor"])).json()["cases"]
    c2 = TestClient(build_app(cfg))
    assert c2.get("/v1/cases", headers=H(t["auditor"])).json()["cases"] == before
    assert before[0]["status"] == "closed" and before[0]["notes"] == 1 and before[0]["trace_ids"] == ["trc_b"]


def test_case_writes_are_rate_limited_per_token(tmp_path):
    cfg = _cfg(tmp_path, case_writes_per_minute=2)
    t = {r: add_token(cfg.tokens_path, r, [r]) for r in ROLES_UNDER_TEST}
    c = TestClient(build_app(cfg))
    seed(c, t)
    cid = open_case(c, t, trace_ids=["trc_a"])["case"]["case_id"]
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": "one"}, headers=H(t["analyst"])).status_code == 200
    n = head(c, t)
    r = c.post(f"/v1/cases/{cid}/notes", json={"text": "two"}, headers=H(t["analyst"]))
    assert r.status_code == 429 and r.headers["retry-after"] == "60" and head(c, t) == n
    # Another token has its own budget.
    assert c.post(f"/v1/cases/{cid}/notes", json={"text": "two"}, headers=H(t["operator"])).status_code == 200


# --- export --------------------------------------------------------------------------


def _export(c, t, cid, who="auditor"):
    r = c.get(f"/v1/cases/{cid}/export", headers=H(t[who]))
    assert r.status_code == 200, r.text
    assert "attachment" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    return r.json()


def _ledger(cfg):
    return load_ledger_rows(cfg.ledger_path)


def _public(c):
    return c.get("/.well-known/agentxdr-node.json").json()["public_key"]


@pytest.fixture
def exported(node):
    c, t, cfg = node
    alerts = seed(c, t)
    cid = open_case(c, t, alert_ids=[alerts["trc_a"]], note="first look")["case"]["case_id"]
    c.post(f"/v1/cases/{cid}/notes", json={"text": "the sink is a paste site"}, headers=H(t["analyst"]))
    doc = _export(c, t, cid)
    return c, t, cfg, cid, doc


def test_export_verifies_against_the_signed_ledger(exported):
    c, t, cfg, cid, doc = exported
    assert doc["format"] == EXPORT_FORMAT and doc["case_id"] == cid
    d = c.get(f"/v1/cases/{cid}?limit=2000", headers=H(t["auditor"])).json()
    # The export carries the case's whole timeline as it stood (the export record comes after).
    assert [r["seq"] for r in doc["records"]] == [e["seq"] for e in d["timeline"] if e["seq"] < doc["export_record"]["seq"]]
    v = verify_case_export(doc, _public(c), _ledger(cfg))
    assert v.ok and v.against_ledger and v.records == len(doc["records"]), v.problems
    p = json.loads(doc["export_record"]["body"])["payload"]
    assert p["event"] == "export" and p["actor"] == "auditor" and p["record_count"] == len(doc["records"])
    # The export is itself on the ledger and on the case.
    assert c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()["case"]["exports"] == 1


def _alter_body(row, old, new):
    assert old in row["body"]
    row["body"] = row["body"].replace(old, new)


def test_export_with_one_altered_record_fails(exported):
    c, t, cfg, _cid, doc = exported
    bad = copy.deepcopy(doc)
    note = next(r for r in bad["records"] if '"text":"the sink is a paste site"' in r["body"])
    _alter_body(note, "paste site", "known partner")
    v = verify_case_export(bad, _public(c), _ledger(cfg))
    assert not v.ok and any("hash or signature" in p for p in v.problems), v.problems


def test_export_with_an_altered_record_and_its_hash_recomputed_fails(exported):
    from agentxdr._core.canonical import canonical_bytes, sha256_tagged
    c, t, cfg, _cid, doc = exported
    bad = copy.deepcopy(doc)
    row = bad["records"][0]
    body = json.loads(row["body"])
    body["payload"]["trace_id"] = "trc_other"
    row["body"] = canonical_bytes(body).decode()
    row["hash"] = sha256_tagged(canonical_bytes(body))
    assert not verify_case_export(bad, _public(c)).ok  # the node's signature no longer matches


def test_export_with_a_record_left_out_fails(exported):
    c, _t, cfg, _cid, doc = exported
    bad = copy.deepcopy(doc)
    del bad["records"][1]
    v = verify_case_export(bad, _public(c), _ledger(cfg))
    assert not v.ok and any("digest" in p for p in v.problems), v.problems


def test_export_with_a_foreign_record_added_fails(exported):
    c, t, cfg, _cid, doc = exported
    bad = copy.deepcopy(doc)
    other = next(r for r in _ledger(cfg) if r["seq"] not in {x["seq"] for x in doc["records"]}
                 and r["seq"] < doc["export_record"]["seq"])
    bad["records"] = sorted([*bad["records"], other], key=lambda r: r["seq"])
    assert not verify_case_export(bad, _public(c), _ledger(cfg)).ok


def test_export_fails_with_another_nodes_key(exported):
    from agentxdr._core.crypto import SigningKey
    _c, _t, cfg, _cid, doc = exported
    v = verify_case_export(doc, SigningKey.generate().public_hex(), _ledger(cfg))
    assert not v.ok


def test_export_fails_against_a_ledger_with_one_altered_record(exported):
    c, _t, cfg, _cid, doc = exported
    raw = sqlite3.connect(str(cfg.ledger_path))
    raw.execute("DROP TRIGGER records_no_update")
    raw.execute("UPDATE records SET body = replace(body, '\"tool\"', '\"tooL\"') WHERE seq = 2")
    raw.commit()
    raw.close()
    v = verify_case_export(doc, _public(c), _ledger(cfg))
    assert not v.ok and any("ledger itself is broken at seq 2" in p for p in v.problems), v.problems
    # Negative control: the export alone still verifies; it is the ledger that broke.
    assert verify_case_export(doc, _public(c)).ok


def test_export_digest_matches_the_records_it_carries(exported):
    _c, _t, _cfg, _cid, doc = exported
    assert json.loads(doc["export_record"]["body"])["payload"]["records_digest"] == records_digest(doc["records"])


def test_exports_are_rate_limited_and_any_reader_may_export(exported):
    c, t, _cfg, cid, _doc = exported
    assert c.get(f"/v1/cases/{cid}/export", headers=H(t["auditor"])).status_code == 429
    assert c.get(f"/v1/cases/{cid}/export", headers=H(t["analyst"])).status_code == 200
    assert c.get(f"/v1/cases/{cid}/export", headers=H(t["ingest"])).status_code == 403
    assert c.get(f"/v1/cases/{cid}/export").status_code == 401


def test_cli_verify_case(exported, tmp_path, capsys):
    c, t, cfg, _cid, doc = exported
    good = tmp_path / "case.json"
    good.write_text(json.dumps(doc))
    ledger_export = tmp_path / "ledger.jsonl"
    ledger_export.write_text(c.get("/v1/ledger/export", headers=H(t["operator"])).text)
    pub = _public(c)
    assert cli_main(["verify-case", str(good), "--public-key", pub, "--ledger", str(cfg.ledger_path)]) == 0
    assert cli_main(["verify-case", str(good), "--public-key", pub, "--ledger", str(ledger_export)]) == 0
    assert "verified against the ledger" in capsys.readouterr().out
    bad = copy.deepcopy(doc)
    _alter_body(next(r for r in bad["records"] if "paste site" in r["body"]), "paste site", "known partner")
    badf = tmp_path / "bad.json"
    badf.write_text(json.dumps(bad))
    assert cli_main(["verify-case", str(badf), "--public-key", pub, "--ledger", str(cfg.ledger_path)]) == 1
    assert "FAILED" in capsys.readouterr().err


def test_console_cases_path_serves_the_console(node):
    c, _t, _cfg = node
    r = c.get("/console/cases")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.text == c.get("/console").text


def test_export_fails_against_an_intact_ledger_that_holds_other_records(exported, tmp_path):
    # A ledger rewritten by the key holder is an intact chain, but not the one the case was
    # exported from: each exported record must be the record that ledger holds at its seq.
    from agentxdr._core.crypto import SigningKey
    from agentxdr._core.ledger import Ledger
    c, _t, cfg, _cid, doc = exported
    other = Ledger(tmp_path / "rewritten.db", SigningKey.load(cfg.key_path))
    for i in range(doc["export_record"]["seq"]):
        other.append("agent_event", {"n": i})
    rows = load_ledger_rows(tmp_path / "rewritten.db")
    v = verify_case_export(doc, _public(c), rows)
    assert not v.ok and any("not the record the ledger holds" in p for p in v.problems), v.problems
    assert not any("ledger itself is broken" in p for p in v.problems)


# --- review round 1 (independent review): regressions ------------------------------


def test_export_whose_case_summary_was_changed_fails(exported):
    c, _t, cfg, _cid, doc = exported
    bad = copy.deepcopy(doc)
    bad["case"]["status"] = "closed"
    v = verify_case_export(bad, _public(c), _ledger(cfg))
    assert not v.ok and any("summary" in p for p in v.problems), v.problems
    bad = copy.deepcopy(doc)
    bad["case"]["title"] = "Nothing to see"
    assert not verify_case_export(bad, _public(c)).ok
    # Negative control: the summary as exported is what the records say.
    assert verify_case_export(doc, _public(c)).ok


def test_ledger_verify_checks_stored_columns_against_the_signed_body(tmp_path):
    # The node selects records by the stored kind; a stored kind that disagrees with the
    # signed body is a broken ledger even though hash and signature still verify.
    from agentxdr._core.crypto import SigningKey
    from agentxdr._core.ledger import Ledger
    k = SigningKey.generate()
    ledger = Ledger(tmp_path / "l.db", k)
    ledger.append("case", {"event": "note", "case_id": "rec_x", "text": "t"})
    ledger.append("agent_event", {"n": 1})
    assert ledger.verify(k.public_hex()) is None
    raw = sqlite3.connect(str(tmp_path / "l.db"))
    raw.execute("DROP TRIGGER records_no_update")
    raw.execute("UPDATE records SET kind = 'agent_event' WHERE seq = 1")
    raw.commit()
    raw.close()
    assert ledger.verify(k.public_hex()) == 1


def test_export_is_atomic_with_concurrent_ingest(node):
    # Every record of the case that precedes an export record is in that export.
    import threading
    c, t, _cfg = node
    seed(c, t)
    cid = open_case(c, t, trace_ids=["trc_a"])["case"]["case_id"]
    plane = c.app.state.plane
    caller = plane_token(c, "auditor")
    stop = threading.Event()

    def ingest():
        i = 0
        while not stop.is_set():
            i += 1
            c.post("/v1/ingest/otel", json=_span("trc_a", f"spn_bg_{i}", exfil=False), headers=H(t["ingest"]))

    th = threading.Thread(target=ingest)
    th.start()
    try:
        exports = [plane.case_export(cid, caller) for _ in range(15)]
    finally:
        stop.set()
        th.join()
    final = c.get(f"/v1/cases/{cid}?limit=2000", headers=H(t["auditor"])).json()["timeline"]
    for doc in exports:
        cut = doc["export_record"]["seq"]
        assert [r["seq"] for r in doc["records"]] == [e["seq"] for e in final if e["seq"] < cut]
        assert verify_case_export(doc, _public(c), _ledger(_cfg)).ok


def plane_token(c, name):
    return next(e for e in c.app.state.tokens.entries if e.name == name)


def test_case_detail_is_one_consistent_snapshot(node):
    c, t, _ = node
    seed(c, t)
    cid = open_case(c, t, trace_ids=["trc_a"], note="one")["case"]["case_id"]
    for i in range(3):
        c.post(f"/v1/cases/{cid}/notes", json={"text": f"n{i}"}, headers=H(t["analyst"]))
    d = c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()
    assert d["case"]["notes"] == len(d["notes"]) == 4
    case_events = [e for e in d["timeline"] if e["kind"] == "case"]
    assert len(case_events) == 4


def test_a_link_repeated_after_a_cut_short_escalation_repairs_it(node, monkeypatch):
    c, t, _ = node
    alerts = seed(c, t)
    plane = c.app.state.plane
    real = plane._escalate
    monkeypatch.setattr(plane, "_escalate", lambda *a, **k: [])  # the process stopped before escalating
    cid = open_case(c, t, trace_ids=["trc_a"])["case"]["case_id"]
    c.post(f"/v1/cases/{cid}/links", json={"alert_ids": [alerts["trc_b"]]}, headers=H(t["analyst"]))
    status = lambda: {a["alert_id"]: a["triage"]["status"]  # noqa: E731
                      for a in c.get("/v1/alerts", headers=H(t["auditor"])).json()["alerts"]}
    assert status()[alerts["trc_b"]] == "new"
    monkeypatch.setattr(plane, "_escalate", real)
    r = c.post(f"/v1/cases/{cid}/links", json={"alert_ids": [alerts["trc_b"]]}, headers=H(t["analyst"])).json()
    assert r["recorded"] is None and [x["alert_id"] for x in r["escalated"]] == [alerts["trc_b"]]
    assert status()[alerts["trc_b"]] == "escalated"


def test_an_alert_on_two_cases_is_escalated_once(node):
    c, t, _ = node
    alerts = seed(c, t)
    open_case(c, t, alert_ids=[alerts["trc_a"]])
    second = open_case(c, t, who="operator", alert_ids=[alerts["trc_a"]])
    assert second["escalated"] == []
    triage = [json.loads(e["body"])["payload"] for e in c.get("/v1/feed?limit=1000", headers=H(t["auditor"])).json()["events"]
              if e["kind"] == "triage"]
    assert len([x for x in triage if x["alert_id"] == alerts["trc_a"]]) == 1


def test_a_rejected_body_names_no_unknown_field(node):
    c, t, _ = node
    seed(c, t)
    r = c.post("/v1/cases", json={"title": "x", "adr_field_name_is_input": 1}, headers=H(t["analyst"]))
    assert r.status_code == 422 and "adr_field_name_is_input" not in r.text
    cid = open_case(c, t, trace_ids=["trc_a"])["case"]["case_id"]
    r = c.post(f"/v1/cases/{cid}/notes", json={"text": "x", "adr_other_name": 1}, headers=H(t["analyst"]))
    assert r.status_code == 422 and "adr_other_name" not in r.text


def test_case_reads_use_the_ledger_indexes(node):
    # Case reads go through indexes, not a scan of every record (bounded work per request).
    c, _t, cfg = node
    from agentxdr._core.ledger import _INDEXED, index_query

    db = sqlite3.connect(str(cfg.ledger_path))
    for older in (False, True):
        if older:  # a ledger made by an earlier build: its indexes, of the same names, hold every body
            for (name, sql) in db.execute("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql LIKE '%json_valid%'").fetchall():
                db.execute(f"DROP INDEX {name}")
                db.execute(sql.replace(" AND json_valid(body)", "").replace(" WHERE json_valid(body)", ""))
        for name, (_expr, _kind, index) in _INDEXED.items():
            plan = " ".join(str(r[-1]) for r in db.execute("EXPLAIN QUERY PLAN " + index_query(name, 1), ("x",)))
            assert f"USING INDEX {index or 'sqlite_autoindex_records'}" in plan, (older, name, plan)
    db.close()


def test_cli_needs_a_ledger_or_an_explicit_no_ledger(exported, tmp_path, monkeypatch, capsys):
    c, _t, cfg, _cid, doc = exported
    f = tmp_path / "case.json"
    f.write_text(json.dumps(doc))
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "empty"))
    pub = _public(c)
    assert cli_main(["verify-case", str(f), "--public-key", pub]) == 2
    assert "--no-ledger" in capsys.readouterr().err
    assert cli_main(["verify-case", str(f), "--public-key", pub, "--no-ledger"]) == 0
    assert "on its own" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli_main(["verify-case", str(f), "--public-key", pub, "--no-ledger", "--ledger", str(cfg.ledger_path)])


# --- review round 2 (independent review): regressions ------------------------------


def test_a_forged_ledger_file_with_a_null_seq_does_not_verify(exported, tmp_path):
    # Reviewer's reproduction: a leading row with "seq": null used to stop verify_rows
    # with None ("intact"), so forged rows behind it were never checked.
    from agentxdr._core.ledger import verify_rows

    c, _t, _cfg, _cid, doc = exported
    pub = _public(c)
    lines = [{"seq": None, "body": "{}", "hash": ""},
             {"seq": 999, "body": "FORGED", "hash": "sha256:bad", "signature": "ed25519:bad"},
             *doc["records"], doc["export_record"]]
    fake = tmp_path / "fake-ledger.jsonl"
    fake.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    export_file = tmp_path / "case.json"
    export_file.write_text(json.dumps(doc))
    assert cli_main(["verify-case", str(export_file), "--public-key", pub, "--ledger", str(fake)]) == 1
    assert verify_rows(lines, pub) == 1
    # Other malformed shapes fail at the position, never pass and never crash.
    assert verify_rows([{"seq": 1, "body": "[]", "hash": "x"}], pub) == 1
    assert verify_rows([{"seq": 1}], pub) == 1
    assert verify_rows(["not a row"], pub) == 1
    real = _ledger(_cfg)
    assert verify_rows(real, pub) is None  # control
    assert verify_rows(real[:2] + real[3:], pub) == 3  # a row left out
    assert verify_rows(real[:2] + [real[1]] + real[2:], pub) == 3  # a row repeated


def test_untrusted_field_types_fail_cleanly(exported):
    c, _t, cfg, _cid, doc = exported
    pub = _public(c)
    for mutate in (lambda d: d["records"][0].update(signature=None),
                   lambda d: d["records"][0].update(hash=None),
                   lambda d: d["records"][0].update(seq=True if d["records"][0]["seq"] == 1 else 1.0),
                   lambda d: d["case"].update(exports=False),
                   lambda d: d["case"].update(notes=float(d["case"]["notes"]))):
        bad = copy.deepcopy(doc)
        mutate(bad)
        v = verify_case_export(bad, pub, _ledger(cfg))
        assert not v.ok, v
    assert verify_case_export(doc, pub, [{"seq": 1, "body": "[]", "hash": "x"}]).ok is False


def test_cli_reports_a_corrupt_ledger_file_as_an_error(exported, tmp_path):
    c, _t, _cfg, _cid, doc = exported
    export_file = tmp_path / "case.json"
    export_file.write_text(json.dumps(doc))
    junk = tmp_path / "ledger.db"
    junk.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
    assert cli_main(["verify-case", str(export_file), "--public-key", _public(c), "--ledger", str(junk)]) == 2


def test_case_reads_pin_their_index_for_in_lists(node):
    # With two or more values SQLite preferred the (kind, seq) index and read every
    # record of the kind; each query now names its index.
    from agentxdr._core.ledger import _INDEXED, index_query

    c, t, cfg = node
    seed(c, t)
    db = sqlite3.connect(str(cfg.ledger_path))
    for name, (_expr, _kind, index) in _INDEXED.items():
        for n in (1, 2, 50):
            plan = " ".join(str(r[-1]) for r in db.execute("EXPLAIN QUERY PLAN " + index_query(name, n),
                                                           [f"v{i}" for i in range(n)]))
            want = f"USING INDEX {index}" if index else "USING INDEX sqlite_autoindex_records"
            assert want in plan and "records_kind" not in plan, (name, n, plan)
    db.close()


def test_signout_names_no_unknown_field(node):
    c, t, _ = node
    r = c.post("/v1/console/signout", json={"cause": "user", "adr_secret_field": 1}, headers=H(t["auditor"]))
    assert r.status_code == 422 and "adr_secret_field" not in r.text


# --- review round 3 (independent review): regressions ------------------------------


def _note_seq(cfg, text):
    raw = sqlite3.connect(str(cfg.ledger_path))
    seq, body = raw.execute("SELECT seq, body FROM records WHERE kind = 'case' AND body LIKE ?",
                            (f"%{text}%",)).fetchone()
    raw.close()
    return seq, body


def test_a_body_with_a_repeated_key_breaks_the_ledger(exported, tmp_path):
    # Reviewer's reproduction: SQLite's json_extract reads the first of two repeated keys
    # and Python the last, so a prepended "payload" hid a note from the case while the
    # ledger still verified. The body must now be exactly the signed bytes.
    c, t, cfg, cid, doc = exported
    seq, body = _note_seq(cfg, "paste site")
    assert c.get(f"/v1/cases/{cid}", headers=H(t["auditor"])).json()["case"]["notes"] == 2
    raw = sqlite3.connect(str(cfg.ledger_path))
    raw.execute("DROP TRIGGER records_no_update")
    raw.execute("UPDATE records SET body = ? WHERE seq = ?", ('{"payload":{"case_id":"__hidden__"},' + body[1:], seq))
    raw.commit()
    raw.close()
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["first_broken_seq"] == seq
    export_file = tmp_path / "case.json"
    export_file.write_text(json.dumps(doc))
    assert cli_main(["verify-case", str(export_file), "--public-key", _public(c), "--ledger", str(cfg.ledger_path)]) == 1


@pytest.mark.parametrize("change", [
    lambda b: '{"payload":{"forged":1},' + b[1:],  # repeated key, read first by some parsers
    lambda b: b[:-1] + ',"signature":"ed25519:x"}',  # an added field
    lambda b: b.replace(":", ": ", 1),  # same JSON, different bytes
])
def test_an_export_body_must_be_the_signed_bytes(exported, change):
    c, _t, cfg, _cid, doc = exported
    i = next(i for i, r in enumerate(doc["records"]) if "paste site" in r["body"])
    bad = copy.deepcopy(doc)
    bad["records"][i]["body"] = change(bad["records"][i]["body"])
    assert json.loads(bad["records"][i]["body"]) is not None
    assert not verify_case_export(bad, _public(c)).ok
    assert not verify_case_export(bad, _public(c), _ledger(cfg)).ok
    assert verify_case_export(doc, _public(c), _ledger(cfg)).ok  # control


@pytest.mark.parametrize("line", ['"not a row"', "123", "null", "[1, 2, 3]", '{"seq": 1}', "{}",
                                  '{"seq": [1], "hash": "sha256:00"}'])
def test_a_malformed_ledger_file_fails_and_never_crashes(exported, tmp_path, line):
    c, _t, _cfg, _cid, doc = exported
    export_file = tmp_path / "case.json"
    export_file.write_text(json.dumps(doc))
    bad = tmp_path / "bad.jsonl"
    bad.write_text(line + "\n")
    assert cli_main(["verify-case", str(export_file), "--public-key", _public(c), "--ledger", str(bad)]) == 1
    assert not verify_case_export(doc, _public(c), json.loads("[" + line + "]")).ok


@pytest.mark.parametrize("name", ["my#ledger.db", "a?b.db", "100%.db"])
def test_a_ledger_path_with_uri_characters_opens_read_only(exported, tmp_path, name):
    import shutil

    c, _t, cfg, _cid, doc = exported
    d = tmp_path / "copies"
    d.mkdir()
    shutil.copy(cfg.ledger_path, d / name)
    before = sorted(p.name for p in d.iterdir())
    assert verify_case_export(doc, _public(c), load_ledger_rows(d / name)).ok
    assert sorted(p.name for p in d.iterdir()) == before  # nothing created beside it


# --- review round 4 (independent review): regression ------------------------------


def test_deeply_nested_untrusted_json_fails_and_never_crashes(exported, tmp_path):
    from agentxdr._core.ledger import verify_row, verify_rows

    c, _t, _cfg, _cid, doc = exported
    pub = _public(c)
    deep = '{"a":' * 20000 + "1" + "}" * 20000
    row = {"seq": 1, "record_id": "r", "ts": "t", "kind": "k", "prev_hash": "p", "body": deep,
           "hash": "h", "signature": "s"}
    assert verify_row(row, pub) is False and verify_rows([row], pub) == 1
    export_file = tmp_path / "case.json"
    bad = copy.deepcopy(doc)
    bad["records"][0]["body"] = deep
    export_file.write_text(json.dumps(bad))
    assert cli_main(["verify-case", str(export_file), "--public-key", pub, "--no-ledger"]) == 1
    export_file.write_text(json.dumps(doc))
    deep_line = tmp_path / "deep.jsonl"
    deep_line.write_text("[" * 20000 + "]" * 20000 + "\n")
    assert cli_main(["verify-case", str(export_file), "--public-key", pub, "--ledger", str(deep_line)]) == 2
    deep_doc = tmp_path / "deep-case.json"
    deep_doc.write_text("[" * 20000 + "]" * 20000)
    assert cli_main(["verify-case", str(deep_doc), "--public-key", pub, "--no-ledger"]) == 2
