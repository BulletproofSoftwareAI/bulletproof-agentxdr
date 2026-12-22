"""C2.5: people's verdicts on broker escalations, read from the broker's feed.

The broker writes each approve/reject as a signed ``control`` record
(capability ``aab.escalation.approve`` / ``aab.escalation.reject``, target
``{escalation_id, decision_id}``, ``human_actor``); its own id is the record's
top-level ``decision_id``. The fakes use that wire shape. The full loop against
the real broker app is in ``test_contain_e2e.py``.
"""

import json

import httpx
import pytest

from agentxdr.collector.feeds import FeedPuller
from agentxdr.config import Config
from agentxdr.models import AgentEvent, Identity, SpanKind
from agentxdr.respond.verdicts import from_broker_control
from agentxdr.server import Plane


def verdict_record(seq, *, cap="aab.escalation.approve", rid=None, esc="esc_1", did="dec_held", actor="alice",
                   note="checked"):
    return {"kind": "control", "seq": seq, "decision_id": rid or f"ctl_{seq}", "ts": f"2026-12-14T00:00:{seq:02d}Z",
            "action": {"capability": cap, "verb": "approved" if cap.endswith("approve") else "rejected"},
            "principal": {"agent_class": "research", "agent_instance": "research-1"},
            "target": {"escalation_id": esc, "decision_id": did}, "human_actor": actor, "reason": note,
            "policy_version": "p1"}


class FakeBroker:
    def __init__(self, records):
        self.records = records

    def __call__(self, request):
        after = int(request.url.params["after_seq"])
        page = [r for r in self.records if r["seq"] > after][: int(request.url.params["limit"])]
        return httpx.Response(200, json={"records": page, "next_after_seq": page[-1]["seq"] if page else after})


@pytest.fixture
def plane(tmp_path):
    return Plane(Config(data_dir=tmp_path / "data", mode="shadow", broker_url=None, broker_token=None))


def puller_for(plane, tmp_path, records, *, verdicts=True):
    p = FeedPuller(lambda e: plane.ingest(e, inline=False), tmp_path / "feeds.json",
                   verdict=plane.record_verdict if verdicts else None)
    p.add_broker(httpx.Client(transport=httpx.MockTransport(FakeBroker(records))), "http://broker.test", "b")
    return p


def test_mapper_reads_approve_and_reject():
    a = from_broker_control(verdict_record(1))
    assert (a.verdict, a.escalation_id, a.decision_id, a.human_actor, a.note, a.broker_record_id, a.broker_seq) == \
        ("approved", "esc_1", "dec_held", "alice", "checked", "ctl_1", 1)
    assert from_broker_control(verdict_record(2, cap="aab.escalation.reject")).verdict == "rejected"


@pytest.mark.parametrize("rec", [
    {"kind": "decision", "seq": 1, "decision_id": "d"},
    {**verdict_record(1), "action": {"capability": "aab.freeze", "verb": "freeze"}},
    {**verdict_record(1), "action": {"capability": "aab.policy.activate", "verb": "activate"}},
])
def test_mapper_ignores_what_is_not_a_verdict(rec):
    assert from_broker_control(rec) is None


@pytest.mark.parametrize("broken", [
    lambda r: r["target"].pop("escalation_id"),
    lambda r: r["target"].pop("decision_id"),
    lambda r: r.pop("decision_id"),
    lambda r: r.__setitem__("seq", "7"),
    lambda r: r.__setitem__("target", None),
])
def test_mapper_refuses_half_a_verdict(broken):
    rec = verdict_record(1)
    broken(rec)
    with pytest.raises(ValueError):
        from_broker_control(rec)


def test_long_fields_are_cut():
    v = from_broker_control(verdict_record(1, actor="a" * 300, note="n" * 900))
    assert len(v.human_actor) == 100 and len(v.note) == 500


def test_a_verdict_with_no_hold_of_ours_is_recorded_unlinked(plane, tmp_path):
    p = puller_for(plane, tmp_path, [verdict_record(1)])
    p.run_once()
    (v,) = plane.records("verdict", 10)
    assert v["verdict"] == "approved" and v["check_record_id"] is None and v["hold_record_id"] is None
    assert p.stats()["broker"]["verdicts"] == 1 and plane.engine.counters["verdict_approved"] == 1


def test_a_verdict_links_the_check_and_hold_for_its_decision(plane, tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    step = AgentEvent(trace_id="aab:research-1", span_id="dec_held", ts="2026-12-14T00:00:00Z", kind=SpanKind.tool_call,
                      identity=Identity(agent_id="research-1", token_id="dec_held", scope="get"), tool="get",
                      emitter="authz-broker")  # unlabeled: held
    checked = plane.check(step)
    assert checked["disposition"]["would_hold"]
    puller_for(plane, tmp_path, [verdict_record(1, cap="aab.escalation.reject")]).run_once()
    (v,) = plane.records("verdict", 10)
    assert v["check_record_id"] == checked["record_id"]
    hold = plane.ledger.get(v["hold_record_id"])
    assert hold["kind"] == "hold" and json.loads(hold["body"])["payload"]["record_id"] == checked["record_id"]


def test_without_a_verdict_sink_control_records_are_ignored(plane, tmp_path):
    p = puller_for(plane, tmp_path, [verdict_record(1)], verdicts=False)
    p.run_once()
    assert p.stats()["broker"]["ignored"] == 1 and plane.records("verdict", 10) == []


def test_a_malformed_verdict_is_skipped_and_the_feed_moves_on(plane, tmp_path):
    bad = verdict_record(1)
    del bad["target"]["escalation_id"]
    p = puller_for(plane, tmp_path, [bad, verdict_record(2, rid="ctl_ok")])
    p.run_once()
    st = p.stats()["broker"]
    assert st["skipped"] == 1 and st["verdicts"] == 1 and st["cursor"] == 2


def test_a_failed_write_leaves_the_cursor_before_the_verdict(plane, tmp_path, monkeypatch):
    p = puller_for(plane, tmp_path, [verdict_record(1)])
    monkeypatch.setattr(plane, "record_verdict", lambda v: (_ for _ in ()).throw(RuntimeError("disk full")))
    p._verdict = plane.record_verdict
    p.run_once()
    assert p.cursor("broker") == 0 and p.stats()["broker"]["errors"] == 1


def test_the_same_broker_record_is_recorded_once(plane, tmp_path):
    p = puller_for(plane, tmp_path, [verdict_record(1)])
    p.run_once()
    p._cursors["broker"] = 0
    p.run_once()
    assert len(plane.records("verdict", 10)) == 1
    # A restarted node remembers it from its ledger.
    plane2 = Plane(Config(data_dir=tmp_path / "data", mode="shadow", broker_url=None, broker_token=None))
    assert plane2.record_verdict(from_broker_control(verdict_record(1))) is None


def _held_step(span="dec_held"):
    return AgentEvent(trace_id="aab:research-1", span_id=span, ts="2026-12-14T00:00:00Z", kind=SpanKind.tool_call,
                      identity=Identity(agent_id="research-1", token_id=span, scope="get"), tool="get",
                      emitter="authz-broker")


def test_a_later_check_with_the_same_id_is_never_linked(plane, tmp_path, monkeypatch):
    """Any ingest token can post a check naming a decision id it has seen; the
    broker's own check came first, and only it is linked."""
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    first = plane.check(_held_step(), caller="broker")
    plane.check(_held_step(), caller="someone-else")
    puller_for(plane, tmp_path, [verdict_record(1)]).run_once()
    (v,) = plane.records("verdict", 10)
    assert v["check_record_id"] == first["record_id"] and v["check_candidates"] == 2
    hold = json.loads(plane.ledger.get(v["hold_record_id"])["body"])["payload"]
    assert hold["record_id"] == first["record_id"]
    check = json.loads(plane.ledger.get(first["record_id"])["body"])["payload"]
    assert check["caller"] == "broker"


def test_the_broker_signature_is_kept_on_the_verdict(plane, tmp_path):
    rec = {**verdict_record(1), "signer": "kid-1", "signature": "sig"}
    puller_for(plane, tmp_path, [rec]).run_once()
    (v,) = plane.records("verdict", 10)
    assert (v["broker_signer"], v["broker_signature"]) == ("kid-1", "sig")


def test_find_takes_only_payload_paths_and_uses_the_index(plane):
    with pytest.raises(ValueError):
        plane.ledger.find("check", "$.payload.x') OR 1=1 --", "v")
    sent: list[str] = []
    plane.ledger._db.set_trace_callback(sent.append)
    plane.ledger.find("check", "$.payload.span_id", "x")
    plane.ledger._db.set_trace_callback(None)
    plan = plane.ledger._db.execute("EXPLAIN QUERY PLAN " + sent[0]).fetchall()
    assert "records_check_span" in str([tuple(r) for r in plan])


def test_an_instance_owned_denial_keeps_its_class_but_not_the_instance():
    from agentxdr.normalizer import from_broker_record

    rec = {"kind": "decision", "seq": 1, "decision_id": "d1", "ts": "2026-12-14T00:00:01Z",
           "principal": {"agent_class": "research", "agent_version": "v1", "agent_instance": "payments-1",
                         "identity": {"scheme": "did", "subject": "did:key:z", "verified": True}},
           "delegation_chain": [], "action": {"capability": "db.read", "verb": "get"},
           "resource": {"id": "r", "classification": "internal"}, "context": {},
           "decision": "deny", "reason": "identity not bound to agent class",
           "detail": "agent_instance is bound to another identity"}
    ev = from_broker_record(rec)
    assert (ev.identity.agent_id, ev.identity.agent_class, ev.fingerprint) == ("unverified:payments-1", "research", None)
    other = {**rec, "detail": "agent version is not pinned in policy"}
    ev2 = from_broker_record(other)
    assert (ev2.identity.agent_id, ev2.identity.agent_class) == ("payments-1", None)
