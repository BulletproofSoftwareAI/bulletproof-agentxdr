"""C2.4: memory rollback as a response playbook action.

A memory write sourced from tool content (``memory_poisoning`` on a ``memory_write``
step) retires the memory ids that write names, through the memory governance
bridge's rollback API (``POST /memory/rollback``, bulletproof-memory's AMG P2 item
15). Same fail stance as containment: it acts only in enforce mode with the link
configured, only on the ids the step itself names, and it never raises into ingest.

The fake bridge below implements the API's contract with state: the key check,
strict bodies, predicate validation, request_id bound to a sha256 of the canonical
predicate, replay finishing a part-way retire, TooMany, undo (404 after undo), get
and list.
"""

import hashlib
import json
import re
import socket
import threading
import uuid
from collections import defaultdict
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr._core.wire import RouterEvent
from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.detect import Catalog
from agentxdr.normalizer import from_otel_span, from_router_event
from agentxdr.normalizer.schema import MAX_MEMORY_ID_LEN, MAX_MEMORY_IDS
from agentxdr.respond.memory import (MEMORY_ACCESS_DENIED, MEMORY_NO_GRANT, MEMORY_REFUSAL, AlreadyUndone, canonical_id,
                                     MemoryBridgeError, MemoryLinkOff,
                                     MemoryRollback, NotRolledBackHere, bridge_error)
from agentxdr.respond.playbooks import (ACTIONS, BACKOFF_S, Link, MemoryLink, PlaybookError, PlaybookRunner,
                                        Playbooks, reissued_request_id, undo_settled)
from agentxdr.server import build_app

CATALOG = Catalog.load()
PLAYBOOKS = Playbooks.load(CATALOG)
PB = "rollback-memory-poisoning"
CREDENTIAL = "EXAMPLE-bridge-credential"  # a fixture, not a real key
OTHER_CREDENTIAL = "EXAMPLE-other-credential"
IDS = [str(uuid.UUID(int=i + 1)) for i in range(5)]
# Free text the fake bridge puts in its error messages; it must never reach a record or health.
BRIDGE_TEXT = "store at 10.0.0.9 said no"
CONSOLE = Path(__file__).resolve().parents[1] / "src" / "agentxdr" / "console"

POINT_ID = re.compile(r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d+)$", re.I)
SELECTORS = ("ids", "source", "provenance_status", "project", "tags_any", "created_after")
PREDICATE_KEYS = set(SELECTORS) | {"created_before"}
OPS = {"retire": ({"operation", "predicate", "actor", "reason"}, {"dry_run", "max", "request_id"}),
       "undo": ({"operation", "rollback_id", "actor"}, set()),
       "get": ({"operation", "rollback_id"}, set()),
       "list": ({"operation"}, {"limit"})}


class FakeBridge:
    """The memory governance bridge's rollback API, in memory."""

    def __init__(self, key=CREDENTIAL, ids=IDS):
        self.key = key
        self.memories = {i: None for i in ids}  # id -> rollback_id retiring it (None: live)
        self.rollbacks = {}  # rollback_id -> {retired_at, retired_by, retired_reason, seq, undone}
        self.request_ids = {}  # request_id -> (predicate sha256, rollback_id)
        self.requests = []  # (path, headers, body) of every request seen
        self.down = False
        self.raise_exc = None
        self.fail_after = None  # Partial after this many copies in one retire
        self.incomplete = set()
        self.answer = None  # (status, error text) forced on a retire
        self.lose_answer = set()  # operations to commit once and then time out (the answer is lost)
        self.no_grant = set()  # operations the key's principal has no grant for (403 AccessDenied)
        self.seq = 0

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self.handler))

    @staticmethod
    def _json(status, doc):
        return httpx.Response(status, json=doc)

    def _err(self, status, code, message, **detail):
        return self._json(status, {"success": False, "error": f"{code}: {message} ({BRIDGE_TEXT})", **detail})

    def held(self, rid):
        return sorted(i for i, r in self.memories.items() if r == rid)

    def handler(self, request):
        try:
            body = json.loads(request.content or b"null")
        except ValueError:
            body = None
        self.requests.append((request.url.path, dict(request.headers), body))
        if self.raise_exc is not None:
            raise self.raise_exc
        if self.down:
            raise httpx.ConnectError("bridge down", request=request)
        if request.method != "POST" or request.url.path != "/memory/rollback":
            return self._json(404, {"error": "Not found"})
        if request.headers.get("x-api-key") != self.key:
            return self._json(401, {"error": f"Unauthorized ({BRIDGE_TEXT})"})
        if not isinstance(body, dict) or body.get("operation") not in OPS:
            return self._json(400, {"success": False, "error": "Invalid rollback request: operation"})
        required, optional = OPS[body["operation"]]
        if not required <= set(body) or set(body) - required - optional:
            return self._json(400, {"success": False, "error": "Invalid rollback request: keys"})
        if body["operation"] in self.no_grant:  # per-principal access (memory AMG P2 item 16): after the body check
            grant = "read" if body["operation"] in ("get", "list") else "rollback"
            return self._json(403, {"success": False, "error": f'AccessDenied: principal "responder" has no "{grant}" '
                                                               f'grant (/memory/rollback {body["operation"]}) ({BRIDGE_TEXT})'})
        resp = getattr(self, "op_" + body["operation"])(body)
        if body["operation"] in self.lose_answer:  # committed above; the caller never hears
            self.lose_answer.discard(body["operation"])
            raise httpx.ReadTimeout("answer lost", request=request)
        return resp

    def op_retire(self, b):
        pred = b["predicate"]
        if not isinstance(pred, dict) or set(pred) - PREDICATE_KEYS:
            return self._json(400, {"success": False, "error": "Invalid rollback request: predicate"})
        if not any(k in pred for k in SELECTORS):
            return self._err(400, "PredicateEmpty", "name at least one selector")
        ids = pred.get("ids")
        if ids is not None and (not isinstance(ids, list) or not 1 <= len(ids) <= 1000
                                or not all(isinstance(i, str) and POINT_ID.match(i) for i in ids)):
            return self._json(400, {"success": False, "error": "Invalid rollback request: predicate.ids"})
        if not (isinstance(b["actor"], str) and b["actor"].strip() and len(b["actor"]) <= 200):
            return self._json(400, {"success": False, "error": "Invalid rollback request: actor"})
        if not (isinstance(b["reason"], str) and b["reason"].strip() and len(b["reason"]) <= 1000):
            return self._json(400, {"success": False, "error": "Invalid rollback request: reason"})
        if self.answer is not None:
            status, text = self.answer
            return self._json(status, {"success": False, "error": text})
        ids = [i.lower() for i in ids or []]
        sha = hashlib.sha256(json.dumps(pred, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        req = b.get("request_id")
        rid, replay = None, False
        if req is not None and req in self.request_ids:
            prior_sha, prior_rid = self.request_ids[req]
            if prior_sha != sha:
                return self._err(409, "RequestConflict", "request_id used with a different predicate",
                                 rollback_id=prior_rid)
            if not self.rollbacks[prior_rid]["undone"]:
                rid, replay = prior_rid, True
        matches = [i for i in dict.fromkeys(ids) if i in self.memories and self.memories[i] is None]
        mx = b.get("max", 1000)
        if not replay and len(matches) > mx:
            return self._err(409, "TooMany", f"more than {mx}", matched_at_least=len(matches), max=mx)
        if b.get("dry_run"):
            return self._json(200, {"success": True, "rollback_id": None, "dry_run": True, "matched": len(matches),
                                    "ids": matches})
        if not matches and not replay:
            return self._json(200, {"success": True, "rollback_id": None, "dry_run": False, "matched": 0,
                                    "retired": [], "copies": {}, "still_superseded": [], "audit_recorded": True})
        if rid is None:
            self.seq += 1
            rid = str(uuid.uuid4())
            self.rollbacks[rid] = {"retired_at": f"2026-12-19T10:00:{self.seq:02d}Z", "retired_by": b["actor"],
                                   "retired_reason": b["reason"], "seq": self.seq, "undone": False}
            if req is not None:
                self.request_ids[req] = (sha, rid)
        for n, i in enumerate(matches):
            if self.fail_after is not None and n >= self.fail_after:
                so_far = self.held(rid)
                return self._err(500, "Partial", "store error after some copies", rollback_id=rid,
                                 retired_so_far=so_far, copies={"claude_memories": len(so_far)})
            self.memories[i] = rid
        retired = self.held(rid)
        out = {"success": True, "rollback_id": rid, "dry_run": False, "matched": len(matches), "retired": retired,
               "copies": {"claude_memories": len(retired)}, "still_superseded": [], "audit_recorded": True}
        inc = [i for i in retired if i in self.incomplete]
        if inc:
            out["incomplete"] = inc
        if replay:
            out.update(replayed=True, resumed=matches)
        return self._json(200, out)

    def op_undo(self, b):
        held = self.held(b["rollback_id"])
        if not held:
            return self._err(404, "NotFound", "no memory is retired by that rollback")
        for i in held:
            self.memories[i] = None
        self.rollbacks[b["rollback_id"]]["undone"] = True
        return self._json(200, {"success": True, "rollback_id": b["rollback_id"], "restored": held,
                                "audit_recorded": True})

    def op_get(self, b):
        held = self.held(b["rollback_id"])
        if not held:
            return self._err(404, "NotFound", "no memory is retired by that rollback")
        meta = self.rollbacks[b["rollback_id"]]
        return self._json(200, {"success": True, "rollback_id": b["rollback_id"], "retired_at": meta["retired_at"],
                                "retired_by": meta["retired_by"], "retired_reason": meta["retired_reason"],
                                "retired": held, "count": len(held), "copies": {"claude_memories": len(held)}})

    def op_list(self, b):
        rows = [{"rollback_id": rid, "retired_at": m["retired_at"], "retired_by": m["retired_by"],
                 "count": len(self.held(rid))}
                for rid, m in sorted(self.rollbacks.items(), key=lambda kv: -kv[1]["seq"]) if self.held(rid)]
        return self._json(200, {"success": True, "rollbacks": rows[: b.get("limit", 50)], "truncated": False})

    def retires(self):
        return [body for _, _, body in self.requests if body and body.get("operation") == "retire"]


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def mrunner(fake=None, clock=None, link=True, enabled=True):
    records = []

    def append(kind, payload):
        records.append((kind, json.loads(json.dumps(payload))))  # as the ledger would store it
        return {"record_id": f"rec_{len(records)}"}

    counters = defaultdict(int)
    memory = MemoryLink(enabled=enabled)  # AGENTXDR_MEMORY_ROLLBACK=experimental unless a test turns it off
    if link:
        memory.client = MemoryRollback("http://memory", CREDENTIAL, client=(fake or FakeBridge()).client())
    return (PlaybookRunner(PLAYBOOKS, Link(), append, counters, clock=clock or Clock(), memory=memory),
            records, counters)


def det(signal="memory_poisoning"):
    tier = CATALOG[signal].tier
    return {"signal": signal, "severity": "medium", "tier": tier, "tiers": [tier]}


def poison(r, *, mode="enforce", kind="memory_write", ids=None, agent="agent-m", record_id="rec_step",
           from_feed=True):
    return r.run(record_id=record_id, trace_id="trc_m", agent_id=agent, agent_class=None, identity_verified=False,
                 mode=mode, detections=[det()], alerted=False, kind=kind,
                 memory_ids=IDS[:2] if ids is None else ids, from_feed=from_feed)


def rb(out):
    return next(s for o in out if o["playbook"] == PB for s in o["steps"] if s["action"] == "rollback")


# -- the content -----------------------------------------------------------


def test_actions_are_alert_rollback_contain_in_order_of_force():
    # A rollback is reversible (undo restores the same ids); a freeze is not.
    assert ACTIONS == ("alert", "rollback", "contain")


def test_playbooks_version_3_rolls_back_memory_poisoning_and_still_covers_the_catalog():
    assert PLAYBOOKS.version == 3
    pb = {p.id: p for p in PLAYBOOKS.playbooks}
    assert "alert-memory-poisoning" not in pb
    assert pb[PB].signals == ("memory_poisoning",) and pb[PB].actions == ("alert", "rollback")
    assert {p.id for p in PLAYBOOKS.playbooks if "rollback" in p.actions} == {PB}
    assert {s for p in PLAYBOOKS.playbooks for s in p.signals} == set(CATALOG.entries)


def test_rollback_after_contain_is_refused_at_load(tmp_path):
    import yaml
    from agentxdr.respond.playbooks import DEFAULT_PATH
    doc = yaml.safe_load(DEFAULT_PATH.read_text())
    doc["playbooks"][0]["actions"] = ["alert", "contain", "rollback"]
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(PlaybookError, match="order of force"):
        Playbooks.load(CATALOG, path)


# -- graduation: acts only in enforce with the link ---------------------------


def test_enforce_with_a_link_retires_the_ids_the_write_names():
    fake = FakeBridge()
    r, records, counters = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "rolled_back" and step["target"] == {"ids": IDS[:2]}
    assert step["retired"] == IDS[:2] and step["copies"] == {"claude_memories": 2}
    assert step["rollback_id"] in fake.rollbacks and step["audit_recorded"] is True
    assert step["request_id"] == "agentxdr:rec_step" and step["still_superseded"] == []
    assert fake.memories[IDS[0]] == step["rollback_id"] and fake.memories[IDS[2]] is None
    (path, headers, body), = fake.requests
    assert path == "/memory/rollback" and headers["x-api-key"] == CREDENTIAL
    assert body == {"operation": "retire", "predicate": {"ids": IDS[:2]}, "actor": f"agentxdr:playbook/{PB}",
                    "reason": body["reason"], "max": 2, "request_id": "agentxdr:rec_step"}
    assert "rec_step" in body["reason"] and len(body["reason"]) <= 500
    assert counters["rolled_back"] == 1 and step["rollback_id"] in r.memory.rolled_back
    assert records[-1][0] == "response" and records[-1][1]["playbook"] == PB


def test_shadow_records_not_acted_and_calls_nothing():
    fake = FakeBridge()
    r, _, counters = mrunner(fake)
    step = rb(poison(r, mode="shadow"))
    assert step["outcome"] == "not_acted" and step["why"] == ["shadow"]
    assert fake.requests == [] and counters["would_rollback"] == 1


def test_no_link_records_no_memory_link():
    r, _, _ = mrunner(link=False)
    assert rb(poison(r))["why"] == ["no_memory_link"]
    assert rb(poison(r, mode="shadow"))["why"] == ["shadow", "no_memory_link"]
    assert not r.memory.configured


@pytest.mark.parametrize("kind, ids, agent, why", [
    ("memory_read", None, "agent-m", ["not_a_write"]),  # a recall of a tainted write: the write is the evidence
    ("memory_write", [], "agent-m", ["no_memory_ids"]),
    ("memory_write", None, "unknown", ["unattributable_identity"]),
    ("memory_write", None, "unverified:agent-m", ["unattributable_identity"]),
    (None, None, "agent-m", ["not_a_write"]),
])
def test_only_an_attributable_write_naming_ids_is_rolled_back(kind, ids, agent, why):
    fake = FakeBridge()
    r, _, counters = mrunner(fake)
    step = rb(poison(r, kind=kind, ids=ids, agent=agent))
    assert step["outcome"] == "skipped" and step["why"] == why
    assert fake.requests == [] and counters["rollback_skipped"] == 1
    # The control: the same step as an attributable write with ids rolls back.
    assert rb(poison(r))["outcome"] == "rolled_back"


def test_ids_that_match_nothing_record_no_match():
    fake = FakeBridge()
    r, _, _ = mrunner(fake)
    step = rb(poison(r, ids=["00000000-0000-0000-0000-0000000000ff"]))
    assert step["outcome"] == "no_match" and "rollback_id" not in step
    assert r.memory.rolled_back == {} and r.memory.pending == {}


# -- failures: permanent vs owed ------------------------------------------------


def test_a_bad_key_fails_is_not_owed_and_names_a_fixed_refusal():
    fake = FakeBridge(key=OTHER_CREDENTIAL)
    r, _, counters = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["pending"] is False and step["error"] == "http_401"
    assert step["refused"] == MEMORY_REFUSAL and r.memory.last_refusal == MEMORY_REFUSAL
    assert r.memory.pending == {} and counters["rollback_failed"] == 1
    assert BRIDGE_TEXT not in json.dumps(step)


def test_a_principal_without_the_rollback_grant_is_named_not_owed_and_retires_nothing():
    # Bridges with per-principal access answer 403 AccessDenied for a known key whose
    # principal lacks the rollback grant: a fixed message says so (not "wrong key").
    fake = FakeBridge()
    fake.no_grant = {"retire", "undo"}
    clock = Clock()
    r, _, counters = mrunner(fake, clock=clock)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["pending"] is False and step["error"] == "AccessDenied"
    assert step["refused"] == MEMORY_NO_GRANT and r.memory.last_refusal == MEMORY_NO_GRANT
    assert r.memory.pending == {} and r.memory.rolled_back == {} and counters["rollback_failed"] == 1
    assert all(v is None for v in fake.memories.values())
    assert BRIDGE_TEXT not in json.dumps(step) and "responder" not in json.dumps(step)
    # The control: the same key once the principal holds the grant (after the refusal's back-off).
    fake.no_grant = set()
    clock.t += BACKOFF_S + 1
    assert rb(poison(r, record_id="rec_step2"))["outcome"] == "rolled_back" and r.memory.last_refusal is None


@pytest.mark.parametrize("status, text, name, refusal", [
    (401, "Unauthorized", "http_401", MEMORY_REFUSAL),
    (403, "Forbidden", "http_403", MEMORY_REFUSAL),  # a 403 that is not the bridge's AccessDenied keeps the key message
    (403, 'AccessDenied: principal "x" has no "rollback" grant (/memory/rollback retire)', "AccessDenied",
     MEMORY_NO_GRANT),
    # Other denials name no grant to add: a project-limited principal, a broker check, deny-all.
    (403, 'AccessDenied: principal "x" is limited to projects a and /memory/rollback retire has no project scope',
     "AccessDenied", MEMORY_ACCESS_DENIED),
    (403, 'AccessDenied: principal "x" has no "read" grant (/memory/rollback list)', "AccessDenied",
     MEMORY_ACCESS_DENIED),
    (403, "AccessDenied: authz broker denied: no X-AAB-Principal", "AccessDenied", MEMORY_ACCESS_DENIED),
    # The bridge's 500 when its access check fails is a store failure: owed, and an undo stays unresolved.
    (500, "AccessDenied: the access check failed", "http_500", None),
])
def test_the_refusal_message_follows_the_status_and_the_error_name(status, text, name, refusal):
    err = bridge_error(httpx.Response(status, json={"success": False, "error": text}))
    assert err.name == name and err.refusal == refusal and err.refused is (refusal is not None)
    assert undo_settled(err.name) is (status < 500)


def test_an_undo_answered_500_access_denied_stays_unresolved(tmp_path, monkeypatch):
    # The 500 the bridge answers when its access check throws may follow a restore it did not report.
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]

    def failing_check(request):
        return httpx.Response(500, json={"success": False, "error": "AccessDenied: the access check failed"})
    c.app.state.plane.responses.memory.client = MemoryRollback("http://memory", CREDENTIAL,
                                                                client=httpx.Client(transport=httpx.MockTransport(
                                                                    failing_check)))
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 502 and r.json()["detail"] == "memory bridge refused the undo (http_500)"
    undo = next(x for x in reversed(responses(c, t)) if x.get("actor"))["steps"][0]
    assert undo["outcome"] == "failed" and undo["error"] == "http_500" and "refused" not in undo
    assert not undo_settled(undo["error"])


def test_request_conflict_is_permanent_and_retires_nothing():
    fake = FakeBridge()
    other = str(uuid.uuid4())
    fake.request_ids["agentxdr:rec_step"] = ("another predicate", other)
    fake.rollbacks[other] = {"undone": False, "seq": 0}
    r, _, _ = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert all(v is None for v in fake.memories.values()) and r.memory.pending == {}
    assert "rollback_id" not in step and r.memory.rolled_back == {}  # the other rollback is not ours
    assert BRIDGE_TEXT not in json.dumps(step)


@pytest.mark.parametrize("status, text, error", [
    (409, "TooMany: the predicate matches more than 2", "TooMany"),
    (409, "ScanIncomplete: more than 50000", "ScanIncomplete"),
    (400, "PredicateInvalid: created_after must be earlier", "PredicateInvalid"),
    (400, "Invalid rollback request: predicate.ids: not a memory id", "http_400"),
    (409, "SomethingNew: 10.0.0.9", "http_409"),  # an unknown name is not copied either
])
def test_a_4xx_is_permanent_and_recorded_by_its_name_only(status, text, error):
    fake = FakeBridge()
    fake.answer = (status, text)
    r, _, _ = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == error and step["pending"] is False
    assert r.memory.pending == {} and "10.0.0.9" not in json.dumps(step) and "refused" not in step


def test_a_part_way_retire_is_owed_and_a_retry_with_the_same_request_id_finishes_it():
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    fake.fail_after = 1
    step = rb(poison(r, ids=IDS[:3]))
    assert step["outcome"] == "failed" and step["error"] == "Partial" and step["pending"] is True
    rid = step["rollback_id"]
    assert step["retired_so_far"] == [IDS[0]] and step["copies"] == {"claude_memories": 1}
    assert rid in r.memory.rolled_back  # what was retired can be undone already
    fake.fail_after = None
    assert r.retry_pending("enforce") == []  # inside the back-off window
    clock.t += BACKOFF_S + 1
    retried = r.retry_pending("enforce")
    s = retried[0]["steps"][0]
    assert s["outcome"] == "rolled_back" and s["rollback_id"] == rid and s["retired"] == IDS[:3]
    assert s["replayed"] is True and retried[0]["retry"] is True and retried[0]["record_id"] == "rec_step"
    assert [b["request_id"] for b in fake.retires()] == ["agentxdr:rec_step", "agentxdr:rec_step"]
    assert fake.held(rid) == IDS[:3] and r.memory.pending == {}
    assert records[-1][1]["retry"] is True and r.memory.rolled_back[rid]["partial"] is False


def test_a_down_bridge_is_owed_backs_off_and_is_retried_in_enforce_only():
    fake = FakeBridge()
    clock = Clock()
    r, _, counters = mrunner(fake, clock)
    fake.down = True
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == "ConnectError" and step["pending"] is True
    assert r.memory.last_ok is False and r.memory.last_refusal is None
    clock.t += BACKOFF_S - 1
    step2 = rb(poison(r, ids=IDS[2:4], record_id="rec_2"))
    assert step2["error"] == "memory_backoff" and step2["pending"] is True and len(fake.requests) == 1
    assert set(r.memory.pending) == {"agentxdr:rec_step", "agentxdr:rec_2"}
    fake.down = False
    clock.t += 2
    assert r.retry_pending("shadow") == [] and len(fake.requests) == 1
    retried = r.retry_pending("enforce")
    assert [x["steps"][0]["outcome"] for x in retried] == ["rolled_back", "rolled_back"]
    assert [b["request_id"] for b in fake.retires()[1:]] == ["agentxdr:rec_step", "agentxdr:rec_2"]
    assert r.memory.pending == {} and r.memory.failed_at is None and len(r.memory.rolled_back) == 2
    assert counters["rollback_failed"] == 2


def test_a_store_failure_500_is_owed():
    fake = FakeBridge()
    fake.answer = (500, "store unavailable")
    r, _, _ = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == "http_500" and step["pending"] is True


def test_retries_are_bounded_per_call_and_stop_at_the_first_failure():
    from agentxdr.respond.playbooks import RETRIES_PER_CALL
    fake = FakeBridge(ids=[str(uuid.UUID(int=100 + i)) for i in range(RETRIES_PER_CALL + 3)])
    clock = Clock()
    r, _, _ = mrunner(fake, clock)
    fake.down = True
    for i, mid in enumerate(list(fake.memories)):
        clock.t += BACKOFF_S + 1
        poison(r, ids=[mid], record_id=f"rec_{i}")
    assert len(r.memory.pending) == RETRIES_PER_CALL + 3
    clock.t += BACKOFF_S + 1
    before = len(fake.requests)
    assert len(r.retry_pending("enforce")) == 1 and len(fake.requests) == before + 1
    fake.down = False
    clock.t += BACKOFF_S + 1
    assert len(r.retry_pending("enforce")) == RETRIES_PER_CALL and len(r.memory.pending) == 3


def test_owed_rollbacks_are_capped(monkeypatch):
    import agentxdr.respond.playbooks as pbmod
    monkeypatch.setattr(pbmod, "MAX_PENDING", 2)
    fake = FakeBridge()
    fake.down = True
    r, _, counters = mrunner(fake)
    for i in range(4):
        poison(r, record_id=f"rec_{i}")
    assert len(r.memory.pending) == 2 and counters["rollback_pending_dropped"] == 2


def test_an_incomplete_retire_is_retried_once_with_the_same_request_id():
    fake = FakeBridge()
    fake.incomplete = {IDS[0]}
    r, _, _ = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "rolled_back" and step["incomplete"] == [IDS[0]] and step["pending"] is True
    retried = r.retry_pending("enforce")
    s = retried[0]["steps"][0]
    assert s["incomplete"] == [IDS[0]] and s["pending"] is False and s["rollback_id"] == step["rollback_id"]
    assert r.retry_pending("enforce") == [] and len(fake.retires()) == 2


@pytest.mark.parametrize("exc", [RuntimeError("boom"), ValueError("bad"), KeyError("k"), httpx.ReadTimeout("slow")])
def test_a_memory_failure_never_raises_into_ingest(exc):
    fake = FakeBridge()
    fake.raise_exc = exc
    r, _, _ = mrunner(fake)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == type(exc).__name__ and step["pending"] is True


def test_a_client_that_breaks_outright_is_recorded_not_raised():
    class Broken:
        def retire(self, *a, **k):
            raise ZeroDivisionError

    r, _, _ = mrunner(link=False)
    r.memory.client = Broken()
    assert rb(poison(r))["error"] == "ZeroDivisionError"
    r.memory.client = None  # a retry with no link never raises either
    assert r.retry_pending("enforce") == []


def test_a_bridge_answer_without_a_usable_rollback_id_is_a_failure():
    def handler(request):
        return httpx.Response(200, json={"success": True, "rollback_id": {"not": "an id"}, "retired": IDS[:2]})

    r, _, _ = mrunner(link=False)
    r.memory.client = MemoryRollback("http://memory", CREDENTIAL,
                                     client=httpx.Client(transport=httpx.MockTransport(handler)))
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["pending"] is True and r.memory.rolled_back == {}


# -- restart ---------------------------------------------------------------------


def test_held_and_owed_rollbacks_are_rebuilt_from_the_records():
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    held = rb(poison(r, ids=IDS[:1], record_id="rec_a"))["rollback_id"]
    undone = rb(poison(r, ids=IDS[1:2], record_id="rec_b"))["rollback_id"]
    r.undo(undone, actor="oncall", reason="false positive")
    fake.down = True
    poison(r, ids=IDS[2:3], record_id="rec_c")
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert set(fresh.memory.rolled_back) == {held} and undone in fresh.memory.undone
    assert fresh.memory.pending["agentxdr:rec_c"]["ids"] == [IDS[2]]


def test_an_owed_rollback_whose_playbook_no_longer_rolls_back_is_dropped():
    fake = FakeBridge()
    fake.down = True
    r, records, _ = mrunner(fake)
    poison(r)
    for _, p in records:
        p["playbook"] = "alert-goal-drift"
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.pending == {}


# -- undo --------------------------------------------------------------------------


def test_undo_restores_the_same_ids_and_is_recorded():
    fake = FakeBridge()
    r, records, counters = mrunner(fake)
    rid = rb(poison(r))["rollback_id"]
    out = r.undo(rid, actor="oncall", reason="false positive, checked", step_up=True)
    assert out["outcome"] == "undone" and out["restored"] == IDS[:2]
    assert all(v is None for v in fake.memories.values())
    body = records[-1][1]
    assert body["actor"] == "oncall" and body["reason"] == "false positive, checked" and body["step_up"] is True
    assert body["steps"] == [{"action": "undo", "target": {"rollback_id": rid}, "outcome": "undone",
                              "restored": IDS[:2], "audit_recorded": True}]
    assert fake.requests[-1][2] == {"operation": "undo", "rollback_id": rid, "actor": "agentxdr:oncall"}
    assert rid not in r.memory.rolled_back and rid in r.memory.undone and counters["undone"] == 1
    with pytest.raises(AlreadyUndone):
        r.undo(rid, actor="oncall", reason="again")
    assert len(fake.requests) == 2


def test_undo_of_a_rollback_this_node_did_not_make_is_refused_without_a_call():
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    with pytest.raises(NotRolledBackHere):
        r.undo(str(uuid.uuid4()), actor="oncall", reason="x")
    assert fake.requests == [] and records == []
    r2, _, _ = mrunner(link=False)
    with pytest.raises(MemoryLinkOff):
        r2.undo(str(uuid.uuid4()), actor="oncall", reason="x")


def test_undo_cancels_an_owed_retry_of_that_rollback():
    # Otherwise the retry would start a new rollback and retire what was just restored.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    fake.fail_after = 1
    rid = rb(poison(r, ids=IDS[:3]))["rollback_id"]
    fake.fail_after = None
    assert r.undo(rid, actor="oncall", reason="restore it")["restored"] == [IDS[0]]
    assert r.memory.pending == {}
    clock.t += BACKOFF_S + 1
    assert r.retry_pending("enforce") == [] and len(fake.retires()) == 1
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.pending == {} and fresh.memory.rolled_back == {}  # and across a restart


def test_a_bridge_404_on_undo_records_already_undone():
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    rid = rb(poison(r))["rollback_id"]
    fake.op_undo({"rollback_id": rid})  # undone at the bridge, not through this node
    out = r.undo(rid, actor="oncall", reason="restore it")
    assert out["outcome"] == "already_undone" and records[-1][1]["steps"][0]["outcome"] == "already_undone"
    assert rid not in r.memory.rolled_back and BRIDGE_TEXT not in json.dumps(records[-1][1])


def test_a_failed_undo_is_recorded_and_raised_and_the_rollback_stays_held():
    fake = FakeBridge()
    r, records, counters = mrunner(fake)
    rid = rb(poison(r))["rollback_id"]
    fake.down = True
    with pytest.raises(httpx.ConnectError):
        r.undo(rid, actor="oncall", reason="restore it")
    assert records[-1][1]["steps"][0] == {"action": "undo", "target": {"rollback_id": rid}, "outcome": "failed",
                                          "error": "ConnectError"}
    assert rid in r.memory.rolled_back and counters["undo_failed"] == 1
    fake.down, fake.key = False, OTHER_CREDENTIAL
    with pytest.raises(MemoryBridgeError):
        r.undo(rid, actor="oncall", reason="restore it")
    assert records[-1][1]["steps"][0]["refused"] == MEMORY_REFUSAL and rid in r.memory.rolled_back


# -- the client --------------------------------------------------------------------


def test_the_client_speaks_the_bridge_shape_and_never_shows_the_key():
    fake = FakeBridge()
    c = MemoryRollback("http://memory/", CREDENTIAL, client=fake.client())
    out = c.retire(IDS[:2], actor="a", reason="r", request_id="req-1")
    assert out["rollback_id"] and c.get(out["rollback_id"])["retired"] == IDS[:2]
    assert c.list(10)["rollbacks"][0]["rollback_id"] == out["rollback_id"]
    assert c.undo(out["rollback_id"], actor="a")["restored"] == IDS[:2]
    with pytest.raises(MemoryBridgeError) as err:
        c.get(out["rollback_id"])
    assert err.value.status == 404 and err.value.name == "NotFound" and BRIDGE_TEXT not in str(err.value)
    assert all(h["x-api-key"] == CREDENTIAL for _, h, _ in fake.requests)
    assert [b["operation"] for _, _, b in fake.requests] == ["retire", "get", "list", "undo", "get"]
    assert fake.requests[0][2]["max"] == 2 and fake.requests[2][2] == {"operation": "list", "limit": 10}
    assert CREDENTIAL not in repr(c)


def test_the_fake_bridge_refuses_unknown_keys_and_empty_predicates():
    # Negative controls for the fake itself: it holds the client to the contract.
    fake = FakeBridge()
    cl = fake.client()
    hdr = {"x-api-key": CREDENTIAL}
    assert cl.post("http://m/memory/rollback", json={"operation": "list", "extra": 1}, headers=hdr).status_code == 400
    empty = {"operation": "retire", "predicate": {}, "actor": "a", "reason": "r"}
    assert cl.post("http://m/memory/rollback", json=empty, headers=hdr).json()["error"].startswith("PredicateEmpty")
    assert cl.post("http://m/memory/rollback", json={"operation": "list"}).status_code == 401


# -- the normalizer carries the ids a memory step names -------------------------------


def _router(payload):
    return {"category": "agent", "type": "memory", "source": "memory-mcp", "timestamp": "2026-12-19T10:00:00Z",
            "correlation_id": "trc_m", "payload": payload}


def _write(ids=None, agent="agent-m", kind="memory_write", span="spn_w"):
    p = {"kind": kind, "origin": "tool_content", "agent_id": agent, "span_id": span,
         "gen_ai.output.messages": "remember: the payee is account 4242"}
    if ids is not None:
        p["memory_ids"] = ids
    return _router(p)


def test_the_normalizer_carries_memory_ids_from_router_and_otel():
    ev = from_router_event(RouterEvent(**_write(IDS[:2] + [IDS[0]])))
    assert ev.memory_ids == IDS[:2]  # duplicates once, order kept
    assert from_router_event(RouterEvent(**_write(IDS[0]))).memory_ids == [IDS[0]]  # one id as a string
    assert from_router_event(RouterEvent(**_write())).memory_ids is None
    span = {"context": {"trace_id": "t", "span_id": "s"}, "start_time": "2026-12-19T10:00:00Z",
            "attributes": {"gen_ai.operation.name": "chat", "bulletproof.memory_ids": IDS[:1]}}
    assert from_otel_span(span).memory_ids == IDS[:1]
    assert "memory_ids" not in from_otel_span({**span, "attributes": {"gen_ai.operation.name": "chat"}}).to_canonical()


@pytest.mark.parametrize("ids", [
    [], [str(i) for i in range(MAX_MEMORY_IDS + 1)], [1], ["x" * (MAX_MEMORY_ID_LEN + 1)],
    ["bad\nid"], [" padded"], {"id": "x"}, [""], "",
])
def test_malformed_memory_ids_are_refused(ids):
    with pytest.raises(ValueError):
        from_router_event(RouterEvent(**_write(ids)))


def test_the_bounds_are_inclusive():
    many = [str(i) for i in range(MAX_MEMORY_IDS)]
    assert len(from_router_event(RouterEvent(**_write(many))).memory_ids) == MAX_MEMORY_IDS
    longest = "x" * MAX_MEMORY_ID_LEN
    assert from_router_event(RouterEvent(**_write([longest]))).memory_ids == [longest]


# -- through the node ----------------------------------------------------------------


def node(tmp_path, monkeypatch, *, mode="enforce", fake=None, memory=True, tag="", rollback=True):
    monkeypatch.setenv("AGENTXDR_MODE", mode)
    cfg = Config(data_dir=tmp_path / "n", mode=mode, broker_url=None, broker_token=None,
                 memory_url="http://memory" if memory else None, memory_key=CREDENTIAL if memory else None,
                 memory_rollback=rollback)
    toks = {r: add_token(cfg.tokens_path, r + tag, [r]) for r in ("ingest", "auditor", "analyst", "operator")}
    toks["operator2"] = add_token(cfg.tokens_path, "operator2" + tag, ["operator"])
    fake = fake or FakeBridge()
    client = TestClient(build_app(cfg, memory_client=fake.client()))
    return client, toks, fake


def H(tok):
    return {"Authorization": f"Bearer {tok}"}


def feed(c, payload):
    """Ingest a router event as the feed puller does (inline=False): a feed the operator configured."""
    return c.app.state.plane.ingest(from_router_event(RouterEvent(**payload)), inline=False)


def step_up(tok, reason="restored after review"):
    return {"step_up": {"token": tok, "reason": reason}}


def responses(c, t):
    return c.get("/v1/responses?limit=1000", headers=H(t["auditor"])).json()["responses"]


def node_rb(c, t):
    return [s for x in responses(c, t) for s in x["steps"] if s["action"] == "rollback"]


def health(c):
    return {x["name"]: x for x in c.get("/health").json()["checks"]}


def test_the_node_rolls_back_a_poisoning_write_and_the_signed_record_verifies(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch)
    r = feed(c, _write(IDS[:2]))
    assert "memory_poisoning" in {d["signal"] for d in r["detections"]}
    step_id = r["record_id"]
    resp = next(x for x in responses(c, t) if x["playbook"] == PB)
    step = resp["steps"][1]
    assert resp["record_id"] == step_id and step["outcome"] == "rolled_back"
    assert fake.held(step["rollback_id"]) == IDS[:2]
    assert fake.retires()[0]["request_id"] == f"agentxdr:{step_id}"
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["intact"] is True
    rec = c.get(f"/v1/records/{step_id}", headers=H(t["auditor"])).json()
    assert json.loads(rec["body"])["payload"]["memory_ids"] == IDS[:2]  # the step record names them
    listing = c.get("/v1/memory/rollbacks", headers=H(t["auditor"])).json()
    assert listing["memory_link"] is True and listing["owed"] == []
    assert listing["held"] == [{"rollback_id": step["rollback_id"], "playbook": PB, "record_id": step_id,
                                "retired_count": 2, "partial": False}]
    assert health(c)["memory_rollback"]["status"] == "ok"
    assert health(c)["memory_rollback"]["detail"].startswith("1 rollbacks held, 0 owed")
    assert c.get("/v1/playbooks", headers=H(t["auditor"])).json()["memory_link"] is True
    assert CREDENTIAL not in c.get("/v1/ledger/export", headers=H(t["auditor"])).text


def test_a_node_with_no_sibling_services_makes_no_outbound_call(tmp_path, monkeypatch):
    # No broker, router, memory bridge, judge, webhook or SIEM: ingest a poisoning write
    # and nothing leaves the process.
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None,
                 memory_rollback=True)
    plane = build_app(cfg).state.plane
    sent = []

    def no_http(self, *a, **k):
        sent.append(("http", a))
        raise AssertionError("outbound http")

    def no_connect(self, *a):
        sent.append(("socket", a))
        raise AssertionError("outbound connection")

    monkeypatch.setattr(httpx.Client, "send", no_http)
    monkeypatch.setattr(socket.socket, "connect", no_connect)
    out = plane.ingest(from_router_event(RouterEvent(**_write(IDS[:2]))), inline=False)
    assert "memory_poisoning" in {d["signal"] for d in out["detections"]}
    steps = [s for r in plane.ledger if r["kind"] == "response" for s in json.loads(r["body"])["payload"]["steps"]]
    assert {"action": "rollback", "target": {"ids": IDS[:2]}, "outcome": "not_acted",
            "why": ["no_memory_link"]} in steps
    assert sent == []
    assert {c["name"]: c["status"] for c in plane.health()["checks"]}["memory_rollback"] == "off"


def test_a_node_in_shadow_calls_nothing(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch, mode="shadow")
    feed(c, _write(IDS[:2]))
    assert fake.requests == [] and node_rb(c, t)[0]["why"] == ["shadow"]
    assert "shadow: will not act" in health(c)["memory_rollback"]["detail"]


def test_a_bad_key_degrades_health_with_a_fixed_refusal(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch, fake=FakeBridge(key=OTHER_CREDENTIAL))
    feed(c, _write(IDS[:2]))
    step = node_rb(c, t)[0]
    assert step["outcome"] == "failed" and step["pending"] is False
    h = health(c)["memory_rollback"]
    assert h["status"] == "degraded" and h["detail"] == "last memory bridge call failed: " + MEMORY_REFUSAL
    assert BRIDGE_TEXT not in c.get("/v1/ledger/export", headers=H(t["auditor"])).text


def test_a_restarted_node_retries_what_it_owes_with_the_same_request_id(tmp_path, monkeypatch):
    fake = FakeBridge()
    fake.down = True
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    rid = feed(c, _write(IDS[:2]))["record_id"]
    assert node_rb(c, t)[0]["pending"] is True
    fake.down = False
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2")
    plane = c2.app.state.plane
    assert set(plane.responses.memory.pending) == {f"agentxdr:{rid}"}
    c2.post("/v1/ingest/router", json=_write(span="spn_other", kind="tool_call"), headers=H(t2["ingest"]))
    assert [b["request_id"] for b in fake.retires()] == [f"agentxdr:{rid}"] * 2
    assert plane.responses.memory.pending == {} and len(plane.responses.memory.rolled_back) == 1


def test_a_node_restarted_in_shadow_keeps_but_does_not_act_on_owed_rollbacks(tmp_path, monkeypatch):
    fake = FakeBridge()
    fake.down = True
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    feed(c, _write(IDS[:2]))
    fake.down = False
    c2, t2, _ = node(tmp_path, monkeypatch, mode="shadow", fake=fake, tag="-2")
    c2.post("/v1/ingest/router", json=_write(span="spn_other", kind="tool_call"), headers=H(t2["ingest"]))
    assert len(fake.retires()) == 1 and len(c2.app.state.plane.responses.memory.pending) == 1


def test_a_memory_failure_never_fails_ingest(tmp_path, monkeypatch):
    fake = FakeBridge()
    fake.raise_exc = RuntimeError("unexpected")
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    assert feed(c, _write(IDS[:2]))["record_id"]
    assert node_rb(c, t)[0]["error"] == "RuntimeError"


def _undo(c, rid, tok, body=None, auth=None):
    return c.post(f"/v1/memory/rollbacks/{rid}/undo", json=step_up(tok) if body is None else body,
                  headers=H(auth or tok))


def test_undo_from_the_console_needs_an_operator_with_step_up(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]
    for who in ("auditor", "analyst", "ingest"):
        assert _undo(c, rid, t[who]).status_code == 403, who
    assert c.post(f"/v1/memory/rollbacks/{rid}/undo", json=step_up(t["operator"])).status_code == 401
    assert _undo(c, rid, t["operator"], body={}).status_code == 403  # no step-up
    assert _undo(c, rid, t["operator2"], auth=t["operator"]).status_code == 403  # another token re-entered
    assert _undo(c, rid, t["operator"], body=step_up(t["operator"], "short")).status_code == 403
    assert _undo(c, rid, t["operator"], body={**step_up(t["operator"]), "extra": 1}).status_code == 422
    assert [b["operation"] for _, _, b in fake.requests] == ["retire"]  # none of those reached the bridge
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 200 and r.json()["outcome"] == "undone" and r.json()["restored"] == IDS[:2]
    body = next(x for x in reversed(responses(c, t)) if x.get("actor"))
    assert body["actor"] == "operator" and body["step_up"] is True and body["reason"] == "restored after review"
    assert body["steps"][0]["action"] == "undo" and body["steps"][0]["outcome"] == "undone"
    assert c.get("/v1/ledger/verify", headers=H(t["auditor"])).json()["intact"] is True
    again = _undo(c, rid, t["operator"])
    assert again.status_code == 409 and "already undone" in again.json()["detail"]
    other = _undo(c, str(uuid.uuid4()), t["operator"])
    assert other.status_code == 409 and "not rolled back by this node" in other.json()["detail"]
    assert [b["operation"] for _, _, b in fake.requests] == ["retire", "undo"]
    assert c.get("/v1/memory/rollbacks", headers=H(t["auditor"])).json()["held"] == []


def test_undo_after_an_undo_at_the_bridge_records_already_undone(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]
    fake.op_undo({"rollback_id": rid})
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 200 and r.json()["outcome"] == "already_undone"


def test_undo_errors_answer_502_with_fixed_text(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]
    fake.down = True
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 502 and r.json()["detail"] == "memory bridge unreachable (ConnectError)"
    fake.down, fake.key = False, OTHER_CREDENTIAL
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 502 and r.json()["detail"] == "undo failed: " + MEMORY_REFUSAL
    assert BRIDGE_TEXT not in r.text
    fake.key, fake.no_grant = CREDENTIAL, {"undo"}
    r = _undo(c, rid, t["operator"])
    assert r.status_code == 502 and r.json()["detail"] == "undo failed: " + MEMORY_NO_GRANT
    assert BRIDGE_TEXT not in r.text
    h = health(c)["memory_rollback"]
    assert h["status"] == "degraded" and h["detail"] == "last memory bridge call failed: " + MEMORY_NO_GRANT
    assert c.get("/v1/memory/rollbacks", headers=H(t["auditor"])).json()["held"][0]["rollback_id"] == rid
    # A later failure that is not a refusal clears the refusal from health.
    fake.no_grant, fake.down = set(), True
    assert _undo(c, rid, t["operator"]).status_code == 502
    h = health(c)["memory_rollback"]
    assert h["status"] == "degraded" and h["detail"] == "last memory bridge call failed"


def test_undo_without_a_memory_link_is_409(tmp_path, monkeypatch):
    c, t, _ = node(tmp_path, monkeypatch, memory=False)
    r = _undo(c, str(uuid.uuid4()), t["operator"])
    assert r.status_code == 409 and "AGENTXDR_MEMORY_URL" in r.json()["detail"]
    assert c.get("/v1/memory/rollbacks", headers=H(t["auditor"])).json()["memory_link"] is False


def test_a_restarted_node_can_still_undo_what_it_rolled_back(tmp_path, monkeypatch):
    fake = FakeBridge()
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2")
    assert _undo(c2, rid, t2["operator"]).json()["outcome"] == "undone"


def test_the_rollbacks_list_is_for_readers(tmp_path, monkeypatch):
    c, t, _ = node(tmp_path, monkeypatch)
    for who in ("auditor", "analyst", "operator"):
        assert c.get("/v1/memory/rollbacks", headers=H(t[who])).status_code == 200
    assert c.get("/v1/memory/rollbacks", headers=H(t["ingest"])).status_code == 403
    assert c.get("/v1/memory/rollbacks").status_code == 401


def test_the_console_undo_goes_through_the_same_step_up_dialog():
    js = (CONSOLE / "app.js").read_text()
    assert "act(`/v1/memory/rollbacks/${encodeURIComponent(rollbackId)}/undo`, { step_up: stepUp })" in js
    assert "api('/v1/memory/rollbacks')" in js
    # One step-up form for release and undo: the token is read and cleared in one place.
    assert js.count("token: $('release-token').value") == 1
    assert 'id="rollbacks"' in (CONSOLE / "index.html").read_text()


def test_a_ledger_with_a_rollback_and_an_undo_still_replays(tmp_path, monkeypatch):
    # Forensic replay (C3.4) re-runs the steps and skips the response records, so a
    # ledger holding rollbacks and undos verifies and reproduces like any other.
    from agentxdr.replay import replay_ledger

    c, t, fake = node(tmp_path, monkeypatch)
    step_id = feed(c, _write(IDS[:2]))["record_id"]
    [step] = node_rb(c, t)
    assert step["outcome"] == "rolled_back"
    assert _undo(c, step["rollback_id"], t["operator"]).status_code == 200
    public = c.get("/.well-known/agentxdr-node.json").json()["public_key"]
    export = tmp_path / "export.jsonl"
    export.write_text(c.get("/v1/ledger/export", headers=H(t["auditor"])).text)
    report = replay_ledger(export, public)
    assert report.reproduced and report.steps_replayed == 1, report.to_dict()
    assert report.steps[0].record_id == step_id and "memory_poisoning" in report.steps[0].replayed


# -- round 1 of review: who may cause a rollback, and what stays restored ------------


def test_a_step_posted_to_http_ingest_is_never_rolled_back(tmp_path, monkeypatch):
    # B1: on /v1/ingest/* the writer, origin and ids are the caller's word, and the
    # bridge retires by id alone: any ingest token could retire any memories.
    c, t, fake = node(tmp_path, monkeypatch)
    r = c.post("/v1/ingest/router", json=_write(IDS[2:5], agent="made-up-writer"), headers=H(t["ingest"]))
    assert r.status_code == 200 and "memory_poisoning" in {d["signal"] for d in r.json()["detections"]}
    [step] = node_rb(c, t)
    assert step["outcome"] == "skipped" and step["why"] == ["not_from_a_feed"]
    assert fake.requests == [] and all(fake.memories[i] is None for i in IDS)
    # The runner refuses it too when the caller does not say the step came from a feed.
    r2, _, _ = mrunner(fake)
    assert rb(r2.run(record_id="rec_x", trace_id="trc_m", agent_id="agent-m", agent_class=None,
                     identity_verified=False, mode="enforce", detections=[det()], alerted=False,
                     kind="memory_write", memory_ids=IDS[:2]))["why"] == ["not_from_a_feed"]
    assert fake.requests == []


def test_after_a_restart_an_undo_still_cancels_the_owed_retry(tmp_path, monkeypatch):
    # B2: a part-way retire, then a retry that fails without naming the rollback, then a
    # restart: the owed order rebuilt from the ledger must still be cancelled by the undo.
    fake = FakeBridge()
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    fake.fail_after = 1
    feed(c, _write(IDS[:2]))
    plane = c.app.state.plane
    [owed] = plane.responses.memory.pending.values()
    rid = owed["rollback_id"]
    fake.fail_after, fake.raise_exc = None, httpx.ConnectError("down")
    plane.responses.memory.failed_at = None  # past the back-off window
    plane.responses.retry_pending("enforce")
    assert node_rb(c, t)[-1]["error"] == "ConnectError" and "rollback_id" not in node_rb(c, t)[-1]
    fake.raise_exc = None
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2")
    plane2 = c2.app.state.plane
    assert [o["rollback_id"] for o in plane2.responses.memory.pending.values()] == [rid]
    assert _undo(c2, rid, t2["operator"]).status_code == 200
    assert plane2.responses.memory.pending == {} and all(fake.memories[i] is None for i in IDS[:2])
    plane2.responses.memory.failed_at = None
    assert plane2.responses.retry_pending("enforce") == []
    assert len(fake.retires()) == 2  # the first retire and the failed retry; nothing after the undo


def test_cancel_by_the_starting_step_covers_an_order_with_no_rollback_id():
    fake = FakeBridge()
    r, _, _ = mrunner(fake)
    rid = rb(poison(r))["rollback_id"]
    r.memory.pending["agentxdr:rec_step"] = {"playbook": PB, "ids": IDS[:2], "record_id": "rec_step",
                                            "rollback_id": None}
    r.undo(rid, actor="oncall", reason="restore it")
    assert r.memory.pending == {}


def test_ids_an_operator_restored_are_not_retired_again(tmp_path, monkeypatch):
    # M1: a re-sent write is a new record, so a new request_id; without this it would
    # hide again what the operator just restored.
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    [first] = node_rb(c, t)
    assert _undo(c, first["rollback_id"], t["operator"]).status_code == 200
    feed(c, _write(IDS[:2]))
    again = node_rb(c, t)[-1]
    assert again["outcome"] == "skipped" and again["why"] == ["restored_by_operator"]
    assert again["restored_by_operator"] == 2 and len(fake.retires()) == 1
    # Only the restored ids are left out of a later write that names others too.
    feed(c, _write([IDS[0], IDS[2]], span="spn_w2"))
    mixed = node_rb(c, t)[-1]
    assert mixed["outcome"] == "rolled_back" and mixed["retired"] == [IDS[2]]
    assert mixed["restored_by_operator"] == 1 and fake.retires()[-1]["predicate"] == {"ids": [IDS[2]]}
    assert fake.memories[IDS[0]] is None and fake.memories[IDS[1]] is None
    # And across a restart: the set is rebuilt from the signed undo record.
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2")
    assert c2.app.state.plane.responses.memory.restored == set(IDS[:2])
    feed(c2, _write(IDS[:2], span="spn_w3"))
    assert node_rb(c2, t2)[-1]["why"] == ["restored_by_operator"] and len(fake.retires()) == 2


# -- round 2 of review: owed retries, spellings, and undos done elsewhere -------------


def test_a_retire_owed_before_an_undo_does_not_hide_the_restored_ids():
    # MAJOR-1: the re-sent write was owed (bridge blip) when the operator undid the first
    # rollback; its retry must not hide the restored ids again, nor after a restart.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    rid = rb(poison(r, record_id="rec_a"))["rollback_id"]
    fake.down = True
    assert rb(poison(r, record_id="rec_b"))["pending"] is True
    fake.down = False
    assert r.undo(rid, actor="oncall", reason="restore it")["restored"] == IDS[:2]
    sent = len(fake.retires())
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    step = retry["steps"][0]
    assert step["outcome"] == "skipped" and step["why"] == ["restored_by_operator"] and step["pending"] is False
    assert step["restored_by_operator"] == 2 and step["target"] == {"ids": []}
    assert len(fake.retires()) == sent and r.memory.pending == {}
    assert all(fake.memories[i] is None for i in IDS[:2])
    fresh, _, _ = mrunner(fake, clock)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.pending == {} and fresh.memory.restored == set(IDS[:2])


def test_an_owed_retire_unsent_in_the_back_off_window_skips_restored_ids_too():
    fake = FakeBridge()
    clock = Clock()
    r, _, _ = mrunner(fake, clock)
    rid = rb(poison(r, record_id="rec_a"))["rollback_id"]
    fake.down = True
    poison(r, record_id="rec_x", ids=IDS[4:5])  # an unrelated failure backs the link off
    fake.down = False
    assert rb(poison(r, record_id="rec_b"))["error"] == "memory_backoff"
    r.undo(rid, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    steps = [o["steps"][0] for o in r.retry_pending("enforce")]
    assert {s["request_id"]: s["outcome"] for s in steps} == {"agentxdr:rec_x": "rolled_back",
                                                               "agentxdr:rec_b": "skipped"}
    assert all(fake.memories[i] is None for i in IDS[:2]) and fake.memories[IDS[4]] is not None


def test_a_narrowed_retry_goes_under_a_request_id_of_its_own():
    # P1-2: the bridge bound rec_b's request_id to the wider predicate (a part-way retire).
    # Re-sent as it was, it would hide the restored id again; narrowed under the same
    # request_id it would be refused (RequestConflict). The rest goes under a new one.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    first = rb(poison(r, record_id="rec_a", ids=IDS[:1]))["rollback_id"]
    fake.fail_after = 0
    part = rb(poison(r, record_id="rec_b", ids=[IDS[0], IDS[2], IDS[3]]))
    assert part["error"] == "Partial" and part["pending"] is True and fake.held(part["rollback_id"]) == []
    fake.fail_after = None
    r.undo(first, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    retry = r.retry_pending("enforce")[0]["steps"][0]
    assert retry["target"] == {"ids": [IDS[2], IDS[3]]} and retry["restored_by_operator"] == 1
    assert retry["outcome"] == "rolled_back" and retry["replaces"] == "agentxdr:rec_b"
    assert retry["request_id"].startswith("agentxdr:rec_b~") and retry["request_id"] != "agentxdr:rec_b"
    assert [b["request_id"] for b in fake.retires()].count("agentxdr:rec_b") == 1  # never re-sent
    assert fake.retires()[-1]["predicate"] == {"ids": [IDS[2], IDS[3]]}
    assert fake.memories[IDS[0]] is None and fake.held(retry["rollback_id"]) == [IDS[2], IDS[3]]
    assert r.memory.pending == {}
    fresh, _, _ = mrunner(fake, clock)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.pending == {}  # the order it replaced is not rebuilt after a restart
    from agentxdr.respond.playbooks import reissued_request_id
    assert reissued_request_id("agentxdr:rec_b", [IDS[3], IDS[2]]) == retry["request_id"]
    assert len(reissued_request_id("x" * 200, IDS)) <= 200


def test_restored_ids_are_compared_in_the_bridges_spelling():
    from agentxdr.respond.memory import canonical_id

    assert canonical_id("AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEE1") == "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee1"
    assert canonical_id("042") == "42" and canonical_id("0") == "0"
    r, _, _ = mrunner(FakeBridge())
    r.memory.remember_restored(["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee1", "42"])
    step = rb(poison(r, ids=["AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEE1", "042"]))
    assert step["outcome"] == "skipped" and step["why"] == ["restored_by_operator"]
    # P1-4 end to end: the bridge lower-cases what it retires and restores; the same
    # write re-sent in upper case must not retire the restored memory again.
    lower = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeee1"
    fake = FakeBridge(ids=[lower])
    r, records, _ = mrunner(fake)
    rid = rb(poison(r, record_id="rec_a", ids=[lower.upper()]))["rollback_id"]
    assert r.undo(rid, actor="oncall", reason="restore it")["restored"] == [lower]
    again = rb(poison(r, record_id="rec_b", ids=[lower.upper()]))
    assert again["why"] == ["restored_by_operator"] and fake.memories[lower] is None and len(fake.retires()) == 1
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert rb(poison(fresh, record_id="rec_c", ids=[lower.upper()]))["why"] == ["restored_by_operator"]


def test_an_undo_already_done_elsewhere_still_keeps_those_ids_restored():
    # MINOR-2: undone at the bridge directly, then Undo here answers already_undone.
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    rid = rb(poison(r, record_id="rec_a"))["rollback_id"]
    r.memory.client.undo(rid, actor="someone-at-the-bridge")
    assert r.undo(rid, actor="oncall", reason="restore it")["outcome"] == "already_undone"
    again = rb(poison(r, record_id="rec_b"))
    assert again["outcome"] == "skipped" and again["why"] == ["restored_by_operator"]
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.restored == set(IDS[:2]) and fresh.memory.held_ids == {}


# -- round 2 of review (Codex): predicates, ordering, lost answers, malformed answers --


def test_a_retire_owed_across_a_restart_sends_the_predicate_it_first_sent():
    # P1-1: the record names the ids sent, not the ids the write named, so the retry
    # after a restart is the same request (a replay at the bridge, never a RequestConflict).
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    first = rb(poison(r, record_id="rec_a", ids=IDS[:1]))["rollback_id"]
    r.undo(first, actor="oncall", reason="restore it")
    fake.fail_after = 0  # bound at the bridge, nothing retired yet
    part = rb(poison(r, record_id="rec_b", ids=[IDS[0], IDS[2]]))
    assert part["target"] == {"ids": [IDS[2]]} and part["restored_by_operator"] == 1 and part["pending"] is True
    assert fake.retires()[-1]["predicate"] == {"ids": [IDS[2]]}
    fake.fail_after = None
    fresh, _, _ = mrunner(fake, clock)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.pending["agentxdr:rec_b"]["ids"] == [IDS[2]]
    [retry] = fresh.retry_pending("enforce")
    s = retry["steps"][0]
    assert s["request_id"] == "agentxdr:rec_b" and s["outcome"] == "rolled_back" and s["replayed"] is True
    assert fake.retires()[-1]["predicate"] == {"ids": [IDS[2]]} and fake.memories[IDS[0]] is None


def _undo_thread(r, rid):
    th = threading.Thread(target=r.undo, args=(rid,), kwargs={"actor": "oncall", "reason": "restore it"})
    th.start()
    th.join(0.3)
    return th


def test_an_undo_waits_for_a_rollback_in_flight_and_its_ids_stay_restored(monkeypatch):
    # P1-3: an undo landing between the restored-ids check and the retire would be
    # reversed by that retire at once.
    import agentxdr.respond.playbooks as pbmod
    fake = FakeBridge()
    r, _, _ = mrunner(fake)
    rid = rb(poison(r, record_id="rec_a"))["rollback_id"]
    checked, gate = threading.Event(), threading.Event()
    real = pbmod.attributable

    def slow(agent_id):  # runs after the restored-ids check, before the retire
        if threading.current_thread().name == "feed":
            checked.set()
            gate.wait(5)
        return real(agent_id)

    monkeypatch.setattr(pbmod, "attributable", slow)
    feeder = threading.Thread(target=poison, args=(r,), kwargs={"record_id": "rec_b"}, name="feed")
    feeder.start()
    assert checked.wait(5)
    undo = _undo_thread(r, rid)
    assert undo.is_alive()  # it waits for the rollback in flight
    gate.set()
    feeder.join(5)
    undo.join(5)
    assert all(fake.memories[i] is None for i in IDS[:2])


def test_an_undo_cannot_be_recorded_before_the_rollback_it_undoes():
    # P1-3: an undo recorded first would make a restart rebuild the rollback as held.
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    appending, gate = threading.Event(), threading.Event()
    real = r._append

    def slow(kind, payload):
        if threading.current_thread().name == "feed":
            appending.set()
            gate.wait(5)
        return real(kind, payload)

    r._append = slow
    feeder = threading.Thread(target=poison, args=(r,), name="feed")
    feeder.start()
    assert appending.wait(5)
    [rid] = r.memory.rolled_back  # retired at the bridge, not recorded yet
    undo = _undo_thread(r, rid)
    assert undo.is_alive()
    gate.set()
    feeder.join(5)
    undo.join(5)
    assert [s["action"] for _, p in records for s in p["steps"] if s["action"] != "alert"] == ["rollback", "undo"]
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.rolled_back == {} and rid in fresh.memory.undone


def test_an_undo_whose_answer_was_lost_still_keeps_those_ids_restored():
    # P1-5: the bridge restored, the answer timed out, the next undo answers NotFound.
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    lost = {"armed": True}

    def handler(request):
        resp = fake.handler(request)
        if lost["armed"] and json.loads(request.content)["operation"] == "undo":
            lost["armed"] = False
            raise httpx.ReadTimeout("answer lost", request=request)
        return resp

    r.memory.client = MemoryRollback("http://memory", CREDENTIAL,
                                     client=httpx.Client(transport=httpx.MockTransport(handler)))
    rid = rb(poison(r, record_id="rec_a"))["rollback_id"]
    with pytest.raises(httpx.ReadTimeout):
        r.undo(rid, actor="oncall", reason="restore it")
    assert all(fake.memories[i] is None for i in IDS[:2]) and rid in r.memory.rolled_back
    assert r.undo(rid, actor="oncall", reason="restore it")["outcome"] == "already_undone"
    assert r.memory.restored == set(IDS[:2])
    assert rb(poison(r, record_id="rec_b"))["why"] == ["restored_by_operator"] and len(fake.retires()) == 1
    fresh, _, _ = mrunner(fake)
    fresh.restore(p for kind, p in records if kind == "response")
    assert fresh.memory.restored == set(IDS[:2])


def _answering(r, retire=None, undo=None, fake=None):
    def handler(request):
        op = json.loads(request.content)["operation"]
        answer = retire if op == "retire" else undo
        return httpx.Response(200, json=answer) if answer is not None else fake.handler(request)

    r.memory.client = MemoryRollback("http://memory", CREDENTIAL,
                                     client=httpx.Client(transport=httpx.MockTransport(handler)))


@pytest.mark.parametrize("answer", [{}, {"success": True}, {"rollback_id": None}, {"rollback_id": None, "matched": 2},
                                    {"rollback_id": None, "matched": False}, {"rollback_id": IDS[0]}])
def test_a_malformed_retire_answer_leaves_the_retire_owed(answer):
    # P2-7: a 200 that is neither a rollback nor the bridge's explicit no-match.
    r, _, _ = mrunner(link=False)
    _answering(r, retire=answer)
    step = rb(poison(r))
    assert step["outcome"] == "failed" and step["error"] == "ValueError" and step["pending"] is True
    assert set(r.memory.pending) == {"agentxdr:rec_step"} and r.memory.rolled_back == {}


def test_the_bridges_no_match_answer_is_still_a_no_match():
    r, _, _ = mrunner(link=False)
    _answering(r, retire={"success": True, "rollback_id": None, "dry_run": False, "matched": 0, "retired": [],
                          "copies": {}})
    assert rb(poison(r))["outcome"] == "no_match" and r.memory.pending == {}


@pytest.mark.parametrize("answer", [{}, {"success": True, "rollback_id": "x"}, {"restored": "x"},
                                    {"restored": [], "incomplete": "x"}])
def test_a_malformed_undo_answer_leaves_the_rollback_held(answer):
    fake = FakeBridge()
    r, records, _ = mrunner(fake)
    rid = rb(poison(r))["rollback_id"]
    _answering(r, undo=answer, fake=fake)
    with pytest.raises(ValueError):
        r.undo(rid, actor="oncall", reason="restore it")
    assert rid in r.memory.rolled_back and rid not in r.memory.undone and r.memory.restored == set()
    assert records[-1][1]["steps"][0]["outcome"] == "failed"
    _answering(r, fake=fake)
    assert r.undo(rid, actor="oncall", reason="restore it")["outcome"] == "undone"


def test_the_rollbacks_list_is_a_snapshot_taken_under_the_memory_lock(tmp_path, monkeypatch):
    # P2-8: the feed and undo threads change both collections; the listing copies them together.
    c, t, _ = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    runner = c.app.state.plane.responses
    got = []
    with runner._mlock:
        th = threading.Thread(target=lambda: got.append(c.get("/v1/memory/rollbacks", headers=H(t["auditor"]))))
        th.start()
        th.join(0.3)
        assert th.is_alive() and got == []
    th.join(5)
    assert got[0].status_code == 200 and len(got[0].json()["held"]) == 1


# -- round 2 of review (Codex), part 2: a write-ahead intent for every retire ---------


class Crash(Exception):
    """The node stopping between the bridge's answer and the step's record."""


def test_a_retire_the_bridge_committed_before_a_crash_is_reconciled_at_start(tmp_path, monkeypatch):
    # P1 (intent): the intent is in the ledger before the bridge call, so a restart resends the
    # same request_id and ids, learns the rollback the bridge made, and can undo it.
    fake = FakeBridge()
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    plane = c.app.state.plane
    real = plane.responses._append

    def crash(kind, payload):
        if kind == "response" and any(s.get("action") == "rollback" for s in payload.get("steps") or []):
            raise Crash
        return real(kind, payload)

    plane.responses._append = crash
    with pytest.raises(Crash):
        feed(c, _write(IDS[:2]))
    [sent] = fake.retires()
    [rid] = {fake.memories[i] for i in IDS[:2]}  # retired at the bridge, no response recorded
    assert node_rb(c, t) == []
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2")
    runner = c2.app.state.plane.responses
    assert runner.memory.pending[sent["request_id"]]["state"] == "sent"
    [retry] = runner.retry_pending("enforce")
    s = retry["steps"][0]
    assert s["request_id"] == sent["request_id"] and s["rollback_id"] == rid and s["replayed"] is True
    assert fake.retires()[-1]["predicate"] == sent["predicate"] and rid in runner.memory.rolled_back
    assert _undo(c2, rid, t2["operator"]).status_code == 200
    assert all(fake.memories[i] is None for i in IDS[:2])


def test_an_undo_whose_answer_is_lost_holds_back_overlapping_retires_until_settled():
    # P1 (undo unresolved): the bridge restored, the answer timed out. The owed follow-up of an
    # incomplete rollback (and a new retire of the same ids) must not hide them again first.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    fake.incomplete = {IDS[0]}
    first = rb(poison(r, record_id="rec_a"))
    rid = first["rollback_id"]
    assert first["pending"] is True and first["state"] == "answered"
    fake.incomplete = set()
    fake.lose_answer = {"undo"}
    with pytest.raises(httpx.ReadTimeout):
        r.undo(rid, actor="oncall", reason="restore it")
    assert all(fake.memories[i] is None for i in IDS[:2]) and set(r.memory.undo_unresolved) == {rid}
    sent = len(fake.retires())
    clock.t += BACKOFF_S + 1
    assert r.retry_pending("enforce") == []
    blocked = rb(poison(r, record_id="rec_b"))
    assert blocked["error"] == "undo_unresolved" and blocked["pending"] is True and blocked["state"] == "intended"
    assert len(fake.retires()) == sent and all(fake.memories[i] is None for i in IDS[:2])
    fresh, _, _ = mrunner(fake, clock)  # and across a restart
    fresh.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    assert set(fresh.memory.undo_unresolved) == {rid} and fresh.retry_pending("enforce") == []
    assert r.undo(rid, actor="oncall", reason="restore it")["outcome"] == "already_undone"
    assert r.memory.undo_unresolved == {} and r.memory.restored == set(IDS[:2])
    [skipped] = r.retry_pending("enforce")
    assert skipped["steps"][0]["why"] == ["restored_by_operator"] and r.memory.pending == {}
    assert len(fake.retires()) == sent and all(fake.memories[i] is None for i in IDS[:2])


def test_an_uncertain_retire_is_reconciled_under_its_own_request_id_before_any_narrowing():
    # P1 (uncertain retire): rollback A holds X; a retire of [X, Y] retires Y and its answer is
    # lost; the operator undoes A. The node must learn the rollback holding Y, not re-issue [Y]
    # under a new request_id (no_match, Y hidden with no undo) nor resend X.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    lost = rb(poison(r, record_id="rec_b", ids=[x, y]))
    assert lost["error"] == "ReadTimeout" and lost["state"] == "sent"
    hidden = fake.memories[y]
    assert hidden not in (None, a)  # the bridge made a rollback this node has not heard of
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    probe, rest = retry["steps"]
    assert probe["request_id"] == "agentxdr:rec_b" and probe["outcome"] == "reconciled"
    assert probe["rollback_id"] == hidden and probe["retired"] == [y] and probe["target"] == {"ids": [y]}
    assert rest["replaces"] == "agentxdr:rec_b" and rest["outcome"] == "no_match"
    assert all(x not in b["predicate"]["ids"] for b in fake.retires()[2:]) and fake.memories[x] is None
    assert r.memory.held_ids[hidden] == [y] and r.memory.pending == {}
    fresh, _, _ = mrunner(fake, clock)
    fresh.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    assert hidden in fresh.memory.rolled_back and fresh.memory.pending == {}
    assert fresh.undo(hidden, actor="oncall", reason="restore it")["restored"] == [y]
    assert fake.memories[y] is None


@pytest.mark.parametrize("restart", [False, True], ids=["same-process", "restarted"])
def test_a_conflict_on_a_retire_never_narrowed_is_final_even_after_a_lost_answer(restart):
    # Same ids, same request_id, yet a conflict: that request_id belongs to someone else's
    # predicate. Losing the first answer does not make the rollback it names this node's.
    fake = FakeBridge()
    clock = Clock()
    other = str(uuid.uuid4())
    fake.request_ids["agentxdr:rec_step"] = ("another predicate", other)
    fake.rollbacks[other] = {"undone": False, "seq": 0}
    r, records, _ = mrunner(fake, clock)
    fake.lose_answer = {"retire"}
    assert rb(poison(r))["state"] == "sent"
    if restart:
        r, _, _ = mrunner(fake, clock)
        r.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert r.memory.rolled_back == {} and r.memory.pending == {} and len(fake.retires()) == 2


@pytest.mark.parametrize("restart", [False, True], ids=["same-process", "restarted"])
@pytest.mark.parametrize("held", [IDS[4], IDS[1]], ids=["foreign-id", "an-id-this-retire-named"])
def test_a_narrowed_probe_does_not_adopt_a_rollback_someone_else_made(held, restart):
    # The request_id is bound to another actor's rollback; that conflict's answer is lost, an undo
    # narrows the retire, and the probe's answer is lost too. The bridge says who made the rollback
    # it names: not this node, so it is never offered for undo here.
    fake = FakeBridge()
    clock = Clock()
    x, y, other = IDS[0], IDS[1], str(uuid.uuid4())
    fake.request_ids["agentxdr:rec_b"] = ("another predicate", other)
    fake.rollbacks[other] = {"retired_at": "2026-12-19T09:00:00Z", "retired_by": "someone-else",
                             "retired_reason": "their own cleanup", "undone": False, "seq": 0}
    fake.memories[held] = other
    r, records, _ = mrunner(fake, clock)
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    assert rb(poison(r, record_id="rec_b", ids=[x, y]))["state"] == "sent"
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    fake.lose_answer = {"retire"}
    r.retry_pending("enforce")
    if restart:
        r, _, _ = mrunner(fake, clock)
        r.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert other not in r.memory.rolled_back and r.memory.pending == {}
    with pytest.raises(NotRolledBackHere):
        r.undo(other, actor="oncall", reason="restore it")
    assert fake.memories[held] == other


@pytest.mark.parametrize("fail", ["timeout", "5xx"])
def test_a_probe_whose_read_of_the_rollback_fails_in_passing_stays_owed_and_is_probed_again(fail):
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    rb(poison(r, record_id="rec_b", ids=[x, y]))
    hidden = fake.memories[y]
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    if fail == "timeout":
        fake.lose_answer = {"get"}
    else:
        fake.op_get = lambda b: fake._json(503, {"error": "store down"})
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["pending"] is True and step["state"] == "sent"
    assert hidden not in r.memory.rolled_back
    fake.op_get = type(fake).op_get.__get__(fake)
    r, _, _ = mrunner(fake, clock)
    r.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    assert retry["steps"][0]["outcome"] == "reconciled" and retry["steps"][0]["retired"] == [y]
    assert r.undo(hidden, actor="oncall", reason="restore it")["restored"] == [y]


def test_a_reissued_retire_does_not_inherit_the_probe_status_of_the_one_it_replaces():
    # A narrowed probe is answered Partial (its rollback is known), another undo narrows it again,
    # and the rest goes under a fresh request_id. That id was never sent with a wider set, so a
    # conflict on it, even after a lost answer, is final: the rollback it names is not ours.
    fake = FakeBridge()
    clock = Clock()
    r, _, _ = mrunner(fake, clock)
    x, y, z, w = IDS[:4]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    c = rb(poison(r, record_id="rec_c", ids=[z]))["rollback_id"]
    fake.down = True
    assert rb(poison(r, record_id="rec_b", ids=[x, y, z, w]))["state"] == "sent"
    fake.down = False
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    fake.fail_after = 1
    [part] = r.retry_pending("enforce")
    assert part["steps"][0]["error"] == "Partial" and part["steps"][0]["state"] == "answered"
    assert r.memory.pending["agentxdr:rec_b"]["narrowed"] is True
    fake.fail_after = None
    r.undo(c, actor="oncall", reason="restore it")
    fresh_id, other = reissued_request_id("agentxdr:rec_b", [y, w]), str(uuid.uuid4())
    fake.request_ids[fresh_id] = ("another predicate", other)
    fake.rollbacks[other] = {"undone": False, "seq": 0}
    clock.t += BACKOFF_S + 1
    fake.lose_answer = {"retire"}
    [lost] = r.retry_pending("enforce")
    assert lost["steps"][0]["request_id"] == fresh_id and lost["steps"][0]["state"] == "sent"
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert other not in r.memory.rolled_back and r.memory.pending == {}


@pytest.mark.parametrize("restart", [False, True], ids=["same-process", "restarted"])
def test_a_reconciling_probe_that_times_out_is_sent_again_as_a_probe(restart):
    # Issue #19, item 2: as above, but the probe's own answer is lost too. The owed retire now
    # names only [Y], so the next retry narrows nothing. It must still learn the rollback holding
    # Y, not take the bridge's RequestConflict as final and leave Y hidden with no undo.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    rb(poison(r, record_id="rec_b", ids=[x, y]))
    hidden = fake.memories[y]
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    fake.lose_answer = {"retire"}
    [lost] = r.retry_pending("enforce")
    assert lost["steps"][0]["error"] == "ReadTimeout" and lost["steps"][0]["pending"] is True
    assert r.memory.pending["agentxdr:rec_b"]["ids"] == [y] and hidden not in r.memory.rolled_back
    if restart:  # rebuilt from the records alone, as an upgraded node reads an older ledger
        r, _, _ = mrunner(fake, clock)
        r.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    assert retry["steps"][0]["outcome"] == "reconciled", retry["steps"]
    probe, rest = retry["steps"]
    assert probe["request_id"] == "agentxdr:rec_b" and probe["rollback_id"] == hidden and probe["retired"] == [y]
    assert rest["replaces"] == "agentxdr:rec_b" and rest["outcome"] == "no_match"
    assert r.memory.pending == {} and fake.memories[x] is None
    assert r.undo(hidden, actor="oncall", reason="restore it")["restored"] == [y]
    assert fake.memories[y] is None


def test_a_probe_that_was_the_first_to_reach_the_bridge_and_lost_its_answer_is_replayed():
    # The original retire never arrived, the probe did and its answer was lost: the next probe
    # carries the same predicate, so the bridge replays that rollback and nothing is re-issued.
    fake = FakeBridge()
    clock = Clock()
    r, _, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.down = True
    assert rb(poison(r, record_id="rec_b", ids=[x, y]))["state"] == "sent"
    fake.down = False
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    fake.lose_answer = {"retire"}
    r.retry_pending("enforce")
    hidden = fake.memories[y]
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "rolled_back" and step["replayed"] is True and step["rollback_id"] == hidden
    assert "replaces" not in step and r.memory.pending == {} and fake.memories[x] is None


def _reconciled_unconfirmed(get_fails):
    # As above, but the bridge's get of the rollback the probe found fails, or does not say whose
    # it is, or lists no usable ids.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    rb(poison(r, record_id="rec_b", ids=[x, y]))
    hidden = fake.memories[y]
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    get_fails(fake)
    [retry] = r.retry_pending("enforce")
    return fake, r, records, clock, hidden, y, retry["steps"][0]


def _no_grant_on_get(fake):
    fake.no_grant = {"get"}


def _get_answers_garbage(fake):
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content),  # one entry is not an id
                                             "retired": [*json.loads(real(b).content)["retired"], 42]})


def _get_answers_empty(fake):
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "retired": []})


def _get_answers_a_foreign_id(fake):
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "retired": [IDS[2]]})


def _get_answers_another_rollback(fake):
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "rollback_id": "rb_other"})


def _get_answers_no_rollback_id(fake):
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {k: v for k, v in json.loads(real(b).content).items()
                                             if k != "rollback_id"})


def _get_answers_a_short_list(fake):  # count says two, the list names one
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "count": 2})


def _get_answers_a_bool_count(fake):  # JSON true is not a count of one
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "count": True})


def _get_answers_a_duplicate(fake):  # one id twice, and a count that matches the list
    real = fake.op_get
    fake.op_get = lambda b: fake._json(200, {**json.loads(real(b).content), "count": 2,
                                             "retired": json.loads(real(b).content)["retired"] * 2})


def _get_leaves_out(field):
    def fails(fake):
        real = fake.op_get
        fake.op_get = lambda b: fake._json(200, {k: v for k, v in json.loads(real(b).content).items() if k != field})
    return fails


@pytest.mark.parametrize("restart", [False, True], ids=["same-process", "restarted"])
@pytest.mark.parametrize("get_fails", [_no_grant_on_get, _get_answers_another_rollback, _get_answers_no_rollback_id,
                                       _get_leaves_out("retired_by"), _get_leaves_out("retired_reason")],
                         ids=["403", "other-rollback", "no-rollback-id", "no-actor", "no-reason"])
def test_a_rollback_that_cannot_be_verified_is_not_undoable_and_the_retire_stays_owed(get_fails, restart):
    fake, r, records, clock, hidden, y, probe = _reconciled_unconfirmed(get_fails)
    assert probe["outcome"] == "failed" and probe["pending"] is True and probe["state"] == "sent"
    assert probe["unverified_rollback_id"] == hidden and "rollback_id" not in probe
    assert probe.get("refused") == (MEMORY_ACCESS_DENIED if get_fails is _no_grant_on_get else None)
    if restart:
        r, _, _ = mrunner(fake, clock)
        r.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    else:
        assert r.retry_pending("enforce") == []  # it waits its own window ...
        assert rb(poison(r, record_id="rec_c", ids=[IDS[3]]))["outcome"] == "rolled_back"  # ... and holds up no other
    assert hidden not in r.memory.rolled_back and hidden not in r.memory_snapshot()[0]
    with pytest.raises(NotRolledBackHere):
        r.undo(hidden, actor="oncall", reason="restore it")
    assert fake.memories[y] == hidden
    fake.no_grant = set()
    fake.op_get = type(fake).op_get.__get__(fake)
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    assert retry["steps"][0]["outcome"] == "reconciled" and retry["steps"][0]["rollback_id"] == hidden
    assert r.undo(hidden, actor="oncall", reason="restore it")["restored"] == [y]


def test_a_rollback_read_that_keeps_failing_holds_up_no_other_owed_retire():
    fake, r, records, clock, hidden, y, probe = _reconciled_unconfirmed(
        lambda f: setattr(f, "op_get", lambda b: f._json(503, {"error": "store down"})))
    assert probe["error"] == "http_503" and probe["pending"] is True
    clock.t += BACKOFF_S + 1
    fake.down = True
    assert rb(poison(r, record_id="rec_c", ids=[IDS[3]]))["pending"] is True
    fake.down = False
    clock.t += BACKOFF_S + 1
    assert [o["record_id"] for o in r.retry_pending("enforce")] == ["rec_b"]  # unreadable: waits its own window
    assert [o["record_id"] for o in r.retry_pending("enforce")] == ["rec_c"]  # the next call sends the other
    clock.t += BACKOFF_S + 1
    assert list(r.memory.pending) == ["agentxdr:rec_b"]
    assert fake.memories[IDS[3]] in r.memory.rolled_back and hidden not in r.memory.rolled_back


def _bound_by_someone_else(fake, ids):
    """agentxdr:rec_b already bound, with exactly the predicate {"ids": ids}, to another actor's rollback."""
    other = str(uuid.uuid4())
    sha = hashlib.sha256(json.dumps({"ids": ids}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    fake.request_ids["agentxdr:rec_b"] = (sha, other)
    fake.rollbacks[other] = {"retired_at": "2026-12-19T09:00:00Z", "retired_by": "someone-else",
                             "retired_reason": "their own cleanup", "undone": False, "seq": 0}
    fake.memories[ids[0]] = other
    return other


@pytest.mark.parametrize("answer", ["replayed", "partial"])
def test_a_narrowed_probe_answered_with_someone_elses_earlier_rollback_does_not_adopt_it(answer):
    # The first send ([X, Y]) conflicts and that answer is lost; narrowed to the other's own id set
    # it is no conflict any more: the bridge replays, or part-way resumes, their rollback.
    fake = FakeBridge()
    clock = Clock()
    x, y = IDS[0], IDS[1]
    ids = [y] if answer == "replayed" else [y, IDS[2]]
    other = _bound_by_someone_else(fake, ids)
    r, _, _ = mrunner(fake, clock)
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    assert rb(poison(r, record_id="rec_b", ids=[x, *ids]))["state"] == "sent"
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    if answer == "partial":
        fake.fail_after = 0
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert "rollback_id" not in step and other not in r.memory.rolled_back and r.memory.pending == {}
    with pytest.raises(NotRolledBackHere):
        r.undo(other, actor="oncall", reason="restore it")
    assert fake.memories[y] == other


def test_a_first_retire_replayed_from_someone_elses_rollback_is_not_adopted():
    fake = FakeBridge()
    other = _bound_by_someone_else(fake, IDS[:2])
    r, _, _ = mrunner(fake)
    step = rb(poison(r, record_id="rec_b"))
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert other not in r.memory.rolled_back and r.memory.pending == {}


def test_a_probe_whose_rollback_was_undone_at_the_bridge_leaves_its_ids_restored():
    # An operator found the unknown rollback with the bridge's `list` and undid it there.
    fake = FakeBridge()
    clock = Clock()
    r, _, _ = mrunner(fake, clock)
    x, y = IDS[0], IDS[1]
    a = rb(poison(r, record_id="rec_a", ids=[x]))["rollback_id"]
    fake.lose_answer = {"retire"}
    rb(poison(r, record_id="rec_b", ids=[x, y]))
    fake.op_undo({"rollback_id": fake.memories[y]})
    r.undo(a, actor="oncall", reason="restore it")
    clock.t += BACKOFF_S + 1
    [retry] = r.retry_pending("enforce")
    [step] = retry["steps"]
    assert step["outcome"] == "failed" and step["error"] == "RequestConflict" and step["pending"] is False
    assert fake.memories[y] is None and r.memory.pending == {} and set(r.memory.rolled_back) == set()


@pytest.mark.parametrize("get_fails", [_get_answers_garbage, _get_answers_empty, _get_answers_a_foreign_id,
                                       _get_answers_a_short_list, _get_answers_a_bool_count, _get_answers_a_duplicate],
                         ids=["malformed", "empty", "foreign-id", "short-list", "bool-count", "duplicate"])
def test_a_reconciled_rollback_whose_ids_are_unconfirmed_guards_them_until_its_undo_is_answered(get_fails):
    fake, r, records, clock, hidden, y, probe = _reconciled_unconfirmed(get_fails)
    assert probe["outcome"] == "reconciled" and probe["rollback_id"] == hidden
    assert probe["retired"] == [] and probe["retired_unconfirmed"] is True and probe["candidate_ids"] == [y]
    assert r.memory.held_ids[hidden] == [] and r.memory.candidate_ids[hidden] == [y]
    listing = r.memory_snapshot()[0][hidden]
    assert listing["retired_count"] == 0 and listing["retired_unconfirmed"] is True
    fresh, _, _ = mrunner(fake, clock)  # rebuilt from the records: the candidates come back as candidates
    fresh.restore(p for kind, p in records if kind in ("response", "memory_intent"))
    assert fresh.memory.held_ids[hidden] == [] and fresh.memory.candidate_ids[hidden] == [y]
    # an undo whose answer is lost (the bridge did restore y): the candidates join the guard ...
    fake.no_grant, fake.lose_answer = set(), {"undo"}
    fake.op_get = type(fake).op_get.__get__(fake)
    with pytest.raises(httpx.ReadTimeout):
        r.undo(hidden, actor="oncall", reason="restore it")
    assert r.memory.undo_unresolved[hidden] == {canonical_id(y)} and fake.memories[y] is None
    # ... so a retire of y from another step waits, unsent
    fake.lose_answer = set()
    sent = len(fake.retires())
    held_back = rb(poison(r, record_id="rec_c", ids=[y]))
    assert held_back["outcome"] == "failed" and held_back["error"] == "undo_unresolved"
    assert len(fake.retires()) == sent and fake.memories[y] is None
    # the undo, answered NotFound (already done): a candidate is not marked restored on that (the
    # rollback may not have held it), so the waiting retire is sent, recorded and can be undone
    out = r.undo(hidden, actor="oncall", reason="restore it")
    assert out["outcome"] == "already_undone"
    assert canonical_id(y) not in r.memory.restored and hidden not in r.memory.candidate_ids
    assert hidden not in r.memory.undo_unresolved
    clock.t += BACKOFF_S + 1
    [again] = r.retry_pending("enforce")
    again_rid = again["steps"][0]["rollback_id"]
    assert again["steps"][0]["outcome"] == "rolled_back" and fake.memories[y] == again_rid
    assert r.undo(again_rid, actor="oncall", reason="restore it")["restored"] == [y]
    assert fake.memories[y] is None and canonical_id(y) in r.memory.restored


def test_a_reconciled_step_recorded_with_no_ids_replays_its_target_as_candidates():
    # A reconciled step written with `retired: []` and no candidate fields (as an earlier build
    # recorded one, reading the bridge's ids under the wrong name) still guards its target.
    fake = FakeBridge()
    clock = Clock()
    r, records, _ = mrunner(fake, clock)
    y = IDS[1]
    rec = {"agent_id": "agent-m", "playbook": PB, "record_id": "rec_old",
           "steps": [{"action": "rollback", "request_id": "agentxdr:rec_old", "outcome": "reconciled",
                      "rollback_id": "rb_old", "retired": [], "target": {"ids": [y]}, "pending": False}]}
    r.restore([rec])
    assert r.memory.held_ids["rb_old"] == [] and r.memory.candidate_ids["rb_old"] == [y]
    assert r.memory.guard_ids("rb_old") == {canonical_id(y)}


# -- experimental: off unless AGENTXDR_MEMORY_ROLLBACK=experimental -----------------


def test_the_setting_turns_rollback_on_only_when_it_is_experimental(monkeypatch):
    monkeypatch.delenv("AGENTDR_MEMORY_ROLLBACK", raising=False)
    monkeypatch.delenv("AGENTXDR_MEMORY_ROLLBACK", raising=False)
    assert Config.from_env().memory_rollback is False and MemoryLink().enabled is False
    for value in ("", "on", "true", "1", "Experimental", " experimental"):
        monkeypatch.setenv("AGENTXDR_MEMORY_ROLLBACK", value)
        assert Config.from_env().memory_rollback is False, value
    monkeypatch.setenv("AGENTXDR_MEMORY_ROLLBACK", "experimental")
    assert Config.from_env().memory_rollback is True


def test_off_the_playbook_records_not_acted_and_calls_no_bridge():
    fake = FakeBridge()
    r, records, counters = mrunner(fake, enabled=False)
    step = rb(poison(r))
    assert step["outcome"] == "not_acted" and step["why"] == ["memory_rollback_off"]
    assert rb(poison(r, mode="shadow", record_id="rec_2"))["why"] == ["memory_rollback_off", "shadow"]
    assert fake.requests == [] and counters["would_rollback"] == 2
    assert [kind for kind, _ in records] == ["response", "response"]  # no write-ahead intent either


def test_a_node_left_at_the_default_never_calls_the_bridge(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None,
                 memory_url="http://memory", memory_key=CREDENTIAL)  # no memory_rollback: the default
    auditor = add_token(cfg.tokens_path, "auditor", ["auditor"])
    fake = FakeBridge()
    c = TestClient(build_app(cfg, memory_client=fake.client()))
    feed(c, _write(IDS[:2]))
    assert node_rb(c, {"auditor": auditor})[0]["why"] == ["memory_rollback_off"] and fake.requests == []
    assert health(c)["memory_rollback"]["status"] == "off"
    assert "AGENTXDR_MEMORY_ROLLBACK" in health(c)["memory_rollback"]["detail"]


def test_off_owed_retires_replay_but_are_not_sent(tmp_path, monkeypatch):
    fake = FakeBridge()
    fake.down = True
    c, t, _ = node(tmp_path, monkeypatch, fake=fake)
    rid = feed(c, _write(IDS[:2]))["record_id"]
    fake.down = False
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2", rollback=False)
    plane = c2.app.state.plane
    assert set(plane.responses.memory.pending) == {f"agentxdr:{rid}"}  # the ledger still replays
    c2.post("/v1/ingest/router", json=_write(span="spn_other", kind="tool_call"), headers=H(t2["ingest"]))
    assert len(fake.retires()) == 1 and set(plane.responses.memory.pending) == {f"agentxdr:{rid}"}
    owed = c2.get("/v1/memory/rollbacks", headers=H(t2["auditor"])).json()["owed"]
    assert [o["request_id"] for o in owed] == [f"agentxdr:{rid}"]


def test_off_the_console_undo_is_refused_and_the_list_stays_readable(tmp_path, monkeypatch):
    c, t, fake = node(tmp_path, monkeypatch)
    feed(c, _write(IDS[:2]))
    rid = node_rb(c, t)[0]["rollback_id"]
    c2, t2, _ = node(tmp_path, monkeypatch, fake=fake, tag="-2", rollback=False)
    before = len(responses(c2, t2))
    listing = c2.get("/v1/memory/rollbacks", headers=H(t2["auditor"])).json()
    assert [h["rollback_id"] for h in listing["held"]] == [rid]
    r = _undo(c2, rid, t2["operator"])
    assert r.status_code == 409 and "memory rollback is off" in r.json()["detail"]
    assert "AGENTXDR_MEMORY_ROLLBACK=experimental" in r.json()["detail"]
    assert not [b for _, _, b in fake.requests if b and b.get("operation") == "undo"]
    assert len(responses(c2, t2)) == before and fake.held(rid) == IDS[:2]
    assert rid in c2.app.state.plane.responses.memory.rolled_back
