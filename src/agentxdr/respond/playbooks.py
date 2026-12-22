"""Graduated playbooks (C2.1): which response each detection gets.

The playbooks are content (``playbooks.yaml``), validated against the
detection catalog when they load. :class:`PlaybookRunner` runs the ones a step
fires and writes one signed ``response`` record per fired playbook, so every
response, including one that did not act, is in the ledger.

Graduation: ``alert`` runs everywhere. ``contain`` freezes at the broker only
when all three hold: enforce mode, a broker URL, and a broker token for
containment (``AGENTXDR_BROKER_CONTAIN_TOKEN``, operator role at the broker;
the feed token stays auditor-only). Without them the step records
``not_acted`` with the reason, so a standalone node is alert-only and its
record shows what enforce mode with a broker would have done.

What is frozen is the agent CLASS, not the instance. The broker binds a key to
a class (the class's ``identities`` in policy); the ``agent_instance`` is a
name the agent writes in its own proof, unchecked. Freezing by instance would
let any bound agent name another agent's instance and get it frozen, and let a
frozen agent carry on under a new instance name. A class freeze is the unit
the broker can prove: the caller held a key bound to that class.

Only deterministic evidence about a verified step contains:

- the step came from the broker's decision feed and the broker bound its
  caller to the class (``identity_verified`` plus a class on the identity). A
  step posted to ``/v1/ingest/*`` names its agent in the request body, so it
  records ``skipped`` / ``identity_not_verified``;
- the playbook's signal was raised by tier 1 on that step (``tiers`` includes
  1). Tier 2 and 3 rest on session state and judge input that any ingest caller
  can feed, so they record ``skipped`` / ``evidence_not_deterministic``.

The broker call is bounded: a short timeout, and after a failed call the link
backs off for ``BACKOFF_S``, so a down broker stalls ingest for at most one
timeout per window. A freeze that failed or fell in the window is owed
(``pending``) and retried by :meth:`PlaybookRunner.retry_pending` once the
window passes, in enforce mode only, a few per call; a release cancels it.

Memory rollback (C2.4): ``rollback`` retires, at the memory governance bridge
(:mod:`agentxdr.respond.memory`), the memory ids a poisoned ``memory_write`` step
itself names (``bulletproof.memory_ids``), and nothing else: never by time window
or source. It is reversible (one undo restores the same id set), so it comes
before ``contain`` in order of force. It acts only in enforce mode with a memory
link (``AGENTXDR_MEMORY_URL`` and ``AGENTXDR_MEMORY_KEY``); otherwise it records
``not_acted``. It is experimental and off unless ``AGENTXDR_MEMORY_ROLLBACK=experimental``
(:attr:`MemoryLink.enabled`): off, the action records ``not_acted`` /
``memory_rollback_off``, owed retires are kept but not sent, and an undo is refused,
all without a bridge call; the records still replay at start. A step that is not a write (a recall of a tainted write), names no
ids, or comes from an unattributable identity records ``skipped``. So does a step
posted to ``/v1/ingest/*`` (``not_from_a_feed``): its ids are whatever the ingest
caller wrote, and the bridge retires by id alone, so only a memory step read from
a feed the operator configured (the event-router log) is rolled back. Ids an
operator restored with an undo are never retired again by this node (a re-sent
write would otherwise hide them again); the set is rebuilt from the signed undo
records. Every retire
carries ``request_id = agentxdr:<step record id>``, so a retry of one incident is
the same rollback at the bridge. A network error or 5xx is owed and retried like
an owed freeze (back-off, bounded, enforce only, rebuilt from the ledger); a 4xx
(``TooMany``, ``ScanIncomplete``, ``RequestConflict``, an invalid body, a refused
key) is permanent. Undo is a human's call (``undo``), for rollbacks this node made;
it cancels any retry still owed for the step that started that rollback.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

import yaml

from ..detect.catalog import Catalog
from ..normalizer.schema import UNVERIFIED_PREFIX
from .actions import Responder, broker_refusal
from .memory import (ACCESS_DENIED, BRIDGE_ERROR_NAMES, AlreadyUndone, MemoryBridgeError, MemoryLinkOff,
                     MemoryRollback, MemoryRollbackOff, NotRolledBackHere, canonical_id, clean_copies, clean_id,
                     clean_ids)

DEFAULT_PATH = Path(__file__).with_name("playbooks.yaml")
# Actions this version can run, in order of force. An action outside this set
# is refused at load (fail closed on content), never skipped. A rollback is
# reversible (undo restores the same ids); a freeze is not.
ACTIONS = ("alert", "rollback", "contain")
MEMORY_WRITE = "memory_write"
MAX_ACTOR_LEN = 200  # the bridge refuses a longer actor or request_id
MAX_REASON_LEN = 500
UNATTRIBUTABLE = "unknown"
MAX_INSTANCE_LEN = 200  # the broker refuses a longer agent_instance
MAX_CLASS_LEN = 128  # and a longer agent_class
BACKOFF_S = 30.0
MAX_PENDING = 1000
RETRIES_PER_CALL = 5
# The ledger kind of a write-ahead retire intent: written before a request_id first goes to
# the bridge, so a retire the bridge committed before a crash is reconciled at start.
MEMORY_INTENT = "memory_intent"
# What this node knows of an owed retire at the bridge. INTENDED: never sent (it may be
# narrowed and re-issued under a new request_id). SENT: it may have reached the bridge and no
# answer says what it did (reconciled under the same request_id before anything else).
# ANSWERED: the bridge answered for this request_id (any rollback it made is known).
INTENDED, SENT, ANSWERED = "intended", "sent", "answered"


class PlaybookError(ValueError):
    pass


@dataclass(frozen=True)
class Playbook:
    id: str
    signals: tuple[str, ...]
    actions: tuple[str, ...]
    description: str = ""


@dataclass(frozen=True)
class Playbooks:
    version: int
    playbooks: tuple[Playbook, ...]

    @classmethod
    def load(cls, catalog: Catalog, path: str | Path = DEFAULT_PATH) -> "Playbooks":
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        version = doc.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise PlaybookError("playbooks need an integer version >= 1")
        seen: set[str] = set()
        out: list[Playbook] = []
        for raw in doc.get("playbooks") or []:
            try:
                pb = Playbook(id=str(raw["id"]), signals=tuple(raw["signals"]), actions=tuple(raw["actions"]),
                              description=str(raw.get("description", "")))
            except (KeyError, TypeError) as err:
                raise PlaybookError(f"malformed playbook: {raw!r}") from err
            if pb.id in seen:
                raise PlaybookError(f"duplicate playbook id {pb.id}")
            seen.add(pb.id)
            if not pb.signals:
                raise PlaybookError(f"{pb.id}: needs at least one signal")
            unknown = [s for s in pb.signals if s not in catalog.entries]
            if unknown:
                raise PlaybookError(f"{pb.id}: signals not in the detection catalog: {unknown}")
            if not pb.actions:
                raise PlaybookError(f"{pb.id}: needs at least one action")
            bad = [a for a in pb.actions if a not in ACTIONS]
            if bad:
                raise PlaybookError(f"{pb.id}: actions this version cannot run: {bad} (known: {list(ACTIONS)})")
            if len(set(pb.actions)) != len(pb.actions):
                raise PlaybookError(f"{pb.id}: an action is listed twice")
            if list(pb.actions) != sorted(pb.actions, key=ACTIONS.index):
                raise PlaybookError(f"{pb.id}: actions must be in order of force {list(ACTIONS)}")
            out.append(pb)
        if not out:
            raise PlaybookError("no playbooks")
        uncovered = sorted(set(catalog.entries) - {s for pb in out for s in pb.signals})
        if uncovered:
            raise PlaybookError(f"detections no playbook answers: {uncovered}")
        return cls(version=version, playbooks=tuple(out))

    def fired(self, signals: set[str]) -> list[Playbook]:
        """The playbooks any of ``signals`` fires, in file order."""
        return [pb for pb in self.playbooks if signals.intersection(pb.signals)]


def attributable(agent_id: str) -> bool:
    """Not unknown, and not one the broker recorded as unverified."""
    return bool(agent_id) and agent_id != UNATTRIBUTABLE and not agent_id.startswith(UNVERIFIED_PREFIX)


def broker_record_id(result: dict[str, Any]) -> Optional[str]:
    """The id of the broker's signed control record (its ledger keys every record ``decision_id``)."""
    broker = result.get("broker") or {}
    return broker.get("decision_id") or broker.get("record_id")


def containable(agent_id: str, agent_class: Optional[str], identity_verified: bool) -> list[str]:
    """Why this step's class may not be frozen; empty when it may."""
    if not identity_verified:
        return ["identity_not_verified"]
    if not attributable(agent_id) or not agent_class:
        return ["unattributable_identity"]
    if len(agent_class) > MAX_CLASS_LEN:
        return ["identity_too_long"]
    return []


@dataclass
class Link:
    """The containment link: set only when a broker URL and a containment token are both configured."""

    responder: Optional[Responder] = None
    last_ok: Optional[bool] = None  # outcome of the last broker call (None: none yet)
    # A fixed message when the last broker call failed because the broker refused it
    # (403, see actions.broker_refusal); None otherwise. Shown in health.
    last_refusal: Optional[str] = None
    # Classes this node froze and has not released, rebuilt from the ledger at
    # start. Only these can be released here; it never short-cuts a freeze (the
    # broker's freeze is idempotent, and someone may have unfrozen it there).
    contained: set[str] = field(default_factory=set)
    failed_at: Optional[float] = None  # monotonic time of the last failed broker call
    # Freezes still owed after an outage: class -> (playbook, reason). Bounded by
    # MAX_PENDING; a class is a policy entry, so the real number is small.
    pending: dict[str, tuple[str, str]] = field(default_factory=dict)

    @property
    def configured(self) -> bool:
        return self.responder is not None


@dataclass
class MemoryLink:
    """The memory rollback link: set only when a memory URL and a memory key are both configured."""

    client: Optional[MemoryRollback] = None
    enabled: bool = False  # AGENTXDR_MEMORY_ROLLBACK=experimental: off, nothing reaches the bridge
    last_ok: Optional[bool] = None  # outcome of the last bridge call (None: none yet)
    last_refusal: Optional[str] = None  # MemoryBridgeError.refusal of the last refusal
    failed_at: Optional[float] = None  # monotonic time of the last failure that backs the link off
    # Retires still owed after an outage, by request_id: {playbook, ids, record_id, rollback_id, state, narrowed (optional)}
    # (state: INTENDED, SENT or ANSWERED).
    pending: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Rollbacks this node made and has not undone, rebuilt from the ledger at start:
    # rollback_id -> {playbook, record_id, retired_count, partial}. Only these can be undone here.
    rolled_back: dict[str, dict[str, Any]] = field(default_factory=dict)
    undone: set[str] = field(default_factory=set)  # rollbacks this node undid (or found undone)
    # Ids an operator restored with an undo (canonical spelling): this node never retires them again.
    restored: set[str] = field(default_factory=set)
    # rollback_id -> the ids it retired (as the bridge spelled them), for an undo found already done.
    held_ids: dict[str, list[str]] = field(default_factory=dict)
    # rollback_id -> the ids it held (canonical), for an undo whose outcome is not known (a timeout,
    # a transport error, a 5xx): the bridge may have restored them, so no retire overlapping them
    # is sent until an undo of that rollback is answered (undone, or NotFound: already undone).
    undo_unresolved: dict[str, set[str]] = field(default_factory=dict)
    # rollback_id -> ids a reconciled rollback may hold but the bridge did not confirm (its get
    # failed or answered no usable list): they join the undo_unresolved guard, so a retire
    # overlapping them waits while an undo of that rollback is unresolved. Only the bridge's own
    # `restored` list marks one restored; an undo found already done does not (found_undone).
    candidate_ids: dict[str, list[str]] = field(default_factory=dict)

    def hold(self, rollback_id: str, held: list[str], candidates: Sequence[str] = ()) -> None:
        """Record what a rollback holds (and its unconfirmed candidates, if any) together."""
        self.held_ids[rollback_id] = held
        if candidates:
            self.candidate_ids[rollback_id] = list(candidates)
        else:
            self.candidate_ids.pop(rollback_id, None)

    def found_undone(self, rollback_id: str) -> None:
        """An undo answered NotFound: the rollback was undone (by a lost reply of ours or at the
        bridge), so what it held is live again by someone's restore. Its candidates do not count:
        the rollback may not have held them (a Partial retire, say) and one may still be live and
        poisoned, so a later retire of one is sent (and recorded, and can be undone)."""
        self.remember_restored(self.held_ids.get(rollback_id, ()))

    def guard_ids(self, rollback_id: str) -> set[str]:
        """The ids an unresolved undo of this rollback blocks: what it held, and its unconfirmed candidates."""
        return {canonical_id(i) for i in [*self.held_ids.get(rollback_id, ()),
                                           *self.candidate_ids.get(rollback_id, ())]}

    def unrestored(self, ids: Sequence[str]) -> list[str]:
        """The ids an operator has not restored (compared in the bridge's spelling)."""
        return [i for i in ids if canonical_id(i) not in self.restored]

    def remember_restored(self, ids: Sequence[str]) -> None:
        self.restored.update(canonical_id(i) for i in ids)

    @property
    def configured(self) -> bool:
        return self.client is not None


class PlaybookRunner:
    """Runs fired playbooks for one step and records each as a signed ``response``."""

    def __init__(self, playbooks: Playbooks, link: Link, append: Callable[[str, dict], dict],
                 counters: dict[str, int], clock: Callable[[], float] = time.monotonic,
                 memory: Optional[MemoryLink] = None):
        self.playbooks = playbooks
        self.link = link
        self.memory = memory if memory is not None else MemoryLink()
        self._append = append
        self._append_intent = append  # write-ahead retire intents, to the same store
        self._counters = counters
        self._clock = clock
        self._lock = threading.Lock()  # contained/pending state and broker calls, one at a time
        self._mlock = threading.Lock()  # memory rollback state and bridge calls, one at a time
        self._containing = {pb.id for pb in playbooks.playbooks if "contain" in pb.actions}
        self._rolling = {pb.id for pb in playbooks.playbooks if "rollback" in pb.actions}

    def restore(self, responses) -> None:
        """Rebuild contained and owed state from this node's ``response`` records, oldest first.

        An owed freeze whose playbook no longer contains (the content changed
        since) is dropped, not retried; likewise an owed rollback.
        """
        for body in responses:
            if body.get("state") == INTENDED and body.get("request_id"):  # a MEMORY_INTENT record
                self._restore_intent(body)
                continue
            for step in body.get("steps") or []:
                if step.get("action") in ("rollback", "undo"):
                    self._restore_memory(body, step)
                    continue
                cls = (step.get("target") or {}).get("agent_class")
                if not cls or step.get("action") not in ("contain", "release"):
                    continue
                outcome = step.get("outcome")
                if outcome == "contained":
                    self.link.contained.add(cls)
                    self.link.pending.pop(cls, None)
                elif outcome in ("released", "cancelled"):
                    self.link.contained.discard(cls)
                    self.link.pending.pop(cls, None)
                elif outcome == "failed" and step.get("pending"):
                    playbook = body.get("playbook") or step.get("playbook")
                    if playbook in self._containing and len(self.link.pending) < MAX_PENDING:
                        self.link.pending[cls] = (playbook, "retry after restart")

    def run(self, *, record_id: str, trace_id: str, agent_id: str, agent_class: Optional[str],
            identity_verified: bool, mode: str, detections: list[dict[str, Any]],
            alerted: bool, kind: Optional[str] = None, memory_ids: Sequence[str] = (),
            from_feed: bool = False) -> list[dict[str, Any]]:
        """``kind`` is the step's span kind and ``memory_ids`` the memory ids it names (for
        ``rollback``); ``from_feed`` is True for a step read from a feed the operator configured."""
        signals = {d["signal"] for d in detections}
        # Signals raised by tier 1 on this step: deterministic, from the step alone.
        deterministic = {d["signal"] for d in detections if 1 in (d.get("tiers") or [d.get("tier")])}
        responses = []
        for pb in self.playbooks.fired(signals):
            # A rollback's restored-ids check, its bridge retire and its record are held
            # under the memory lock together, so an undo lands wholly before or after them
            # (in the bridge and in the ledger alike).
            with self._mlock if pb.id in self._rolling else nullcontext():
                steps = []
                for action in pb.actions:
                    if action == "alert":
                        steps.append({"action": "alert", "outcome": "alerted" if alerted else "below_threshold"})
                    elif action == "rollback":
                        steps.append(self._rollback(kind, agent_id, list(memory_ids), mode, pb.id, record_id,
                                                    from_feed))
                    elif action == "contain":
                        steps.append(self._contain(agent_id, agent_class, identity_verified, mode, pb.id,
                                                   record_id, bool(deterministic.intersection(pb.signals))))
                body = {"record_id": record_id, "trace_id": trace_id, "agent_id": agent_id, "mode": mode,
                        "playbook": pb.id, "playbooks_version": self.playbooks.version,
                        "signals": sorted(signals.intersection(pb.signals)), "steps": steps}
                rec = self._append("response", body)
            self._counters["responses"] += 1
            responses.append({"response_id": rec["record_id"], **body})
        return responses

    def _contain(self, agent_id: str, agent_class: Optional[str], identity_verified: bool, mode: str,
                 playbook: str, record_id: str, deterministic: bool) -> dict[str, Any]:
        step: dict[str, Any] = {"action": "contain",
                                "target": {"agent_class": (agent_class or "")[:MAX_CLASS_LEN] or None},
                                "agent_instance": agent_id[:MAX_INSTANCE_LEN]}
        skip = containable(agent_id, agent_class, identity_verified)
        if not skip and not deterministic:
            skip = ["evidence_not_deterministic"]
        if skip:
            self._counters["contain_skipped"] += 1
            return {**step, "outcome": "skipped", "why": skip}
        why = ([] if mode == "enforce" else ["shadow"]) + ([] if self.link.configured else ["no_broker_link"])
        if why:
            self._counters["would_contain"] += 1
            return {**step, "outcome": "not_acted", "why": why}
        named = "".join(ch for ch in agent_id[:100] if ch.isprintable())
        reason = f"agentxdr playbook {playbook} on {record_id} (instance {named})"
        with self._lock:
            outcome = self._freeze(agent_class, playbook, reason)
        return {**step, **outcome}

    def _freeze(self, agent_class: str, playbook: str, reason: str) -> dict[str, Any]:
        """One broker freeze, under the runner lock. A failure or back-off leaves it owed."""
        if self._backing_off():
            self._owe(agent_class, playbook, reason)
            self._counters["contain_failed"] += 1
            return {"outcome": "failed", "error": "broker_backoff", "pending": agent_class in self.link.pending}
        try:
            result = self.link.responder.contain(agent_class, reason)
            if result.get("shadow") is not False:
                raise RuntimeError("responder did not call the broker")
        except Exception as exc:  # noqa: BLE001 - a failed freeze is recorded, never raised into ingest
            self.link.last_ok = False
            self.link.last_refusal = broker_refusal(exc)
            self.link.failed_at = self._clock()
            self._owe(agent_class, playbook, reason)
            self._counters["contain_failed"] += 1
            return {"outcome": "failed", "error": type(exc).__name__, "pending": agent_class in self.link.pending,
                    **({"refused": self.link.last_refusal} if self.link.last_refusal else {})}
        self.link.last_ok = True
        self.link.last_refusal = None
        self.link.failed_at = None
        self.link.pending.pop(agent_class, None)
        self.link.contained.add(agent_class)
        self._counters["contained"] += 1
        return {"outcome": "contained", "broker_record_id": broker_record_id(result)}

    def _owe(self, agent_class: str, playbook: str, reason: str) -> None:
        if agent_class in self.link.pending or len(self.link.pending) < MAX_PENDING:
            self.link.pending[agent_class] = (playbook, reason)
        else:
            self._counters["pending_dropped"] += 1

    def _backing_off(self) -> bool:
        return self.link.failed_at is not None and self._clock() - self.link.failed_at < BACKOFF_S

    def retry_pending(self, mode: str) -> list[dict[str, Any]]:
        """Retry freezes and rollbacks an outage left owed, once each link's back-off window has passed.

        Enforce mode only: a node restarted in shadow keeps what it owes but
        does not act on it. At most ``RETRIES_PER_CALL`` of each per call,
        stopping at the first failure (the window reopens). Each retry is its
        own signed ``response`` record.
        """
        return self._retry_freezes(mode) + self._retry_rollbacks(mode)

    def _retry_freezes(self, mode: str) -> list[dict[str, Any]]:
        if mode != "enforce" or not self.link.pending or not self.link.configured:
            return []
        out = []
        with self._lock:
            if self._backing_off():
                return []
            for agent_class, (playbook, reason) in list(self.link.pending.items())[:RETRIES_PER_CALL]:
                outcome = self._freeze(agent_class, playbook, reason)
                body = {"agent_id": None, "playbook": playbook, "retry": True,
                        "playbooks_version": self.playbooks.version,
                        "steps": [{"action": "contain", "target": {"agent_class": agent_class}, **outcome}]}
                rec = self._append("response", body)
                self._counters["responses"] += 1
                out.append({"response_id": rec["record_id"], **body})
                if outcome["outcome"] != "contained":
                    break
        return out

    def release(self, agent_class: str, *, actor: str, reason: str, step_up: bool = False) -> dict[str, Any]:
        """Unfreeze at the broker, or cancel an owed freeze, on a human's call; recorded. Raises when it cannot.

        ``step_up`` marks, on the record, that the caller re-entered their token and typed
        ``reason`` for this request (the HTTP route always checks it first)."""
        if not self.link.configured:
            raise LookupError("containment link not configured")
        with self._lock:
            if agent_class in self.link.pending and agent_class not in self.link.contained:
                # Owed but never made: cancel it, no broker call.
                self.link.pending.pop(agent_class)
                self._counters["cancelled"] += 1
                outcome, rid = "cancelled", None
            elif agent_class not in self.link.contained:
                # Only a freeze this node made: a freeze placed at the broker by
                # someone else is lifted at the broker, not through AgentXDR.
                raise KeyError("not contained by this node")
            else:
                try:
                    result = self.link.responder.release(agent_class, f"released by {actor}: {reason}")
                except Exception as exc:
                    self.link.last_ok = False
                    self.link.last_refusal = broker_refusal(exc)
                    self._counters["release_failed"] += 1
                    raise
                self.link.last_ok = True
                self.link.last_refusal = None
                self.link.contained.discard(agent_class)
                self.link.pending.pop(agent_class, None)
                self._counters["released"] += 1
                outcome, rid = "released", broker_record_id(result)
            rec = self._append("response", {"agent_id": None, "playbook": None, "actor": actor,
                                            "reason": reason[:500], **({"step_up": True} if step_up else {}),
                                            "playbooks_version": self.playbooks.version,
                                            "steps": [{"action": "release", "target": {"agent_class": agent_class},
                                                       "outcome": outcome, "broker_record_id": rid}]})
        return {"response_id": rec["record_id"], "agent_class": agent_class, "outcome": outcome,
                "broker_record_id": rid}

    # --- memory rollback (C2.4) -----------------------------------------------------

    def _rollback(self, kind: Optional[str], agent_id: str, ids: list[str], mode: str, playbook: str,
                  record_id: str, from_feed: bool = False) -> dict[str, Any]:
        """Called by :meth:`run` holding the memory lock."""
        step: dict[str, Any] = {"action": "rollback", "target": {"ids": ids}}
        # Ids an operator restored stay restored: a re-sent write (a new record, so a
        # new request_id) must not hide them again.
        kept = self.memory.unrestored(ids)
        if len(kept) < len(ids):
            step["restored_by_operator"] = len(ids) - len(kept)
        # Only the ids a write names: a recall of a tainted write (memory_read) is
        # evidence about the write, and a time window or source would sweep in
        # memories nobody named. Only from a feed: on /v1/ingest/* the ids, writer and
        # origin are all the ingest caller's word, and the bridge retires by id alone.
        if kind != MEMORY_WRITE:
            skip = ["not_a_write"]
        elif not from_feed:
            skip = ["not_from_a_feed"]
        elif not attributable(agent_id):
            skip = ["unattributable_identity"]
        elif not ids:
            skip = ["no_memory_ids"]
        elif not kept:
            skip = ["restored_by_operator"]
        else:
            skip = []
        if skip:
            self._counters["rollback_skipped"] += 1
            return {**step, "outcome": "skipped", "why": skip}
        why = (([] if self.memory.enabled else ["memory_rollback_off"])
               + ([] if mode == "enforce" else ["shadow"]) + ([] if self.memory.configured else ["no_memory_link"]))
        if why:
            self._counters["would_rollback"] += 1
            return {**step, "outcome": "not_acted", "why": why}
        # The target is the predicate sent, exactly: an order rebuilt from this record
        # after a restart sends the same ids under the same request_id.
        order = {"playbook": playbook, "ids": kept, "record_id": record_id, "rollback_id": None}
        return {**step, "target": {"ids": kept}, **self._retire(rollback_request_id(record_id), order)}

    def _retire(self, req_id: str, order: dict[str, Any], retry: bool = False,
                probe: bool = False) -> dict[str, Any]:
        """One bridge retire, under the memory lock. Never raises: a failure is recorded, and owed
        (retried later with the same request_id) unless the bridge refused it for good.

        ``probe``: ``order`` is a SENT retire narrowed to the ids not restored, by this retry or an
        earlier one, sent under its own request_id to learn whether the bridge bound that request_id
        to the wider set before (see :meth:`_retry_rollbacks`)."""
        out: dict[str, Any] = {"request_id": req_id}
        m = self.memory
        state = order.get("state") or INTENDED
        if self._undo_blocks(order):
            # An undo whose outcome is not known may have restored some of these ids: the
            # retire waits, unsent, until an undo of that rollback is answered.
            self._owe_rollback(req_id, {**order, "state": state})
            self._counters["rollback_failed"] += 1
            return {**out, "outcome": "failed", "error": "undo_unresolved", **self._owed_fields(req_id)}
        if self._memory_backing_off():
            self._owe_rollback(req_id, {**order, "state": state})
            self._counters["rollback_failed"] += 1
            return {**out, "outcome": "failed", "error": "memory_backoff", **self._owed_fields(req_id)}
        if state == INTENDED:
            # Write-ahead: the intent is in the ledger before the bridge can commit the retire, so
            # a crash before this step's record is reconciled at start (same request_id and ids).
            self._append_intent(MEMORY_INTENT, {"agent_id": None, "playbook": order["playbook"],
                                                "record_id": order["record_id"], "request_id": req_id,
                                                "target": {"ids": list(order["ids"])}, "state": INTENDED,
                                                "playbooks_version": self.playbooks.version, "steps": []})
        # Once sent, only a bridge answer naming its rollback makes the outcome known.
        order = {**order, "state": ANSWERED if state == ANSWERED else SENT}
        try:
            doc = m.client.retire(order["ids"], actor=rollback_actor(order["playbook"]),
                                  reason=rollback_reason(order["playbook"], order["record_id"]), request_id=req_id)
            rid = doc.get("rollback_id")
            if rid is not None and clean_id(rid) is None:
                raise ValueError("memory bridge answered an unusable rollback_id")
        except MemoryBridgeError as exc:
            if probe and exc.name == "RequestConflict" and exc.detail.get("rollback_id"):
                return {**out, **self._reconciled(req_id, order, exc)}
            if state == SENT and exc.name == "Partial" and exc.detail.get("rollback_id"):
                # Sent before with no answer: the rollback may have been bound by then, by anyone.
                refusal = self._unless_ours(req_id, order, exc.detail["rollback_id"])
                if refusal is not None:
                    return {**out, **refusal}
            return {**out, **self._retire_failed(req_id, order, exc)}
        except Exception as exc:  # noqa: BLE001 - never raised into ingest; the retry is the same request_id
            m.last_ok, m.last_refusal, m.failed_at = False, None, self._clock()
            self._owe_rollback(req_id, order)
            self._counters["rollback_failed"] += 1
            return {**out, "outcome": "failed", "error": type(exc).__name__, **self._owed_fields(req_id)}
        m.last_ok, m.last_refusal, m.failed_at = True, None, None
        if rid is not None and doc.get("replayed") is True and order.get("rollback_id") != rid:
            # The bridge had bound this request_id to these ids before: by this node, if it says so.
            refusal = self._unless_ours(req_id, order, rid)
            if refusal is not None:
                return {**out, **refusal}
        m.pending.pop(req_id, None)
        if rid is None:
            self._counters["rollback_no_match"] += 1
            return {**out, "outcome": "no_match"}
        retired = clean_ids(doc.get("retired"))
        res = {**out, "outcome": "rolled_back", "rollback_id": rid, "retired": retired,
               "copies": clean_copies(doc.get("copies")), "still_superseded": clean_ids(doc.get("still_superseded")),
               "audit_recorded": doc.get("audit_recorded") is True}
        if doc.get("replayed") is True:
            res["replayed"] = True
        incomplete = clean_ids(doc.get("incomplete"))
        if incomplete:
            # Copies still live after the bridge's re-checks: one more retire with the
            # same request_id (a retry that is still incomplete is not owed again).
            res["incomplete"] = incomplete
            if not retry:
                self._owe_rollback(req_id, {**order, "rollback_id": rid, "state": ANSWERED})
            res.update(self._owed_fields(req_id))
        m.rolled_back[rid] = {"playbook": order["playbook"], "record_id": order["record_id"],
                              "retired_count": len(retired), "partial": False}
        m.hold(rid, retired)
        m.undone.discard(rid)
        self._counters["rolled_back"] += 1
        return res

    def _retire_failed(self, req_id: str, order: dict[str, Any], exc: MemoryBridgeError) -> dict[str, Any]:
        m = self.memory
        m.last_ok = False
        m.last_refusal = exc.refusal
        res: dict[str, Any] = {"outcome": "failed", "error": exc.name}
        rid = exc.detail.get("rollback_id") if exc.name == "Partial" else None
        if rid:
            so_far = exc.detail.get("retired_so_far", [])
            res.update(rollback_id=rid, retired_so_far=so_far, copies=exc.detail.get("copies", {}))
            # What was retired can be undone now; a retry with the same request_id finishes it.
            m.rolled_back[rid] = {"playbook": order["playbook"], "record_id": order["record_id"],
                                  "retired_count": len(so_far), "partial": True}
            m.hold(rid, clean_ids(so_far))
            m.undone.discard(rid)
        if exc.transient:
            m.failed_at = self._clock()
            # Partial names its rollback: the outcome is known. Any other 5xx leaves it as it was
            # (a gateway's 5xx says nothing of what the bridge did).
            self._owe_rollback(req_id, {**order, "rollback_id": rid or order.get("rollback_id"),
                                        **({"state": ANSWERED} if rid else {})})
        else:
            # A 4xx is permanent (TooMany, ScanIncomplete, RequestConflict, an invalid
            # body, a refused key): retrying the same request changes nothing.
            m.pending.pop(req_id, None)
            if exc.refused:
                m.failed_at = self._clock()
                res["refused"] = exc.refusal
        res.update(self._owed_fields(req_id))
        self._counters["rollback_failed"] += 1
        return res

    def _owner(self, order: dict[str, Any], rid: str) -> tuple[str, dict[str, Any], Optional[Exception]]:
        """Whose rollback ``rid`` is, asked of the bridge: ``ours`` (its ``retired_by`` and
        ``retired_reason`` are the ones this node sends for ``order``; the reason names the step's
        record), ``foreign`` (they are others), ``gone`` (nothing is retired by it any more), or
        ``unknown`` (the read failed or did not say), with the answer and the failure."""
        try:
            answer = self.memory.client.get(rid)
        except MemoryBridgeError as exc:
            return ("gone" if exc.name == "NotFound" else "unknown"), {}, exc
        except Exception as exc:  # noqa: BLE001 - a read that fails says nothing
            return "unknown", {}, exc
        by, why = answer.get("retired_by"), answer.get("retired_reason")
        if answer.get("rollback_id") != rid or not isinstance(by, str) or not isinstance(why, str):
            return "unknown", answer, None
        ours = (by, why) == (rollback_actor(order["playbook"]),
                             rollback_reason(order["playbook"], order["record_id"]))
        return ("ours" if ours else "foreign"), answer, None

    def _not_ours(self, req_id: str) -> dict[str, Any]:
        """The request_id belongs to a rollback that is not this node's: permanent, as any conflict."""
        self.memory.pending.pop(req_id, None)
        self._counters["rollback_failed"] += 1
        return {"outcome": "failed", "error": "RequestConflict", "pending": False}

    def _unverified(self, req_id: str, order: dict[str, Any], rid: str, exc: Optional[Exception]) -> dict[str, Any]:
        """The bridge named a rollback this node could not verify as its own: never held (so never
        undoable) here. The retire stays owed and SENT, and is sent again to ask once more, after a
        back-off window of its own and behind the others owed, so a read that keeps failing holds
        up no other retire (the bridge did answer this one)."""
        m = self.memory
        refusal = exc.refusal if isinstance(exc, MemoryBridgeError) else None
        m.last_ok, m.last_refusal = False, refusal
        m.pending.pop(req_id, None)
        self._owe_rollback(req_id, {**order, "state": SENT, "wait_until": self._clock() + BACKOFF_S})
        self._counters["rollback_failed"] += 1
        error = "rollback_unverified" if exc is None else (
            exc.name if isinstance(exc, MemoryBridgeError) else type(exc).__name__)
        return {"outcome": "failed", "error": error, "unverified_rollback_id": rid, **self._owed_fields(req_id),
                **({"refused": refusal} if refusal else {})}

    def _unless_ours(self, req_id: str, order: dict[str, Any], rid: str) -> Optional[dict[str, Any]]:
        """None when the bridge says ``rid`` is this retire's own; else the step's failure."""
        whose, _, exc = self._owner(order, rid)
        if whose == "ours":
            return None
        return self._not_ours(req_id) if whose == "foreign" else self._unverified(req_id, order, rid, exc)

    def _reconciled(self, req_id: str, order: dict[str, Any], conflict: MemoryBridgeError) -> dict[str, Any]:
        """A probe answered RequestConflict naming a rollback: the bridge had bound ``req_id``. When
        that rollback is this retire's own (its answer never reached this node), it is now held
        here, so it can be undone; nothing was retired by the probe. One that is not, or that no
        longer holds anything (undone at the bridge: its ids stay restored), makes the conflict
        final; one that cannot be verified leaves the retire owed."""
        m = self.memory
        rid = conflict.detail["rollback_id"]
        whose, answer, exc = self._owner(order, rid)
        if whose == "unknown":
            return self._unverified(req_id, order, rid, exc)
        if whose != "ours":
            return self._retire_failed(req_id, order, conflict)
        m.last_ok, m.last_refusal, m.failed_at = True, None, None
        named = clean_ids(order.get("ids"))
        got = answer.get("retired")  # the bridge's get names them `retired`
        held = clean_ids(got)
        # A rollback holds at least one id, all of them ids this retire named, and the bridge
        # answers how many it holds: an empty, short, non-list or foreign answer, or one whose
        # count disagrees, confirms no ids.
        distinct = {canonical_id(i) for i in held}
        count = answer.get("count")
        candidates: list[str] = []
        if (not isinstance(got, list) or not held or len(held) != len(got) or len(distinct) != len(held)
                or type(count) is not int or count != len(held)  # noqa: E721 - not a bool
                or not distinct <= {canonical_id(i) for i in named}):
            # The rollback is ours, its ids are not known. The ids this retire named are
            # candidates: they guard an undo of it whose answer is lost, never count as restored.
            held, candidates = [], named
        m.pending.pop(req_id, None)
        m.rolled_back[rid] = {"playbook": order["playbook"], "record_id": order["record_id"],
                              "retired_count": len(held), "partial": False,
                              **({"retired_unconfirmed": True} if candidates else {})}
        m.hold(rid, held, candidates)
        m.undone.discard(rid)
        self._counters["rollback_reconciled"] += 1
        return {"outcome": "reconciled", "rollback_id": rid, "retired": held, "pending": False,
                **({"retired_unconfirmed": True, "candidate_ids": candidates} if candidates else {})}

    def _owed_fields(self, req_id: str) -> dict[str, Any]:
        """``pending``, and the owed retire's ``state`` when it is owed (rebuilt from it at start)."""
        order = self.memory.pending.get(req_id)
        return {"pending": True, "state": order.get("state") or SENT} if order else {"pending": False}

    def _undo_blocks(self, order: dict[str, Any]) -> bool:
        """An undo whose outcome is not known covers this retire: its rollback, or any of its ids."""
        unresolved = self.memory.undo_unresolved
        if not unresolved:
            return False
        if order.get("rollback_id") in unresolved or any(
                (self.memory.rolled_back.get(rid) or {}).get("record_id") == order.get("record_id")
                for rid in unresolved):
            return True
        ids = {canonical_id(i) for i in order["ids"]}
        return any(ids & held for held in unresolved.values())

    def _owe_rollback(self, req_id: str, order: dict[str, Any]) -> None:
        if req_id in self.memory.pending or len(self.memory.pending) < MAX_PENDING:
            self.memory.pending[req_id] = dict(order)
        else:
            self._counters["rollback_pending_dropped"] += 1

    def _cancel_owed(self, rollback_id: str, record_id: Optional[str] = None) -> None:
        """Drop owed retires of an undone rollback: a retry would start a new rollback and
        retire again what the undo restored. Matched by the rollback's id and by the step
        that started it (one step, one request_id, one rollback), since an owed order
        rebuilt from a failed retry's record may not carry the rollback id."""
        for req_id, order in list(self.memory.pending.items()):
            if order.get("rollback_id") == rollback_id or (record_id is not None
                                                           and order.get("record_id") == record_id):
                del self.memory.pending[req_id]

    def memory_snapshot(self) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Copies of the held rollbacks and the owed retires, taken together under the memory lock."""
        with self._mlock:
            return ({rid: dict(info) for rid, info in self.memory.rolled_back.items()},
                    {req: dict(order) for req, order in self.memory.pending.items()})

    def _memory_backing_off(self) -> bool:
        return self.memory.failed_at is not None and self._clock() - self.memory.failed_at < BACKOFF_S

    def _retry_rollbacks(self, mode: str) -> list[dict[str, Any]]:
        if (mode != "enforce" or not self.memory.pending or not self.memory.configured
                or not self.memory.enabled):
            return []
        out = []
        with self._mlock:
            if self._memory_backing_off():
                return []
            # A retire an unresolved undo covers waits, unsent and unrecorded, until that undo is answered.
            # So does one whose rollback could not be verified, for a back-off window of its own.
            owed = [(req, o) for req, o in self.memory.pending.items()
                    if not self._undo_blocks(o) and self._clock() >= o.get("wait_until", 0.0)]
            for req_id, order in owed[:RETRIES_PER_CALL]:
                # Owed before an undo restored some of its ids: never send those. The
                # bridge may already have bound req_id to the wider predicate (an answer
                # lost, a part-way retire): sent again it would hide the restored ids, and
                # narrowed it would be refused (RequestConflict). So the order under req_id
                # is dropped, and what is left of it goes under a request_id of its own.
                kept = self.memory.unrestored(order["ids"])
                extra: dict[str, Any] = {}
                if len(kept) < len(order["ids"]):
                    extra["restored_by_operator"] = len(order["ids"]) - len(kept)
                steps: list[dict[str, Any]] = []
                if not kept:
                    del self.memory.pending[req_id]
                    self._counters["rollback_skipped"] += 1
                    outcome = {"request_id": req_id, "outcome": "skipped", "why": ["restored_by_operator"],
                               "pending": False}
                elif (extra or order.get("narrowed")) and (order.get("state") or SENT) == SENT:
                    # Sent with no answer: the bridge may have bound req_id and retired some ids
                    # under a rollback this node does not know. It is never replaced before that
                    # is learned: the same request_id goes again with only the ids not restored
                    # (a restored id was held elsewhere when it was sent, so the bridge cannot
                    # hold it for req_id). A bound request_id answers RequestConflict naming its
                    # rollback, held from then on, and retires nothing; an unbound one is this retire.
                    # A probe whose own answer was lost is owed `narrowed`, and is sent again as a
                    # probe: the bridge may still hold the wider set (issue #19, item 2). A retire
                    # never narrowed is not one: a conflict on it names a rollback that is not ours.
                    outcome = self._retire(req_id, {**order, "ids": kept, "narrowed": True}, retry=True, probe=True)
                    if outcome["outcome"] == "reconciled":
                        # Known now: what is left goes under a request_id of its own, as below.
                        steps.append({"action": "rollback", "target": {"ids": kept}, **extra, **outcome})
                        extra = {**extra, "replaces": req_id}
                        order = {**order, "ids": kept, "rollback_id": None, "state": INTENDED, "narrowed": False}
                        outcome = self._retire(reissued_request_id(req_id, kept), order, retry=True)
                elif extra:
                    del self.memory.pending[req_id]
                    extra["replaces"] = req_id
                    order = {**order, "ids": kept, "rollback_id": None, "state": INTENDED, "narrowed": False}
                    outcome = self._retire(reissued_request_id(req_id, kept), order, retry=True)
                else:
                    outcome = self._retire(req_id, order, retry=True)
                steps.append({"action": "rollback", "target": {"ids": kept}, **extra, **outcome})
                body = {"agent_id": None, "playbook": order["playbook"], "retry": True,
                        "record_id": order["record_id"], "playbooks_version": self.playbooks.version,
                        "steps": steps}
                rec = self._append("response", body)
                self._counters["responses"] += 1
                out.append({"response_id": rec["record_id"], **body})
                if outcome["outcome"] == "failed":
                    break
        return out

    def _restore_memory(self, body: dict[str, Any], step: dict[str, Any]) -> None:
        m = self.memory
        outcome = step.get("outcome")
        if step.get("action") == "undo":
            rid = (step.get("target") or {}).get("rollback_id")
            started_by = (m.rolled_back.get(rid) or {}).get("record_id")
            if outcome == "failed" and not undo_settled(step.get("error")):
                m.undo_unresolved[rid] = m.guard_ids(rid)
            elif outcome in ("undone", "already_undone"):
                m.undo_unresolved.pop(rid, None)
            if outcome == "undone":
                m.remember_restored(clean_ids(step.get("restored")))
            elif outcome == "already_undone":  # undone elsewhere: what it held is live again
                m.found_undone(rid)
            if outcome == "already_undone" or (outcome == "undone" and not step.get("incomplete")):
                m.rolled_back.pop(rid, None)
                m.held_ids.pop(rid, None)
                m.candidate_ids.pop(rid, None)
                m.undone.add(rid)
            if outcome in ("undone", "already_undone"):
                self._cancel_owed(rid, started_by)
            return
        playbook, record_id, rid = body.get("playbook"), body.get("record_id"), step.get("rollback_id")
        # failed with a rollback_id: a part-way retire; reconciled: one learned by a probe
        if rid and outcome in ("rolled_back", "failed", "reconciled"):
            got = step.get("retired_so_far") if outcome == "failed" else step.get("retired")
            held = clean_ids(got)
            # A reconciled step with no ids (its get failed, or a record written before the bridge's
            # `retired` field was read) keeps the ids it named as candidates.
            candidates = (clean_ids(step.get("candidate_ids") or (step.get("target") or {}).get("ids"))
                          if outcome == "reconciled" and not held else [])
            m.rolled_back[rid] = {"playbook": playbook, "record_id": record_id,
                                  "retired_count": len(held), "partial": outcome == "failed",
                                  **({"retired_unconfirmed": True} if candidates else {})}
            m.hold(rid, held, candidates)
            m.undone.discard(rid)
        if step.get("replaces"):  # a retry narrowed after an undo, under a request_id of its own
            m.pending.pop(step["replaces"], None)
        req_id = step.get("request_id")
        if not req_id:
            return
        ids = (step.get("target") or {}).get("ids")
        if step.get("pending") and playbook in self._rolling and isinstance(ids, list) and ids:
            # A failed retry's record may not name the rollback id an earlier record did.
            prior = m.pending.get(req_id) or {}
            known = rid or prior.get("rollback_id")
            # Fewer ids than this request_id was owed with before: a probe, and it stays one.
            fewer = {canonical_id(i) for i in ids} < {canonical_id(i) for i in prior.get("ids") or ()}
            self._owe_rollback(req_id, {"playbook": playbook, "ids": ids, "record_id": record_id,
                                        "rollback_id": known, "state": step.get("state") or SENT,
                                        **({"narrowed": True} if fewer or prior.get("narrowed") else {})})
        else:
            m.pending.pop(req_id, None)

    def _restore_intent(self, body: dict[str, Any]) -> None:
        """A write-ahead intent. Owed as SENT: the bridge may have committed it before the node
        stopped, so it is resent with the same request_id and ids (the bridge answers a request_id
        it bound with the same rollback). A later record for the request_id settles it."""
        ids = (body.get("target") or {}).get("ids")
        if body.get("playbook") in self._rolling and isinstance(ids, list) and ids:
            req_id = body["request_id"]
            self._owe_rollback(req_id, {"playbook": body["playbook"], "ids": ids, "record_id": body.get("record_id"),
                                        "rollback_id": (self.memory.pending.get(req_id) or {}).get("rollback_id"),
                                        "state": SENT})

    def undo(self, rollback_id: str, *, actor: str, reason: str, step_up: bool = False) -> dict[str, Any]:
        """Restore, at the bridge, what one of this node's rollbacks retired; a human's call, recorded.

        Only a rollback this node recorded and has not undone (rebuilt from the
        ledger at start): raises :class:`NotRolledBackHere` or
        :class:`AlreadyUndone` otherwise, :class:`MemoryRollbackOff` with the rollback
        off and :class:`MemoryLinkOff` with no link, all without a call. The bridge's 404 (nothing retired by that id any
        more: undone elsewhere) is recorded as ``already_undone``. A failed undo is
        recorded, then raised.
        """
        if not self.memory.enabled:
            raise MemoryRollbackOff("memory rollback is off")
        if not self.memory.configured:
            raise MemoryLinkOff("memory link not configured")
        m = self.memory
        with self._mlock:
            if rollback_id not in m.rolled_back:
                if rollback_id in m.undone:
                    raise AlreadyUndone(rollback_id)
                raise NotRolledBackHere(rollback_id)
            error: Optional[BaseException] = None
            try:
                doc = m.client.undo(rollback_id, actor=bridge_actor(actor))
            except MemoryBridgeError as exc:
                if exc.name == "NotFound":
                    outcome: dict[str, Any] = {"outcome": "already_undone"}
                else:
                    error = exc
                    outcome = {"outcome": "failed", "error": exc.name,
                               **({"refused": exc.refusal} if exc.refused else {})}
                    m.last_refusal = exc.refusal
            except Exception as exc:  # noqa: BLE001 - recorded, then raised to the caller
                error = exc
                outcome = {"outcome": "failed", "error": type(exc).__name__}
                m.last_refusal = None  # this failure is not a refusal; an older one no longer applies
            else:
                incomplete = clean_ids(doc.get("incomplete"))
                outcome = {"outcome": "undone", "restored": clean_ids(doc.get("restored")),
                           "audit_recorded": doc.get("audit_recorded") is True,
                           **({"incomplete": incomplete} if incomplete else {})}
            if error is not None:
                m.last_ok = False
                self._counters["undo_failed"] += 1
                if not undo_settled(outcome["error"]):
                    # The bridge may have restored them: an owed or new retire overlapping these
                    # ids would hide them again. Held back until an undo of this rollback is answered.
                    m.undo_unresolved[rollback_id] = m.guard_ids(rollback_id)
            else:
                m.last_ok, m.last_refusal = True, None
                m.undo_unresolved.pop(rollback_id, None)
                started_by = (m.rolled_back.get(rollback_id) or {}).get("record_id")
                if outcome["outcome"] == "undone":
                    m.remember_restored(outcome.get("restored") or ())
                else:  # already_undone: undone elsewhere, so what it held is live again
                    m.found_undone(rollback_id)
                # An undo that left ids hidden (incomplete) stays undoable: undo again to finish.
                if not outcome.get("incomplete"):
                    m.rolled_back.pop(rollback_id, None)
                    m.held_ids.pop(rollback_id, None)
                    m.candidate_ids.pop(rollback_id, None)
                    m.undone.add(rollback_id)
                self._cancel_owed(rollback_id, started_by)
                self._counters[outcome["outcome"]] += 1
            rec = self._append("response", {"agent_id": None, "playbook": None, "actor": actor,
                                            "reason": reason[:MAX_REASON_LEN],
                                            **({"step_up": True} if step_up else {}),
                                            "playbooks_version": self.playbooks.version,
                                            "steps": [{"action": "undo", "target": {"rollback_id": rollback_id},
                                                       **outcome}]})
        if error is not None:
            raise error
        return {"response_id": rec["record_id"], "rollback_id": rollback_id, **outcome}


def rollback_request_id(record_id: str) -> str:
    """The bridge request_id for a step's rollback: the same for every retry of one incident."""
    return f"agentxdr:{record_id}"[:MAX_ACTOR_LEN]


def reissued_request_id(req_id: str, ids: Sequence[str]) -> str:
    """The request_id for what is left of an owed retire once an undo restored some of its ids:
    new to the bridge, and the same on every retry of that narrower id set."""
    digest = hashlib.sha256(",".join(sorted({canonical_id(i) for i in ids})).encode()).hexdigest()[:16]
    return f"{req_id[:MAX_ACTOR_LEN - 17]}~{digest}"


def undo_settled(error: Optional[str]) -> bool:
    """A failed undo the bridge refused outright (a 4xx: nothing restored). Anything else (a
    timeout, a transport error, a 5xx, an answer that does not parse) may have restored the ids."""
    if not isinstance(error, str):
        return False
    return (error in BRIDGE_ERROR_NAMES - {"Partial"} or error == ACCESS_DENIED  # ACCESS_DENIED: only ever a 403
            or re.fullmatch(r"http_4\d\d", error) is not None)


def rollback_actor(playbook: str) -> str:
    """The actor a retire names at the bridge (its ``retired_by``)."""
    return f"agentxdr:playbook/{playbook}"[:MAX_ACTOR_LEN]


def rollback_reason(playbook: str, record_id: str) -> str:
    """The reason recorded at the bridge: which playbook, on which step record (printable, bounded)."""
    text = f"agentxdr playbook {playbook} on {record_id}"
    return "".join(ch for ch in text if ch.isprintable())[:MAX_REASON_LEN]


def bridge_actor(name: str) -> str:
    """The actor an undo names at the bridge: ``agentxdr:<the caller's token name>``."""
    return ("agentxdr:" + "".join(ch for ch in name if ch.isprintable()))[:MAX_ACTOR_LEN]
