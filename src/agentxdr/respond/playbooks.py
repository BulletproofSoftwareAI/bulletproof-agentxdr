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
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import yaml

from ..detect.catalog import Catalog
from ..normalizer.schema import UNVERIFIED_PREFIX
from .actions import Responder, broker_refusal

DEFAULT_PATH = Path(__file__).with_name("playbooks.yaml")
# Actions this version can run, in order of force. An action outside this set
# is refused at load (fail closed on content), never skipped.
ACTIONS = ("alert", "contain")
UNATTRIBUTABLE = "unknown"
MAX_INSTANCE_LEN = 200  # the broker refuses a longer agent_instance
MAX_CLASS_LEN = 128  # and a longer agent_class
BACKOFF_S = 30.0
MAX_PENDING = 1000
RETRIES_PER_CALL = 5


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


class PlaybookRunner:
    """Runs fired playbooks for one step and records each as a signed ``response``."""

    def __init__(self, playbooks: Playbooks, link: Link, append: Callable[[str, dict], dict],
                 counters: dict[str, int], clock: Callable[[], float] = time.monotonic):
        self.playbooks = playbooks
        self.link = link
        self._append = append
        self._counters = counters
        self._clock = clock
        self._lock = threading.Lock()  # contained/pending state and broker calls, one at a time
        self._containing = {pb.id for pb in playbooks.playbooks if "contain" in pb.actions}

    def restore(self, responses) -> None:
        """Rebuild contained and owed state from this node's ``response`` records, oldest first.

        An owed freeze whose playbook no longer contains (the content changed
        since) is dropped, not retried.
        """
        for body in responses:
            for step in body.get("steps") or []:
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
            alerted: bool) -> list[dict[str, Any]]:
        signals = {d["signal"] for d in detections}
        # Signals raised by tier 1 on this step: deterministic, from the step alone.
        deterministic = {d["signal"] for d in detections if 1 in (d.get("tiers") or [d.get("tier")])}
        responses = []
        for pb in self.playbooks.fired(signals):
            steps = []
            for action in pb.actions:
                if action == "alert":
                    steps.append({"action": "alert", "outcome": "alerted" if alerted else "below_threshold"})
                elif action == "contain":
                    steps.append(self._contain(agent_id, agent_class, identity_verified, mode, pb.id, record_id,
                                               bool(deterministic.intersection(pb.signals))))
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
        """Retry freezes an outage left owed, once the back-off window has passed.

        Enforce mode only: a node restarted in shadow keeps its owed freezes but
        does not act on them. At most ``RETRIES_PER_CALL`` per call, stopping
        at the first failure (the window reopens). Each retry is its own signed
        ``response`` record.
        """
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
