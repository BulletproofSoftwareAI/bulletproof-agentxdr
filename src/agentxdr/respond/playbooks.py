"""Graduated playbooks (C2.1): which response each detection gets.

The playbooks are content (``playbooks.yaml``), validated against the
detection catalog when they load. :class:`PlaybookRunner` runs the ones a step
fires and writes one signed ``response`` record per fired playbook, so every
response, including one that did not act, is in the ledger.

Graduation: ``alert`` runs everywhere. ``contain`` freezes the acting agent's
identity at the broker only when all three hold: enforce mode, a broker URL,
and a broker token for containment (``AGENTXDR_BROKER_CONTAIN_TOKEN``, operator
role at the broker; the feed token stays auditor-only). Without them the step
records ``not_acted`` with the reason, so a standalone node is alert-only and
its record shows what enforce mode with a broker would have done.

Only deterministic evidence about the step itself contains: the playbook's
signal must have been raised by tier 1 on this step (``tiers`` includes 1).
Tier 2 and 3 rest on session state and judge input that any ingest caller can
feed (asserted delegations, other agents' flags), so a detection from them
records ``skipped`` with ``evidence_not_deterministic``.

Only an identity the broker itself verified is ever contained: a step this
node pulled from the broker's decision feed whose principal the broker bound
(not ``unverified:``, not ``unknown``). The caller of ``run`` says which steps
those are (``identity_verified``); a step posted to ``/v1/ingest/*`` never is,
whatever its ``source`` or emitter says, because it names its agent in the
request body, unchecked, and containing it would hand every ``ingest`` token
the broker's freeze over any name. Those record ``skipped`` with
``identity_not_verified``.

The broker call is bounded: a short timeout, and after a failed call the link
backs off for ``BACKOFF_S``, so a down broker stalls ingest for at most one
timeout per window. A freeze that failed or fell in the window is kept as
pending (``failed`` with ``broker_backoff`` or the error) and retried by
:meth:`PlaybookRunner.retry_pending` once the window passes, so an outage
delays containment but never drops it.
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
from .actions import Responder

DEFAULT_PATH = Path(__file__).with_name("playbooks.yaml")
# Actions this version can run, in order of force. An action outside this set
# is refused at load (fail closed on content), never skipped.
ACTIONS = ("alert", "contain")
UNATTRIBUTABLE = "unknown"
MAX_INSTANCE_LEN = 200  # the broker refuses a longer agent_instance
BACKOFF_S = 30.0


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


def containable(agent_id: str, identity_verified: bool) -> list[str]:
    """Why this identity may not be frozen by name; empty when it may."""
    if not identity_verified:
        return ["identity_not_verified"]
    if not attributable(agent_id):
        return ["unattributable_identity"]
    if len(agent_id) > MAX_INSTANCE_LEN:
        return ["identity_too_long"]
    return []


@dataclass
class Link:
    """The containment link: set only when a broker URL and a containment token are both configured."""

    responder: Optional[Responder] = None
    last_ok: Optional[bool] = None  # outcome of the last broker call (None: none yet)
    # Instances this node froze and has not released, rebuilt from the ledger at
    # start. Only these can be released here; it never short-cuts a freeze (the
    # broker's freeze is idempotent, and someone may have unfrozen it there).
    contained: set[str] = field(default_factory=set)
    failed_at: Optional[float] = None  # monotonic time of the last failed broker call
    pending: dict[str, str] = field(default_factory=dict)  # instance -> reason, freezes still owed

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
        self._lock = threading.Lock()  # contained-set and broker calls, one at a time

    def restore(self, responses) -> None:
        """Rebuild the contained set from this node's ``response`` records, oldest first."""
        for body in responses:
            for step in body.get("steps") or []:
                agent = (step.get("target") or {}).get("agent_instance")
                if not agent or step.get("action") not in ("contain", "release"):
                    continue
                if step.get("outcome") == "contained":
                    self.link.contained.add(agent)
                    self.link.pending.pop(agent, None)
                elif step.get("outcome") == "released":
                    self.link.contained.discard(agent)
                elif step.get("outcome") == "failed" and step.get("pending"):
                    self.link.pending[agent] = "retry after restart"

    def run(self, *, record_id: str, trace_id: str, agent_id: str, identity_verified: bool, mode: str,
            detections: list[dict[str, Any]], alerted: bool) -> list[dict[str, Any]]:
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
                    if deterministic.intersection(pb.signals):
                        steps.append(self._contain(agent_id, identity_verified, mode, pb.id, record_id))
                    else:
                        self._counters["contain_skipped"] += 1
                        steps.append({"action": "contain", "target": {"agent_instance": agent_id[:MAX_INSTANCE_LEN]},
                                      "outcome": "skipped", "why": ["evidence_not_deterministic"]})
            body = {"record_id": record_id, "trace_id": trace_id, "agent_id": agent_id, "mode": mode,
                    "playbook": pb.id, "playbooks_version": self.playbooks.version,
                    "signals": sorted(signals.intersection(pb.signals)), "steps": steps}
            rec = self._append("response", body)
            self._counters["responses"] += 1
            responses.append({"response_id": rec["record_id"], **body})
        return responses

    def _contain(self, agent_id: str, identity_verified: bool, mode: str, playbook: str, record_id: str) -> dict[str, Any]:
        step: dict[str, Any] = {"action": "contain", "target": {"agent_instance": agent_id[:MAX_INSTANCE_LEN]}}
        skip = containable(agent_id, identity_verified)
        if skip:
            self._counters["contain_skipped"] += 1
            return {**step, "outcome": "skipped", "why": skip}
        why = ([] if mode == "enforce" else ["shadow"]) + ([] if self.link.configured else ["no_broker_link"])
        if why:
            self._counters["would_contain"] += 1
            return {**step, "outcome": "not_acted", "why": why}
        reason = f"agentxdr playbook {playbook} on {record_id}"
        with self._lock:
            outcome = self._freeze(agent_id, reason)
        return {**step, **outcome}

    def _freeze(self, agent_id: str, reason: str) -> dict[str, Any]:
        """One broker freeze, under the runner lock. A failure or back-off leaves it pending."""
        if self._backing_off():
            self.link.pending[agent_id] = reason
            self._counters["contain_failed"] += 1
            return {"outcome": "failed", "error": "broker_backoff", "pending": True}
        try:
            result = self.link.responder.contain(agent_id, reason)
            if result.get("shadow") is not False:
                raise RuntimeError("responder did not call the broker")
        except Exception as exc:  # noqa: BLE001 - a failed freeze is recorded, never raised into ingest
            self.link.last_ok = False
            self.link.failed_at = self._clock()
            self.link.pending[agent_id] = reason
            self._counters["contain_failed"] += 1
            return {"outcome": "failed", "error": type(exc).__name__, "pending": True}
        self.link.last_ok = True
        self.link.failed_at = None
        self.link.pending.pop(agent_id, None)
        self.link.contained.add(agent_id)
        self._counters["contained"] += 1
        return {"outcome": "contained", "broker_record_id": broker_record_id(result)}

    def _backing_off(self) -> bool:
        return self.link.failed_at is not None and self._clock() - self.link.failed_at < BACKOFF_S

    def retry_pending(self) -> list[dict[str, Any]]:
        """Retry freezes an outage left owed, once the back-off window has passed.

        Cheap when nothing is pending or the window is open. Each retry is its
        own signed ``response`` record. Stops at the first failure (the window
        reopens).
        """
        if not self.link.pending or not self.link.configured:
            return []
        out = []
        with self._lock:
            if self._backing_off():
                return []
            for agent_id, reason in list(self.link.pending.items()):
                outcome = self._freeze(agent_id, reason)
                body = {"agent_id": agent_id, "playbook": None, "retry": True,
                        "playbooks_version": self.playbooks.version,
                        "steps": [{"action": "contain", "target": {"agent_instance": agent_id}, **outcome}]}
                rec = self._append("response", body)
                self._counters["responses"] += 1
                out.append({"response_id": rec["record_id"], **body})
                if outcome["outcome"] != "contained":
                    break
        return out

    def release(self, agent_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Unfreeze at the broker on a human's call, and record it. Raises when it cannot."""
        if not self.link.configured:
            raise LookupError("containment link not configured")
        with self._lock:
            if agent_id not in self.link.contained:
                # Only a freeze this node made: a freeze placed at the broker by
                # someone else is lifted at the broker, not through AgentXDR.
                raise KeyError("not contained by this node")
            try:
                result = self.link.responder.release(agent_id, f"released by {actor}: {reason}")
            except Exception:
                self.link.last_ok = False
                self._counters["release_failed"] += 1
                raise
            self.link.last_ok = True
            self.link.contained.discard(agent_id)
            self.link.pending.pop(agent_id, None)
            self._counters["released"] += 1
        rid = broker_record_id(result)
        rec = self._append("response", {"agent_id": agent_id, "playbook": None, "actor": actor,
                                        "reason": reason[:500], "playbooks_version": self.playbooks.version,
                                        "steps": [{"action": "release", "target": {"agent_instance": agent_id},
                                                   "outcome": "released",
                                                   "broker_record_id": rid}]})
        return {"response_id": rec["record_id"], "agent_id": agent_id, "outcome": "released",
                "broker_record_id": rid}
