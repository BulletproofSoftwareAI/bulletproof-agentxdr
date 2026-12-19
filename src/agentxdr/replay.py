"""Forensic replay: re-run a recorded ledger through a fresh detection engine and
check that it reproduces the detections the node signed at the time.

The ledger is verified first (every hash, signature and link, and the stored columns
against the signed bodies). A ledger that does not verify is not replayed: one
altered record fails the whole replay, since nothing read from it can be trusted.

Then every ``agent_event`` record is fed, in ledger order, to a new engine with an
in-memory graph, as the node did at ingest (graph first, then evaluate). Steps of
every session go through it, so state that spans sessions (call rates per agent,
flagged agents, delegation edges) is rebuilt as it was. For each step of the
sessions asked about, the signals the replay raises are compared with the step's
signed ``detections`` record.

What the ledger cannot reproduce, and how it is handled:

- **Plaintext.** The ledger holds minimized events (content replaced by keyed
  digests), so findings that read plaintext (credential patterns, and anything the
  tier-3 judge raised) cannot be re-derived. They are reported as ``recorded_only``,
  not compared. A step's recorded high-severity finding still flags its agent in the
  replay, as it did on the node, so later cascade findings replay correctly.
- **Catalog.** Detections carry the catalog version they were raised under. A step
  recorded under another version is reported ``catalog_differs``, not compared;
  replay with that catalog (``--catalog``) to compare it.
- **Graph window.** The replay graph is in-memory with the node's default bounds. On a
  node that used a shared Memgraph, a cascade through sessions older than that window
  may not replay; it shows as a mismatch rather than being hidden.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from ._core.ledger import verify_rows
from .detect import Catalog, Engine
from .graph import InMemoryGraph
from .models import AgentEvent

#: Signals a deterministic rule can only raise from plaintext content.
PLAINTEXT_SIGNALS = frozenset({"secret_in_content"})
JUDGE_TIER = 3


@dataclass
class StepResult:
    seq: int
    record_id: str
    trace_id: str
    agent_id: str
    recorded: list[str]
    replayed: list[str]
    recorded_only: list[str] = field(default_factory=list)
    status: str = "reproduced"  # reproduced | mismatch | catalog_differs

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ReplayReport:
    verified: bool
    broken_seq: Optional[int] = None
    catalog_version: Optional[int] = None
    steps_replayed: int = 0
    steps: list[StepResult] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def reproduced(self) -> bool:
        return self.verified and not self.problems and all(s.status == "reproduced" for s in self.steps)

    def counts(self) -> dict[str, int]:
        out = {"reproduced": 0, "mismatch": 0, "catalog_differs": 0}
        for s in self.steps:
            out[s.status] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"verified": self.verified, "broken_seq": self.broken_seq, "reproduced": self.reproduced,
                "catalog_version": self.catalog_version, "steps_replayed": self.steps_replayed,
                "counts": self.counts(), "problems": self.problems, "steps": [s.to_dict() for s in self.steps]}


def _payload(row: dict[str, Any]) -> dict[str, Any]:
    return json.loads(row["body"])["payload"]


def _comparable(det: dict[str, Any]) -> bool:
    """A recorded detection a replay from the ledger can re-derive: raised by a
    deterministic tier (1 or 2) from something other than plaintext."""
    tiers = set(det.get("tiers") or [det.get("tier")])
    if det.get("signal") in PLAINTEXT_SIGNALS:
        return False
    return bool(tiers - {JUDGE_TIER})


def replay_rows(rows: Iterable[dict[str, Any]], public_hex: str, *, traces: Optional[Iterable[str]] = None,
                catalog: Optional[Catalog] = None) -> ReplayReport:
    """Verify a whole ledger (stored rows, from seq 1, in order), then replay it.
    ``traces``: the sessions to report on (all when None); every session is replayed."""
    rows = list(rows)
    broken = verify_rows(rows, public_hex)
    if broken is not None:
        return ReplayReport(verified=False, broken_seq=broken,
                            problems=[f"the ledger does not verify (first broken record: seq {broken}); not replayed"])
    engine = Engine(catalog=catalog or Catalog.load(), graph=InMemoryGraph())
    report = ReplayReport(verified=True, catalog_version=engine.catalog.version)
    wanted = set(traces) if traces is not None else None

    recorded: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["kind"] == "detections":
            p = _payload(r)
            recorded[p.get("record_id")] = p
    seen_traces: set[str] = set()
    for r in rows:
        if r["kind"] != "agent_event":
            continue
        try:
            event = AgentEvent.model_validate(_payload(r))
        except ValueError:
            report.problems.append(f"seq {r['seq']}: an agent_event record that does not parse as a step")
            continue
        engine.graph.add_event(event)
        evaluation = engine.evaluate(event, event)  # the stored event is all the ledger has
        report.steps_replayed += 1
        rec = recorded.get(r["record_id"]) or {}
        rec_dets = rec.get("detections") or []
        # Restore what only plaintext could show on the node: its high findings flagged the agent.
        if any(d.get("severity") == "high" for d in rec_dets):
            engine.graph.flag_agent(event.identity.agent_id)
        if wanted is not None and event.trace_id not in wanted:
            continue
        seen_traces.add(event.trace_id)
        replayed = sorted({d.signal for d in evaluation.detections})
        step = StepResult(seq=r["seq"], record_id=r["record_id"], trace_id=event.trace_id,
                          agent_id=event.identity.agent_id, recorded=sorted({d["signal"] for d in rec_dets}),
                          replayed=replayed)
        if rec_dets and rec.get("catalog_version") != engine.catalog.version:
            step.status = "catalog_differs"
        else:
            comparable = sorted({d["signal"] for d in rec_dets if _comparable(d)})
            step.recorded_only = sorted(set(step.recorded) - set(comparable))
            # Plaintext-only signals the replay cannot raise are excluded on both sides.
            if comparable != sorted(set(replayed) - set(step.recorded_only)):
                step.status = "mismatch"
        report.steps.append(step)
    if wanted is not None:
        for t in sorted(wanted - seen_traces):
            report.problems.append(f"session {t[:80]!r} has no steps in this ledger")
    return report


def replay_ledger(path: Path, public_hex: str, **kw: Any) -> ReplayReport:
    from .cases import load_ledger_rows

    return replay_rows(load_ledger_rows(path), public_hex, **kw)
