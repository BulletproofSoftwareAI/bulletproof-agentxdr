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
  not compared. Such a finding's high severity still flags its agent in the replay,
  as it did on the node, so later cascade findings replay correctly.
- **Catalog.** Detections carry the catalog version they were raised under, and each
  step is replayed under that version, so a ledger that spans a catalog upgrade
  replays as it was recorded. A step that raised nothing has no version of its own:
  it takes the version of the nearest detections record before it (or, before the
  first, the first one). The installed catalog and the earlier ones shipped with it
  (``detect/catalog.v<N>.yaml``) are available; ``catalog`` adds or replaces versions.
  A step recorded under a version no catalog is given for is ``catalog_differs``,
  not compared. Since such a step's version is inferred, it is also checked under
  every other available version it could have run under: any between the records on
  either side of it, assuming a node's catalog version only rises. One shadow engine
  per such version replays the whole ledger alongside (so the cost is linear in the
  ledger, and each version keeps its own history). If any of them gives another
  result at the step, the ledger cannot tell which was in force, and the step is
  ``catalog_ambiguous`` (not a pass). A ledger recorded under an older catalog than
  the newest available can be ambiguous at every step after its last detections
  record, since the node may have been upgraded there.
- **Restarts.** In-memory state on the node (call rates, delegation state, the
  in-memory graph) starts empty after a restart, which the ledger does not record. A
  replay carries that state across, so a finding that a restart prevented shows as a
  ``mismatch`` (never as a pass).
- **Graph window.** The replay graph is in-memory with the node's default bounds. On a
  node that used a shared Memgraph, a cascade through sessions older than that window
  may not replay; it shows as a mismatch rather than being hidden.
- **The end of the ledger.** A hash chain checked from seq 1 shows that nothing was
  changed, added or removed before its last record, not that records after it were not
  removed. The report gives the head (last seq and hash); pin a head taken earlier with
  ``expect_head`` (``--expect-head SEQ:HASH``, from ``GET /v1/ledger/verify`` on the
  node, or the ``X-AgentXDR-Ledger-Head`` of the export, kept apart from the copy): the
  ledger must hold that record, so a copy cut short before it, or a different ledger,
  fails. Records after the pin are counted as not anchored by it. An empty ledger
  never passes. The command line exits 0 only when the ledger ends exactly at its pin
  (or with an explicit ``--unpinned``).

Severity is compared as well as the signal, for findings raised only by tiers 1 and 2.
Each ``detections`` record must belong to exactly one earlier ``agent_event`` (the node
writes one per step that raised anything); one that does not is a problem.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional, Union

from ._core.ledger import verify_rows
from .detect import Catalog, Engine
from .detect.catalog import DEFAULT_PATH as CATALOG_PATH
from .detect.engine import RANK
from .graph import InMemoryGraph
from .models import AgentEvent

#: Signals a deterministic rule can only raise from plaintext content.
PLAINTEXT_SIGNALS = frozenset({"secret_in_content"})
JUDGE_TIER = 3
TIERS = frozenset({1, 2, JUDGE_TIER})


@dataclass
class StepResult:
    seq: int
    record_id: str
    trace_id: str
    agent_id: str
    recorded: list[str]
    replayed: list[str]
    recorded_only: list[str] = field(default_factory=list)
    status: str = "reproduced"  # reproduced | mismatch | catalog_differs | catalog_ambiguous
    ambiguous_under: list[int] = field(default_factory=list)  # versions that would give another result

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class ReplayReport:
    verified: bool
    broken_seq: Optional[int] = None
    catalog_version: Optional[int] = None  # the default: for a ledger with no detections records
    catalog_versions: list[int] = field(default_factory=list)  # every version steps were replayed under
    catalogs_given: list[int] = field(default_factory=list)  # versions the caller added or replaced
    steps_replayed: int = 0
    head: Optional[dict[str, Any]] = None  # the last record: {"seq", "hash"}
    pin_checked: bool = False  # a pin was given
    head_pinned: bool = False  # the ledger holds the pinned record
    unanchored: int = 0  # records after the pinned one
    steps: list[StepResult] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # worth knowing, not a failure

    @property
    def anchored(self) -> bool:
        """The ledger ends exactly at its pinned head. ``reproduced`` says nothing about
        the end of the ledger: a copy cut short after its last step can reproduce."""
        return self.head_pinned and self.unanchored == 0

    @property
    def reproduced(self) -> bool:
        return self.verified and not self.problems and all(s.status == "reproduced" for s in self.steps)

    def counts(self) -> dict[str, int]:
        out = {"reproduced": 0, "mismatch": 0, "catalog_differs": 0, "catalog_ambiguous": 0}
        for s in self.steps:
            out[s.status] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"verified": self.verified, "broken_seq": self.broken_seq, "reproduced": self.reproduced,
                "catalog_version": self.catalog_version, "catalog_versions": self.catalog_versions,
                "catalogs_given": self.catalogs_given, "pin_checked": self.pin_checked,
                "anchored": self.anchored, "steps_replayed": self.steps_replayed,
                "head": self.head, "head_pinned": self.head_pinned, "unanchored": self.unanchored,
                "counts": self.counts(), "problems": self.problems, "notes": self.notes, "steps": [s.to_dict() for s in self.steps]}


def _payload(row: dict[str, Any]) -> Optional[dict[str, Any]]:
    try:
        p = json.loads(row["body"])["payload"]
    except (KeyError, TypeError, ValueError):
        return None
    return p if isinstance(p, dict) else None


def _tiers(det: dict[str, Any]) -> set[Any]:
    tiers = det.get("tiers")
    return set(tiers) if isinstance(tiers, list) else {det.get("tier")}


def _judge_only(det: dict[str, Any]) -> bool:
    return _tiers(det) == {JUDGE_TIER}


def _comparable(det: dict[str, Any]) -> bool:
    """A recorded detection a replay from the ledger can re-derive: raised by a
    deterministic tier (1 or 2) from something other than plaintext."""
    if det.get("signal") in PLAINTEXT_SIGNALS:
        return False
    return bool(_tiers(det) - {JUDGE_TIER})


def _valid_tiers(d: dict[str, Any]) -> bool:
    tiers, tier = d.get("tiers"), d.get("tier")
    if tiers is not None:
        return isinstance(tiers, list) and bool(tiers) and all(type(t) is int and t in TIERS for t in tiers)
    return type(tier) is int and tier in TIERS


def _valid_detections(dets: Any) -> bool:
    """A list of findings as the node writes them: one per signal, each with a known
    severity and its tiers."""
    if not isinstance(dets, list) or not all(isinstance(d, dict) for d in dets):
        return False
    if not all(isinstance(d.get("signal"), str) and isinstance(d.get("severity"), str) and d["severity"] in RANK
               and _valid_tiers(d) for d in dets):
        return False
    return len({d["signal"] for d in dets}) == len(dets)


def _restores_flag(det: dict[str, Any]) -> bool:
    """A recorded high finding whose flag the replay must restore from the record: one
    it cannot re-derive (plaintext), or one the judge contributed to (the replay never
    runs the judge). Others flag the agent only if the replay raises them too."""
    return det["severity"] == "high" and (not _comparable(det) or JUDGE_TIER in _tiers(det))


def parse_head(value: str) -> tuple[int, str]:
    """``SEQ:HASH`` (as the export's ``X-AgentXDR-Ledger-Head`` gives it, or ``seq`` and
    ``hash`` from ``GET /v1/ledger/verify``) -> (seq, hash)."""
    seq, sep, digest = value.partition(":")
    hexpart = digest[len("sha256:"):]
    if (not sep or not seq.isdigit() or int(seq) < 1 or not digest.startswith("sha256:")
            or len(hexpart) != 64 or any(c not in "0123456789abcdef" for c in hexpart)):
        raise ValueError("expected SEQ:HASH, e.g. 1234:sha256:<64 lower-case hex>")
    return int(seq), digest


def shipped_catalogs() -> dict[int, Catalog]:
    """The installed catalog and the earlier versions shipped beside it
    (``catalog.v<N>.yaml``, whose ``version`` must be N)."""
    out: dict[int, Catalog] = {}
    for path in sorted(CATALOG_PATH.parent.glob("catalog.v*.yaml")):
        c = Catalog.load(path)
        if path.name != f"catalog.v{c.version}.yaml":
            raise ValueError(f"{path.name} holds catalog version {c.version}")
        out[c.version] = c
    installed = Catalog.load()
    out[installed.version] = installed
    return out


def _catalogs(catalog: Union[Catalog, Iterable[Catalog], None]) -> tuple[dict[int, Catalog], int, list[int]]:
    """(catalogs by version, the default version, the versions given). Given catalogs
    add to or replace the shipped ones; the default is the newest available."""
    cats = shipped_catalogs()
    given = [catalog] if isinstance(catalog, Catalog) else list(catalog or [])
    for c in given:
        cats[c.version] = c
    return cats, max(cats), sorted(c.version for c in given)


def _version(rec: dict[str, Any]) -> Optional[int]:
    v = rec.get("catalog_version")
    return v if type(v) is int else None


def _candidates(rows: list[dict[str, Any]], recorded: dict[str, dict[str, Any]],
                available: Iterable[int]) -> dict[str, list[int]]:
    """For each step without a version of its own: every available version it could
    have run under (between the versions of the records either side, or the oldest /
    newest available past the first / last record)."""
    avail = sorted(available)
    steps = [r["record_id"] for r in rows if r["kind"] == "agent_event"]
    known = [_version(recorded.get(rid) or {}) for rid in steps]
    before: list[Optional[int]] = []
    last: Optional[int] = None
    for v in known:
        before.append(last)
        last = v if v is not None else last
    out: dict[str, list[int]] = {}
    nxt: Optional[int] = None
    for i in range(len(steps) - 1, -1, -1):
        if known[i] is not None:
            nxt = known[i]
            continue
        lo = before[i] if before[i] is not None else avail[0]
        hi = nxt if nxt is not None else avail[-1]
        lo, hi = min(lo, hi), max(lo, hi)
        out[steps[i]] = [v for v in avail if lo <= v <= hi]
    return out


def _step_versions(rows: list[dict[str, Any]], recorded: dict[str, dict[str, Any]], default: int) -> dict[str, int]:
    """The catalog version each step is replayed under (see the module docstring)."""
    version = _version

    first = next((v for r in rows if r["kind"] == "agent_event" and r["record_id"] in recorded
                  for v in [version(recorded[r["record_id"]])] if v is not None), default)
    out: dict[str, int] = {}
    current = first
    for r in rows:
        if r["kind"] != "agent_event":
            continue
        v = version(recorded.get(r["record_id"]) or {})
        current = v if v is not None else current
        out[r["record_id"]] = current
    return out


def replay_rows(rows: Iterable[dict[str, Any]], public_hex: str, *, traces: Optional[Iterable[str]] = None,
                catalog: Union[Catalog, Iterable[Catalog], None] = None,
                expect_head: Optional[tuple[int, str]] = None) -> ReplayReport:
    """Verify a whole ledger (stored rows, from seq 1, in order), then replay it.
    ``traces``: the sessions to report on (all when None); every session is replayed.
    ``catalog``: one or more catalogs to add to (or replace in) the shipped ones.
    ``expect_head``: the (seq, hash) of a record the ledger must hold."""
    rows = list(rows)
    broken = verify_rows(rows, public_hex)
    if broken is not None:
        return ReplayReport(verified=False, broken_seq=broken,
                            problems=[f"the ledger does not verify (first broken record: seq {broken}); not replayed"])
    cats, default, given = _catalogs(catalog)
    engine = Engine(catalog=cats[default], graph=InMemoryGraph())
    report = ReplayReport(verified=True, catalog_version=default, catalogs_given=given)
    if not rows:
        report.problems.append("the ledger is empty")
        return report
    report.head = {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]}
    if expect_head is not None:
        report.pin_checked = True
        _check_pin(report, rows, expect_head)
    wanted = set(traces) if traces is not None else None

    # Each detections record belongs to exactly one earlier agent_event.
    steps_seen: set[str] = set()
    recorded: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["kind"] == "agent_event":
            steps_seen.add(r["record_id"])
        elif r["kind"] == "detections":
            p = _payload(r)
            ref = p.get("record_id") if p else None
            if p is None or not isinstance(ref, str) or not _valid_detections(p.get("detections")):
                report.problems.append(f"seq {r['seq']}: a detections record that does not parse")
            elif ref not in steps_seen:
                report.problems.append(f"seq {r['seq']}: a detections record for no earlier step")
            elif ref in recorded:
                report.problems.append(f"seq {r['seq']}: a second detections record for one step")
            else:
                recorded[ref] = p
    versions = _step_versions(rows, recorded, default)
    candidates = _candidates(rows, recorded, cats)
    # One shadow engine per version any step must be checked under, fed every step.
    shadows = {v: Engine(catalog=cats[v], graph=InMemoryGraph())
               for v in sorted({v for vs in candidates.values() for v in vs if len(vs) > 1})}
    _note_downgrades(report, rows, recorded)
    used: set[int] = set()
    seen_traces: set[str] = set()
    for r in rows:
        if r["kind"] != "agent_event":
            continue
        try:
            event = AgentEvent.model_validate(_payload(r))
        except ValueError:
            report.problems.append(f"seq {r['seq']}: an agent_event record that does not parse as a step")
            continue
        # Under the step's own catalog version when there is one (else the default, and
        # the step is reported catalog_differs below).
        engine.catalog = cats.get(versions[r["record_id"]], cats[default])
        if versions[r["record_id"]] in cats:
            used.add(engine.catalog.version)
        engine.graph.add_event(event)
        evaluation = engine.evaluate(event, event)  # the stored event is all the ledger has
        report.steps_replayed += 1
        rec = recorded.get(r["record_id"]) or {}
        rec_dets = rec.get("detections") or []
        # What only plaintext or the judge could show on the node: its high findings
        # flagged the agent. Findings the replay can re-derive flag it (inside evaluate)
        # only if the replay raises them too.
        restore = any(_restores_flag(d) for d in rec_dets)
        if restore:
            engine.graph.flag_agent(event.identity.agent_id)
        others = []
        mine_here = candidates.get(r["record_id"], ())
        for v, shadow in shadows.items():
            shadow.graph.add_event(event)
            theirs = shadow.evaluate(event, event)
            if restore:
                shadow.graph.flag_agent(event.identity.agent_id)
            if v in mine_here and v != engine.catalog.version:
                others.append((v, {d.signal: d.severity for d in theirs.detections}))
        step = _compare(r, event, rec, rec_dets, evaluation.detections, engine.catalog.version)
        if versions[r["record_id"]] not in cats:
            step.status = "catalog_differs"  # no catalog for the version this step ran under
        mine = {d.signal: d.severity for d in evaluation.detections}
        step.ambiguous_under = [v for v, theirs in others if theirs != mine]
        if step.ambiguous_under and step.status == "reproduced":
            step.status = "catalog_ambiguous"  # the ledger cannot say which version ran it
        if wanted is not None and event.trace_id not in wanted:
            if step.status != "reproduced":
                # Outside the report, but it shapes later findings (flags, rates, edges).
                report.problems.append(f"seq {r['seq']}: a step outside the sessions asked about did not "
                                       f"reproduce ({step.status})")
            continue
        seen_traces.add(event.trace_id)
        report.steps.append(step)
    report.catalog_versions = sorted(used)
    if wanted is not None:
        for t in sorted(wanted - seen_traces):
            report.problems.append(f"session {t[:80]!r} has no steps in this ledger")
    return report


def _check_pin(report: ReplayReport, rows: list[dict[str, Any]], pin: tuple[int, str]) -> None:
    """The ledger must hold the pinned record (rows are verified, so row i is seq i+1)."""
    seq, digest = pin
    if seq < 1:
        report.problems.append(f"the pinned head seq {seq} is not a record (seqs start at 1)")
    elif seq > len(rows):
        report.problems.append(f"the ledger ends at seq {len(rows)}, before the pinned head seq {seq} "
                               "(records missing from its end)")
    elif rows[seq - 1]["seq"] != seq or rows[seq - 1]["hash"] != digest:
        report.problems.append(f"the record at seq {seq} is not the pinned head (another or a rewritten ledger)")
    else:
        report.head_pinned = True
        report.unanchored = len(rows) - seq


def _note_downgrades(report: ReplayReport, rows: list[dict[str, Any]],
                     recorded: dict[str, dict[str, Any]]) -> None:
    """A recorded catalog version that goes down: the candidate check assumes it only rises."""
    last: Optional[int] = None
    for r in rows:
        v = _version(recorded.get(r["record_id"]) or {}) if r["kind"] == "agent_event" else None
        if v is None:
            continue
        if last is not None and v < last:
            report.notes.append(f"seq {r['seq']}: the catalog version went down (v{last} to v{v}); steps around "
                                "it are checked as if versions only rose")
        last = v


def _compare(r: dict[str, Any], event: AgentEvent, rec: dict[str, Any], rec_dets: list[dict[str, Any]],
             replayed_dets: list[Any], catalog_version: int) -> StepResult:
    replayed = {d.signal: d.severity for d in replayed_dets}
    step = StepResult(seq=r["seq"], record_id=r["record_id"], trace_id=event.trace_id,
                      agent_id=event.identity.agent_id, recorded=sorted({d["signal"] for d in rec_dets}),
                      replayed=sorted(replayed))
    if rec_dets and _version(rec) != catalog_version:
        step.status = "catalog_differs"
        return step
    comparable = {d["signal"]: d for d in rec_dets if _comparable(d)}
    step.recorded_only = sorted(set(step.recorded) - set(comparable))
    # The replay never runs the judge: a signal the node had only from the judge that
    # the replay's own rules now raise is a divergence, not something to excuse.
    if any(_judge_only(d) and d["signal"] in replayed for d in rec_dets):
        step.status = "mismatch"
        return step
    # Plaintext-only signals the replay cannot raise are excluded on both sides.
    if set(comparable) != set(replayed) - set(step.recorded_only):
        step.status = "mismatch"
    elif any(_severity_differs(d, replayed[s]) for s, d in comparable.items()):
        step.status = "mismatch"  # same signal, another severity: a changed rule or a node bug
    return step


def _severity_differs(recorded: dict[str, Any], replayed: str) -> bool:
    """Tiers 1/2 alone must give the same severity. Where the judge contributed it can
    only have raised the merged severity, so the record may be higher, never lower."""
    if JUDGE_TIER in _tiers(recorded):
        return RANK[recorded["severity"]] < RANK.get(replayed, 0)
    return recorded["severity"] != replayed


def replay_ledger(path: Path, public_hex: str, **kw: Any) -> ReplayReport:
    from .cases import load_ledger_rows

    return replay_rows(load_ledger_rows(path), public_hex, **kw)
