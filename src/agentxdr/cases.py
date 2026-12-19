"""Case management (C2.6): cases, their timeline, notes, and an export that verifies.

A case is a person's working file on one incident. Everything about it is a signed
``case`` ledger record; there is no other store, so the case list is rebuilt from the
ledger at start, the same way triage is.

Case records (``kind: case``), each naming the actor and the actor's roles:

* ``open``   title, the alerts and sessions (trace ids) it starts from, an optional note.
  The case id is this record's own ``record_id``.
* ``link``   more alerts or sessions added to the case.
* ``note``   an analyst's note.
* ``status`` ``open`` or ``closed`` (with an optional note); a closed case takes no
  notes or links until it is reopened.
* ``export`` the case was exported: how many records, and the digest of their
  ``[seq, hash]`` list, so an export with a record left out fails verification.

The timeline is built from the ledger, never stored: every agent step, check,
detection, alert, hold, response and verdict of the case's sessions, the triage of
its alerts, and the case's own records, in ledger order.

An export (format ``agentxdr.case-export/v1``) carries each of those records as
stored (body, hash, previous hash, signature) plus the export record itself.
:func:`verify_case_export` checks it offline with the node's public key, and, given the
node's ledger (``ledger.db`` or a ``GET /v1/ledger/export`` file), checks that every
record is the one at that place in an intact chain.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from ._core.canonical import canonical_bytes, digest
from ._core.ledger import verify_row, verify_rows

CASE_KIND = "case"
EXPORT_FORMAT = "agentxdr.case-export/v1"
CASE_STATUSES = ("open", "closed")
#: Record kinds a case timeline is built from (besides the case's own records).
STEP_KINDS = ("agent_event", "check")


def case_summary(case: dict[str, Any]) -> dict[str, Any]:
    """The public view of a case's current state."""
    return {k: (list(v) if isinstance(v, (list, tuple)) else v) for k, v in case.items()}


def apply_case_record(cases: dict[str, dict[str, Any]], record_id: str, ts: str,
                      payload: dict[str, Any]) -> Optional[str]:
    """Fold one ``case`` record into ``cases`` (case id -> state). Returns the case id,
    or None for a record that names no known case."""
    event = payload.get("event")
    if event == "open":
        cases[record_id] = {
            "case_id": record_id, "title": payload.get("title", ""), "status": "open",
            "opened_by": payload.get("actor"), "opened_at": ts, "updated_at": ts,
            "alert_ids": list(payload.get("alert_ids") or []),
            "trace_ids": list(payload.get("trace_ids") or []),
            "notes": 1 if payload.get("note") else 0, "exports": 0,
        }
        return record_id
    case = cases.get(payload.get("case_id") or "")
    if case is None:
        return None
    if event == "link":
        for key in ("alert_ids", "trace_ids"):
            for item in payload.get(key) or []:
                if item not in case[key]:
                    case[key].append(item)
    elif event == "note":
        case["notes"] += 1
    elif event == "status":
        case["status"] = payload.get("status", case["status"])
        if payload.get("note"):
            case["notes"] += 1
    elif event == "export":
        case["exports"] += 1
        return case["case_id"]  # an export does not count as activity on the case
    case["updated_at"] = ts
    return case["case_id"]


def records_digest(rows: Iterable[dict[str, Any]]) -> str:
    """The digest an export record signs: ``sha256`` of the canonical ``[[seq, hash], ...]``."""
    return digest([[int(r["seq"]), str(r["hash"])] for r in rows])


def select_case_rows(rows: Iterable[dict[str, Any]], case_id: str, trace_ids: Iterable[str],
                     alert_ids: Iterable[str]) -> list[dict[str, Any]]:
    """The stored rows that make up a case's timeline, in ledger order.

    One pass in ``seq`` order: a detection, verdict or triage always comes after the
    step, hold or alert it is about, so the sets it is matched against are complete
    by the time it is read.
    """
    traces = set(trace_ids)
    alerts = set(alert_ids)
    steps: set[str] = set()
    holds: set[str] = set()
    out = []
    for row in rows:
        kind = row["kind"]
        try:
            p = json.loads(row["body"]).get("payload") or {}
        except (TypeError, ValueError):
            continue
        rid = row["record_id"]
        take = False
        if kind in STEP_KINDS:
            if p.get("trace_id") in traces:
                take = True
                steps.add(rid)
        elif kind == "detections":
            take = p.get("record_id") in steps
        elif kind == "alert":
            if rid in alerts or p.get("trace_id") in traces:
                take = True
                alerts.add(rid)
        elif kind == "hold":
            if p.get("trace_id") in traces or p.get("record_id") in steps:
                take = True
                holds.add(rid)
        elif kind == "response":
            take = p.get("trace_id") in traces and p.get("trace_id") is not None
        elif kind == "verdict":
            take = p.get("hold_record_id") in holds or p.get("check_record_id") in steps
        elif kind == "triage":
            take = p.get("alert_id") in alerts
        elif kind == CASE_KIND:
            take = rid == case_id or p.get("case_id") == case_id
        if take:
            out.append(dict(row))
    return out


def _payload(row: dict[str, Any]) -> dict[str, Any]:
    try:
        return json.loads(row["body"]).get("payload") or {}
    except (TypeError, ValueError, AttributeError):
        return {}


def replay_case(rows: Iterable[dict[str, Any]], case_id: str) -> Optional[dict[str, Any]]:
    """A case's state from its own ``case`` records (stored rows, any order), or None."""
    cases: dict[str, dict[str, Any]] = {}
    for r in sorted(rows, key=lambda r: r["seq"]):
        if r["kind"] == CASE_KIND and (r["record_id"] == case_id or _payload(r).get("case_id") == case_id):
            apply_case_record(cases, r["record_id"], r["ts"], _payload(r))
    case = cases.get(case_id)
    return case_summary(case) if case else None


def gather_case(view: Any, case_id: str) -> tuple[Optional[dict[str, Any]], list[dict[str, Any]]]:
    """A case's state and its timeline rows, read through the ledger indexes inside one
    :meth:`Ledger.snapshot` (``view``), so both describe the same moment. (None, []) for
    no such case. Work is bounded by the case's own records, never the whole ledger,
    apart from verdicts (people's decisions on holds, which are few)."""
    own = [r for r in view.where_in("case_id", [case_id]) + view.where_in("record_id", [case_id])
           if r["kind"] == CASE_KIND]
    case = replay_case(own, case_id)
    if case is None:
        return None, []
    alert_rows = [r for r in view.where_in("record_id", case["alert_ids"]) if r["kind"] == "alert"]
    traces = set(case["trace_ids"]) | {t for t in (_payload(r).get("trace_id") for r in alert_rows) if t}
    trace_rows = view.where_in("trace_id", sorted(traces))
    steps = [r["record_id"] for r in trace_rows if r["kind"] in STEP_KINDS]
    alerts = set(case["alert_ids"]) | {r["record_id"] for r in trace_rows if r["kind"] == "alert"}
    candidates = {r["seq"]: r for r in (own + alert_rows + trace_rows + view.where_in("detections_ref", steps)
                                         + view.where_in("hold_ref", steps)
                                         + view.where_in("triage_alert", sorted(alerts))
                                         + view.of_kind("verdict"))}
    rows = select_case_rows(sorted(candidates.values(), key=lambda r: r["seq"]), case_id, traces,
                            case["alert_ids"])
    return case, rows


def timeline_entry(row: dict[str, Any]) -> dict[str, Any]:
    """A stored row as the console shows it: its place in the ledger and its payload."""
    try:
        payload = json.loads(row["body"]).get("payload") or {}
    except (TypeError, ValueError):
        payload = {}
    return {"seq": row["seq"], "record_id": row["record_id"], "ts": row["ts"], "kind": row["kind"],
            "hash": row["hash"], "payload": payload}


# --- verification -------------------------------------------------------------------


@dataclass
class CaseVerification:
    ok: bool
    problems: list[str] = field(default_factory=list)
    records: int = 0
    against_ledger: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "problems": list(self.problems), "records": self.records,
                "against_ledger": self.against_ledger}


_ROW_FIELDS = ("seq", "record_id", "ts", "kind", "body", "prev_hash", "hash", "signature")


def _same_json(a: Any, b: Any) -> bool:
    """Equal as canonical JSON (same value and type: True is not 1); a value with no
    canonical form (a float) is never equal."""
    try:
        return canonical_bytes(a) == canonical_bytes(b)
    except ValueError:
        return False


def _row_problem(row: Any, public_hex: str) -> Optional[str]:
    """Why one exported row does not stand on its own, or None."""
    if not isinstance(row, dict) or any(f not in row for f in _ROW_FIELDS):
        return "a record is missing stored fields"
    try:
        body = json.loads(row["body"])
    except (TypeError, ValueError, RecursionError):
        return f"seq {row.get('seq')}: body is not JSON"
    if not isinstance(body, dict):
        return f"seq {row.get('seq')}: body is not a record"
    for f in ("seq", "record_id", "ts", "kind", "prev_hash"):
        if not _same_json(body.get(f), row[f]):
            return f"seq {row['seq']}: stored {f} does not match the signed body"
    if not verify_row(row, public_hex):
        return f"seq {row['seq']}: hash or signature does not verify with the node key"
    return None


def verify_case_export(doc: Any, public_hex: str,
                       ledger_rows: Optional[Iterable[dict[str, Any]]] = None) -> CaseVerification:
    """Check a case export.

    ``public_hex`` is the node's Ed25519 public key, pinned by the verifier (from
    ``/.well-known/agentxdr-node.json`` or the node key); the copy inside the export
    is not trusted. Checked:

    1. every record and the export record verify on their own (hash over the body,
       node signature, stored fields equal to the signed ones);
    2. the export record is a ``case``/``export`` record for this case, and its signed
       count and ``records_digest`` match the records carried, so a record removed,
       added or swapped fails;
    3. with ``ledger_rows`` (the node's whole ledger, stored rows in order): that ledger
       verifies as an intact chain, and each exported record, the export record
       included, is the record at that ``seq`` (same hash).
    """
    v = CaseVerification(ok=False)
    if not isinstance(doc, dict) or doc.get("format") != EXPORT_FORMAT:
        v.problems.append(f"not a {EXPORT_FORMAT} document")
        return v
    records = doc.get("records")
    export_row = doc.get("export_record")
    if not isinstance(records, list) or not isinstance(export_row, dict):
        v.problems.append("records or export_record missing")
        return v
    v.records = len(records)
    for row in [*records, export_row]:
        why = _row_problem(row, public_hex)
        if why:
            v.problems.append(why)
    if v.problems:
        return v
    seqs = [r["seq"] for r in records]
    if seqs != sorted(set(seqs)):
        v.problems.append("records are not in ledger order, or repeat")
    body = json.loads(export_row["body"])
    p = body.get("payload") or {}
    case_id = doc.get("case_id")
    if body.get("kind") != CASE_KIND or p.get("event") != "export" or p.get("case_id") != case_id:
        v.problems.append("export_record is not this case's export record")
    if seqs and export_row["seq"] <= seqs[-1]:
        v.problems.append("export_record is not after the records it lists")
    if p.get("record_count") != len(records):
        v.problems.append(f"export record lists {p.get('record_count')} records; the export carries {len(records)}")
    if p.get("records_digest") != records_digest(records):
        v.problems.append("records do not match the export record's signed digest (one was altered, added or removed)")
    # The case summary shown with the export must be what its own signed records say.
    replayed = replay_case(records, case_id) if isinstance(case_id, str) else None
    if replayed is None:
        v.problems.append("the export carries no open record for this case")
    elif not _same_json(doc.get("case"), replayed):
        v.problems.append("the case summary does not match the case's own signed records")
    if ledger_rows is not None:
        v.against_ledger = True
        rows = list(ledger_rows)  # untrusted: verify_rows checks each row's shape
        broken = verify_rows(rows, public_hex)
        if broken is not None:
            v.problems.append(f"the ledger itself is broken at seq {broken}")
        else:  # intact, so every row is a mapping with an int seq and a str hash
            by_seq = {r["seq"]: r["hash"] for r in rows}
            for r in [*records, export_row]:
                if by_seq.get(r["seq"]) != r["hash"]:
                    v.problems.append(f"seq {r['seq']}: not the record the ledger holds at that place")
    v.ok = not v.problems
    return v


def load_ledger_rows(path: Path) -> list[dict[str, Any]]:
    """A node's whole ledger as stored rows: a ``ledger.db`` (opened read-only) or a
    ``GET /v1/ledger/export`` JSON-lines file."""
    path = Path(path)
    with path.open("rb") as fh:
        head = fh.read(16)
    if head.startswith(b"SQLite format 3"):
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)  # path escaped
        db.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in db.execute("SELECT * FROM records ORDER BY seq")]
        finally:
            db.close()
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except RecursionError as err:
                raise ValueError("a ledger line is nested too deeply") from err
    return rows
