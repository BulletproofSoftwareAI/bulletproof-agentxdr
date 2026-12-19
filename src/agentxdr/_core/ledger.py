"""Signed, hash-chained, append-only trace ledger.

A compact adaptation of the broker's `ledger.py` (same record format and
guarantees), used by the collector to persist every normalized agent-event as
a tamper-evident record. Each record carries ``seq`` and ``prev_hash``
(``sha256:`` of the previous full record, signature included) and is signed
with the node's Ed25519 key over its canonical form without ``signature``.
Deleting, reordering or editing any record breaks the chain; ``verify`` names
the first broken ``seq``. SQLite triggers refuse UPDATE and DELETE as a second
line of defence.

Phase 0 uses SQLite per node (the broker proves this works). The production
path lifts the broker's full ledger into `bulletproof-core` and can back it
with Postgres when trace volume demands.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Sequence

from .canonical import canonical_bytes, sha256_tagged, without
from .crypto import SigningKey, verify
from .ids import new_id

GENESIS_HASH = "sha256:" + "0" * 64
_JSON_PATH = re.compile(r"\$\.payload\.[a-z_]{1,40}")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS records (
    seq       INTEGER PRIMARY KEY,
    record_id TEXT NOT NULL UNIQUE,
    ts        TEXT NOT NULL,
    kind      TEXT NOT NULL,
    body      TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL,
    signature TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS records_kind ON records(kind, seq);
CREATE INDEX IF NOT EXISTS records_check_span ON records(json_extract(body, '$.payload.span_id')) WHERE kind = 'check';
CREATE INDEX IF NOT EXISTS records_hold_ref ON records(json_extract(body, '$.payload.record_id')) WHERE kind = 'hold';
CREATE INDEX IF NOT EXISTS records_trace ON records(json_extract(body, '$.payload.trace_id'));
CREATE INDEX IF NOT EXISTS records_detections_ref ON records(json_extract(body, '$.payload.record_id')) WHERE kind = 'detections';
CREATE INDEX IF NOT EXISTS records_triage_alert ON records(json_extract(body, '$.payload.alert_id')) WHERE kind = 'triage';
CREATE INDEX IF NOT EXISTS records_case ON records(json_extract(body, '$.payload.case_id')) WHERE kind = 'case';
CREATE TRIGGER IF NOT EXISTS records_no_update
    BEFORE UPDATE ON records BEGIN
    SELECT RAISE(ABORT, 'ledger records are append-only');
END;
CREATE TRIGGER IF NOT EXISTS records_no_delete
    BEFORE DELETE ON records BEGIN
    SELECT RAISE(ABORT, 'ledger records are append-only');
END;
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Ledger:
    def __init__(self, path: Path, key: SigningKey):
        self._key = key
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def append(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Append one record and return it (seq, hashes and signature filled)."""
        with self._lock:
            return self._append_locked(kind, payload)

    def _append_locked(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (row["seq"] + 1) if row else 1
        prev_hash = row["hash"] if row else GENESIS_HASH
        record: dict[str, Any] = {
            "seq": seq,
            "record_id": new_id("rec"),
            "ts": _now(),
            "kind": kind,
            "prev_hash": prev_hash,
            "payload": payload,
        }
        record_hash = sha256_tagged(canonical_bytes(record))
        signature = self._key.sign(canonical_bytes(record))
        self._db.execute(
            "INSERT INTO records (seq, record_id, ts, kind, body, prev_hash, hash, signature)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (
                seq,
                record["record_id"],
                record["ts"],
                kind,
                canonical_bytes(record).decode("utf-8"),
                prev_hash,
                record_hash,
                signature,
            ),
        )
        self._db.commit()
        return {**record, "hash": record_hash, "signature": signature}

    @contextmanager
    def snapshot(self) -> Iterator["LedgerView"]:
        """Hold the ledger for several reads and appends that must see one state: no other
        append lands in between. Keep the work inside short; ingest waits on it."""
        with self._lock:
            yield LedgerView(self)

    # One connection is shared by the server's worker threads, so reads take the
    # same lock as append and fetch their rows before releasing it: two cursors
    # interleaving on one connection return wrong rows or raise.
    def get(self, record_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._db.execute("SELECT * FROM records WHERE record_id = ?", (record_id,)).fetchone()
        return dict(row) if row else None

    def head(self) -> int:
        """The highest sequence number (0 for an empty ledger)."""
        with self._lock:
            row = self._db.execute("SELECT MAX(seq) FROM records").fetchone()
        return int(row[0] or 0)

    def find(self, kind: str, path: Optional[str] = None, value: Any = None) -> list[dict[str, Any]]:
        """Records of one kind, oldest first, as dicts; with ``path`` (a JSON path
        into the record, e.g. ``$.payload.span_id``) only those where it equals ``value``."""
        sql, args = "SELECT * FROM records WHERE kind = ?", [kind]
        if path is not None:
            # Inlined (after this check) rather than bound, so the expression
            # matches the indexes on check span ids and hold references.
            if not _JSON_PATH.fullmatch(path):
                raise ValueError("path must look like $.payload.<field>")
            sql = f"SELECT * FROM records WHERE kind = ? AND json_extract(body, '{path}') = ?"
            args += [value]
        with self._lock:
            rows = self._db.execute(sql + " ORDER BY seq", args).fetchall()
        return [dict(r) for r in rows]

    def rows_after(self, after_seq: int, limit: int = 1000) -> list[dict[str, Any]]:
        """Up to ``limit`` rows with ``seq > after_seq``, in order, as stored (for paging)."""
        with self._lock:
            rows = self._db.execute("SELECT * FROM records WHERE seq > ? ORDER BY seq LIMIT ?",
                                    (after_seq, max(1, min(limit, 5000)))).fetchall()
        return [dict(r) for r in rows]

    def __iter__(self) -> Iterator[sqlite3.Row]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM records ORDER BY seq").fetchall()
        return iter(rows)

    def verify(self, public_hex: str) -> Optional[int]:
        """Return the first broken ``seq``, or None if the chain is intact."""
        return verify_rows(self, public_hex)


#: Most bound values in one IN (...) list (SQLite's limit is higher; this keeps queries small).
_IN_CHUNK = 500
#: Expressions a :meth:`LedgerView.where_in` may match on; each has an index.
_INDEXED = {
    "trace_id": ("json_extract(body, '$.payload.trace_id')", None),
    "detections_ref": ("json_extract(body, '$.payload.record_id')", "detections"),
    "hold_ref": ("json_extract(body, '$.payload.record_id')", "hold"),
    "triage_alert": ("json_extract(body, '$.payload.alert_id')", "triage"),
    "case_id": ("json_extract(body, '$.payload.case_id')", "case"),
    "record_id": ("record_id", None),
}


class LedgerView:
    """Reads and appends inside :meth:`Ledger.snapshot` (the ledger lock is held)."""

    def __init__(self, ledger: Ledger):
        self._ledger = ledger

    def where_in(self, index: str, values: Sequence[Any]) -> list[dict[str, Any]]:
        """Rows whose indexed value (one of ``_INDEXED``) is in ``values``, as stored."""
        expr, kind = _INDEXED[index]
        out: list[dict[str, Any]] = []
        vals = list(dict.fromkeys(values))
        for i in range(0, len(vals), _IN_CHUNK):
            chunk = vals[i:i + _IN_CHUNK]
            marks = ",".join("?" * len(chunk))
            sql = f"SELECT * FROM records WHERE {expr} IN ({marks})"
            args: list[Any] = list(chunk)
            if kind is not None:
                sql = f"SELECT * FROM records WHERE kind = '{kind}' AND {expr} IN ({marks})"
            out += [dict(r) for r in self._ledger._db.execute(sql, args).fetchall()]
        return out

    def exists(self, index: str, value: Any) -> bool:
        """True when at least one row's indexed value equals ``value``."""
        expr, kind = _INDEXED[index]
        where = f"kind = '{kind}' AND {expr} = ?" if kind is not None else f"{expr} = ?"
        return self._ledger._db.execute(f"SELECT 1 FROM records WHERE {where} LIMIT 1", (value,)).fetchone() is not None

    def of_kind(self, kind: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self._ledger._db.execute(
            "SELECT * FROM records WHERE kind = ? ORDER BY seq", (kind,)).fetchall()]

    def head(self) -> int:
        row = self._ledger._db.execute("SELECT MAX(seq) FROM records").fetchone()
        return int(row[0] or 0)

    def append(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._ledger._append_locked(kind, payload)

    def get(self, record_id: str) -> Optional[dict[str, Any]]:
        row = self._ledger._db.execute("SELECT * FROM records WHERE record_id = ?", (record_id,)).fetchone()
        return dict(row) if row else None


#: Stored columns that repeat a field of the signed body; they must agree with it.
STORED_FIELDS = ("seq", "record_id", "ts", "kind", "prev_hash")


def verify_row(row: Any, public_hex: str) -> bool:
    """One stored row on its own: its hash covers its body, the node key signed it, and
    the stored columns that repeat body fields (seq, record_id, ts, kind, prev_hash)
    agree with the signed body, since the node reads those columns (by kind, for one).
    ``row`` is a stored row (a mapping with ``body``, ``hash`` and ``signature``)."""
    try:
        record = json.loads(row["body"])
        if not isinstance(record, dict):
            return False
        if any(record.get(f) != row[f] for f in STORED_FIELDS):
            return False
        unsigned = without(record, "signature")
        data = canonical_bytes(unsigned)
    except (TypeError, ValueError, KeyError, IndexError):
        return False
    return sha256_tagged(data) == row["hash"] and verify(public_hex, data, row["signature"])


def verify_rows(rows: Iterable[Any], public_hex: str) -> Optional[int]:
    """The first broken ``seq`` of a whole ledger's stored rows in order (from seq 1),
    or None if the chain is intact. Used by :meth:`Ledger.verify` and by offline checks
    of a ledger export."""
    prev_hash = GENESIS_HASH
    for row in rows:
        try:
            record = json.loads(row["body"])
        except (TypeError, ValueError):
            return row["seq"]
        if record.get("prev_hash") != prev_hash or not verify_row(row, public_hex):
            return row["seq"]
        prev_hash = row["hash"]
    return None
