"""Signed, hash-chained, append-only trace ledger.

A compact adaptation of the broker's `ledger.py` (same record format and
guarantees), used by the collector to persist every normalized agent-event as
a tamper-evident record. Each record carries ``seq`` and ``prev_hash``
(``sha256:`` of the previous full record, signature included) and is signed
with the node's Ed25519 key over its canonical form, which is stored as the body.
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
import sys
import threading
from datetime import datetime, timezone
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional, Sequence

from .canonical import canonical_bytes, sha256_tagged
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
CREATE INDEX IF NOT EXISTS records_check_span ON records(json_extract(body, '$.payload.span_id')) WHERE kind = 'check' AND json_valid(body);
CREATE INDEX IF NOT EXISTS records_hold_ref ON records(json_extract(body, '$.payload.record_id')) WHERE kind = 'hold' AND json_valid(body);
CREATE INDEX IF NOT EXISTS records_trace ON records(json_extract(body, '$.payload.trace_id')) WHERE json_valid(body);
CREATE INDEX IF NOT EXISTS records_detections_ref ON records(json_extract(body, '$.payload.record_id')) WHERE kind = 'detections' AND json_valid(body);
CREATE INDEX IF NOT EXISTS records_triage_alert ON records(json_extract(body, '$.payload.alert_id')) WHERE kind = 'triage' AND json_valid(body);
CREATE INDEX IF NOT EXISTS records_case ON records(json_extract(body, '$.payload.case_id')) WHERE kind = 'case' AND json_valid(body);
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
        self._db.row_factory, self._db.text_factory = sqlite3.Row, lambda b: b.decode("utf-8", "surrogateescape")  # not UTF-8: no check accepts it
        self._db.executescript(_SCHEMA)
        self._db.commit()
        self._path = path
        #: The error of the last write, by class name; None once a write succeeds.
        self.write_error: Optional[str] = None

    def check_writable(self) -> None:
        """Write a record as :meth:`append` does and roll it back: raises what a real one would.
        The lock a commit needs is taken first: another process reading the ledger lets the
        insert through and stops only the commit, which a rollback never reaches."""
        with self._lock:
            self._append_locked("start_check", {}, keep=False)

    def begin(self, kind: str, payload: dict[str, Any]) -> None:
        """Write the record an empty ledger begins with; nothing in one that has records. The file
        is locked from the look to the commit, so of two nodes that open it at once one writes,
        and a crash before the commit leaves it empty, for the next start to complete."""
        with self._lock, self._db:
            self._db.execute("BEGIN EXCLUSIVE")
            if self._db.execute("SELECT 1 FROM records LIMIT 1").fetchone() is None:
                self._insert(kind, payload)

    def append(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Append one record and return it (seq, hashes and signature filled)."""
        with self._lock:
            return self._append_locked(kind, payload)

    def _append_locked(self, kind: str, payload: dict[str, Any], keep: bool = True) -> dict[str, Any]:
        try:
            if not keep:
                self._db.execute("BEGIN EXCLUSIVE")
            record = self._insert(kind, payload)
            if keep:
                self._db.commit()
            else:
                self._db.rollback()
        except sqlite3.Error as err:
            # Kept first: neither the rollback nor the report below may lose it.
            first, self.write_error = self.write_error is None, type(err).__name__
            with suppress(sqlite3.Error):
                self._db.rollback()
            if first and keep:  # once per outage; /health says so meanwhile
                with suppress(OSError, ValueError):  # stderr on the same full disk, or closed
                    print(f"{self._path}: a record could not be written ({type(err).__name__}: {err})", file=sys.stderr)
            raise
        self.write_error = None
        return record

    def _insert(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = self._db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (row["seq"] + 1) if row else 1
        prev_hash = row["hash"] if row else GENESIS_HASH
        prev_hash = prev_hash if isinstance(prev_hash, str) and prev_hash.isascii() else ascii(prev_hash)  # damaged: go on recording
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

    def last(self) -> Optional[tuple[int, str]]:
        """The last record's seq and hash (None for an empty ledger): a head to keep apart
        from a copy of this ledger, since a hash chain checked from seq 1 cannot show
        that records were removed from its end."""
        with self._lock:
            row = self._db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row["seq"]), str(row["hash"])) if row else None

    def find(self, kind: str, path: Optional[str] = None, value: Any = None) -> list[dict[str, Any]]:
        """Records of one kind, oldest first, as dicts; with ``path`` (a JSON path
        into the record, e.g. ``$.payload.span_id``) only those where it equals ``value``."""
        sql, args = "SELECT * FROM records WHERE kind = ?", [kind]
        if path is not None:
            # Inlined (after this check) rather than bound, so the expression
            # matches the indexes on check span ids and hold references.
            if not _JSON_PATH.fullmatch(path):
                raise ValueError("path must look like $.payload.<field>")
            sql = f"SELECT * FROM records WHERE kind = ? AND json_valid(body) AND json_extract(body, '{path}') = ?"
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
    # name: (expression, kind it is limited to, the index that serves it)
    "trace_id": ("json_extract(body, '$.payload.trace_id')", None, "records_trace"),
    "detections_ref": ("json_extract(body, '$.payload.record_id')", "detections", "records_detections_ref"),
    "hold_ref": ("json_extract(body, '$.payload.record_id')", "hold", "records_hold_ref"),
    "triage_alert": ("json_extract(body, '$.payload.alert_id')", "triage", "records_triage_alert"),
    "case_id": ("json_extract(body, '$.payload.case_id')", "case", "records_case"),
    "record_id": ("record_id", None, None),
}


def index_query(index: str, n: int) -> str:
    """The SELECT for :meth:`LedgerView.where_in` over ``n`` values, pinned to its index
    (INDEXED BY): with an IN list and no ANALYZE statistics, SQLite would otherwise
    choose the (kind, seq) index and read every record of the kind."""
    expr, kind, name = _INDEXED[index]
    table = f"records INDEXED BY {name}" if name else "records"
    where = (f"kind = '{kind}' AND " if kind is not None else "") + ("json_valid(body) AND " if name else "")
    return f"SELECT * FROM {table} WHERE {where}{expr} IN ({','.join('?' * n)})"


class LedgerView:
    """Reads and appends inside :meth:`Ledger.snapshot` (the ledger lock is held)."""

    def __init__(self, ledger: Ledger):
        self._ledger = ledger

    def where_in(self, index: str, values: Sequence[Any]) -> list[dict[str, Any]]:
        """Rows whose indexed value (one of ``_INDEXED``) is in ``values``, as stored."""
        out: list[dict[str, Any]] = []
        vals = list(dict.fromkeys(values))
        for i in range(0, len(vals), _IN_CHUNK):
            chunk = vals[i:i + _IN_CHUNK]
            sql = index_query(index, len(chunk))
            args: list[Any] = list(chunk)
            out += [dict(r) for r in self._ledger._db.execute(sql, args).fetchall()]
        return out

    def exists(self, index: str, value: Any) -> bool:
        """True when at least one row's indexed value equals ``value``."""
        sql = index_query(index, 1).replace("SELECT *", "SELECT 1", 1) + " LIMIT 1"
        return self._ledger._db.execute(sql, (value,)).fetchone() is not None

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


def read_rows(path: Path) -> list[Any]:
    """Every stored row of a ledger file, opened read-only: nothing is created, migrated or
    rolled back. ``ValueError`` with the reason when it cannot be read that way, or is not a
    ledger: with no rows, nothing else would show that."""
    try:
        with open(path, "rb") as fh:
            if 2 in fh.read(20)[18:20]:  # SQLite's file format: 2 is WAL
                raise ValueError(f"{path} was not checked: it is in WAL mode, and reading it would write files beside it")
        db = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
        try:
            db.row_factory, db.text_factory = sqlite3.Row, lambda b: b.decode("utf-8", "surrogateescape")  # as in Ledger
            # Were it switched to WAL since the look above, SQLite now fails rather than write beside it.
            db.execute("PRAGMA locking_mode = EXCLUSIVE")
            table = db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'records'").fetchone()
            if not table or not _COLUMNS <= {c["name"] for c in db.execute("PRAGMA table_info(records)")}:
                raise ValueError(f"{path} was not checked: it is not a ledger")
            return db.execute("SELECT * FROM records ORDER BY seq").fetchall()
        finally:
            db.close()
    except (OSError, sqlite3.Error) as err:
        why = err.strerror if isinstance(err, OSError) else str(err)
        journal = Path(f"{path}-journal")
        if isinstance(err, sqlite3.Error) and err.sqlite_errorcode & 0xFF == sqlite3.SQLITE_BUSY:
            why = "it is busy, another process is writing to it; try again"
        elif isinstance(err, sqlite3.Error) and journal.exists() and journal.stat().st_size:
            why += "; an unfinished write (the -journal file beside it) has to be rolled back first"
        raise ValueError(f"{path} was not checked: {why}") from None


def first_not_empty(paths: Iterable[Path]) -> Optional[str]:
    """Says which of these ledger files is the first that holds a record, or that cannot be read and so
    may hold one; None when each is absent or empty. Opened read-only."""
    path: Any = None
    try:
        for path in paths:
            try:
                if not path.stat().st_size:
                    continue
            except (FileNotFoundError, NotADirectoryError):
                continue
            db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
            try:
                # SQLite finds a table whatever the case of its name.
                if (db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'records' COLLATE NOCASE").fetchone()
                        and db.execute("SELECT 1 FROM records LIMIT 1").fetchone()):
                    return f"{path} is not an empty ledger"
            finally:
                db.close()
    except OSError as err:
        return f"{err.filename or path} cannot be read ({err.strerror}) and may be or hold a ledger that is not empty"
    except sqlite3.Error as err:
        return f"{path} cannot be read ({err}) and may be a ledger that is not empty"
    return None


#: Stored columns that repeat a field of the signed body; they must agree with it.
STORED_FIELDS = ("seq", "record_id", "ts", "kind", "prev_hash")


#: What a ledger's records table has at least.
_COLUMNS = {*STORED_FIELDS, "body", "hash", "signature"}


def verify_row(row: Any, public_hex: Optional[str]) -> bool:
    """One stored row on its own: its body is exactly the signed bytes, its hash covers
    them, the node key signed them, and the stored columns that repeat body fields (seq,
    record_id, ts, kind, prev_hash) agree with the body, since the node reads those
    columns (by kind, for one). ``row`` is a stored row (a mapping with ``body``,
    ``hash`` and ``signature``). ``public_hex`` None: neither the signature nor the canonical
    form, for a row whose hash a later, signed one covers: that hash is of the exact bytes signed.

    The body must be byte for byte the canonical JSON that was signed, not merely
    parse to it: a body with a repeated key, extra space or an added field parses to
    the signed record in Python (last key wins) but reads differently in SQLite's
    ``json_extract`` (first key wins), which the node's indexes use."""
    try:
        body = row["body"]
        if not isinstance(body, str):
            return False
        record = json.loads(body)
        if not isinstance(record, dict):
            return False
        data = body.encode("utf-8")
        if public_hex is not None and data != canonical_bytes(record):
            return False
        # Same value and same JSON type (True is not 1).
        if any(type(record.get(f)) is not type(row[f]) or record.get(f) != row[f] for f in STORED_FIELDS):
            return False
        digest, signature = row["hash"], row["signature"]
    # RecursionError: json.loads on a deeply nested body (untrusted offline input).
    except (TypeError, ValueError, KeyError, IndexError, AttributeError, UnicodeEncodeError, RecursionError):
        return False
    if not isinstance(digest, str) or not isinstance(signature, str):
        return False
    return sha256_tagged(data) == digest and (public_hex is None or verify(public_hex, data, signature))


def verify_rows(rows: Iterable[Any], public_hex: str, *, head_only: bool = False) -> Optional[int]:
    """The first broken position of a whole ledger's stored rows in order, or None if
    the chain is intact. Rows must be seq 1, 2, 3... with no gap; the answer is always
    the seq a row should have had (an int), never a value read from the row, so a
    malformed row (a null or repeated seq, a missing field) fails rather than passes.
    Used by :meth:`Ledger.verify` and by offline checks of a ledger export.

    ``head_only``: check every hash but only the last record's signature, some 10 times faster. It
    covers all the same: the last record holds the hash of the one before it, and so on."""
    rows = list(rows)
    prev_hash = GENESIS_HASH
    expected = 0
    for row in rows:
        expected += 1
        try:
            seq = row["seq"]
            record = json.loads(row["body"])
            linked = isinstance(record, dict) and record.get("prev_hash") == prev_hash
        except (TypeError, ValueError, KeyError, IndexError, AttributeError, RecursionError):
            return expected
        key = None if head_only and expected < len(rows) else public_hex
        if type(seq) is not int or seq != expected or not linked or not verify_row(row, key):
            return expected
        prev_hash = row["hash"]
    return None
