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
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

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


def verify_row(row: Any, public_hex: str) -> bool:
    """One stored row on its own: its hash covers its body and the node key signed it.
    ``row`` is a stored row (a mapping with ``body``, ``hash`` and ``signature``)."""
    try:
        record = json.loads(row["body"])
        unsigned = without(record, "signature")
        data = canonical_bytes(unsigned)
    except (TypeError, ValueError, KeyError):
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
