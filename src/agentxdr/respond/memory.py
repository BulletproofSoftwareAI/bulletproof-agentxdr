"""Memory rollback (C2.4): a thin client over the memory governance bridge's rollback API.

The API is bulletproof-memory's rollback (OWASP Agent Memory Guard P2 item 15):
``POST {AGENTXDR_MEMORY_URL}/memory/rollback`` with the header ``x-api-key`` and a
JSON body whose ``operation`` is ``retire``, ``undo``, ``get`` or ``list``; unknown
keys are refused. A retire marks every copy of each matching memory retired (kept,
never returned by a read path) under one ``rollback_id``; one undo restores exactly
that id set. AgentXDR only ever retires by ``{"ids": [...]}``, never by source or
time window (see :mod:`agentxdr.respond.playbooks`).

Errors come back as :class:`MemoryBridgeError` with the HTTP status and the bridge's
error *name* only (``TooMany``, ``RequestConflict``, ``Partial``...), taken from a
fixed list; the bridge's message is never kept, so nothing it says reaches a record,
health or an HTTP answer. A 401 (unknown key) gets MEMORY_REFUSAL; a 403 ``AccessDenied``
gets MEMORY_NO_GRANT when the bridge's reason is the missing ``rollback`` grant and
MEMORY_ACCESS_DENIED for any other denial (the reason is classified, never kept). The key can
retire any memory: it is held in the request headers only, and never logged,
recorded or shown in ``repr``.
"""

from __future__ import annotations

import re
from typing import Any, Optional, Sequence

import httpx

#: The bridge's error names (bulletproof-memory ``RollbackErrorCode``); any other is ``http_<status>``.
BRIDGE_ERROR_NAMES = frozenset({"PredicateEmpty", "PredicateInvalid", "TooMany", "ScanIncomplete", "NotFound",
                                "Partial", "RequestConflict"})
#: The name a 403 ``AccessDenied`` is recorded under. Only a 403 gets it: the bridge also
#: answers ``AccessDenied`` with a 500 when its access check fails, and that stays ``http_500``
#: (owed, and an undo with that answer stays unresolved).
ACCESS_DENIED = "AccessDenied"
#: The fixed health and record message for a 401 from the bridge (or a 403 that is not AccessDenied).
MEMORY_REFUSAL = "memory bridge refused the key: AGENTXDR_MEMORY_KEY is missing or wrong"
#: The fixed message for a 403 AccessDenied whose reason is the missing grant: a bridge with
#: per-principal access (bulletproof-memory, AMG P2 item 16) knows the key, but the key's
#: principal does not hold the ``rollback`` grant.
MEMORY_NO_GRANT = ("memory bridge refused the call: the principal of AGENTXDR_MEMORY_KEY has no rollback grant "
                   "(grant it read and rollback in the bridge's access policy)")
#: The fixed message for any other 403 AccessDenied: a principal limited to projects (rollback
#: has no project scope), a broker check the request did not pass, or a policy that denies all.
MEMORY_ACCESS_DENIED = ("memory bridge refused the call: its access policy denied the principal of "
                        "AGENTXDR_MEMORY_KEY (check its rollback grant, its project limits and any broker check)")
#: The bridge's reason for a missing rollback grant (``AccessDenied: principal "<id>" has no "rollback" grant``).
_NO_ROLLBACK_GRANT = re.compile(r'AccessDenied: principal "[^"\n]{0,200}" has no "rollback" grant\b')
#: Longest id or rollback id kept from a bridge answer; longer ones are dropped.
MAX_ID_LEN = 128
#: Most ids kept from any one list in a bridge answer (a rollback takes at most 1000).
MAX_IDS = 1000
#: The ids the bridge takes: a decimal number or a UUID. One other id makes it refuse the whole retire.
MEMORY_ID = re.compile(r"[0-9]+|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
DEFAULT_TIMEOUT_S = 5.0


class MemoryLinkOff(Exception):
    """No memory link: AGENTXDR_MEMORY_URL or AGENTXDR_MEMORY_KEY is not set."""


class MemoryRollbackOff(Exception):
    """Memory rollback is off, as on every node of this version."""


class NotRolledBackHere(KeyError):
    """An undo of a rollback this node did not record as rolled back."""


class AlreadyUndone(KeyError):
    """An undo of a rollback this node has already undone."""


class MemoryBridgeError(Exception):
    """The bridge answered an error status. ``name`` is its error name or ``http_<status>``;
    ``detail`` holds only sanitised fields (rollback_id, retired_so_far, copies)."""

    def __init__(self, status: int, name: str, detail: dict[str, Any], no_grant: bool = False):
        super().__init__(f"memory bridge answered {status} ({name})")
        self.status = status
        self.name = name
        self.detail = detail
        self.no_grant = no_grant  # a 403 AccessDenied whose reason is the missing rollback grant

    @property
    def transient(self) -> bool:
        """A 5xx (a store failure, or ``Partial``): retrying with the same request_id is safe."""
        return self.status >= 500

    @property
    def refused(self) -> bool:
        """The bridge refused the key, or the key's principal lacks the grant."""
        return self.status in (401, 403)

    @property
    def refusal(self) -> Optional[str]:
        """The fixed message for a refusal (never the bridge's text), or None when not refused."""
        if not self.refused:
            return None
        if self.status == 403 and self.name == ACCESS_DENIED:
            return MEMORY_NO_GRANT if self.no_grant else MEMORY_ACCESS_DENIED
        return MEMORY_REFUSAL


def canonical_id(value: str) -> str:
    """The bridge's one spelling of an id (its ``canonicalId``): a decimal integer without
    leading zeros, otherwise lower case (UUIDs). Ids are compared in this form."""
    return str(int(value)) if value.isascii() and value.isdigit() else value.lower()


def clean_id(value: Any) -> Optional[str]:
    """A printable id of at most MAX_ID_LEN characters, or None."""
    if isinstance(value, str) and 0 < len(value) <= MAX_ID_LEN and value.isprintable():
        return value
    return None


def clean_ids(value: Any) -> list[str]:
    """The usable ids of a list from the bridge (at most MAX_IDS); anything else is dropped."""
    if not isinstance(value, list):
        return []
    return [i for i in (clean_id(v) for v in value[:MAX_IDS]) if i is not None]


def is_id_list(value: Any) -> bool:
    """True for a list of at most MAX_IDS ids, each one usable: nothing :func:`clean_ids` would drop."""
    return (isinstance(value, list) and len(value) <= MAX_IDS
            and all(clean_id(v) is not None and MEMORY_ID.fullmatch(v) for v in value))


def split_ids(ids: Sequence[Any]) -> tuple[list[str], list[Any]]:
    """The ids of a step the bridge takes, and the ones it does not; both in order."""
    usable = [i for i in ids if isinstance(i, str) and MEMORY_ID.fullmatch(i)]
    return usable, [i for i in ids if not (isinstance(i, str) and MEMORY_ID.fullmatch(i))]


def clean_copies(value: Any) -> dict[str, int]:
    """``copies``: store name -> count, with short printable names and integer counts only."""
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in list(value.items())[:20]
            if isinstance(k, str) and 0 < len(k) <= 64 and k.isprintable()
            and isinstance(v, int) and not isinstance(v, bool) and v >= 0}


def bridge_error(resp: httpx.Response) -> MemoryBridgeError:
    """The error for a non-200 answer: its status, its error name, and sanitised detail."""
    try:
        doc = resp.json()
    except Exception:  # noqa: BLE001 - a body that is not JSON names no error
        doc = None
    doc = doc if isinstance(doc, dict) else {}
    text = doc.get("error")
    head = text.split(":", 1)[0].strip() if isinstance(text, str) else ""
    name = head if head in BRIDGE_ERROR_NAMES else f"http_{resp.status_code}"
    no_grant = False
    if resp.status_code == 403 and head == ACCESS_DENIED:
        name = ACCESS_DENIED
        no_grant = _NO_ROLLBACK_GRANT.match(text.lstrip()) is not None  # classified here; the text is not kept
    detail: dict[str, Any] = {}
    rid = clean_id(doc.get("rollback_id"))
    if rid:
        detail["rollback_id"] = rid
    if "retired_so_far" in doc:
        detail["retired_so_far"] = clean_ids(doc.get("retired_so_far"))
    if "copies" in doc:
        detail["copies"] = clean_copies(doc.get("copies"))
    return MemoryBridgeError(resp.status_code, name, detail, no_grant=no_grant)


class MemoryRollback:
    """Calls ``POST {url}/memory/rollback``. ``client`` is injectable so tests can point it at a fake bridge."""

    def __init__(self, url: str, key: str, client: Optional[httpx.Client] = None,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        self._url = url.rstrip("/") + "/memory/rollback"
        self._headers = {"x-api-key": key}
        self._client = client or httpx.Client(timeout=timeout_s)

    def __repr__(self) -> str:
        return "MemoryRollback(<memory bridge>)"

    def _call(self, body: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(self._url, json=body, headers=self._headers)
        if resp.status_code != 200:
            raise bridge_error(resp)
        doc = resp.json()
        if not isinstance(doc, dict):
            raise ValueError("memory bridge answer is not an object")
        return doc

    def retire(self, ids: Sequence[str], *, actor: str, reason: str, request_id: str) -> dict[str, Any]:
        """Retire exactly these ids (at most ``len(ids)`` matches). Safe to repeat with the same request_id.

        A 200 must be a rollback (a ``rollback_id`` and its ``retired`` list) or the bridge's
        explicit no-match (``rollback_id`` null, ``matched`` 0); anything else raises, so the
        retire stays owed rather than being taken as done."""
        doc = self._call({"operation": "retire", "predicate": {"ids": list(ids)}, "actor": actor,
                          "reason": reason, "max": len(ids), "request_id": request_id})
        rid = doc.get("rollback_id")
        if rid is None and not ("rollback_id" in doc and doc.get("matched") == 0
                                and not isinstance(doc.get("matched"), bool)):
            raise ValueError("memory bridge answered a retire with neither a rollback nor a no-match")
        if rid is not None and not isinstance(doc.get("retired"), list):
            raise ValueError("memory bridge answered a rollback with no retired list")
        return doc

    def undo(self, rollback_id: str, *, actor: str) -> dict[str, Any]:
        """Restore the id set one retire took. 404 (NotFound): unknown, or already undone.

        A 200 must carry the ``restored`` list (and ``incomplete``, when present, a list), and
        every entry must be an id: a dropped one could be an id still retired. Anything else
        raises, so the rollback stays held and can be undone again."""
        doc = self._call({"operation": "undo", "rollback_id": rollback_id, "actor": actor})
        if not is_id_list(doc.get("restored")) or not is_id_list(doc.get("incomplete", [])):
            raise ValueError("memory bridge answered an undo with no usable restored or incomplete list")
        return doc

    def get(self, rollback_id: str) -> dict[str, Any]:
        """retired_at, retired_by, retired_reason, the ids still retired, and copies."""
        return self._call({"operation": "get", "rollback_id": rollback_id})

    def list(self, limit: int = 50) -> dict[str, Any]:
        """Rollbacks still holding retired memories, newest first (``truncated`` when the bridge stopped early)."""
        return self._call({"operation": "list", "limit": limit})
