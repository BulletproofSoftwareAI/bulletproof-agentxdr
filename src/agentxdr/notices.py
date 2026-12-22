"""Notices about the node's own sight: rows it could not read, steps the judge did not fully see.

Grouped, so that many of them are few records and alerts: one when it starts, then at most one
summary an hour; a flood is reported at once, at most once an hour besides the summary.
"""

from __future__ import annotations

import time
from typing import Any, Callable

#: One notice when it starts, then at most one summary in this many seconds.
NOTICE_EVERY_S = 3600
#: So many within so many seconds are a flood: severity high, reported at once.
FLOOD_ROWS, FLOOD_WINDOW_S = 20, 600
#: A notice names this many of its rows or steps.
NOTICE_FIRST_ROWS = 5


class Notices:
    """The groups waiting to be reported, by name. ``send(name, rows, severity)`` reports one; when it
    raises, the group is kept as it was before the call."""

    def __init__(self, send: Callable[[str, dict[str, Any], str], Any], clock: Callable[[], float] = time.time):
        self._send = send
        self._clock = clock
        self.groups: dict[str, dict[str, Any]] = {}
        self._recent: dict[str, list[float]] = {}  # when the last FLOOD_ROWS of a group came

    @staticmethod
    def _empty(sent: float = 0.0, sent_high: float = 0.0) -> dict[str, Any]:
        return {"sent": sent, "sent_high": sent_high, "flood": False, "count": 0, "first": [], "last": 0, "errors": []}

    def load(self, saved: Any) -> None:
        """Take over groups saved by an earlier run; a damaged one is left out."""
        for name, rows in (saved.items() if isinstance(saved, dict) else ()):
            if (isinstance(rows, dict) and all(type(rows.get(k)) in (int, float) for k in ("sent", "sent_high"))
                    and type(rows.get("flood")) is bool and all(type(rows.get(k)) is int for k in ("count", "last"))
                    and all(type(rows.get(k)) is list and all(type(x) is t for x in rows[k])
                            for k, t in (("first", int), ("errors", str)))):
                self.groups[name] = {k: rows[k] for k in self._empty()}

    def add(self, name: str, at: int | str, *errors: str, can_flood: bool = True) -> None:
        """Count one. ``can_flood`` False: it says nothing about an attack; never ``high``."""
        old = self.groups.get(name) or self._empty()
        now = self._clock()
        recent = [*self._recent.get(name, []), now][-FLOOD_ROWS:] if can_flood else self._recent.get(name, [])
        flood = can_flood and len(recent) == FLOOD_ROWS and 0 <= now - recent[0] <= FLOOD_WINDOW_S
        self.report(name, {**old, "flood": old["flood"] or flood, "count": old["count"] + 1,
                           "first": [*old["first"], at][:NOTICE_FIRST_ROWS], "last": at,
                           "errors": sorted({*old["errors"], *errors})})
        self._recent[name] = recent

    def report(self, name: str, rows: dict[str, Any] | None = None) -> bool:
        """Report the group if a notice is due, else keep it. True when one was sent."""
        rows = rows if rows is not None else self.groups.get(name)
        if not rows:
            return False
        now = self._clock()
        # A time in the future (the clock was set back) counts as long ago: it must not silence anything.
        due, due_high = (not 0 <= now - rows[k] < NOTICE_EVERY_S for k in ("sent", "sent_high"))
        send = bool(rows["count"]) and (due or (rows["flood"] and due_high))
        if send:
            self._send(name, {k: rows[k] for k in ("count", "first", "last", "errors")}, "high" if rows["flood"] else "medium")
            rows = self._empty(now, now if rows["flood"] else rows["sent_high"])
        self.groups[name] = rows
        return send
