"""Background pullers: read the broker's decision feed and event-router's
routing log, and ingest each step through the node's normal path.

Each feed keeps a cursor (the last broker ``seq`` or routing-log ``id`` that was
ingested) in ``<data dir>/feeds.json``, written atomically after every page, so
a restart resumes where it stopped. A row whose content cannot be mapped or recorded is
skipped, counted and logged, so it never holds up the rows after it, and reported in groups (see
``_report``); the rows not yet reported are kept in the same file. A sound event of another sender is
only counted and logged. A feed that cannot be reached is counted and retried on the next tick, and
never stops the node or the other feed. Counters are in ``/v1/stats``.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

import httpx

from ..models import AgentEvent
from ..normalizer import from_broker_record, from_routing_row, is_foreign_row
from ..respond.verdicts import BrokerVerdict, from_broker_control
from .sources import fetch_broker_feed, fetch_router_log

log = logging.getLogger("agentxdr.feeds")

MAX_PAGES_PER_TICK = 50
MAX_KNOWN_DECISIONS = 50_000
#: What a row's own content raises while it is mapped or written to the ledger.
ROW_ERRORS = (ValueError, TypeError, LookupError, AttributeError, OverflowError, RecursionError)


class UnrecordableRow(ValueError):
    """The ledger cannot hold what this row says (:data:`ROW_ERRORS` from its own record)."""


#: Unreadable rows: one notice when it starts, then at most one summary in this many seconds.
NOTICE_EVERY_S = 3600
#: So many unreadable rows within so many seconds are a flood: severity high, reported at once.
FLOOD_ROWS, FLOOD_WINDOW_S = 20, 600
#: A notice names this many of its rows.
NOTICE_FIRST_ROWS = 5


class Feed:
    """One cursor-driven source: how to fetch a page and how to map a row."""

    def __init__(self, name: str, cursor_field: str, fetch: Callable[[int], tuple[list[dict[str, Any]], int]],
                 mapper: Callable[[dict[str, Any]], AgentEvent | BrokerVerdict | None],
                 foreign: Callable[[dict[str, Any]], bool] = lambda row: False):
        self.name = name
        self.cursor_field = cursor_field  # the row field that is the cursor: broker "seq", routing-log "id"
        self.fetch = fetch
        self.mapper = mapper
        self.foreign = foreign  # a row the mapper refused: is it a sound event of another sender?
        self.recent: list[float] = []  # when the last FLOOD_ROWS unreadable rows were read
        self.counters = {"pulled": 0, "ingested": 0, "verdicts": 0, "ignored": 0, "skipped": 0, "foreign": 0,
                         "unreadable": 0, "errors": 0}
        self.last_unreadable: int | None = None
        self.last_error: str | None = None


class FeedPuller:
    def __init__(self, ingest: Callable[[AgentEvent], Any], state_path: Path, interval_s: float = 5.0,
                 verdict: Callable[[BrokerVerdict], Any] | None = None,
                 unreadable: Callable[[str, dict[str, Any], str], Any] | None = None,
                 clock: Callable[[], float] = time.time):
        self._clock = clock
        self._ingest = ingest
        self._unreadable = unreadable
        self._verdict = verdict
        self._state_path = state_path
        self._interval = interval_s
        self._feeds: list[Feed] = []
        self._notices: dict[str, dict[str, Any]] = {}  # per feed: the rows not yet reported, and the last notices
        self._cursors: dict[str, int] = self._load()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._agents: OrderedDict[str, str] = OrderedDict()

    # -- configuration -------------------------------------------------------

    def add_broker(self, client: httpx.Client, base_url: str, token: str | None) -> None:
        def mapper(rec: dict[str, Any]) -> AgentEvent | BrokerVerdict | None:
            if rec.get("kind") == "control":
                # A person's approve/reject of an escalation (C2.5); other
                # control records (freezes, policy) are not steps.
                return from_broker_control(rec) if self._verdict is not None else None
            event = from_broker_record(rec, agent_of=self._agents.get)
            if event is not None:
                self._agents[event.span_id] = event.identity.agent_id
                while len(self._agents) > MAX_KNOWN_DECISIONS:
                    self._agents.popitem(last=False)
            return event

        self._feeds.append(Feed("broker", "seq", lambda c: fetch_broker_feed(client, base_url, token, c), mapper))

    def add_router(self, client: httpx.Client, base_url: str, token: str | None) -> None:
        self._feeds.append(Feed("event_router", "id", lambda c: fetch_router_log(client, base_url, token, c),
                                from_routing_row, is_foreign_row))

    @property
    def enabled(self) -> bool:
        return bool(self._feeds)

    # -- cursor state --------------------------------------------------------

    def _load(self) -> dict[str, int]:
        try:
            data = json.loads(self._state_path.read_text())
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            log.warning("feeds: unreadable cursor file %s; starting from the beginning", self._state_path)
            return {}
        saved = data.get("notices")
        for name, given in (saved.items() if isinstance(saved, dict) else ()):
            if isinstance(given, dict) and self._sound(given):
                self._notices[name] = {k: given[k] for k in self._no_rows()}
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, int) and v >= 0}

    def _save(self) -> None:
        # A fresh, exclusive temp file in the folder that was validated (realpath: mkstemp
        # would collapse a ".." after a link), so a planted "feeds.tmp" link can't redirect it.
        folder = os.path.realpath(self._state_path.parent)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=self._state_path.name + ".", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({**self._cursors, **({"notices": self._notices} if self._notices else {})},
                                    sort_keys=True))
            os.replace(tmp, self._state_path)
        except BaseException:
            if os.path.lexists(tmp):
                os.unlink(tmp)
            raise

    def cursor(self, name: str) -> int:
        return self._cursors.get(name, 0)

    # -- unreadable rows -------------------------------------------------------

    @staticmethod
    def _no_rows(sent: float = 0.0, sent_high: float = 0.0) -> dict[str, Any]:
        return {"sent": sent, "sent_high": sent_high, "flood": False, "count": 0, "first": [], "last": 0, "errors": []}

    @staticmethod
    def _sound(rows: dict[str, Any]) -> bool:
        return (all(type(rows.get(k)) in (int, float) for k in ("sent", "sent_high")) and type(rows.get("flood")) is bool
                and all(type(rows.get(k)) is int for k in ("count", "last"))
                and all(type(rows.get(k)) is list and all(type(x) is t for x in rows[k])
                        for k, t in (("first", int), ("errors", str))))

    def _add_unreadable(self, feed: Feed, at: int, error: str) -> None:
        """Count the row for the next notice. If the notice is due and cannot be written this raises and
        keeps nothing, so the row is read again."""
        if self._unreadable is None:
            return
        old = self._notices.get(feed.name) or self._no_rows()
        now = self._clock()
        recent = [*feed.recent, now][-FLOOD_ROWS:]
        flood = len(recent) == FLOOD_ROWS and 0 <= now - recent[0] <= FLOOD_WINDOW_S
        self._report(feed.name, {**old, "flood": old["flood"] or flood, "count": old["count"] + 1,
                                 "first": [*old["first"], at][:NOTICE_FIRST_ROWS], "last": at,
                                 "errors": sorted({*old["errors"], error})})
        feed.recent = recent

    def _report(self, name: str, rows: dict[str, Any]) -> bool:
        """Report ``rows`` if a notice is due, else keep them: at most one an hour, and besides that at
        most one an hour for a flood, which does not wait for the summary. True when one was sent."""
        now = self._clock()
        # A time in the future (the clock was set back) counts as long ago: it must not silence the feed.
        due, due_high = (not 0 <= now - rows[k] < NOTICE_EVERY_S for k in ("sent", "sent_high"))
        send = bool(rows["count"]) and (due or (rows["flood"] and due_high))
        if send:
            self._unreadable(name, {k: rows[k] for k in ("count", "first", "last", "errors")},
                             "high" if rows["flood"] else "medium")
            rows = self._no_rows(now, now if rows["flood"] else rows["sent_high"])
        self._notices[name] = rows
        return send

    # -- pulling ---------------------------------------------------------------

    def run_once(self) -> None:
        """Drain every feed (up to MAX_PAGES_PER_TICK pages each)."""
        for feed in self._feeds:
            try:
                self._drain(feed)
            except Exception as exc:  # a feed outage never stops the node or the other feed
                feed.counters["errors"] += 1
                feed.last_error = type(exc).__name__
                log.warning("feeds: %s unavailable (%s)", feed.name, type(exc).__name__)

    def _drain(self, feed: Feed) -> None:
        waiting = self._notices.get(feed.name)
        if waiting and self._unreadable is not None and self._report(feed.name, waiting):
            self._save()
        for _ in range(MAX_PAGES_PER_TICK):
            start = self.cursor(feed.name)
            rows, _next = feed.fetch(start)
            pos = start
            try:
                for row in rows:
                    at = row.get(feed.cursor_field) if isinstance(row, dict) else None
                    if not isinstance(at, int) or at <= pos:
                        # No usable cursor, or not past the last one: never ingest twice.
                        feed.counters["skipped"] += 1
                        continue
                    feed.counters["pulled"] += 1
                    mapped = False
                    # Only mapping the row and writing its own record can skip it. An error after that is the
                    # node's (its graph is gone, say) and keeps the cursor here: the step waits for its detection.
                    try:
                        event = feed.mapper(row)
                        mapped = True
                        if event is None:
                            feed.counters["ignored"] += 1
                        elif isinstance(event, BrokerVerdict):
                            self._verdict(event)
                            feed.counters["verdicts"] += 1
                        else:
                            self._ingest(event)
                            feed.counters["ingested"] += 1
                    except ROW_ERRORS as exc:
                        if mapped and not isinstance(exc, UnrecordableRow):
                            raise
                        log.warning("feeds: %s skipped record at %s %s (%s)", feed.name, feed.cursor_field, at,
                                    type(exc.__cause__ or exc).__name__)
                        if not mapped and feed.foreign(row):
                            feed.counters["foreign"] += 1
                        else:
                            self._add_unreadable(feed, at, type(exc.__cause__ or exc).__name__)  # raises: the cursor stays before this row
                            feed.counters["unreadable"] += 1
                            feed.last_unreadable = at
                        feed.counters["skipped"] += 1
                    pos = at
            finally:
                if pos > start:
                    self._cursors[feed.name] = pos
                    self._save()
            feed.last_error = None
            if pos <= start:
                return

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.run_once()
            self._stop.wait(self._interval)

    def start(self) -> None:
        if self._feeds and self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="agentxdr-feeds", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def stats(self) -> dict[str, Any]:
        return {f.name: {**f.counters, "cursor": self.cursor(f.name), "last_error": f.last_error,
                         "last_unreadable": f.last_unreadable}
                for f in self._feeds}
