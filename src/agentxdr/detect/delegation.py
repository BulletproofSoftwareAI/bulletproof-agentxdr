"""Delegation-graph state for the C3.1 rules, per session and bounded.

A delegation edge is a step's ``delegated_by``: the delegate's own claim of who handed
it the work. Every rule here compares steps of ONE session (trace). A reusable agent
that hands work to a peer in one task and takes work from it in another has made no
loop, and a chain of one-hop tasks over days is no deep chain, so nothing is joined
across sessions. That also keeps the rules independent of the shared graph store: a
restart, a second node or a graph outage neither re-fires nor silences them.

Per session:

- **Edges** form a DAG. An edge whose delegate already (transitively) delegates to its
  delegator closes a loop: it is reported once and kept apart, so the DAG stays
  acyclic and a cycle of any length is seen (sessions are bounded, so the search is).
- **Depth** is the longest delegation chain through a new edge: the longest chain
  ending at the delegator, plus one, plus the longest chain starting at the delegate,
  so it does not matter which end of the edge arrived first. Chain lengths are kept
  per agent, updated as edges arrive, and saturate at ``DEPTH_CAP``.
- **Grants and principals** are what an agent held in this session (a grant is the
  union of the scopes its tokened steps carried, so an agent using a read token and a
  write token is not narrowed to the last). A delegate is compared with its nearest
  ancestor in the session that has one, so a relay with no token of its own does not
  hide its delegator's grant.
- **Fan-out** counts each delegator's distinct delegates in the busiest window of
  ``window_seconds`` (by the steps' own times; nothing is pruned by the time of the
  latest step, so one late or early step cannot clear the count). It fires when that
  count reaches the threshold, and again at each doubling within the same window, so
  a growing burst is reported a few times and never on every step, and a burst at
  another time is reported afresh.

Bounds: a session stops taking new agents, edges or delegates at its limits (counted
as ``delegation_session_full``), and when the node-wide budget is exceeded the least
recently active sessions are dropped whole (counted as ``delegation_evictions``). The
budget counts every session, agent, edge, tracked delegate, remembered alert and grant
tool, so no kind of state (not even an empty session) grows outside it.

A grant wider than ``MAX_GRANT_TOOLS`` tools (or one that would take the session past
``MAX_SESSION_GRANT_TOOLS``) is kept as "wide": too wide to track, so a delegate is not
judged against it (neither flagged for a tool it may well hold, nor for a wider grant).
That is counted as ``delegation_grant_too_wide``.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Optional

#: Per-session limits.
MAX_SESSION_AGENTS = 1024
MAX_SESSION_EDGES = 4096
MAX_GRANT_TOOLS = 1024  # per agent
MAX_SESSION_GRANT_TOOLS = 16_384
MAX_DELEGATES_TRACKED = 256  # per delegator; also the largest fan_out_threshold accepted
#: Fan-out alerts remembered per delegator (their times and levels).
MAX_ALERTS_REMEMBERED = 64
#: Node-wide budget, in units (one per session, agent, edge, tracked delegate,
#: remembered alert and grant tool).
MAX_UNITS = 500_000
#: Chain lengths saturate here (one more than the largest max_depth the catalog accepts).
DEPTH_CAP = 10


@dataclass
class _Session:
    grants: dict[str, Optional[frozenset[str]]] = field(default_factory=dict)  # None: too wide to track
    grant_tools: int = 0
    principals: dict[str, str] = field(default_factory=dict)
    parents: dict[str, set[str]] = field(default_factory=dict)  # the DAG, both ways
    children: dict[str, set[str]] = field(default_factory=dict)
    up: dict[str, int] = field(default_factory=dict)  # longest chain ending at an agent
    down: dict[str, int] = field(default_factory=dict)  # longest chain starting at it
    closing: set[tuple[str, str]] = field(default_factory=set)  # loop-closing edges, kept apart
    delegates: dict[str, OrderedDict[str, float]] = field(default_factory=dict)
    fired: dict[str, deque[tuple[float, int]]] = field(default_factory=dict)  # (time, level) alerted
    units: int = 0

    def agents(self) -> int:
        return len(set(self.grants) | set(self.principals) | set(self.parents) | set(self.children))

    def edges(self) -> int:
        return sum(len(c) for c in self.children.values()) + len(self.closing)


class DelegationTracker:
    """Per-session delegation state; the engine asks it about each step's edge."""

    def __init__(self, counters: Optional[dict[str, int]] = None, max_units: Optional[int] = None):
        self._sessions: OrderedDict[str, _Session] = OrderedDict()
        self._units = 0
        self._max_units = max_units or MAX_UNITS
        self.counters: Any = counters if counters is not None else {}

    # -- bookkeeping -----------------------------------------------------------
    def _count(self, name: str) -> None:
        self.counters[name] = self.counters.get(name, 0) + 1

    def _session(self, trace: str) -> _Session:
        s = self._sessions.get(trace)
        if s is None:
            s = self._sessions[trace] = _Session()
            self._sessions.move_to_end(trace)
            self._grow(s, 1)  # a session costs a unit even while it holds nothing
            return s
        self._sessions.move_to_end(trace)
        return s

    def _grow(self, s: _Session, n: int) -> None:
        s.units += n
        self._units += n
        while self._units > self._max_units and len(self._sessions) > 1:
            trace, old = next(iter(self._sessions.items()))
            if old is s:  # never the session being worked on
                self._sessions.move_to_end(trace)
                continue
            del self._sessions[trace]
            self._units -= old.units
            self._count("delegation_evictions")

    def _room_for(self, s: _Session, *agents: str) -> bool:
        new = sum(1 for a in set(agents) if a not in s.parents and a not in s.children
                  and a not in s.grants and a not in s.principals)
        if s.agents() + new > MAX_SESSION_AGENTS:
            self._count("delegation_session_full")
            return False
        return True

    def sessions(self) -> int:
        return len(self._sessions)

    def units(self) -> int:
        return self._units

    # -- what an agent held ----------------------------------------------------
    def observe(self, trace: str, agent: str, grant: Optional[frozenset[str]], principal: Optional[str]) -> None:
        """Record what the step's agent held in this session (after the step's rules ran)."""
        if grant is None and principal is None:
            return
        s = self._session(trace)
        if not self._room_for(s, agent):
            return
        added = 0
        if grant is not None:
            added += self._hold(s, agent, grant)
        if principal is not None:
            if agent not in s.principals:
                added += 1
            s.principals[agent] = principal
        if added:
            self._grow(s, added)

    def _hold(self, s: _Session, agent: str, grant: frozenset[str]) -> int:
        """Add ``grant`` to what ``agent`` held; returns the units it added."""
        if agent in s.grants and s.grants[agent] is None:
            return 0  # already too wide to track
        old = s.grants.get(agent)
        union = grant if old is None else old | grant
        if union == old:
            return 0
        before = len(old) if old is not None else 0
        if len(union) > MAX_GRANT_TOOLS or s.grant_tools - before + len(union) > MAX_SESSION_GRANT_TOOLS:
            self._count("delegation_grant_too_wide")
            s.grants[agent] = None
            s.grant_tools -= before
            return (1 if old is None else 0) - before  # one unit for the agent, its tools freed
        s.grants[agent] = union
        s.grant_tools += len(union) - before
        return (1 if old is None else 0) + len(union) - before

    def _nearest(self, s: _Session, start: str, known: dict[str, Any]) -> Optional[tuple[str, Any]]:
        """The nearest agent at or above ``start`` in the session's DAG that ``known``
        has a value for (breadth first, names in order, so the answer is stable)."""
        seen = {start}
        frontier = [start]
        while frontier:
            for a in frontier:
                if a in known:
                    return a, known[a]
            nxt: list[str] = []
            for a in frontier:
                for p in sorted(s.parents.get(a, ())):
                    if p not in seen:
                        seen.add(p)
                        nxt.append(p)
            frontier = nxt
        return None

    def delegator_grant(self, trace: str, parent: str) -> Optional[tuple[str, Optional[frozenset[str]]]]:
        """The nearest grant at or above ``parent``: (agent, tools), with tools None when
        that grant is too wide to track (judge nothing against it)."""
        s = self._sessions.get(trace)
        return self._nearest(s, parent, s.grants) if s else None

    def delegator_principal(self, trace: str, parent: str) -> Optional[tuple[str, str]]:
        s = self._sessions.get(trace)
        return self._nearest(s, parent, s.principals) if s else None

    # -- edges: cycle and depth ------------------------------------------------
    def edge(self, trace: str, parent: str, agent: str) -> Optional[tuple[str, int]]:
        """Record the edge parent -> agent once. Returns ("cycle", 0) when it closes a
        loop, ("chain", n) with the longest chain through it (saturated at DEPTH_CAP)
        when it is new and does not, or None when it was seen before or did not fit."""
        if parent == agent:
            return None
        s = self._session(trace)
        if agent in s.children.get(parent, ()) or (parent, agent) in s.closing:
            return None
        if s.edges() >= MAX_SESSION_EDGES:
            self._count("delegation_session_full")
            return None
        if not self._room_for(s, parent, agent):
            return None
        if self._reaches(s, agent, parent):
            s.closing.add((parent, agent))
            self._grow(s, 1)
            return ("cycle", 0)
        chain = min(DEPTH_CAP, s.up.get(parent, 0) + 1 + s.down.get(agent, 0))
        new_agents = sum(1 for a in (parent, agent) if a not in s.parents and a not in s.children)
        s.children.setdefault(parent, set()).add(agent)
        s.parents.setdefault(agent, set()).add(parent)
        s.children.setdefault(agent, set())
        s.parents.setdefault(parent, set())
        self._relax(s.up, s.children, agent, s.up.get(parent, 0) + 1)
        self._relax(s.down, s.parents, parent, s.down.get(agent, 0) + 1)
        self._grow(s, 1 + new_agents)
        return ("chain", chain)

    @staticmethod
    def _reaches(s: _Session, src: str, dst: str) -> bool:
        if src == dst:
            return True
        seen = {src}
        todo = deque([src])
        while todo:
            for c in s.children.get(todo.popleft(), ()):
                if c == dst:
                    return True
                if c not in seen:
                    seen.add(c)
                    todo.append(c)
        return False

    @staticmethod
    def _relax(length: dict[str, int], nxt: dict[str, set[str]], start: str, value: int) -> None:
        """Raise ``length[start]`` to ``value`` (saturated) and carry the rise along
        ``nxt``. Each agent's length only rises and stops at DEPTH_CAP, so the work per
        edge is bounded by DEPTH_CAP times the session's edges."""
        todo = deque([(start, min(DEPTH_CAP, value))])
        while todo:
            a, v = todo.popleft()
            if v <= length.get(a, 0):
                continue
            length[a] = v
            for b in nxt.get(a, ()):
                todo.append((b, min(DEPTH_CAP, v + 1)))

    # -- fan-out ------------------------------------------------------------------
    def fan_out(self, trace: str, parent: str, agent: str, at: float, threshold: int,
                window: float) -> Optional[int]:
        """Track a delegate; returns the busiest-window count when it reaches the next
        alert level, else None. The level starts at the threshold and doubles with each
        alert raised within a window of this step's time, so one burst is reported at
        10, 20, 40... delegates (never on every step) and a burst at another time is
        reported afresh. Alerts are remembered by their own times and never overwritten,
        so a batch stamped long ago cannot reset the level of the current one."""
        s = self._session(trace)
        d = s.delegates.get(parent)
        if d is not None and agent in d:
            return None
        if d is None:
            if len(s.delegates) >= MAX_SESSION_AGENTS:
                self._count("delegation_session_full")
                return None
            d = s.delegates[parent] = OrderedDict()
        if len(d) >= MAX_DELEGATES_TRACKED:
            d.popitem(last=False)  # the earliest to arrive
            self._grow(s, -1)
        d[agent] = at
        self._grow(s, 1)
        best = self._busiest(sorted(d.values()), at, window)
        fired = s.fired.setdefault(parent, deque(maxlen=MAX_ALERTS_REMEMBERED))
        prior = max((lv for t, lv in fired if abs(t - at) <= window), default=0)
        level = threshold if prior == 0 else prior * 2  # the next level to alert on
        if best < level:
            return None
        while level * 2 <= best:
            level *= 2
        if len(fired) < MAX_ALERTS_REMEMBERED:
            self._grow(s, 1)  # a full deque drops its oldest as it takes this one
        fired.append((at, level))
        return best

    @staticmethod
    def _busiest(times: list[float], at: float, window: float) -> int:
        """The most entries in any window of ``window`` seconds that contains ``at``
        (only those windows can have changed with this entry)."""
        best = 0
        lo = bisect_left(times, at - window)
        hi = bisect_right(times, at)
        for i in range(lo, hi):  # windows [times[i], times[i] + window] that hold `at`
            best = max(best, bisect_right(times, times[i] + window) - i)
        return best
