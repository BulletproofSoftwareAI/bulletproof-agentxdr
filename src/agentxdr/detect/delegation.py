"""Delegation-graph state for the C3.1 rules, per session and bounded.

A delegation edge is a step's ``delegated_by``: the delegate's own claim of who handed
it the work. Every rule here compares steps of ONE session (trace). A reusable agent
that hands work to a peer in one task and takes work from it in another has made no
loop, and a chain of one-hop tasks over days is no deep chain, so nothing is joined
across sessions. That also keeps the rules independent of the shared graph store: they
read nothing from it, so a restart or a second node neither re-fires nor silences them.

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

Grants: up to ``SMALL_GRANT`` tools are kept exactly. A wider grant is kept as a keyed
Bloom filter of fixed size (``BLOOM_BITS``): it never says a tool the agent held is
missing, so it adds no false finding; it may say a tool it did not hold is present
(about 1 in 4,000 for 256 tools, 1 in 40 for 1,024, more as a grant reaches
thousands), which only misses a finding. A single step naming more than ``MAX_STEP_TOOLS`` tools makes the
grant "wide": nothing is judged against it (``delegation_grant_too_wide``).

Bounds: a session stops taking new agents, edges or delegates at its limits (counted
as ``delegation_session_full``), and when the node-wide budget is exceeded the least
recently active sessions are dropped whole (counted as ``delegation_evictions``). The
budget counts every session, agent, edge, tracked delegate, remembered alert and grant,
and one step can add only a few units (under thirty), so flushing other
sessions' state takes tens of thousands of steps. Strings longer than ``MAX_KEY`` are
kept as keyed digests, so a unit is never a large string.
"""

from __future__ import annotations

import hashlib
import os
from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Union

#: Per-session limits.
MAX_SESSION_AGENTS = 1024
MAX_SESSION_EDGES = 4096
MAX_DELEGATES_TRACKED = 256  # per delegator; also the largest fan_out_threshold accepted
#: Fan-out alerts remembered per delegator (their times and levels).
MAX_ALERTS_REMEMBERED = 64
#: Grants: kept exactly up to SMALL_GRANT tools, then as a Bloom filter.
SMALL_GRANT = 16  # exact tools cost one unit each, so never more than a filter
BLOOM_BITS = 8192
BLOOM_K = 4
BLOOM_UNITS = 16  # what a filter costs (1 KB)
#: Tools read from one step's scope; a step naming more makes the grant wide.
MAX_STEP_TOOLS = 4096
#: Node-wide budget, in units: a session costs SESSION_UNITS, every agent, edge,
#: tracked delegate, remembered alert, delegator and grant tool one, a filter BLOOM_UNITS.
MAX_UNITS = 500_000
SESSION_UNITS = 4
#: Ids, principals, traces and tools longer than this are kept as keyed digests.
MAX_KEY = 128
#: Chain lengths saturate here (one more than the largest max_depth the catalog accepts).
DEPTH_CAP = 10

_SECRET = os.urandom(16)  # per process: filter positions and long-key digests are not predictable


def _key(value: str) -> str:
    if len(value) <= MAX_KEY:
        return value
    return "#" + hashlib.blake2b(value.encode("utf-8", "surrogatepass"), key=_SECRET, digest_size=16).hexdigest()


class _Bloom:
    """A fixed-size set of tools that never forgets one (no false "missing")."""

    __slots__ = ("bits",)

    def __init__(self, tools: Iterable[str] = ()) -> None:
        self.bits = bytearray(BLOOM_BITS // 8)
        self.update(tools)

    @staticmethod
    def _positions(tool: str) -> list[int]:
        d = hashlib.blake2b(tool.encode("utf-8", "surrogatepass"), key=_SECRET, digest_size=2 * BLOOM_K).digest()
        return [int.from_bytes(d[2 * i:2 * i + 2], "big") % BLOOM_BITS for i in range(BLOOM_K)]

    def update(self, tools: Iterable[str]) -> None:
        for t in tools:
            for p in self._positions(t):
                self.bits[p >> 3] |= 1 << (p & 7)

    def __contains__(self, tool: object) -> bool:
        if not isinstance(tool, str):
            return False
        return all(self.bits[p >> 3] & (1 << (p & 7)) for p in self._positions(_key(tool)))


#: What a session keeps for an agent's grant: exact tools, a filter, or None (too wide).
Grant = Union[frozenset[str], _Bloom, None]


class _Exact(frozenset):
    """Exact grant tools, looked up by the same keys they were stored under."""

    def __contains__(self, tool: object) -> bool:
        return isinstance(tool, str) and frozenset.__contains__(self, _key(tool))


@dataclass
class _Session:
    grants: dict[str, Grant] = field(default_factory=dict)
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
        trace = _key(trace)
        s = self._sessions.get(trace)
        if s is None:
            s = self._sessions[trace] = _Session()
            self._grow(s, SESSION_UNITS)  # a session costs units even while it holds nothing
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
    def observe(self, trace: str, agent: str, grant: Optional[Iterable[str]], principal: Optional[str]) -> None:
        """Record what the step's agent held in this session (after the step's rules ran).
        An empty grant is no grant."""
        tools = list(grant) if grant is not None else []
        if not tools and principal is None:
            return
        s = self._session(trace)
        agent = _key(agent)
        if not self._room_for(s, agent):
            return
        added = 0
        if tools:
            added += self._hold(s, agent, tools)
        if principal is not None:
            if agent not in s.principals:
                added += 1
            s.principals[agent] = _key(principal)
        if added:
            self._grow(s, added)

    def _hold(self, s: _Session, agent: str, tools: list[str]) -> int:
        """Add a step's tools to what ``agent`` held; returns the units it added."""
        new_agent = agent not in s.grants
        old = s.grants.get(agent)
        if not new_agent and old is None:
            return 0  # already too wide to track
        if len(tools) > MAX_STEP_TOOLS:
            self._count("delegation_grant_too_wide")
            s.grants[agent] = None
            return int(new_agent) - self._cost(old)
        keys = {_key(t) for t in tools}
        if isinstance(old, _Bloom):
            old.update(keys)
            return 0
        union = keys | set(old or ())
        if len(union) <= SMALL_GRANT:
            s.grants[agent] = _Exact(union)
            return int(new_agent) + len(union) - self._cost(old)
        s.grants[agent] = _Bloom(union)
        return int(new_agent) + BLOOM_UNITS - self._cost(old)

    @staticmethod
    def _cost(grant: Grant) -> int:
        if grant is None:
            return 0
        return BLOOM_UNITS if isinstance(grant, _Bloom) else len(grant)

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

    def delegator_grant(self, trace: str, parent: str) -> Optional[tuple[str, Grant]]:
        """The nearest grant at or above ``parent``: (agent, grant). The grant supports
        ``tool in grant``; it is None when too wide to track (judge nothing against it)."""
        s = self._sessions.get(_key(trace))
        return self._nearest(s, _key(parent), s.grants) if s else None

    def delegator_principal(self, trace: str, parent: str) -> Optional[tuple[str, str]]:
        s = self._sessions.get(_key(trace))
        return self._nearest(s, _key(parent), s.principals) if s else None

    def same_principal(self, held: str, principal: str) -> bool:
        return held == _key(principal)

    # -- edges: cycle and depth ------------------------------------------------
    def edge(self, trace: str, parent: str, agent: str) -> Optional[tuple[str, int]]:
        """Record the edge parent -> agent once. Returns ("cycle", 0) when it closes a
        loop, ("chain", n) with the longest chain through it (saturated at DEPTH_CAP)
        when it is new and does not, or None when it was seen before or did not fit."""
        parent, agent = _key(parent), _key(agent)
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
        parent, agent = _key(parent), _key(agent)
        s = self._session(trace)
        d = s.delegates.get(parent)
        if d is not None and agent in d:
            return None
        if d is None:
            if len(s.delegates) >= MAX_SESSION_AGENTS:
                self._count("delegation_session_full")
                return None
            d = s.delegates[parent] = OrderedDict()
            self._grow(s, 1)  # the delegator's own containers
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
