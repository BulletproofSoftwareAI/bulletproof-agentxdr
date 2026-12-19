"""Correlate agent-events into a session, provenance and delegation graph.

``GraphStore`` is the interface Detect queries; it only ever sees minimized
events and content *digests*, never plaintext. ``InMemoryGraph`` is the
standalone default (bounded, per node). ``MemgraphGraph`` (``graph.memgraph``)
backs the same interface with a shared Memgraph when ``AGENTXDR_MEMGRAPH_URI``
is set, so cascades can be traced across nodes.
"""

from __future__ import annotations

from collections import OrderedDict, defaultdict, deque
from typing import Callable, Iterable, Protocol

from ..models import AgentEvent

MAX_DELEGATION_DEPTH = 10


class GraphStore(Protocol):
    def add_event(self, event: AgentEvent) -> None: ...
    def bump_step(self, trace_id: str, step_key: str) -> int: ...
    def mark_tainted(self, digests: Iterable[str]) -> None: ...
    def any_tainted(self, digests: Iterable[str]) -> bool: ...
    def flag_agent(self, agent_id: str) -> None: ...
    def flagged_ancestors(self, agent_id: str) -> list[str]: ...
    def ancestors(self, agent_id: str) -> dict[str, int]: ...
    def descendants(self, agent_id: str) -> dict[str, int]: ...
    def session(self, trace_id: str) -> list[AgentEvent]: ...


#: Most agents one lineage walk visits (bounds the work per delegation edge).
MAX_LINEAGE_NODES = 10_000


def walk(next_of: Callable[[list[str]], dict[str, Iterable[str]]], start: str,
         max_depth: int = MAX_DELEGATION_DEPTH, max_nodes: int = MAX_LINEAGE_NODES) -> dict[str, int]:
    """Agents reachable from ``start`` in up to ``max_depth`` hops, each with its fewest
    hops, breadth-first, one ``next_of`` call per level (a whole level at once, so a
    graph database answers one bounded query per hop rather than enumerating paths).
    ``start`` itself is included only when a cycle leads back to it. Shared by both
    graph backends so they agree."""
    found: dict[str, int] = {}
    seen = {start}
    level = [start]
    for depth in range(1, max_depth + 1):
        if not level:
            break
        nxt: list[str] = []
        for node_neighbours in next_of(level).values():
            for other in node_neighbours:
                if other == start and start not in found:
                    found[start] = depth
                if other in seen:
                    continue
                seen.add(other)
                found[other] = depth
                nxt.append(other)
                if len(seen) >= max_nodes:
                    return found
        level = nxt
    return found


class InMemoryGraph:
    """Bounded in-process graph: the most recent ``max_traces`` sessions."""

    def __init__(self, max_traces: int = 10_000, max_tainted: int = 100_000, max_agents: int = 200_000):
        self._traces: OrderedDict[str, list[AgentEvent]] = OrderedDict()
        self._steps: OrderedDict[str, dict[str, int]] = OrderedDict()
        # Delegation edges both ways (agent -> agents that delegated to it / it delegated
        # to) and flagged agents, each bounded: least recently touched agents drop first.
        self._parents: OrderedDict[str, set[str]] = OrderedDict()
        self._children: OrderedDict[str, set[str]] = OrderedDict()
        self._flagged: OrderedDict[str, None] = OrderedDict()
        self._tainted: OrderedDict[str, None] = OrderedDict()
        self._max_traces = max_traces
        self._max_tainted = max_tainted
        self._max_agents = max_agents

    def _edge_set(self, store: OrderedDict, key: str) -> set[str]:
        if key not in store:
            store[key] = set()
            while len(store) > self._max_agents:
                store.popitem(last=False)
        store.move_to_end(key)
        return store[key]

    def _touch(self, store: OrderedDict, key: str, default):
        if key not in store:
            store[key] = default()
            while len(store) > self._max_traces:
                store.popitem(last=False)
        store.move_to_end(key)
        return store[key]

    def add_event(self, event: AgentEvent) -> None:
        self._touch(self._traces, event.trace_id, list).append(event)
        parent = event.identity.delegated_by
        if parent and parent != event.identity.agent_id:
            self._edge_set(self._parents, event.identity.agent_id).add(parent)
            self._edge_set(self._children, parent).add(event.identity.agent_id)

    def bump_step(self, trace_id: str, step_key: str) -> int:
        steps = self._touch(self._steps, trace_id, dict)
        steps[step_key] = steps.get(step_key, 0) + 1
        return steps[step_key]

    def mark_tainted(self, digests: Iterable[str]) -> None:
        for d in digests:
            self._tainted[d] = None
            self._tainted.move_to_end(d)
        while len(self._tainted) > self._max_tainted:
            self._tainted.popitem(last=False)

    def any_tainted(self, digests: Iterable[str]) -> bool:
        return any(d in self._tainted for d in digests)

    def flag_agent(self, agent_id: str) -> None:
        self._flagged[agent_id] = None
        self._flagged.move_to_end(agent_id)
        while len(self._flagged) > self._max_agents:
            self._flagged.popitem(last=False)

    def flagged_ancestors(self, agent_id: str) -> list[str]:
        """Flagged agents anywhere up the delegation chain (cycle-safe, depth-bounded)."""
        return sorted(a for a in self.ancestors(agent_id) if a != agent_id and a in self._flagged)

    def ancestors(self, agent_id: str) -> dict[str, int]:
        """Agents up the delegation chain (that delegated to it, transitively), with hops."""
        return walk(lambda level: {a: tuple(self._parents.get(a, ())) for a in level}, agent_id)

    def descendants(self, agent_id: str) -> dict[str, int]:
        """Agents down the delegation chain (it delegated to, transitively), with hops."""
        return walk(lambda level: {a: tuple(self._children.get(a, ())) for a in level}, agent_id)

    def session(self, trace_id: str) -> list[AgentEvent]:
        return list(self._traces.get(trace_id, []))


# Phase-0 name, kept so existing imports keep working.
Correlator = InMemoryGraph
