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
    def chain(self, agent_id: str) -> tuple[int, bool]: ...
    def session(self, trace_id: str) -> list[AgentEvent]: ...


def chain_depth_and_cycle(parents_of: Callable[[str], Iterable[str]], agent_id: str,
                          max_depth: int = MAX_DELEGATION_DEPTH) -> tuple[int, bool]:
    """How many delegation hops lie above ``agent_id`` (breadth-first, each agent
    counted once, at most ``max_depth``), and whether the agent is its own ancestor
    (a delegation cycle). Shared by both graph backends so they agree."""
    depth, cyclic = 0, False
    seen = {agent_id}
    frontier = deque([(agent_id, 0)])
    while frontier:
        node, d = frontier.popleft()
        if d >= max_depth:
            continue
        for parent in parents_of(node):
            if parent == agent_id:
                cyclic = True
            if parent in seen:
                continue
            seen.add(parent)
            depth = max(depth, d + 1)
            frontier.append((parent, d + 1))
    return depth, cyclic


class InMemoryGraph:
    """Bounded in-process graph: the most recent ``max_traces`` sessions."""

    def __init__(self, max_traces: int = 10_000, max_tainted: int = 100_000):
        self._traces: OrderedDict[str, list[AgentEvent]] = OrderedDict()
        self._steps: OrderedDict[str, dict[str, int]] = OrderedDict()
        self._parents: dict[str, set[str]] = defaultdict(set)   # agent -> agents that delegated to it
        self._flagged: set[str] = set()
        self._tainted: OrderedDict[str, None] = OrderedDict()
        self._max_traces = max_traces
        self._max_tainted = max_tainted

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
            self._parents[event.identity.agent_id].add(parent)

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
        self._flagged.add(agent_id)

    def flagged_ancestors(self, agent_id: str) -> list[str]:
        """Flagged agents anywhere up the delegation chain (cycle-safe, depth-bounded)."""
        found: list[str] = []
        seen = {agent_id}
        frontier = deque([(agent_id, 0)])
        while frontier:
            node, depth = frontier.popleft()
            if depth >= MAX_DELEGATION_DEPTH:
                continue
            for parent in self._parents.get(node, ()):
                if parent in seen:
                    continue
                seen.add(parent)
                if parent in self._flagged:
                    found.append(parent)
                frontier.append((parent, depth + 1))
        return sorted(found)

    def chain(self, agent_id: str) -> tuple[int, bool]:
        """(hops of delegation above the agent, whether it is its own ancestor)."""
        return chain_depth_and_cycle(lambda a: self._parents.get(a, ()), agent_id)

    def session(self, trace_id: str) -> list[AgentEvent]:
        return list(self._traces.get(trace_id, []))


# Phase-0 name, kept so existing imports keep working.
Correlator = InMemoryGraph
