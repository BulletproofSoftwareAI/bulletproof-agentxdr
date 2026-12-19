"""``GraphStore`` on a shared Memgraph (Bolt), for cross-node correlation.

Optional: install with ``pip install 'bulletproof-agentxdr[memgraph]'`` and set
``AGENTXDR_MEMGRAPH_URI`` (e.g. ``bolt://127.0.0.1:7687``), plus
``AGENTXDR_MEMGRAPH_USER`` / ``AGENTXDR_MEMGRAPH_PASSWORD`` if auth is on.

Every node label is prefixed ``AgentDR`` so the plane can share a Memgraph with
other components without touching their data. Only ids, step keys and content
digests are written — never plaintext.
"""

from __future__ import annotations

from typing import Iterable

from ..models import AgentEvent
from .correlate import MAX_DELEGATION_DEPTH, chain_depth_and_cycle


class MemgraphGraph:
    def __init__(self, uri: str, user: str | None = None, password: str | None = None):
        try:
            from neo4j import GraphDatabase
        except ImportError as err:  # pragma: no cover - exercised only without the extra
            raise RuntimeError("Memgraph backend needs: pip install 'bulletproof-agentxdr[memgraph]'") from err
        auth = (user, password or "") if user else None
        self._driver = GraphDatabase.driver(uri, auth=auth)
        self._driver.verify_connectivity()
        for stmt in (
            "CREATE INDEX ON :AgentDRAgent(id)",
            "CREATE INDEX ON :AgentDRStep(key)",
            "CREATE INDEX ON :AgentDRTainted(digest)",
            "CREATE INDEX ON :AgentDREvent(trace_id)",
        ):
            try:
                self._run(stmt)
            except Exception:  # noqa: BLE001 - index already exists
                pass

    def _run(self, query: str, **params):
        with self._driver.session() as s:
            return list(s.run(query, **params))

    def close(self) -> None:
        self._driver.close()

    def add_event(self, event: AgentEvent) -> None:
        self._run(
            "MERGE (a:AgentDRAgent {id: $agent}) "
            "CREATE (e:AgentDREvent {trace_id: $trace, span_id: $span, kind: $kind, ts: $ts}) "
            "CREATE (a)-[:EMITTED]->(e)",
            agent=event.identity.agent_id, trace=event.trace_id, span=event.span_id,
            kind=event.kind.value, ts=event.ts,
        )
        parent = event.identity.delegated_by
        if parent and parent != event.identity.agent_id:
            self._run(
                "MERGE (p:AgentDRAgent {id: $parent}) MERGE (a:AgentDRAgent {id: $agent}) "
                "MERGE (p)-[:DELEGATED_TO]->(a)",
                parent=parent, agent=event.identity.agent_id,
            )

    def bump_step(self, trace_id: str, step_key: str) -> int:
        rows = self._run(
            "MERGE (s:AgentDRStep {key: $key}) "
            "ON CREATE SET s.n = 1 ON MATCH SET s.n = s.n + 1 RETURN s.n AS n",
            key=f"{trace_id}|{step_key}",
        )
        return int(rows[0]["n"])

    def mark_tainted(self, digests: Iterable[str]) -> None:
        for d in digests:
            self._run("MERGE (:AgentDRTainted {digest: $d})", d=d)

    def any_tainted(self, digests: Iterable[str]) -> bool:
        ds = list(digests)
        if not ds:
            return False
        rows = self._run("MATCH (t:AgentDRTainted) WHERE t.digest IN $ds RETURN count(t) AS n", ds=ds)
        return int(rows[0]["n"]) > 0

    def flag_agent(self, agent_id: str) -> None:
        self._run("MERGE (a:AgentDRAgent {id: $id}) SET a.flagged = true", id=agent_id)

    def flagged_ancestors(self, agent_id: str) -> list[str]:
        rows = self._run(
            f"MATCH (f:AgentDRAgent)-[:DELEGATED_TO *1..{MAX_DELEGATION_DEPTH}]->(a:AgentDRAgent {{id: $id}}) "
            "WHERE f.flagged = true AND f.id <> $id RETURN DISTINCT f.id AS id",
            id=agent_id,
        )
        return sorted(r["id"] for r in rows)

    def chain(self, agent_id: str) -> tuple[int, bool]:
        # The delegation edges above the agent, then the same walk as the in-memory graph.
        rows = self._run(
            f"MATCH path = (:AgentDRAgent)-[:DELEGATED_TO *1..{MAX_DELEGATION_DEPTH}]->(a:AgentDRAgent {{id: $id}}) "
            "UNWIND relationships(path) AS r "
            "RETURN DISTINCT startNode(r).id AS parent, endNode(r).id AS child",
            id=agent_id,
        )
        parents: dict[str, list[str]] = {}
        for r in rows:
            parents.setdefault(r["child"], []).append(r["parent"])
        return chain_depth_and_cycle(lambda a: parents.get(a, ()), agent_id)

    def session(self, trace_id: str) -> list[AgentEvent]:
        # Full events live in the ledger; the graph keeps structure only.
        return []
