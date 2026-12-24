"""``GraphStore`` on a shared Memgraph (Bolt), for cross-node correlation.

Optional: install with ``pip install 'bulletproof-agentxdr[memgraph]'`` and set
``AGENTXDR_MEMGRAPH_URI`` (e.g. ``bolt://127.0.0.1:7687``), plus
``AGENTXDR_MEMGRAPH_USER`` / ``AGENTXDR_MEMGRAPH_PASSWORD`` if auth is on.

Every node label is prefixed ``AgentDR`` so the plane can share a Memgraph with
other components without touching their data. A tenant other than the default
(C3.3) uses its own prefix, ``AgentDRT_<id>_`` (:func:`agentxdr.tenancy.graph_label_prefix`),
so no query of one tenant can match, merge into or traverse another's nodes. Only ids, step keys and content
digests are written — never plaintext.
"""

from __future__ import annotations

from typing import Iterable

from ..config import SettingError, _named
from ..models import AgentEvent
from ..tenancy import DEFAULT_TENANT, graph_label_prefix
from .correlate import MAX_DELEGATION_DEPTH


def require_driver() -> None:
    """Refuse ``AGENTXDR_MEMGRAPH_URI`` on an install without the driver."""
    try:
        import neo4j  # noqa: F401
    except ImportError as err:
        raise SettingError(f"{_named('MEMGRAPH_URI')} is set, but its driver is not installed: remove the setting, or "
                           "pip install 'bulletproof-agentxdr[memgraph]'") from err


class MemgraphGraph:
    def __init__(self, uri: str, user: str | None = None, password: str | None = None,
                 tenant: str = DEFAULT_TENANT):
        # Labels cannot be query parameters; the prefix comes from a validated tenant id only.
        p = self.prefix = graph_label_prefix(tenant)
        self._agent, self._step, self._tainted, self._event = (f"{p}Agent", f"{p}Step", f"{p}Tainted", f"{p}Event")
        require_driver()
        from neo4j import GraphDatabase
        auth = (user, password or "") if user else None
        self._driver = GraphDatabase.driver(uri, auth=auth)
        self._driver.verify_connectivity()
        for stmt in (
            f"CREATE INDEX ON :{self._agent}(id)",
            f"CREATE INDEX ON :{self._step}(key)",
            f"CREATE INDEX ON :{self._tainted}(digest)",
            f"CREATE INDEX ON :{self._event}(trace_id)",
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
            f"MERGE (a:{self._agent} {{id: $agent}}) "
            f"CREATE (e:{self._event} {{trace_id: $trace, span_id: $span, kind: $kind, ts: $ts}}) "
            "CREATE (a)-[:EMITTED]->(e)",
            agent=event.identity.agent_id, trace=event.trace_id, span=event.span_id,
            kind=event.kind.value, ts=event.ts,
        )
        parent = event.identity.delegated_by
        if parent and parent != event.identity.agent_id:
            self._run(
                f"MERGE (p:{self._agent} {{id: $parent}}) MERGE (a:{self._agent} {{id: $agent}}) "
                "MERGE (p)-[:DELEGATED_TO]->(a)",
                parent=parent, agent=event.identity.agent_id,
            )

    def bump_step(self, trace_id: str, step_key: str) -> int:
        rows = self._run(
            f"MERGE (s:{self._step} {{key: $key}}) "
            "ON CREATE SET s.n = 1 ON MATCH SET s.n = s.n + 1 RETURN s.n AS n",
            key=f"{trace_id}|{step_key}",
        )
        return int(rows[0]["n"])

    def mark_tainted(self, digests: Iterable[str]) -> None:
        for d in digests:
            self._run(f"MERGE (:{self._tainted} {{digest: $d}})", d=d)

    def any_tainted(self, digests: Iterable[str]) -> bool:
        ds = list(digests)
        if not ds:
            return False
        rows = self._run(f"MATCH (t:{self._tainted}) WHERE t.digest IN $ds RETURN count(t) AS n", ds=ds)
        return int(rows[0]["n"]) > 0

    def flag_agent(self, agent_id: str) -> None:
        self._run(f"MERGE (a:{self._agent} {{id: $id}}) SET a.flagged = true", id=agent_id)

    def flagged_ancestors(self, agent_id: str) -> list[str]:
        rows = self._run(
            f"MATCH (f:{self._agent})-[:DELEGATED_TO *1..{MAX_DELEGATION_DEPTH}]->(a:{self._agent} {{id: $id}}) "
            "WHERE f.flagged = true AND f.id <> $id RETURN DISTINCT f.id AS id",
            id=agent_id,
        )
        return sorted(r["id"] for r in rows)

    def session(self, trace_id: str) -> list[AgentEvent]:
        # Full events live in the ledger; the graph keeps structure only.
        return []
