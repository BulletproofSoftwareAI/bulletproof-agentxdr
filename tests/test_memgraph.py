"""The Memgraph backend against a real, disposable Memgraph.

Skipped unless AGENTXDR_TEST_MEMGRAPH_URI points at a throwaway instance (CI
runs with zero siblings). Never point it at a shared Memgraph: the test writes
AgentDR-labelled nodes.

    docker run --rm -d --name agentxdr-mg-test -p 127.0.0.1:17687:7687 memgraph/memgraph
    AGENTXDR_TEST_MEMGRAPH_URI=bolt://127.0.0.1:17687 pytest tests/test_memgraph.py
"""

import os
import uuid

import pytest

from agentxdr.models import AgentEvent, Identity, SpanKind

URI = os.environ.get("AGENTXDR_TEST_MEMGRAPH_URI")
pytestmark = pytest.mark.skipif(not URI, reason="set AGENTXDR_TEST_MEMGRAPH_URI to a disposable Memgraph")


def ev(agent, parent=None, trace="t"):
    return AgentEvent(trace_id=trace, span_id=uuid.uuid4().hex, ts="2026-12-10T00:00:00Z",
                      kind=SpanKind.tool_call, identity=Identity(agent_id=agent, delegated_by=parent),
                      emitter="test")


@pytest.fixture
def g():
    from agentxdr.graph.memgraph import MemgraphGraph

    graph = MemgraphGraph(URI)
    yield graph
    graph.close()


def test_steps_taint_and_cascade(g):
    run = uuid.uuid4().hex[:8]
    a, b, c = (f"{x}-{run}" for x in "abc")
    trace = f"trc-{run}"
    assert [g.bump_step(trace, "k") for _ in range(3)] == [1, 2, 3]
    assert g.bump_step(trace, "other") == 1
    g.mark_tainted([f"hmac-sha256:{run}"])
    assert g.any_tainted([f"hmac-sha256:{run}", "hmac-sha256:nope"])
    assert not g.any_tainted(["hmac-sha256:nope"])
    g.add_event(ev(b, parent=a, trace=trace))
    g.add_event(ev(c, parent=b, trace=trace))
    assert g.flagged_ancestors(c) == []
    g.flag_agent(a)
    assert g.flagged_ancestors(c) == [a]
    g.add_event(ev(a, parent=c, trace=trace))  # cycle a -> b -> c -> a
    assert g.flagged_ancestors(c) == [a]


def test_chain_depth_and_cycle_match_the_in_memory_graph(g):
    # C3.1: the delegation rules read chain() from whichever backend is configured.
    from agentxdr.graph import InMemoryGraph

    run = uuid.uuid4().hex[:8]
    names = [f"d{i}-{run}" for i in range(7)]
    mem = InMemoryGraph()
    for parent, child in zip(names, names[1:]):
        for graph in (g, mem):
            graph.add_event(ev(child, parent))
    for name in names:
        assert g.chain(name) == mem.chain(name), name
    assert g.chain(names[-1]) == (6, False)
    loop = [f"l{i}-{run}" for i in range(3)]
    for parent, child in zip(loop, loop[1:] + loop[:1]):
        for graph in (g, mem):
            graph.add_event(ev(child, parent))
    assert g.chain(loop[0]) == mem.chain(loop[0]) == (2, True)
