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


def test_tenants_on_one_memgraph_do_not_see_each_other():
    """C3.3: two tenants on one Memgraph share no step count, taint or delegation chain."""
    from agentxdr.graph.memgraph import MemgraphGraph

    acme, globex, default = (MemgraphGraph(URI, tenant=t) for t in ("acme", "globex", "default"))
    try:
        run = uuid.uuid4().hex[:8]
        a, b = f"a-{run}", f"b-{run}"
        trace = f"trc-{run}"
        assert [acme.bump_step(trace, "k") for _ in range(2)] == [1, 2]
        assert globex.bump_step(trace, "k") == 1 and default.bump_step(trace, "k") == 1
        acme.mark_tainted([f"hmac-sha256:{run}"])
        assert acme.any_tainted([f"hmac-sha256:{run}"])
        assert not globex.any_tainted([f"hmac-sha256:{run}"]) and not default.any_tainted([f"hmac-sha256:{run}"])
        acme.add_event(ev(b, parent=a, trace=trace))
        globex.add_event(ev(b, parent=a, trace=trace))
        acme.flag_agent(a)
        assert acme.flagged_ancestors(b) == [a]
        assert globex.flagged_ancestors(b) == [] and default.flagged_ancestors(b) == []
    finally:
        for g in (acme, globex, default):
            g.close()
