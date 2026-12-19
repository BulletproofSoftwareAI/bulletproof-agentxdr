"""A2A and delegation-graph detections (C3.1): for every catalog row, one scenario
that must fire and one control that must not."""

from datetime import datetime, timedelta, timezone

import pytest

from agentxdr.detect import Catalog, CatalogError, Engine
from agentxdr.graph import InMemoryGraph
from agentxdr.graph.correlate import chain_depth_and_cycle
from agentxdr.models import AgentEvent, Identity, SpanKind
from agentxdr.privacy import ContentHasher
from agentxdr.respond.playbooks import Playbooks

HASHER = ContentHasher(b"k" * 32)
T0 = datetime(2026, 12, 10, tzinfo=timezone.utc)
DELEGATION_ROWS = ("delegation_scope_escalation", "delegation_principal_switch", "unverified_delegator",
                   "delegation_cycle", "delegation_depth", "delegation_fan_out")


class Clock:
    def __init__(self):
        self.n = 0

    def __call__(self, seconds=1.0):
        self.n += 1
        return (T0 + timedelta(seconds=self.n * seconds)).isoformat().replace("+00:00", "Z")


def ev(clock, *, agent, delegated_by=None, tool="search", token="tok_1", scope=None, principal=None,
       trace="trc_1", emitter="test", ts=None):
    ts = ts or clock()
    return AgentEvent(trace_id=trace, span_id=f"spn_{clock.n}_{agent}", ts=ts, kind=SpanKind.tool_call,
                      identity=Identity(agent_id=agent, token_id=token, scope=scope, principal=principal,
                                        delegated_by=delegated_by),
                      origin="user", consequence="read_only", tool=tool,
                      attrs={"gen_ai.operation.name": "execute_tool"}, emitter=emitter)


def run(engine, raw):
    stored = raw.model_copy(update={"attrs": HASHER.minimize(raw.attrs)})
    engine.graph.add_event(stored)
    return engine.evaluate(raw, stored)


def hits(evaluation, signal):
    return [d for d in evaluation.detections if d.signal == signal]


@pytest.fixture
def engine():
    return Engine(graph=InMemoryGraph())


@pytest.fixture
def clock():
    return Clock()


# -- delegation_scope_escalation ------------------------------------------------

def test_scope_escalation_tool_outside_the_delegators_scope(engine, clock):
    run(engine, ev(clock, agent="planner", scope="search read_doc", tool="search"))
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", token=None, tool="send_payment"))
    [d] = hits(r, "delegation_scope_escalation")
    assert d.context == {"tool": "send_payment", "delegator": "planner"}
    assert d.tier == 2 and d.severity == "high"


def test_scope_escalation_wider_grant_than_the_delegator(engine, clock):
    run(engine, ev(clock, agent="planner", scope="search", tool="search"))
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", scope="search delete_repo", tool="search"))
    [d] = hits(r, "delegation_scope_escalation")
    assert d.context == {"widened": ["delete_repo"], "delegator": "planner"}


def test_scope_escalation_controls(engine, clock):
    run(engine, ev(clock, agent="planner", scope="search read_doc", tool="search"))
    # A narrower grant and a tool inside the delegator's scope: nothing.
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", scope="read_doc", tool="read_doc"))
    assert not hits(r, "delegation_scope_escalation")
    # A delegator whose scope this node never saw: unknown is not escalation.
    r = run(engine, ev(clock, agent="worker2", delegated_by="stranger", scope="anything", tool="anything"))
    assert not hits(r, "delegation_scope_escalation")
    # A scope with no token is not a grant, so it never becomes the delegator's known scope.
    run(engine, ev(clock, agent="loose", token=None, scope="search"))
    r = run(engine, ev(clock, agent="worker3", delegated_by="loose", tool="send_payment"))
    assert not hits(r, "delegation_scope_escalation")
    # No delegation at all.
    r = run(engine, ev(clock, agent="solo", scope="search", tool="search"))
    assert not hits(r, "delegation_scope_escalation")


def test_broker_decisions_never_count_as_grants(engine, clock):
    # The broker feed's scope is one decision's verb, not the agent's grant.
    run(engine, ev(clock, agent="planner", scope="read", tool="read", emitter="authz-broker"))
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", scope="write", tool="write",
                       emitter="authz-broker"))
    assert not hits(r, "delegation_scope_escalation")


# -- delegation_principal_switch ---------------------------------------------------

def test_principal_switch_fires_and_names_no_person(engine, clock):
    run(engine, ev(clock, agent="assistant", principal="alice@example.org"))
    r = run(engine, ev(clock, agent="worker", delegated_by="assistant", principal="bob@example.org"))
    [d] = hits(r, "delegation_principal_switch")
    assert d.context == {"delegator": "assistant"}
    assert "alice" not in repr(d) and "bob" not in repr(d)


def test_principal_switch_controls(engine, clock):
    run(engine, ev(clock, agent="assistant", principal="alice@example.org"))
    assert not hits(run(engine, ev(clock, agent="worker", delegated_by="assistant", principal="alice@example.org")),
                    "delegation_principal_switch")
    # Either principal unknown: nothing.
    assert not hits(run(engine, ev(clock, agent="worker2", delegated_by="assistant")), "delegation_principal_switch")
    assert not hits(run(engine, ev(clock, agent="worker3", delegated_by="nobody-seen", principal="bob@example.org")),
                    "delegation_principal_switch")


# -- unverified_delegator ------------------------------------------------------------

def test_unverified_delegator_fires(engine, clock):
    r = run(engine, ev(clock, agent="worker", delegated_by="unverified:inst-7"))
    [d] = hits(r, "unverified_delegator")
    assert d.tier == 1 and d.context == {"delegator": "unverified:inst-7"}


def test_unverified_delegator_controls(engine, clock):
    assert not hits(run(engine, ev(clock, agent="worker", delegated_by="planner")), "unverified_delegator")
    # An unverified agent acting on its own has no delegator: that is a different finding.
    assert not hits(run(engine, ev(clock, agent="unverified:inst-7")), "unverified_delegator")
    # A name that merely contains the word is not the prefix.
    assert not hits(run(engine, ev(clock, agent="w", delegated_by="planner-unverified:x")), "unverified_delegator")


# -- delegation_cycle ----------------------------------------------------------------

def test_cycle_fires_once_on_the_closing_edge(engine, clock):
    assert not hits(run(engine, ev(clock, agent="b", delegated_by="a")), "delegation_cycle")
    assert not hits(run(engine, ev(clock, agent="c", delegated_by="b")), "delegation_cycle")
    r = run(engine, ev(clock, agent="a", delegated_by="c"))  # a -> b -> c -> a
    [d] = hits(r, "delegation_cycle")
    assert d.context == {"delegator": "c"}
    # The same edge again is not a new finding.
    assert not hits(run(engine, ev(clock, agent="a", delegated_by="c")), "delegation_cycle")


def test_cycle_controls(engine, clock):
    # A diamond (two paths to one agent) is not a cycle.
    for child, parent in (("b", "a"), ("c", "a"), ("d", "b"), ("d", "c")):
        assert not hits(run(engine, ev(clock, agent=child, delegated_by=parent)), "delegation_cycle")
    # An agent naming itself as delegator is not an edge.
    assert not hits(run(engine, ev(clock, agent="e", delegated_by="e")), "delegation_cycle")


# -- delegation_depth ----------------------------------------------------------------

def test_depth_fires_past_max_depth(engine, clock):
    agents = [f"a{i}" for i in range(7)]  # a0 -> a1 -> ... -> a6
    found = []
    for parent, child in zip(agents, agents[1:]):
        r = run(engine, ev(clock, agent=child, delegated_by=parent))
        found += [(child, d.context) for d in hits(r, "delegation_depth")]
    # max_depth 4: a5 is the first agent with 5 hops above it.
    assert found[0] == ("a5", {"depth": 5, "max_depth": 4})
    assert [c for c, _ in found] == ["a5", "a6"]


def test_depth_control_at_the_limit(engine, clock):
    agents = [f"a{i}" for i in range(5)]  # 4 hops above a4: at the limit, not past it
    for parent, child in zip(agents, agents[1:]):
        assert not hits(run(engine, ev(clock, agent=child, delegated_by=parent)), "delegation_depth")


def test_depth_counts_the_shortest_attribution_once_per_agent():
    parents = {"x": ["p", "q"], "p": ["r"], "q": ["r"], "r": []}
    assert chain_depth_and_cycle(lambda a: parents.get(a, ()), "x") == (2, False)
    loop = {"x": ["y"], "y": ["x"]}
    assert chain_depth_and_cycle(lambda a: loop.get(a, ()), "x") == (1, True)


def test_catalog_rejects_a_max_depth_the_graph_cannot_see(tmp_path):
    from agentxdr.detect.catalog import DEFAULT_PATH as src_path
    src = Catalog.load()
    text = src_path.read_text()
    assert src.entries["delegation_depth"].params["max_depth"] == 4
    p = tmp_path / "c.yaml"
    for bad in ("0", "10", "true", "'4'"):
        p.write_text(text.replace("max_depth: 4", f"max_depth: {bad}"))
        with pytest.raises(CatalogError):
            Catalog.load(p)
    p.write_text(text.replace("max_depth: 4", "max_depth: 9"))
    assert Catalog.load(p).entries["delegation_depth"].params["max_depth"] == 9
    assert src_path.exists()


# -- delegation_fan_out --------------------------------------------------------------

def test_fan_out_fires_once_at_the_threshold(engine, clock):
    fired = []
    for i in range(14):
        r = run(engine, ev(clock, agent=f"w{i}", delegated_by="spawner"))
        fired += [(i, d.context) for d in hits(r, "delegation_fan_out")]
    assert fired == [(9, {"delegator": "spawner", "delegates": 10, "window_seconds": 60})]


def test_fan_out_controls(engine, clock):
    # The same few delegates many times: not a fan-out.
    for i in range(40):
        assert not hits(run(engine, ev(clock, agent=f"w{i % 3}", delegated_by="spawner")), "delegation_fan_out")
    # Ten delegates spread over longer than the window: never ten at once.
    slow = Engine(graph=InMemoryGraph())
    slow_clock = Clock()
    for i in range(12):
        r = run(slow, ev(slow_clock, agent=f"s{i}", delegated_by="spawner", ts=slow_clock(7.0)))
        assert not hits(r, "delegation_fan_out")


def test_fan_out_fires_again_after_the_window_empties(engine, clock):
    first = [i for i in range(10) if hits(run(engine, ev(clock, agent=f"w{i}", delegated_by="sp")), "delegation_fan_out")]
    later = Clock()
    later.n = 1000  # well past the window
    second = [i for i in range(10)
              if hits(run(engine, ev(later, agent=f"v{i}", delegated_by="sp")), "delegation_fan_out")]
    assert first == [9] and second == [9]


# -- coverage and bounds ------------------------------------------------------------

def test_delegation_rows_are_in_the_catalog_and_have_playbooks():
    cat = Catalog.load()
    assert set(DELEGATION_ROWS) <= set(cat.entries)
    books = Playbooks.load(cat)
    for row in DELEGATION_ROWS:
        fired = books.fired({row})
        assert [b.id for b in fired] == ["alert-delegation-abuse"], row
        assert fired[0].actions == ("alert",), "alert only: a delegation finding never contains on its own"


def test_delegation_state_is_bounded(monkeypatch, clock):
    from agentxdr.detect import engine as eng
    monkeypatch.setattr(eng, "MAX_AGENTS", 5)
    monkeypatch.setattr(eng, "MAX_EDGES", 5)
    monkeypatch.setattr(eng, "MAX_DELEGATORS", 5)
    e = Engine(graph=InMemoryGraph())
    for i in range(50):
        run(e, ev(clock, agent=f"c{i}", delegated_by=f"p{i}", scope="search", principal="p@example.org"))
    assert len(e._agents) <= 5 and len(e._edges) <= 5 and len(e._delegates) <= 5


def test_an_agent_naming_itself_as_delegator_is_not_a_delegation(engine, clock):
    # Its own scope and principal are tier-1 matters (scope_violation), not delegation ones.
    run(engine, ev(clock, agent="solo", scope="search", principal="alice@example.org"))
    for i in range(12):
        r = run(engine, ev(clock, agent="solo", delegated_by="solo", tool="send_payment", token=None,
                           principal="bob@example.org"))
        assert not {d.signal for d in r.detections} & set(DELEGATION_ROWS), r.detections


# -- through the node: OTel ingest to signed alert and alert-only response --------------

def _otel(span_id, agent, *, delegated_by=None, tool="search", scope=None, token="tok_1", principal=None):
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": tool, "gen_ai.agent.id": agent,
             "bulletproof.origin": "user", "bulletproof.consequence": "read_only"}
    for k, v in (("bulletproof.delegated_by", delegated_by), ("bulletproof.scope", scope),
                 ("bulletproof.token_id", token), ("bulletproof.principal", principal)):
        if v is not None:
            attrs[k] = v
    return {"context": {"trace_id": "trc_a2a", "span_id": span_id}, "start_time": "2026-12-10T00:00:00Z",
            "attributes": attrs}


def test_delegation_findings_reach_the_ledger_as_alerts_and_alert_only_responses(tmp_path):
    from fastapi.testclient import TestClient

    from agentxdr.auth import add_token
    from agentxdr.config import Config
    from agentxdr.server import build_app

    cfg = Config(data_dir=tmp_path / "n", mode="enforce", broker_url=None, broker_token=None)
    ing = {"Authorization": f"Bearer {add_token(cfg.tokens_path, 'c', ['ingest'])}"}
    rd = {"Authorization": f"Bearer {add_token(cfg.tokens_path, 'a', ['auditor'])}"}
    client = TestClient(build_app(cfg))
    # Control first: a delegate inside its delegator's grant raises nothing.
    client.post("/v1/ingest/otel", json=_otel("spn_1", "planner", scope="search read_doc"), headers=ing)
    calm = client.post("/v1/ingest/otel", json=_otel("spn_2", "worker", delegated_by="planner", tool="read_doc",
                                                      scope="read_doc"), headers=ing).json()
    assert calm["detections"] == [] and calm["alert"] is False
    hit = client.post("/v1/ingest/otel", json=_otel("spn_3", "worker2", delegated_by="planner",
                                                     tool="send_payment", token=None), headers=ing).json()
    assert [d["signal"] for d in hit["detections"]] == ["delegation_scope_escalation"]
    assert hit["detections"][0]["catalog_version"] == 2 and hit["alert"] is True
    alerts = client.get("/v1/alerts", headers=rd).json()["alerts"]
    assert [a["record_id"] for a in alerts] == [hit["record_id"]]
    responses = client.get("/v1/responses", headers=rd).json()["responses"]
    mine = [r for r in responses if r["playbook"] == "alert-delegation-abuse"]
    assert mine and all(step["action"] == "alert" for r in mine for step in r["steps"])
    assert client.get("/v1/ledger/verify", headers=rd).json()["intact"] is True
