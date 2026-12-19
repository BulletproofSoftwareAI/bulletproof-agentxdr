"""A2A and delegation-graph detections (C3.1): for every catalog row, one scenario
that must fire and one control that must not."""

from datetime import datetime, timedelta, timezone

import pytest

from agentxdr.detect import Catalog, CatalogError, Engine
from agentxdr.graph import InMemoryGraph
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
    assert found[0] == ("a5", {"depth": 5, "max_depth": 4, "at_least": False})
    assert [c for c, _ in found] == ["a5", "a6"]


def test_depth_control_at_the_limit(engine, clock):
    agents = [f"a{i}" for i in range(5)]  # 4 hops above a4: at the limit, not past it
    for parent, child in zip(agents, agents[1:]):
        assert not hits(run(engine, ev(clock, agent=child, delegated_by=parent)), "delegation_depth")


def test_depth_is_the_longest_chain_not_the_shortest(engine, clock):
    # a0 -> a1 -> a2 -> a3 -> a4, plus a shortcut a0 -> a4: the longest chain to a4 is
    # still 4 hops, so a5 under a4 is 5 hops deep however short the shortcut is.
    for parent, child in (("a0", "a1"), ("a1", "a2"), ("a2", "a3"), ("a0", "a4"), ("a3", "a4")):
        assert not hits(run(engine, ev(clock, agent=child, delegated_by=parent)), "delegation_depth")
    [d] = hits(run(engine, ev(clock, agent="a5", delegated_by="a4")), "delegation_depth")
    assert d.context["depth"] == 5


def test_depth_saturates_and_says_so(engine, clock):
    agents = [f"a{i}" for i in range(14)]
    depths = []
    for parent, child in zip(agents, agents[1:]):
        depths += [d.context for d in hits(run(engine, ev(clock, agent=child, delegated_by=parent)),
                                           "delegation_depth")]
    assert [c["depth"] for c in depths] == [5, 6, 7, 8, 9, 10, 10, 10, 10]
    assert [c["at_least"] for c in depths][-4:] == [True] * 4
    sess = engine.delegation._sessions["trc_1"]  # stored lengths stop at the cap (bounded work)
    assert max(sess.up.values()) == max(sess.down.values()) == 10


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
    from agentxdr.detect import delegation

    monkeypatch.setattr(delegation, "MAX_UNITS", 60)
    e = Engine(graph=InMemoryGraph())
    for i in range(50):  # 50 sessions of one edge, one grant and one principal each
        run(e, ev(clock, agent=f"c{i}", delegated_by=f"p{i}", scope="search", principal="p@example.org",
                  trace=f"trc_{i}"))
    assert e.delegation.units() <= 60 and e.delegation.sessions() < 50
    assert e.counters["delegation_evictions"] > 0
    assert "trc_49" in e.delegation._sessions  # the newest is kept; the oldest go first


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



# -- independent review, round 1: regressions ------------------------------------------

def test_a_shared_agent_serving_two_sessions_raises_nothing(engine, clock):
    # One assistant works for Alice and for Bob at once, with different grants. Each
    # delegate is compared with its delegator in its own session, so nothing fires.
    run(engine, ev(clock, agent="assistant", principal="alice@example.org", scope="search read_doc",
                   trace="trc_alice"))
    run(engine, ev(clock, agent="assistant", principal="bob@example.org", scope="search", trace="trc_bob"))
    r = run(engine, ev(clock, agent="worker", delegated_by="assistant", principal="alice@example.org",
                       scope="read_doc", tool="read_doc", trace="trc_alice"))
    assert not hits(r, "delegation_principal_switch") and not hits(r, "delegation_scope_escalation")
    # Control: in Bob's session the same step is outside his grant and for another person.
    r = run(engine, ev(clock, agent="worker", delegated_by="assistant", principal="alice@example.org",
                       scope="read_doc", tool="read_doc", trace="trc_bob"))
    assert hits(r, "delegation_principal_switch") and hits(r, "delegation_scope_escalation")


def test_a_blank_scope_is_no_grant(engine, clock):
    run(engine, ev(clock, agent="planner", scope="   "))
    assert not hits(run(engine, ev(clock, agent="worker", delegated_by="planner", tool="search")),
                    "delegation_scope_escalation")


def test_fan_out_does_not_refire_while_the_window_slides(engine, clock):
    fired = []
    for i in range(10):
        if hits(run(engine, ev(clock, agent=f"w{i}", delegated_by="sp", ts=_at(i))), "delegation_fan_out"):
            fired.append(i)
    for i in range(61, 65):  # reviewer's case: one old delegate expires per new one
        if hits(run(engine, ev(clock, agent=f"x{i}", delegated_by="sp", ts=_at(i))), "delegation_fan_out"):
            fired.append(i)
    assert fired == [9]


def test_future_stamped_delegates_cannot_pin_the_window(engine, clock):
    for i in range(9):
        run(engine, ev(clock, agent=f"forged{i}", delegated_by="victim", ts="2099-01-01T00:00:00Z"))
    fired = [m for m in range(5)
             if hits(run(engine, ev(clock, agent=f"real{m}", delegated_by="victim", ts=_at(m * 61))),
                     "delegation_fan_out")]
    assert fired == []


def test_an_edge_into_an_agent_already_on_a_loop_is_not_blamed(engine, clock):
    run(engine, ev(clock, agent="b", delegated_by="a"))
    assert hits(run(engine, ev(clock, agent="a", delegated_by="b")), "delegation_cycle")
    assert not hits(run(engine, ev(clock, agent="a", delegated_by="unrelated")), "delegation_cycle")


def test_depth_fires_when_the_chain_arrives_child_first(engine, clock):
    agents = [f"a{i}" for i in range(7)]
    fired = []
    for parent, child in reversed(list(zip(agents, agents[1:]))):  # a5->a6 first, a0->a1 last
        r = run(engine, ev(clock, agent=child, delegated_by=parent))
        fired += [d.context["depth"] for d in hits(r, "delegation_depth")]
    assert fired == [5, 6]


def test_the_delegation_rules_do_not_read_the_graph_store(clock):
    class Down(InMemoryGraph):
        def flagged_ancestors(self, agent_id):
            raise RuntimeError("graph down")

    e = Engine(graph=Down())
    run(e, ev(clock, agent="b", delegated_by="a"))
    assert hits(run(e, ev(clock, agent="a", delegated_by="b")), "delegation_cycle")


def test_a_catalog_without_the_delegation_rows_still_evaluates(tmp_path, clock):
    import yaml

    from agentxdr.detect.catalog import DEFAULT_PATH

    doc = yaml.safe_load(DEFAULT_PATH.read_text())
    doc["detections"] = [d for d in doc["detections"] if d["id"] not in DELEGATION_ROWS]
    p = tmp_path / "v1.yaml"
    p.write_text(yaml.safe_dump(doc))
    e = Engine(catalog=Catalog.load(p), graph=InMemoryGraph())
    for i in range(12):
        r = run(e, ev(clock, agent=f"w{i}", delegated_by="unverified:x", tool="pay"))
        assert not {d.signal for d in r.detections} & set(DELEGATION_ROWS)


@pytest.mark.parametrize("params", ["{fan_out_threshold: 1, window_seconds: 60}",
                                    "{fan_out_threshold: 100000, window_seconds: 60}",
                                    "{fan_out_threshold: 10, window_seconds: 0}",
                                    "{fan_out_threshold: '10', window_seconds: 60}"])
def test_catalog_rejects_bad_fan_out_params(tmp_path, params):
    from agentxdr.detect.catalog import DEFAULT_PATH

    p = tmp_path / "c.yaml"
    text = DEFAULT_PATH.read_text()
    old = "    params:\n      fan_out_threshold: 10\n      window_seconds: 60\n"
    assert old in text
    p.write_text(text.replace(old, f"    params: {params}\n"))
    with pytest.raises(CatalogError):
        Catalog.load(p)


def test_per_delegator_delegates_are_bounded(monkeypatch, clock):
    from agentxdr.detect import delegation

    monkeypatch.setattr(delegation, "MAX_DELEGATES_TRACKED", 20)
    e = Engine(graph=InMemoryGraph())
    for i in range(200):
        run(e, ev(clock, agent=f"w{i}", delegated_by="sp", ts=_at(0)))
    assert len(e.delegation._sessions["trc_1"].delegates["sp"]) == 20


def _at(seconds):
    return (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


# -- independent review, round 2: regressions ------------------------------------------

def test_one_delegator_spawning_endless_agents_stays_within_the_session_limits(monkeypatch, clock):
    from agentxdr.detect import delegation

    monkeypatch.setattr(delegation, "MAX_SESSION_AGENTS", 100)
    e = Engine(graph=InMemoryGraph())
    for i in range(1000):
        run(e, ev(clock, agent=f"leaf_{i}", delegated_by="hub", ts=_at(i * 100)))
    sess = e.delegation._sessions["trc_1"]
    assert sess.agents() <= 100 and len(sess.children["hub"]) <= 100
    assert e.counters["delegation_session_full"] > 0


def test_a_late_step_mid_burst_does_not_clear_the_fan_out_count(engine, clock):
    # Reviewer's reproduction: 9 delegates at t=100, one delayed step from t=35, 8 more
    # at t=101 used to raise nothing (each arrival pruned the others).
    fired = []
    for i in range(9):
        fired += hits(run(engine, ev(clock, agent=f"w{i}", delegated_by="sp", ts=_at(100))), "delegation_fan_out")
    fired += hits(run(engine, ev(clock, agent="old_w", delegated_by="sp", ts=_at(35))), "delegation_fan_out")
    for i in range(9, 17):
        fired += hits(run(engine, ev(clock, agent=f"w{i}", delegated_by="sp", ts=_at(101))), "delegation_fan_out")
    assert [d.context["delegates"] for d in fired] == [10]


def test_reusable_agents_across_sessions_make_no_loop_and_no_deep_chain(engine, clock):
    # Reviewer's reproductions: coder -> reviewer in one task and reviewer -> coder in
    # another; and five one-hop tasks a->b, b->c, ... across days.
    run(engine, ev(clock, agent="reviewer", delegated_by="coder", trace="trc_bugfix"))
    assert not hits(run(engine, ev(clock, agent="coder", delegated_by="reviewer", trace="trc_review")),
                    "delegation_cycle")
    for i, (p, c) in enumerate([("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "f")]):
        r = run(engine, ev(clock, agent=c, delegated_by=p, trace=f"trc_{i}", ts=_at(i * 86400)))
        assert not hits(r, "delegation_depth")
    # Control: the same loop inside one session is a cycle.
    run(engine, ev(clock, agent="reviewer", delegated_by="coder", trace="trc_one"))
    assert hits(run(engine, ev(clock, agent="coder", delegated_by="reviewer", trace="trc_one")), "delegation_cycle")


def test_a_second_node_or_a_restart_does_not_refire_an_old_loop(clock):
    shared = InMemoryGraph()
    node1, node2 = Engine(graph=shared), Engine(graph=shared)
    run(node1, ev(clock, agent="b", delegated_by="a"))
    run(node1, ev(clock, agent="c", delegated_by="b"))
    assert hits(run(node1, ev(clock, agent="a", delegated_by="c")), "delegation_cycle")
    r = run(node2, ev(clock, agent="b", delegated_by="a"))  # an edge that closes nothing
    assert not hits(r, "delegation_cycle") and not hits(r, "delegation_depth")


def test_depth_counts_no_agent_twice(clock):
    # Reviewer's reproductions: two 2-cycles joined (longest simple chain 3 hops), and a
    # 4-cycle plus one edge out (4 hops, at the limit): neither is deeper than 4.
    e = Engine(graph=InMemoryGraph())
    for p, c in (("a0", "a1"), ("a1", "a0"), ("b0", "b1"), ("b1", "b0"), ("a0", "b0")):
        assert not hits(run(e, ev(clock, agent=c, delegated_by=p)), "delegation_depth")
    e2 = Engine(graph=InMemoryGraph())
    for p, c in (("c0", "c1"), ("c1", "c2"), ("c2", "c3"), ("c3", "c0"), ("c0", "leaf")):
        assert not hits(run(e2, ev(clock, agent=c, delegated_by=p)), "delegation_depth")


def test_a_long_loop_is_still_a_cycle(engine, clock):
    agents = [f"n{i}" for i in range(12)]
    for parent, child in zip(agents, agents[1:]):
        run(engine, ev(clock, agent=child, delegated_by=parent))
    r = run(engine, ev(clock, agent="n0", delegated_by="n11"))  # a 12-agent loop
    assert hits(r, "delegation_cycle") and not hits(r, "delegation_depth")


def test_a_relay_without_a_grant_does_not_launder_scope_or_principal(engine, clock):
    # Reviewer's reproduction: planner -> relay (no token) -> worker.
    run(engine, ev(clock, agent="planner", scope="search", principal="alice@example.org"))
    run(engine, ev(clock, agent="relay", delegated_by="planner", token=None, tool="search"))
    r = run(engine, ev(clock, agent="worker", delegated_by="relay", scope="send_payment", tool="send_payment",
                       principal="bob@example.org"))
    esc = hits(r, "delegation_scope_escalation")
    assert esc and all(d.context["granted_by"] == "planner" and d.context["delegator"] == "relay" for d in esc)
    [sw] = hits(r, "delegation_principal_switch")
    assert sw.context == {"delegator": "relay", "principal_of": "planner"}
    assert "alice" not in str(sw.context) and "bob" not in str(sw.context)
    # Control: a worker within the planner's grant, for the same person, raises nothing.
    r = run(engine, ev(clock, agent="worker2", delegated_by="relay", scope="search", principal="alice@example.org"))
    assert not hits(r, "delegation_scope_escalation") and not hits(r, "delegation_principal_switch")


def test_a_second_burst_is_reported_at_the_next_level(engine, clock):
    fired = []
    for i in range(10):
        fired += hits(run(engine, ev(clock, agent=f"w{i}", delegated_by="sp", ts=_at(0))), "delegation_fan_out")
    for i in range(50):
        fired += hits(run(engine, ev(clock, agent=f"b{i}", delegated_by="sp", ts=_at(30))), "delegation_fan_out")
    assert [d.context["delegates"] for d in fired] == [10, 20, 40]


def test_an_old_stamped_batch_does_not_reset_the_level(engine, clock):
    fired = []
    for batch, at in (("a", 1000), ("b", 0), ("c", 1001)):
        for i in range(10):
            r = run(engine, ev(clock, agent=f"{batch}{i}", delegated_by="sp", ts=_at(at)))
            fired += [(batch, i, d.context["delegates"]) for d in hits(r, "delegation_fan_out")]
    # a: 10 at t=1000; b: a separate burst at t=0; c joins a's window, so it is reported
    # only when that window reaches the next level (20), never again at 10.
    assert fired == [("a", 9, 10), ("b", 9, 10), ("c", 9, 20)]


def test_an_orchestrator_serving_many_sessions_is_not_a_fan_out(engine, clock):
    for i in range(40):  # one short-lived worker per request, all within a minute
        r = run(engine, ev(clock, agent=f"worker-{i}", delegated_by="orchestrator", trace=f"trc_req_{i}",
                           ts=_at(i)))
        assert not hits(r, "delegation_fan_out")


def test_a_grant_is_everything_the_delegator_held_in_the_session(engine, clock):
    # Reviewer's reproduction: a read token then a write token in one session.
    run(engine, ev(clock, agent="orch", token="tok_r", scope="read_doc", tool="read_doc"))
    run(engine, ev(clock, agent="orch", token="tok_w", scope="write_doc", tool="write_doc"))
    r = run(engine, ev(clock, agent="reader", delegated_by="orch", token="tok_r2", scope="read_doc", tool="read_doc"))
    assert not hits(r, "delegation_scope_escalation")
    # Control: a tool the delegator never held is still outside its grant.
    r = run(engine, ev(clock, agent="payer", delegated_by="orch", token="tok_p", scope="pay", tool="pay"))
    assert hits(r, "delegation_scope_escalation")


def test_a_blank_principal_is_no_principal(engine, clock):
    run(engine, ev(clock, agent="planner", principal="   "))
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", principal="alice@example.org"))
    assert not hits(r, "delegation_principal_switch")


def test_a_loop_does_not_make_the_agents_on_it_look_deep(engine, clock):
    run(engine, ev(clock, agent="b", delegated_by="a"))
    assert hits(run(engine, ev(clock, agent="a", delegated_by="b")), "delegation_cycle")
    for parent, child in (("p", "a"), ("a", "z")):  # p -> a -> b and p -> a -> z: 2 hops
        assert not hits(run(engine, ev(clock, agent=child, delegated_by=parent)), "delegation_depth")


# -- independent review, round 3: regressions ------------------------------------------

def _tools(n, prefix="t"):
    return frozenset(f"{prefix}{i}" for i in range(n))


def test_sessions_that_hold_nothing_still_count_toward_the_budget():
    # Round 3's reproduction: a grant too wide to keep stored nothing, so its session
    # cost no units and was never evicted.
    from agentxdr.detect.delegation import MAX_STEP_TOOLS, DelegationTracker

    t = DelegationTracker(max_units=100)
    for i in range(1000):
        t.observe(f"trc_{i}", "planner", _tools(MAX_STEP_TOOLS + 1), None)
    assert t.sessions() <= 100 and t.units() <= 100
    assert t.counters["delegation_evictions"] > 0 and t.counters["delegation_grant_too_wide"] == 1000


def test_one_step_adds_only_a_few_units_whatever_its_shape(clock):
    # Round 4: charging per tool let ~490 wide steps flush every other session.
    e = Engine(graph=InMemoryGraph())
    huge = " ".join(f"t{i}" for i in range(4096))
    shapes = [dict(scope=huge), dict(scope=huge + " more"), dict(scope="a b c", principal="p@example.org"),
              dict(delegated_by="boss", scope=huge, principal="q@example.org")]
    worst = 0
    for i, kw in enumerate(shapes * 3):
        before = e.delegation.units()
        run(e, ev(clock, agent=f"x{i % 4}", trace=f"trc_{i}", **kw))
        worst = max(worst, e.delegation.units() - before)
    assert 0 < worst <= 30  # session 4, agent 1, filter 16, principal 1, edge 3, fan-out 2


def test_honest_sessions_survive_thousands_of_maximal_steps():
    # Round 4's reproduction, with ten times the flood.
    from agentxdr.detect.delegation import DelegationTracker

    t = DelegationTracker()
    for i in range(1000):
        t.edge(f"h{i}", "planner", "worker")
        t.fan_out(f"h{i}", "planner", "worker", 0.0, 10, 60.0)
        t.observe(f"h{i}", "planner", frozenset({"search"}), None)
    tools = _tools(64)  # past SMALL_GRANT a grant costs the same however wide (up to MAX_STEP_TOOLS)
    for j in range(4900):
        t.observe(f"flood{j}", "x", tools, "p@example.org")
    assert all(f"h{i}" in t._sessions for i in range(1000))
    assert "delegation_evictions" not in t.counters


def test_a_wide_grant_never_flags_a_tool_it_held_and_still_flags_others(engine, clock):
    # Round 3's reproduction (257 tools) and far past it: a filter, judged.
    run(engine, ev(clock, agent="planner", scope=" ".join(sorted(_tools(2000)))))
    grant = engine.delegation.delegator_grant("trc_1", "planner")[1]
    assert all(f"t{i}" in grant for i in range(2000))  # no false "missing", ever
    misses = sum(f"other{i}" in grant for i in range(10_000))
    assert misses < 2_000  # some tools it never held look held: missed findings, not false ones
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", tool="t1999", token=None))
    assert not hits(r, "delegation_scope_escalation")
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", tool="summarize", token=None))
    assert len(hits(r, "delegation_scope_escalation")) == (0 if "summarize" in grant else 1)


def test_a_grant_of_a_few_hundred_tools_is_still_judged(engine, clock):
    run(engine, ev(clock, agent="planner", scope=" ".join(sorted(_tools(257)))))
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", tool="summarize", token=None))
    assert len(hits(r, "delegation_scope_escalation")) == 1
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", tool="t256", token=None))
    assert not hits(r, "delegation_scope_escalation")  # control: a tool it held


def test_a_step_naming_too_many_tools_makes_the_grant_wide_and_judges_nothing(engine, clock):
    from agentxdr.detect.delegation import MAX_STEP_TOOLS

    run(engine, ev(clock, agent="planner", scope="search"))
    run(engine, ev(clock, agent="planner", token="tok_2", scope=" ".join(sorted(_tools(MAX_STEP_TOOLS + 1)))))
    assert engine.delegation.delegator_grant("trc_1", "planner") == ("planner", None)
    r = run(engine, ev(clock, agent="worker", delegated_by="planner", tool="pay", token="tok_w", scope="pay x"))
    assert not hits(r, "delegation_scope_escalation") and engine.counters["delegation_grant_too_wide"] == 1


def test_grant_units_exact_then_a_filter_then_wide():
    from agentxdr.detect.delegation import (BLOOM_UNITS, MAX_STEP_TOOLS, SESSION_UNITS, SMALL_GRANT,
                                            DelegationTracker)

    t = DelegationTracker()
    t.observe("trc", "a", _tools(SMALL_GRANT), None)
    assert t.units() == SESSION_UNITS + 1 + SMALL_GRANT  # the session, the agent, its tools
    t.observe("trc", "a", frozenset({"one_more"}), None)
    assert t.units() == SESSION_UNITS + 1 + BLOOM_UNITS  # now a filter, at a flat cost
    t.observe("trc", "a", _tools(3000, "u"), None)
    assert t.units() == SESSION_UNITS + 1 + BLOOM_UNITS
    t.observe("trc", "a", _tools(MAX_STEP_TOOLS + 1, "v"), None)
    assert t.units() == SESSION_UNITS + 1  # wide: the filter is freed
    t.observe("trc", "a", frozenset({"w"}), None)
    assert t.units() == SESSION_UNITS + 1 and t._sessions["trc"].grants["a"] is None


def test_an_empty_grant_is_no_grant():
    from agentxdr.detect.delegation import DelegationTracker

    t = DelegationTracker()
    t.observe("trc", "a", frozenset(), None)
    assert t.sessions() == 0 and t.delegator_grant("trc", "a") is None


def test_long_ids_tools_and_principals_are_kept_as_short_digests(engine, clock):
    from agentxdr.detect import delegation

    big_tool, big_agent, big_person = "t" * 1_000_000, "a" * 500_000, "p" * 500_000
    run(engine, ev(clock, agent=big_agent, scope=f"{big_tool} search", principal=big_person))
    sess = engine.delegation._sessions["trc_1"]
    stored = [k for k in sess.grants] + list(sess.principals.values()) + list(next(iter(sess.grants.values())))
    assert stored and all(len(k) <= getattr(delegation, "MAX_" + "KEY") for k in stored)
    # Lookups use the same digests: the held tool and principal still match.
    r = run(engine, ev(clock, agent="w", delegated_by=big_agent, tool=big_tool, token=None, principal=big_person))
    assert not hits(r, "delegation_scope_escalation") and not hits(r, "delegation_principal_switch")
    r = run(engine, ev(clock, agent="w2", delegated_by=big_agent, tool="pay", token=None, principal="other@x"))
    assert hits(r, "delegation_scope_escalation") and hits(r, "delegation_principal_switch")


def test_a_graph_read_failing_on_a_consequential_step_still_records_its_delegation(clock):
    # Round 4: the delegation rules ran after the cascade rule's graph read.
    from agentxdr.models import Consequence

    class Down(InMemoryGraph):
        def flagged_ancestors(self, agent_id):
            raise RuntimeError("graph down")

    e = Engine(graph=Down())
    step = ev(clock, agent="b", delegated_by="a").model_copy(update={"consequence": Consequence.irreversible})
    with pytest.raises(RuntimeError):
        run(e, step)
    assert "b" in e.delegation._sessions["trc_1"].children["a"]
    assert hits(run(e, ev(clock, agent="a", delegated_by="b")), "delegation_cycle")


def test_remembered_fan_out_alerts_count_toward_the_budget():
    from agentxdr.detect.delegation import DelegationTracker

    t = DelegationTracker()
    for i in range(9):
        assert t.fan_out("trc", "hub", f"w{i}", 0.0, 10, 60.0) is None
    before = t.units()
    assert t.fan_out("trc", "hub", "w9", 0.0, 10, 60.0) == 10
    assert t.units() == before + 2  # the delegate and the alert remembered


def test_the_delegation_rules_read_nothing_from_the_graph_store(clock):
    # Round 2's version of this test never reached the stub (a read-only step skips the
    # cascade rule). Every graph read now raises, and the delegation rules run alone.
    class Down(InMemoryGraph):
        def __getattribute__(self, name):
            if not name.startswith("_") and name not in ("add_event",):
                raise RuntimeError(f"graph down: {name}")
            return super().__getattribute__(name)

    e = Engine(graph=Down())
    for step in (ev(clock, agent="b", delegated_by="a", scope="search"),
                 ev(clock, agent="a", delegated_by="b", tool="pay")):
        e.graph.add_event(step)
        out = e._delegation(step)
        e.delegation.observe(step.trace_id, step.identity.agent_id, e._grant(step), e._principal(step))
    assert {d.signal for d in out} == {"delegation_cycle", "delegation_scope_escalation"}
    with pytest.raises(RuntimeError, match="graph down"):  # control: the stub does raise
        e.graph.flagged_ancestors("a")


def test_a_long_tool_in_a_filter_grant_is_found_by_the_same_digest(engine, clock):
    big_tool = "t" * 100_000
    run(engine, ev(clock, agent="planner", scope=" ".join(sorted(_tools(40))) + " " + big_tool))
    r = run(engine, ev(clock, agent="w", delegated_by="planner", tool=big_tool, token=None))
    assert not hits(r, "delegation_scope_escalation")


def test_a_new_delegator_costs_a_unit_for_its_own_containers():
    from agentxdr.detect.delegation import SESSION_UNITS, DelegationTracker

    t = DelegationTracker()
    t.fan_out("trc", "hub", "w0", 0.0, 10, 60.0)
    assert t.units() == SESSION_UNITS + 2  # the delegator and its first delegate
    t.fan_out("trc", "hub", "w1", 0.0, 10, 60.0)
    assert t.units() == SESSION_UNITS + 3
