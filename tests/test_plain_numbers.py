"""A number in a field that is stored as it is never costs the step: a decimal is kept as text, because a
signed record holds no decimals. Everything else is stored as before."""

import json

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.collector.feeds import FeedPuller
from agentxdr.config import Config
from agentxdr.privacy import METADATA_ALLOWLIST, ContentHasher
from agentxdr.replay import replay_rows
from agentxdr.server import build_app
from test_feeds import FakeRouter, client_for, routing_row

FIELDS = sorted(METADATA_ALLOWLIST - {"gen_ai.tool.name", "gen_ai.operation.name"})  # those two are read as text
VALUES = [(0.7, "0.7"), (5.0, "5.0"), (1e30, "1e+30"), (-0.5, "-0.5"), ([0.5, 1], ["0.5", 1]), ({"a": [0.5]}, {"a": ["0.5"]}),
          (5, 5), (10**30, 10**30), (2**63, 2**63), (-1, -1), (True, True), (False, False), ([], []), ("x", "x"), (["stop"], ["stop"])]


@pytest.fixture
def node(tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    bearer = add_token(cfg.tokens_path, "c", ["ingest"])
    app = build_app(cfg)
    client = TestClient(app, raise_server_exceptions=False)
    client.headers["Authorization"] = f"Bearer {bearer}"
    return client, app.state.plane


def send(client, way, attrs):
    if way == "otel":
        return client.post("/v1/ingest/otel", json={"name": "x", "context": {"trace_id": "t"}, "attributes": attrs})
    return client.post("/v1/ingest/router", json={"category": "a", "type": "x", "source": "s",
                                                  "timestamp": "2026-12-22T10:00:00Z", "payload": attrs})


def stored(plane):
    return [json.loads(r["body"])["payload"]["attrs"] for r in plane.ledger if r["kind"] == "agent_event"]


@pytest.mark.parametrize("way", ["otel", "router"])
def test_every_plain_field_takes_every_number_and_the_ledger_replays(node, way):
    client, plane = node
    for field in FIELDS:
        for value, kept in VALUES:
            r = send(client, way, {field: value})
            assert r.status_code == 200, (field, value, r.text)
            assert stored(plane)[-1] == {field: kept} and type(stored(plane)[-1][field]) is type(kept), (field, value)
    assert plane.ledger.verify(plane.key.public_hex()) is None
    assert replay_rows([dict(r) for r in plane.ledger], plane.key.public_hex()).reproduced


@pytest.mark.parametrize("way", ["otel", "router"])
def test_an_operation_name_that_is_a_decimal_is_recorded(node, way):
    client, plane = node
    assert send(client, way, {"gen_ai.operation.name": 0.5}).status_code == 200
    assert stored(plane)[-1] == {"gen_ai.operation.name": "0.5"}


@pytest.mark.parametrize("way", ["otel", "router"])
def test_a_field_that_is_digested_is_so_as_before(node, way):
    client, plane = node
    assert send(client, way, {"gen_ai.request.temperature": 0.7}).status_code == 200
    assert stored(plane)[-1]["gen_ai.request.temperature"] == plane.collector._hasher.digest(0.7)


def test_a_pulled_step_with_a_decimal_is_recorded_not_skipped(node, tmp_path):
    _, plane = node
    p = FeedPuller(lambda e: plane.ingest(e, inline=False), tmp_path / "feeds.json", verdict=plane.record_verdict,
                   unreadable=plane.record_unreadable_rows)
    p.add_router(client_for(FakeRouter([routing_row(1, {"kind": "llm", "gen_ai.usage.input_tokens": 5.0})])), "http://feed.test", None)
    p.run_once()
    assert (p.stats()["event_router"]["ingested"], p.stats()["event_router"]["skipped"]) == (1, 0)


def test_infinity_and_nan_stay_null():
    hasher = ContentHasher(b"k" * 32)
    assert hasher.minimize({"gen_ai.usage.input_tokens": float("inf"), "gen_ai.request.model": [float("nan"), 5.0]}) == {
        "gen_ai.usage.input_tokens": None, "gen_ai.request.model": [None, "5.0"]}
