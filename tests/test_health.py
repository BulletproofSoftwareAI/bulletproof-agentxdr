"""GET /health speaks the draft health/v1 contract.

{contract: "health/v1", name, version, status: ok|degraded|down,
 checks: [{name, status: ok|degraded|down|off, detail}]}; 200 unless down (503).
A missing optional dependency is "degraded" with its reason, never "down";
one that is not configured is "off" and does not lower the status.
"""

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr import __version__
from agentxdr.config import Config
from agentxdr.detect import Judge
from agentxdr.server import build_app

SECRET_URL = "http://user:hunter2@broker.internal:8440"


def checks(doc):
    return {c["name"]: c for c in doc["checks"]}


def app_for(tmp_path, **cfg):
    return build_app(Config(data_dir=tmp_path / "n", mode="shadow", **{"broker_url": None, "broker_token": None, **cfg}))


def test_alone_is_ok_and_every_optional_dependency_is_off(tmp_path):
    r = TestClient(app_for(tmp_path)).get("/health")
    doc = r.json()
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert doc["contract"] == "health/v1" and doc["name"] == "agentxdr" and doc["version"] == __version__
    assert doc["status"] == "ok" and doc["ok"] is True and doc["mode"] == "shadow"
    c = checks(doc)
    assert c["ledger"]["status"] == "ok" and c["ledger"]["detail"] == "0 records"
    assert {n for n, v in c.items() if v["status"] == "off"} == {"judge", "broker_feed", "router_feed", "alert_webhook",
                                                                  "containment", "memory_rollback", "siem_otlp",
                                                                  "siem_syslog"}
    assert all(set(v) == {"name", "status", "detail"} for v in doc["checks"])


def test_a_down_feed_degrades_with_its_reason_and_leaks_no_url(tmp_path, monkeypatch):
    down = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    monkeypatch.setattr("agentxdr.server.httpx.Client", lambda **kw: down)
    app = app_for(tmp_path, broker_url=SECRET_URL, broker_token="tok")
    app.state.plane.feeds.run_once()
    r = TestClient(app).get("/health")
    doc = r.json()
    assert r.status_code == 200 and doc["status"] == "degraded" and doc["ok"] is True
    assert checks(doc)["broker_feed"] == {"name": "broker_feed", "status": "degraded",
                                          "detail": "last pull failed (HTTPStatusError); cursor 0"}
    assert "hunter2" not in r.text and "broker.internal" not in r.text and "tok" not in r.text.replace("ok", "")


def test_an_unreachable_judge_degrades_never_downs(tmp_path):
    app = app_for(tmp_path, judge_url="http://127.0.0.1:9")
    c = TestClient(app)
    assert checks(c.get("/health").json())["judge"]["status"] == "ok"
    app.state.plane.engine.judge_ok = False
    doc = c.get("/health").json()
    assert doc["status"] == "degraded" and checks(doc)["judge"]["status"] == "degraded"


def test_a_failing_webhook_degrades(tmp_path):
    app = app_for(tmp_path, alert_webhook="http://127.0.0.1:9/hook")
    app.state.plane.alerter.delivery_ok = False
    doc = TestClient(app).get("/health").json()
    assert doc["status"] == "degraded" and checks(doc)["alert_webhook"]["detail"] == "last delivery failed"


def test_an_unreadable_ledger_is_down_and_503(tmp_path, monkeypatch):
    app = app_for(tmp_path)

    def broken():
        raise OSError("disk gone")

    monkeypatch.setattr(app.state.plane.ledger, "head", broken)
    r = TestClient(app).get("/health")
    assert r.status_code == 503 and r.json()["status"] == "down" and r.json()["ok"] is False
    assert checks(r.json())["ledger"]["detail"] == "unreadable (OSError)" and "disk gone" not in r.text


@pytest.mark.parametrize("statuses,expected", [
    (["ok", "off"], "ok"), (["ok", "degraded", "off"], "degraded"), (["degraded", "down"], "down")])
def test_worst_status_wins_and_off_never_counts(statuses, expected):
    from agentxdr.server import HEALTH_RANK

    worst = max(HEALTH_RANK[s] for s in statuses)
    assert next(s for s, r in HEALTH_RANK.items() if r == worst and s != "off") == expected
