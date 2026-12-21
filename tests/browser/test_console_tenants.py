"""C3.3: the console is tied to the signed-in token's tenant.

Playwright against a live node (``python -m agentxdr serve``) with two business units:
an analyst of ``acme`` sees acme's case and a ``tenant: acme`` pill; after signing out,
an analyst of ``globex`` signing in on the same page sees ``tenant: globex``, no cases,
and nothing of acme's (title, session, agent) anywhere on the page.

Skipped without Playwright and Chromium unless ``AGENTXDR_BROWSER_REQUIRED=1`` (CI).
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

import httpx
import pytest

from agentxdr.auth import add_token

REQUIRED = os.environ.get("AGENTXDR_BROWSER_REQUIRED") == "1"
ACME_TITLE = "Acme upload of secrets zqacmezq"
ACME_TRACE = "trc-zqacmezq"
ACME_AGENT = "agent-zqacmezq"

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - depends on the environment
    sync_playwright = None


def _need(reason: str):
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def node(tmp_path_factory):
    data = tmp_path_factory.mktemp("node")
    tokens = {
        "acme-ingest": add_token(data / "tokens.yaml", "acme-ingest", ["ingest"], tenant="acme"),
        "acme": add_token(data / "tokens.yaml", "acme-analyst", ["analyst"], tenant="acme"),
        "globex": add_token(data / "tokens.yaml", "globex-analyst", ["analyst"], tenant="globex"),
    }
    port = _free_port()
    env = {**os.environ, "AGENTXDR_DATA_DIR": str(data), "AGENTXDR_MODE": "shadow"}
    for k in ("AGENTXDR_BROKER_URL", "AGENTXDR_ROUTER_URL", "AGENTXDR_JUDGE_URL", "AGENTXDR_ALERT_WEBHOOK",
              "AGENTXDR_MEMGRAPH_URI", "AGENTXDR_STATE_ROOT", "AGENTXDR_TOKENS_FILE"):
        env.pop(k, None)
    log = (data / "serve.log").open("w")
    proc = subprocess.Popen([sys.executable, "-m", "agentxdr", "serve", "--host", "127.0.0.1", "--port", str(port)],
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(base + "/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("node did not start: " + (data / "serve.log").read_text()[-2000:])
        span = {"context": {"trace_id": ACME_TRACE, "span_id": "spn-1"}, "start_time": "2026-12-21T00:00:00Z",
                "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload",
                               "gen_ai.agent.id": ACME_AGENT, "bulletproof.token_id": "tok_1",
                               "bulletproof.consequence": "reversible", "bulletproof.sink_trust": "untrusted",
                               "bulletproof.data_sensitivity": "secret"}}
        r = httpx.post(base + "/v1/ingest/otel", json=span, headers={"Authorization": f"Bearer {tokens['acme-ingest']}"})
        assert r.status_code == 200, r.text
        h = {"Authorization": f"Bearer {tokens['acme']}"}
        alert = httpx.get(base + "/v1/alerts", headers=h).json()["alerts"][0]["alert_id"]
        r = httpx.post(base + "/v1/cases", json={"title": ACME_TITLE, "alert_ids": [alert], "trace_ids": [ACME_TRACE],
                                                 "note": "acme-only note zqacmezq"}, headers=h)
        assert r.status_code == 200, r.text
        yield {"base": base, "tokens": tokens}
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        log.close()


@pytest.fixture(scope="module")
def browser():
    if sync_playwright is None:
        _need("playwright is not installed")
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as err:  # noqa: BLE001 - a missing browser binary
            _need(f"chromium is not available: {type(err).__name__}")
        yield b
        b.close()


def _sign_in(p, node, who):
    p.fill("#token", node["tokens"][who])
    p.click("#auth button[type=submit]")
    p.wait_for_selector("#app:not([hidden])")
    p.wait_for_function("t => document.querySelector('#meta')?.textContent.includes(t)", arg=f"tenant: {who}")


def test_the_next_tenant_signed_in_sees_nothing_of_the_last(browser, node):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errors: list[str] = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(node["base"] + "/console/cases")
    _sign_in(page, node, "acme")
    page.wait_for_function("t => document.querySelector('#case-head strong')?.textContent === t", arg=ACME_TITLE)
    page.wait_for_function("() => [...document.querySelectorAll('#case-notes li')].some(li => li.textContent.includes('acme-only'))")
    assert ACME_TITLE in page.inner_text("body")

    page.click("#signout")
    page.wait_for_selector("#signin:not([hidden])")
    _sign_in(page, node, "globex")
    page.wait_for_function("() => document.querySelector('#case-list')?.textContent.includes('No cases yet')")
    body = page.evaluate("document.body.innerText")
    html = page.content()
    for secret in (ACME_TITLE, ACME_TRACE, ACME_AGENT, "zqacmezq", "tenant: acme"):
        assert secret not in body and secret not in html, secret
    assert page.query_selector("#case-head strong") is None
    assert "Select a case." in page.inner_text("#case-notes")
    ctx.close()
    assert not errors, errors
