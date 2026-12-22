"""C3.3: the console is tied to the signed-in token's tenant.

Playwright against a live node (``python -m agentxdr serve``) with two business units:
an analyst of ``acme`` sees acme's case and a ``tenant: acme`` pill; after signing out,
an analyst of ``globex`` signing in on the same page sees ``tenant: globex``, no cases,
and nothing of acme's (title, session, agent) anywhere on the page.

Skipped without Playwright and Chromium unless ``AGENTXDR_BROWSER_REQUIRED=1`` (CI).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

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


def _address(log: Path) -> str:
    """Where a node started with ``--port 0`` listens, once it says so. A port picked here
    and given back could be another process's by the time the node binds it."""
    m = re.search(r"Uvicorn running on (http://\S+)", log.read_text())
    return m.group(1) if m else ""


@pytest.fixture(scope="module")
def node(tmp_path_factory):
    data = tmp_path_factory.mktemp("node")
    tokens = {
        "acme-ingest": add_token(data / "tokens.yaml", "acme-ingest", ["ingest"], tenant="acme"),
        "acme": add_token(data / "tokens.yaml", "acme-analyst", ["analyst"], tenant="acme"),
        # A second acme analyst: case exports are limited per token (one every few seconds).
        "acme2": add_token(data / "tokens.yaml", "acme-analyst-2", ["analyst"], tenant="acme"),
        "globex": add_token(data / "tokens.yaml", "globex-analyst", ["analyst"], tenant="globex"),
    }
    # Nothing of the host's node settings (current or legacy names): no alert, SIEM or
    # feed leaves this throwaway node.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTXDR_", "AGENTDR_"))}
    env.update({"AGENTXDR_DATA_DIR": str(data), "AGENTXDR_MODE": "shadow"})
    log = (data / "serve.log").open("w")
    proc = subprocess.Popen([sys.executable, "-m", "agentxdr", "serve", "--host", "127.0.0.1", "--port", "0"],
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            base = _address(data / "serve.log")
            try:
                if base and httpx.get(base + "/health", timeout=1).status_code == 200:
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
    tenant = who.rstrip("0123456789")
    p.wait_for_function("t => document.querySelector('#meta')?.textContent.includes(t)", arg=f"tenant: {tenant}")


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
    # Signed out: nothing of acme's is left in the page, not even in the hidden app, and no
    # panel keeps a count (a number carries no acme string).
    filled = page.evaluate("""() => ['meta', 'foot', 'tiles', 'bulk-bar', 'triage-title', 'alert-rows', 'case-list', 'session-list', 'session-head',
        'timeline', 'holds-head', 'hold-rows', 'contained', 'rollbacks', 'response-rows', 'health-head',
        'health-rows', 'updated', 'session-count', 'case-msg', 'responses-msg', 'rollbacks-msg', 'case-facts',
        'case-notes', 'case-timeline', 'case-status']
        .filter((id) => document.getElementById(id).textContent.trim() !== ''
                        && !(id === 'case-notes' && document.getElementById(id).textContent.trim() === 'Select a case.'))""")
    assert filled == [], filled
    html = page.content()
    for secret in (ACME_TITLE, ACME_TRACE, ACME_AGENT, "zqacmezq", "tenant: acme"):
        assert secret not in html, secret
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


def test_an_export_answering_after_sign_out_is_not_downloaded(browser, node):
    """acme starts a case export; before it answers, acme signs out and globex signs in.
    The late answer (acme's whole case) must not be saved on globex's screen."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    downloads = []
    page.on("download", lambda d: downloads.append(d.suggested_filename))
    page.goto(node["base"] + "/console/cases")
    _sign_in(page, node, "acme")
    page.wait_for_function("t => document.querySelector('#case-head strong')?.textContent === t", arg=ACME_TITLE)
    held = []
    page.route("**/v1/cases/*/export", lambda route: held.append(route))
    page.click("#case-export")
    page.wait_for_function("() => document.querySelector('#case-export').disabled")
    assert held, "the export request was not made"
    page.click("#signout")
    page.wait_for_selector("#signin:not([hidden])")
    _sign_in(page, node, "globex")
    held[0].continue_()
    page.wait_for_timeout(1000)
    assert downloads == []
    assert "Exported" not in page.inner_text("#case-msg")
    ctx.close()


def test_control_an_export_that_answers_in_time_is_downloaded(browser, node):
    """The positive control for the test above, with the same held export and the same
    download listener: released while acme is still signed in, it is saved."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    downloads = []
    page.on("download", lambda d: downloads.append(d.suggested_filename))
    page.goto(node["base"] + "/console/cases")
    _sign_in(page, node, "acme2")
    page.wait_for_function("t => document.querySelector('#case-head strong')?.textContent === t", arg=ACME_TITLE)
    held = []
    page.route("**/v1/cases/*/export", lambda route: held.append(route))
    page.click("#case-export")
    page.wait_for_function("() => document.querySelector('#case-export').disabled")
    assert held, "the export request was not made"
    held[0].continue_()
    page.wait_for_function("() => document.querySelector('#case-msg').textContent.startsWith('Exported')")
    page.wait_for_timeout(1000)
    assert len(downloads) == 1 and downloads[0].startswith("agentxdr-case-"), downloads
    ctx.close()


def test_a_late_refusal_of_the_last_tenants_triage_does_not_sign_out_the_next(browser, node):
    """acme submits a triage; before it answers, acme signs out and globex signs in. The
    late answer (here a 401) belongs to acme's session: globex stays signed in and sees no
    message of acme's."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.goto(node["base"] + "/console")
    _sign_in(page, node, "acme")
    page.wait_for_selector("#alert-rows button:has-text('Triage')")
    held = []
    page.route("**/v1/alerts/*/triage", lambda route: held.append(route))
    page.click("#alert-rows button:has-text('Triage')")
    page.wait_for_selector("#triage-dialog[open]")
    page.fill("#triage-note", "acme triage note zqacmezq")
    page.click("#triage-save")
    page.wait_for_function("() => document.querySelector('#triage-save').disabled")
    assert held, "the triage request was not made"
    page.keyboard.press("Escape")  # the dialog closes; the request is still in flight
    page.wait_for_selector("#triage-dialog:not([open])", state="attached")
    page.click("#signout")
    page.wait_for_selector("#signin:not([hidden])")
    _sign_in(page, node, "globex")
    held[0].fulfill(status=401, json={"detail": "token rejected"})
    page.wait_for_timeout(1000)
    assert page.is_visible("#app") and not page.is_visible("#signin")
    assert "zqacmezq" not in page.content()
    assert page.inner_text("#triage-err") == ""
    ctx.close()


def test_a_page_restored_from_the_back_forward_cache_is_signed_out(browser, node):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.goto(node["base"] + "/console/cases")
    _sign_in(page, node, "acme")
    page.wait_for_function("t => document.querySelector('#case-head strong')?.textContent === t", arg=ACME_TITLE)
    page.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))")
    page.wait_for_selector("#signin:not([hidden])")
    assert ACME_TITLE not in page.content() and "zqacmezq" not in page.content()
    ctx.close()
