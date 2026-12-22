"""C2.6 done check: Playwright drives /console/cases at 1440 px and 400 px against a live
node run as a plain process, and the case export the console downloads verifies against
the node's signed ledger (an export with one altered record does not).

Needs the ``playwright`` package and its Chromium (``python -m playwright install chromium``);
skipped without them unless ``AGENTXDR_BROWSER_REQUIRED=1`` (CI sets it), when a missing
browser is a failure. Screenshots go to ``AGENTXDR_BROWSER_ARTIFACTS`` (default: the test's
temporary directory).
"""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from agentxdr.auth import add_token
from agentxdr.cases import load_ledger_rows, verify_case_export

REQUIRED = os.environ.get("AGENTXDR_BROWSER_REQUIRED") == "1"
WIDTHS = {"desktop": (1440, 900), "phone": (400, 860)}


def _need(reason: str):
    if REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - depends on the environment
    sync_playwright = None


def _span(trace, span, agent, exfil=True):
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "upload" if exfil else "search",
             "gen_ai.agent.id": agent, "bulletproof.token_id": "tok_1", "bulletproof.consequence": "reversible"}
    if exfil:
        attrs |= {"bulletproof.sink_trust": "untrusted", "bulletproof.data_sensitivity": "secret"}
    return {"context": {"trace_id": trace, "span_id": span}, "start_time": "2026-12-18T00:00:00Z", "attributes": attrs}


def _address(log: Path) -> str:
    """Where a node started with ``--port 0`` listens, once it says so. A port picked here
    and given back could be another process's by the time the node binds it."""
    m = re.search(r"Uvicorn running on (http://\S+)", log.read_text())
    return m.group(1) if m else ""


@pytest.fixture(scope="module")
def live_node(tmp_path_factory):
    """A node run the way an operator runs it (``python -m agentxdr serve``), seeded with
    two sessions that each raise an exfiltration alert."""
    data = tmp_path_factory.mktemp("node")
    tokens = {r: add_token(data / "tokens.yaml", r, [r]) for r in ("ingest", "auditor", "analyst")}
    # A second analyst: exports are limited per token (one every few seconds).
    tokens["analyst2"] = add_token(data / "tokens.yaml", "analyst2", ["analyst"])
    env = {**os.environ, "AGENTXDR_DATA_DIR": str(data), "AGENTXDR_MODE": "shadow"}
    for k in ("AGENTXDR_BROKER_URL", "AGENTXDR_ROUTER_URL", "AGENTXDR_JUDGE_URL", "AGENTXDR_ALERT_WEBHOOK",
              "AGENTXDR_MEMGRAPH_URI"):
        env.pop(k, None)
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
        h = {"Authorization": f"Bearer {tokens['ingest']}"}
        for body in (_span("trc_alpha", "spn_1", "agent-x"), _span("trc_alpha", "spn_2", "agent-x", exfil=False),
                     _span("trc_beta", "spn_3", "agent-y")):
            r = httpx.post(base + "/v1/ingest/otel", json=body, headers=h)
            assert r.status_code == 200 and r.json()["record_id"], r.text
        yield {"base": base, "tokens": tokens, "data": data,
               "public_key": httpx.get(base + "/.well-known/agentxdr-node.json").json()["public_key"]}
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


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    out = Path(os.environ.get("AGENTXDR_BROWSER_ARTIFACTS") or tmp_path_factory.mktemp("browser-artifacts"))
    out.mkdir(parents=True, exist_ok=True)
    return out


class Page:
    """One console tab, failing the test on any console error or uncaught exception."""

    def __init__(self, browser, size, node):
        w, h = size
        self.ctx = browser.new_context(viewport={"width": w, "height": h}, accept_downloads=True)
        self.page = self.ctx.new_page()
        self.errors: list[str] = []
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.node = node

    def sign_in(self, who: str, path: str = "/console/cases"):
        p = self.page
        p.goto(self.node["base"] + path)
        p.fill("#token", self.node["tokens"][who])
        p.click("#auth button[type=submit]")
        p.wait_for_selector("#app:not([hidden])")
        return p

    def no_page_overflow(self):
        over = self.page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"page scrolls sideways by {over}px"

    def close(self):
        self.ctx.close()
        assert not self.errors, self.errors


def _wait_case_detail(p, title):
    p.wait_for_function("t => document.querySelector('#case-head strong')?.textContent === t", arg=title)


def _export_and_verify(p, node, artifacts, name):
    with p.expect_download() as dl:
        p.click("#case-export")
    path = artifacts / f"{name}.case-export.json"
    dl.value.save_as(str(path))
    doc = json.loads(path.read_text())
    ledger = load_ledger_rows(node["data"] / "ledger.db")
    good = verify_case_export(doc, node["public_key"], ledger)
    assert good.ok and good.against_ledger and good.records > 0, good.problems
    bad = copy.deepcopy(doc)
    row = next(r for r in bad["records"] if r["kind"] == "case")
    assert '"actor":"' in row["body"]
    row["body"] = row["body"].replace('"actor":"', '"actor":"someone-else-', 1)
    assert not verify_case_export(bad, node["public_key"], ledger).ok, "an altered record must fail"
    p.wait_for_function("() => document.querySelector('#case-msg').textContent.startsWith('Exported')")
    return doc, good


def test_analyst_works_a_case_from_alerts_at_1440(browser, live_node, artifacts):
    tab = Page(browser, WIDTHS["desktop"], live_node)
    p = tab.sign_in("analyst")
    assert p.url.endswith("/console/cases")
    assert p.get_attribute("#tab-cases", "aria-selected") == "true"
    p.click("#tab-alerts")
    p.check("#alert-rows tr:has-text('agent-x') input[type=checkbox]")
    p.click("#bulk-case")
    p.wait_for_selector("#case-dialog[open]")
    p.fill("#case-title-input", "Secret upload by agent-x")
    p.fill("#case-open-note", "first look: the sink is untrusted")
    p.click("#case-save")
    _wait_case_detail(p, "Secret upload by agent-x")
    assert p.url.endswith("/console/cases")
    # The timeline is the session's signed records; the alert was escalated onto the case.
    p.wait_for_selector("#case-timeline li.step")
    kinds = p.eval_on_selector_all("#case-timeline li.step .head .pill", "els => els.map(e => e.textContent)")
    assert {"step", "detection", "alert", "case", "triage"} <= set(kinds), kinds
    assert kinds.count("step") == 2, "both steps of agent-x's session, and none of agent-y's"
    whats = " ".join(p.eval_on_selector_all("#case-timeline li.step .what", "els => els.map(e => e.textContent)"))
    assert "agent-x" in whats and "agent-y" not in whats
    p.click("#case-note")
    p.fill("#case-note-text", "agent-x credentials rotated")
    p.click("#case-note-save")
    p.wait_for_function("() => [...document.querySelectorAll('#case-notes li')].some(li => li.textContent.includes('rotated'))")
    tab.no_page_overflow()
    p.screenshot(path=str(artifacts / "cases-1440-analyst.png"), full_page=True)
    doc, _ = _export_and_verify(p, live_node, artifacts, "cases-1440")
    assert doc["case"]["title"] == "Secret upload by agent-x"
    # A filter that hides the case leaves nothing to act on (review round 1).
    p.click("#case-filter button:has-text('closed')")
    p.wait_for_selector("#case-actions", state="hidden")
    assert "Select a case." in p.inner_text("#case-notes")
    p.click("#case-filter button:has-text('open')")
    _wait_case_detail(p, "Secret upload by agent-x")
    assert p.is_visible("#case-actions")
    p.click("#case-status")
    p.fill("#case-note-text", "contained and reviewed")
    p.click("#case-note-save")
    p.wait_for_function("() => document.querySelector('#case-status').textContent === 'Reopen case'")
    assert p.is_disabled("#case-note")
    p.screenshot(path=str(artifacts / "cases-1440-closed.png"), full_page=True)
    # Reopened under the 'closed' filter: the case stays in view, with its message
    # (review round 3: the filter used to hide it and the message landed on another).
    p.click("#case-filter button:has-text('closed')")
    _wait_case_detail(p, "Secret upload by agent-x")
    p.click("#case-status")
    p.fill("#case-note-text", "new evidence")
    p.click("#case-note-save")
    p.wait_for_function("() => document.querySelector('#case-status').textContent === 'Close case'")
    assert p.inner_text("#case-msg") == "Case reopened."
    _wait_case_detail(p, "Secret upload by agent-x")
    tab.close()


def test_analyst_opens_a_case_from_a_session_at_400(browser, live_node, artifacts):
    tab = Page(browser, WIDTHS["phone"], live_node)
    p = tab.sign_in("analyst2", "/console")
    p.click("#tab-sessions")
    p.click("#session-list .sitem:has-text('trc_beta')")
    p.click("#session-head button:has-text('Open case')")
    p.wait_for_selector("#case-dialog[open]")
    assert p.input_value("#case-title-input") == "Session trc_beta"
    p.click("#case-save")
    _wait_case_detail(p, "Session trc_beta")
    assert p.url.endswith("/console/cases")
    p.wait_for_selector("#case-timeline li.step")
    p.click("#case-note")
    p.fill("#case-note-text", "agent-y is a second agent with the same pattern")
    p.click("#case-note-save")
    p.wait_for_function("() => [...document.querySelectorAll('#case-notes li')].some(li => li.textContent.includes('second agent'))")
    tab.no_page_overflow()
    p.screenshot(path=str(artifacts / "cases-400-analyst.png"), full_page=True)
    _export_and_verify(p, live_node, artifacts, "cases-400")
    # Someone else closes the case between list polls: the button and its action follow
    # the case as shown, not the older list (review round 2).
    h = {"Authorization": f"Bearer {live_node['tokens']['analyst']}"}
    with httpx.Client(base_url=live_node["base"], headers=h) as client:
        [case_id] = [c["case_id"] for c in client.get("/v1/cases").json()["cases"]
                     if c["title"] == "Session trc_beta"]
        assert client.post(f"/v1/cases/{case_id}/status", json={"status": "closed"}).status_code == 200
    p.click("#case-filter button:has-text('all')")  # so a list poll mid-test cannot hide it
    p.click("#case-list .sitem:has-text('Session trc_beta')")
    p.wait_for_function("() => document.querySelector('#case-status').textContent === 'Reopen case'")
    p.click("#case-status")
    p.wait_for_selector("#case-note-dialog[open]")
    assert p.inner_text("#case-note-title") == "Reopen case"
    p.click("#case-note-cancel")
    tab.close()


@pytest.mark.parametrize("width", sorted(WIDTHS))
def test_auditor_reads_and_exports_but_cannot_change_a_case(browser, live_node, artifacts, width):
    tab = Page(browser, WIDTHS[width], live_node)
    p = tab.sign_in("auditor")
    assert p.get_attribute("#tab-cases", "aria-selected") == "true"
    p.click("#case-filter button:has-text('all')")
    p.wait_for_selector("#case-list .sitem")
    p.click("#case-list .sitem >> nth=0")
    p.wait_for_selector("#case-timeline li.step")
    assert p.is_hidden("#case-new-bar") and p.is_hidden("#case-note") and p.is_hidden("#case-status")
    assert p.is_visible("#case-export")
    tab.no_page_overflow()
    p.screenshot(path=str(artifacts / f"cases-{WIDTHS[width][0]}-auditor.png"), full_page=True)
    # The node refuses the write regardless of the page (negative control for the hidden buttons).
    cid = p.evaluate("state.caseId")
    r = httpx.post(f"{live_node['base']}/v1/cases/{cid}/notes", json={"text": "x"},
                   headers={"Authorization": f"Bearer {live_node['tokens']['auditor']}"})
    assert r.status_code == 403
    tab.close()


def test_a_session_older_than_the_window_is_named_not_swapped(browser, live_node, artifacts):
    # Push trc_beta out of the console's last-500-records window, then follow the case's link to it.
    h = {"Authorization": f"Bearer {live_node['tokens']['ingest']}"}
    with httpx.Client(base_url=live_node["base"], headers=h) as client:
        for i in range(520):
            assert client.post("/v1/ingest/otel", json=_span("trc_noise", f"spn_n{i}", "agent-z", exfil=False)).status_code == 200
    tab = Page(browser, WIDTHS["desktop"], live_node)
    p = tab.sign_in("auditor")
    p.click("#case-filter button:has-text('all')")
    p.click("#case-list .sitem:has-text('Session trc_beta')")
    _wait_case_detail(p, "Session trc_beta")
    p.click("#case-facts button:has-text('trc_beta')")
    p.wait_for_selector("#view-sessions:not([hidden])")
    head = p.inner_text("#session-head")
    assert "trc_beta" in head and "not in the last 500" in head, head
    assert p.locator("#timeline li").count() == 0
    p.screenshot(path=str(artifacts / "sessions-1440-aged-out.png"), full_page=False)
    tab.close()
