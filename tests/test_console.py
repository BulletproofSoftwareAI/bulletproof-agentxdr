import re
from pathlib import Path

from fastapi.testclient import TestClient

from agentxdr.config import Config
from agentxdr.server import build_app

CONSOLE = Path(__file__).resolve().parents[1] / "src" / "agentxdr" / "console"


def _client(tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)
    return TestClient(build_app(cfg))


def test_console_and_assets_served_with_strict_csp(tmp_path):
    c = _client(tmp_path)
    for path, ctype in [("/console", "text/html"), ("/console/kit.js", "text/javascript"), ("/console/app.js", "text/javascript"),
                        ("/console/console.css", "text/css")]:
        r = c.get(path)
        assert r.status_code == 200 and r.headers["content-type"].startswith(ctype)
        csp = r.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"


def test_console_rejects_other_assets(tmp_path):
    c = _client(tmp_path)
    for path in ["/console/index.html", "/console/..%2Fserver.py", "/console/evil.js"]:
        assert c.get(path).status_code == 404


def test_console_has_no_inline_script_or_style():
    html = (CONSOLE / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline <script> would be blocked by the CSP"
    assert "<style" not in html and " style=" not in html and not re.search(r"\son[a-z]+=", html)


def test_console_never_uses_html_sinks():
    js = (CONSOLE / "app.js").read_text()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, sink


def _route_matches(called, route):
    # A template literal is captured up to its first ${...}: "/v1/alerts/" for "/v1/alerts/{alert_id}/triage".
    return called == route or ("{" in route and called.endswith("/") and route.startswith(called))


def test_console_calls_only_existing_endpoints(tmp_path):
    js = (CONSOLE / "app.js").read_text()
    called = {p.split("?")[0] for p in re.findall(r"['`](/(?:v1|health)[^'`$]*)", js)}
    routes = {r.path for r in _client(tmp_path).app.routes}
    assert called and all(any(_route_matches(c, r) for r in routes) for c in called), called - routes
    assert not any("ingest" in p or "check" in p for p in called)


def test_console_writes_only_session_triage_release_and_cases():
    js = _strip_comments((CONSOLE / "app.js").read_text())
    posts = set(re.findall(r"api\('(/v1/[^']+)', 'POST'", js)) | set(re.findall(r"act\(['`](/v1/[^'`$]*)", js))
    posts |= set(re.findall(r"KIT\.send\('POST', '(/v1/[^']+)'", js))
    # "/v1/cases/" is the template prefix of /v1/cases/{id}/notes and /v1/cases/{id}/status;
    # "/v1/memory/rollbacks/" of /v1/memory/rollbacks/{id}/undo (C2.4).
    assert posts == {"/v1/console/signin", "/v1/console/signout", "/v1/alerts/", "/v1/alerts/triage", "/v1/release",
                     "/v1/cases", "/v1/cases/", "/v1/memory/rollbacks/"}, posts
    assert set(re.findall(r"act\(`/v1/memory/rollbacks/\$\{[^}]+\}/([a-z]+)`", js)) == {"undo"}
    assert set(re.findall(r"act\(`/v1/cases/\$\{[^}]+\}/([a-z]+)`", js)) == {"notes", "status"}


def test_release_sends_step_up_and_never_keeps_the_token():
    js = _strip_comments((CONSOLE / "app.js").read_text())
    assert "act('/v1/release', { agent_class: agentClass, step_up: stepUp })" in js
    # The re-entered token is read and cleared in the same breath, and on every way out of the dialog.
    read = js.index("token: $('release-token').value")
    assert js.index("$('release-token').value = '';", read) - read < 200
    assert "$('release-dialog').addEventListener('close', clearStepUp)" in js
    html = (CONSOLE / "index.html").read_text()
    assert re.search(r'<input id="release-token" type="password" autocomplete="off"', html)
    assert "<dialog id=\"release-dialog\"" in html and "<dialog id=\"triage-dialog\"" in html


def _strip_comments(js):
    js = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", js)


def test_kit_loads_before_the_console():
    html = (CONSOLE / "index.html").read_text()
    assert re.findall(r'<script src="([^"]+)" defer></script>', html) == ["/console/kit.js", "/console/app.js"]


def test_token_is_never_persisted():
    for name in ("kit.js", "app.js"):
        js = _strip_comments((CONSOLE / name).read_text())
        for banned in ("localStorage", "sessionStorage", "document.cookie", "indexedDB", "caches."):
            assert banned not in js, (name, banned)


def test_only_the_kit_sends_requests():
    kit = _strip_comments((CONSOLE / "kit.js").read_text())
    assert 'credentials: "omit"' in kit and 'redirect: "error"' in kit and 'cache: "no-store"' in kit
    assert "fetch(" not in _strip_comments((CONSOLE / "app.js").read_text())


def test_idle_sign_out_uses_the_nodes_limit_and_is_recorded():
    js = _strip_comments((CONSOLE / "app.js").read_text())
    assert "SESSION.start(me.idle_timeout_s)" in js
    assert "recordSignout(tok, 'idle')" in js
    assert "signOut('Signed out.', 'user')" in js
