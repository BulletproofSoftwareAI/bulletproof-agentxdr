"""C3.5: the zero-sibling checks in ``tests/conftest.py``.

Each test runs a small suite in a temp folder with a copy of the conftest, in a
fresh ``python -m pytest`` with every ``AGENTXDR_``/``AGENTDR_`` variable removed
from its environment. The copy reports no route off the host and checks only the
ports a test names: the route check is proved by the CI job ``zero-siblings`` (its
negative-control step runs the suite outside the namespace and must fail), and a
developer's machine may have siblings running on their default ports.
"""

import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import conftest as zs

HERE = Path(__file__).resolve().parent
CONFTEST = (HERE / "conftest.py").read_text(encoding="utf-8")
# Overrides appended to the copy; they replace the module's own definitions.
OFFLINE = "\n\ndef _route_problems():\n    return []\n\n\nSIBLING_PORTS = {}\n"

SKIPPING = {
    "test_contain_e2e.py": 'import pytest\npytest.skip("no broker here", allow_module_level=True)\n',
    "test_memory_rollback_e2e.py": 'import pytest\npytest.skip("no memory stack here", allow_module_level=True)\n',
    "test_memgraph.py": ('import pytest\npytestmark = pytest.mark.skipif(True, reason="no Memgraph here")\n\n\n'
                         'def test_graph():\n    pass\n'),
}
PLAIN = {"test_plain.py": "def test_alone():\n    pass\n"}


def run(tmp_path, files, env=None, switch=True, extra=""):
    (tmp_path / "conftest.py").write_text(CONFTEST + OFFLINE + extra, encoding="utf-8")
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    e = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTXDR_", "AGENTDR_"))}
    if switch:
        e[zs.SWITCH] = "1"
    e.update(env or {})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=tmp_path, env=e,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def test_a_clean_run_passes_and_names_each_skip(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN})
    assert rc == 0, out
    assert "zero-siblings: no sibling setting, package, route off the host or port" in out
    for module, sibling in zs.SIBLING_MODULES.items():
        assert re.search(rf"zero-siblings: {re.escape(module)} skipped \(needs {re.escape(sibling)}\): no .+ here", out), out


def test_off_without_the_switch(tmp_path):
    passing = {**SKIPPING, "test_memgraph.py": "def test_graph():\n    pass\n", **PLAIN}
    rc, out = run(tmp_path, passing, switch=False, env={"AGENTXDR_BROKER_URL": "http://broker:8440"})
    assert rc == 0, out
    assert "zero-siblings" not in out


@pytest.mark.parametrize("name", ["AGENTXDR_BROKER_URL", "AGENTDR_BROKER_URL", "AGENTXDR_ROUTER_URL",
                                  "AGENTXDR_MEMORY_URL", "AGENTXDR_MEMGRAPH_URI", "AGENTDR_MEMGRAPH_URI",
                                  "AGENTXDR_JUDGE_URL", "AGENTXDR_TEST_MEMGRAPH_URI", "AGENTXDR_E2E_REQUIRED",
                                  "AGENTXDR_MEMORY_E2E_URL"])
def test_a_sibling_setting_stops_the_run_before_any_test(tmp_path, name):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, env={name: "http://sibling.invalid:1"})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: {name} is set" in out
    assert "passed" not in out


def test_every_setting_the_node_reads_for_a_sibling_is_checked():
    config = (HERE.parent / "src" / "agentxdr" / "config.py").read_text(encoding="utf-8")
    for setting in ("BROKER_URL", "ROUTER_URL", "MEMORY_URL", "MEMGRAPH_URI", "JUDGE_URL",
                    "ALERT_WEBHOOK", "SIEM_OTLP_URL", "SIEM_SYSLOG_URL"):
        assert f'_env("{setting}")' in config, setting
        assert setting in zs.SIBLING_SETTINGS, setting


def test_a_sibling_package_stops_the_run(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "aab/__init__.py": ""})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert "zero-siblings: aab is importable (the authz-broker" in out


def test_a_sibling_port_that_answers_stops_the_run(tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, extra=f"\nSIBLING_PORTS = {{{port}: 'a test sibling'}}\n")
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: 127.0.0.1:{port} answers (a test sibling)" in out


def test_a_sibling_test_that_passes_fails_the_run(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "test_memgraph.py": "def test_graph():\n    pass\n"})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: test_memgraph.py::test_graph passed with no Memgraph: it must skip, with a reason" in out
    assert "1 passed" in out or "2 passed" in out  # the tests themselves passed; the check failed the run


def test_a_sibling_module_left_out_fails_the_run(tmp_path):
    files = {k: v for k, v in SKIPPING.items() if k != "test_contain_e2e.py"}
    rc, out = run(tmp_path, {**files, **PLAIN})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: test_contain_e2e.py (needs authz-broker) was not run: run the whole suite" in out


def test_a_skip_with_no_reason_fails_the_run(tmp_path):
    files = {**SKIPPING, "test_memory_rollback_e2e.py": 'import pytest\npytest.skip("", allow_module_level=True)\n'}
    rc, out = run(tmp_path, {**files, **PLAIN})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: test_memory_rollback_e2e.py was skipped with no reason" in out


# What marks a test module as needing a sibling: it reads a sibling test gate, or
# imports a sibling's package.
GATE = re.compile("|".join([*map(re.escape, zs.SIBLING_TEST_GATES),
                            *(rf"^\s*(from|import)\s+{p}\b" for p in zs.SIBLING_PACKAGES)]), re.M)


def test_the_sibling_module_list_matches_the_suite():
    gated = {p.name for p in HERE.rglob("test_*.py")
             if p.name != Path(__file__).name and GATE.search(p.read_text(encoding="utf-8"))}
    assert gated == set(zs.SIBLING_MODULES), "update SIBLING_MODULES in tests/conftest.py"
