"""C3.5: the zero-sibling checks in ``tests/conftest.py``.

Each test runs a small suite laid out as this repo is (a ``pyproject.toml`` with
``testpaths = ["tests"]``, a copy of the conftest in ``tests/``) in a temp folder, in a
fresh ``python -m pytest``, with every
``AGENTXDR_``/``AGENTDR_`` variable and ``PYTEST_ADDOPTS`` removed from its environment
and plugin autoload off. The copy reports no network problem, checks only the ports and
packages a test names, so the result does not depend on the machine: the network check
is proved by the CI job ``zero-siblings`` (its negative-control step runs the suite
outside the namespace and must fail) and by the unit tests at the end.
"""

import ast
import errno
import importlib.util
import os
import re
import socket
import subprocess
import sys
import types
from pathlib import Path

import pytest

# Loaded from its file, so this works in any import mode.
_spec = importlib.util.spec_from_file_location("agentxdr_tests_zero_siblings", Path(__file__).with_name("conftest.py"))
zs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zs)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CONFTEST = (HERE / "conftest.py").read_text(encoding="utf-8")
FAKE_PACKAGE = "zs_fake_sibling"
# Overrides appended to the copy; they replace the module's own definitions.
DETERMINISTIC = ("\n\ndef _network_problems():\n    return []\n\n\nSIBLING_PORTS = {}\n"
                 f"SIBLING_PACKAGES = {{{FAKE_PACKAGE!r}: 'a test sibling'}}\n")

SKIPPING = {
    "tests/test_contain_e2e.py": 'import pytest\npytest.skip("authz-broker not installed here", allow_module_level=True)\n',
    "tests/test_memory_rollback_e2e.py": 'import pytest\npytest.skip("no memory stack here", allow_module_level=True)\n',
    "tests/test_memgraph.py": ('import pytest\npytestmark = pytest.mark.skipif(True, reason="set AGENTXDR_TEST_MEMGRAPH_URI for Memgraph")\n\n\n'
                               'def test_graph():\n    pass\n'),
}
PLAIN = {"tests/test_plain.py": "def test_alone():\n    pass\n"}
PASSING_MEMGRAPH = "def test_graph():\n    pass\n"


def run(tmp_path, files, env=None, switch=True, extra="", args=(), cwd=""):
    (tmp_path / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\n', encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "conftest.py").write_text(CONFTEST + DETERMINISTIC + extra, encoding="utf-8")
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    e = {k: v for k, v in os.environ.items()
         if not k.startswith(("AGENTXDR_", "AGENTDR_")) and k not in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS")}
    e["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    if switch:
        e[zs.SWITCH] = "1"
    e.update(env or {})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args], cwd=tmp_path / cwd,
                       env=e, capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def test_a_clean_run_passes_and_names_each_skip(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN})
    assert rc == 0, out
    assert "zero-siblings: no sibling setting, package, interface, route or port; whole suite" in out
    for module, sibling in zs.SIBLING_MODULES.items():
        reason = re.escape(zs.SIBLING_REASONS[module])
        assert re.search(rf"zero-siblings: {re.escape(module)} skipped \(needs {re.escape(sibling)}\): .*{reason}", out), out


def test_off_without_the_switch(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, "tests/test_memgraph.py": PASSING_MEMGRAPH, **PLAIN}, switch=False,
                  env={"AGENTXDR_BROKER_URL": "http://broker:8440"})
    assert rc == 0, out
    assert "zero-siblings" not in out


ALL_NAMES = [f"{p}{s}" for s in zs.SIBLING_SETTINGS for p in ("AGENTXDR_", "AGENTDR_")] + list(zs.SIBLING_TEST_GATES)


def test_every_sibling_setting_and_gate_is_reported(monkeypatch):
    for name in [n for n in os.environ if n.startswith(("AGENTXDR_", "AGENTDR_"))]:
        monkeypatch.delenv(name)
    assert zs._setting_problems() == []
    for name in ALL_NAMES:
        monkeypatch.setenv(name, "http://sibling.invalid:1")
        assert zs._setting_problems() == [f"{name} is set"], name
        monkeypatch.delenv(name)


@pytest.mark.parametrize("name", ["AGENTXDR_BROKER_URL", "AGENTDR_ROUTER_URL", "AGENTXDR_TEST_MEMGRAPH_URI"])
def test_a_sibling_setting_stops_the_run_before_any_test(tmp_path, name):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, env={name: "http://sibling.invalid:1"})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: {name} is set" in out
    assert "passed" not in out


@pytest.mark.parametrize("name,value", [("AGENTXDR_BROKER_URL", ""), ("AGENTDR_MEMORY_ROLLBACK", "experimental")])
def test_a_sibling_setting_counts_even_empty_or_under_the_old_name(tmp_path, name, value):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, env={name: value})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: {name} is set" in out


# Config.from_env settings that are the node's own and reach no other service. The mode is one too;
# config.mode_from_env reads it from every place itself (tests/test_compose_mode.py).
NODE_LOCAL = {"STATE_ROOT", "DATA_DIR", "TOKENS_FILE", "ALERT_THRESHOLD",
              "CONSOLE_IDLE_MINUTES", "CONSOLE_ORIGINS"}


def test_every_setting_the_node_reads_is_sorted_into_sibling_or_node_local():
    calls = [n for f in sorted((ROOT / "src").rglob("*.py")) for n in ast.walk(ast.parse(f.read_text(encoding="utf-8")))
             if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", None)) == "_env"]
    assert all(c.args and isinstance(c.args[0], ast.Constant) for c in calls), "an _env call this test cannot read"
    read = {c.args[0].value for c in calls}
    assert read == NODE_LOCAL | set(zs.SIBLING_SETTINGS), "sort the new setting into SIBLING_SETTINGS or NODE_LOCAL"
    assert not NODE_LOCAL & set(zs.SIBLING_SETTINGS)


@pytest.mark.parametrize("args,flag", [(("tests/test_plain.py",), "paths given"), (("-k", "alone"), "-k given"),
                                       (("-m", "slow"), "-m given"), (("--ignore", "tests/test_memgraph.py"), "--ignore given"),
                                       (("--deselect", "tests/test_plain.py::test_alone"), "--deselect given"),
                                       (("-o", "testpaths=tests/test_plain.py"), "-o given"),
                                       (("-c", "pyproject.toml"), "-c given"), (("--rootdir", "tests"), "--rootdir given"),
                                       (("--collect-only",), "--collect-only given"),
                                       (("--setup-only",), "--setup-only given"),
                                       (("--setup-plan",), "--setup-plan given"),
                                       (("--confcutdir", "."), "--confcutdir given"),
                                       (("--ignore-glob", "*memgraph*"), "--ignore-glob given")])
def test_less_than_the_whole_suite_stops_the_run(tmp_path, args, flag):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, args=args)
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert "zero-siblings: " in out and flag in out


@pytest.mark.parametrize("files,problem", [
    ({"pytest.ini": "[pytest]\ntestpaths = tests\n"}, "pytest.ini, not pyproject.toml"),
    ({"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\npython_functions = ["test_steps*"]\n'},
     "python_functions is ['test_steps*'], not pytest's default"),
    ({"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\npython_files = ["test_plain.py"]\n'},
     "python_files is ['test_plain.py'], not pytest's default"),
    ({"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests/test_plain.py", "tests/test_contain_e2e.py", '
                        '"tests/test_memory_rollback_e2e.py", "tests/test_memgraph.py"]\n',
      "tests/test_left_out.py": "def test_left_out():\n    assert False\n"},
     "testpaths is ['tests/test_plain.py', "),
    ({"pyproject.toml": "[tool.pytest.ini_options]\n"}, "testpaths is [], not ['tests']"),
    ({"pyproject.toml": '[tool.pytest.ini_options]\ntestpaths = ["tests"]\nnorecursedirs = ["sub"]\n',
      "tests/sub/test_left_out.py": "def test_left_out():\n    assert False\n"},
     "norecursedirs is ['sub'], not pytest's default"),
])
def test_a_narrowed_configuration_stops_the_run(tmp_path, files, problem):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, **files})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert problem in out


def test_a_test_deselected_by_a_plugin_fails_the_run(tmp_path):
    plugin = ("def pytest_collection_modifyitems(config, items):\n"
              "    gone = [i for i in items if i.name == 'test_alone']\n"
              "    items[:] = [i for i in items if i not in gone]\n"
              "    config.hook.pytest_deselected(items=gone)\n")
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_more.py": "def test_more():\n    pass\n",
                             "zs_plugin.py": plugin}, args=("-p", "zs_plugin"))
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: 1 tests were deselected: run the whole suite" in out


def test_a_sibling_package_stops_the_run(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, f"{FAKE_PACKAGE}/__init__.py": ""})
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: {FAKE_PACKAGE} is importable (a test sibling)" in out


def test_the_sibling_packages_are_the_broker_and_the_memgraph_driver():
    assert set(zs.SIBLING_PACKAGES) == {"aab", "neo4j"}


def test_the_sibling_ports_include_each_siblings_default():
    assert {8440, 8085, 5681, 6333, 6334, 7687, 11434} <= set(zs.SIBLING_PORTS)


def test_each_real_sibling_module_skips_with_a_reason_that_names_its_sibling():
    assert set(zs.SIBLING_REASONS) == set(zs.SIBLING_MODULES)
    if any(importlib.util.find_spec(p) for p in zs.SIBLING_PACKAGES):
        pytest.skip("a sibling's package is installed here, so its module would not skip")
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("AGENTXDR_", "AGENTDR_")) and k not in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS")}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rs", "--color=no", "-p", "no:cacheprovider",
                        *zs.SIBLING_MODULES], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    # 5 (nothing collected) when every module skips at collection.
    assert r.returncode in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED), r.stdout + r.stderr
    assert re.fullmatch(r"\d+ skipped(, \d+ warnings?)? in .*", r.stdout.splitlines()[-1]), r.stdout  # nothing else
    skips = re.findall(r"^SKIPPED \[\d+\] (tests/[\w/]+\.py):\d+: (.*)$", r.stdout, re.M)
    assert {m for m, _ in skips} == set(zs.SIBLING_MODULES), r.stdout
    for module, reason in skips:
        assert zs._names(reason, zs.SIBLING_REASONS[module]), (module, reason)


def test_the_module_inventory_follows_globs_files_and_norecursedirs(tmp_path):
    for name in ("tests/test_a.py", "tests/sub/test_b.py", "tests/build/test_c.py", "tests/helper.py",
                 "tests/.hidden/test_d.py", "extra/check_e.py", "solo.py", "tests/env/pyvenv.cfg",
                 "tests/env/lib/test_f.py", "tests/conda/conda-meta/history", "tests/conda/test_g.py"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("", encoding="utf-8")
    ini = {"python_files": ["test_*.py", "*_test.py"], "norecursedirs": ["build", ".*"],
           "testpaths": ["tests", "ext*", "solo.py"]}
    config = types.SimpleNamespace(getini=ini.__getitem__, rootpath=tmp_path)
    assert zs._test_modules(config) == ["solo.py", "tests/sub/test_b.py", "tests/test_a.py"]
    # Patterns that name a path, as pytest matches them.
    ini.update(python_files=["test_*.py", "extra/check_*.py"], norecursedirs=["tests/sub", ".*"])
    assert zs._test_modules(config) == ["extra/check_e.py", "solo.py", "tests/build/test_c.py", "tests/test_a.py"]


def _listener(family, host):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.bind((host, 0))
    s.listen()
    return s


@pytest.mark.parametrize("family,host", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_a_sibling_port_that_answers_stops_the_run(tmp_path, family, host):
    try:
        listener = _listener(family, host)
    except OSError as e:
        if family == socket.AF_INET or e.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            raise
        pytest.skip(f"no {host} here: {e}")
    with listener:
        port = listener.getsockname()[1]
        rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, extra=f"\nSIBLING_PORTS = {{{port}: 'a test sibling'}}\n")
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert f"zero-siblings: {host} port {port} answers (a test sibling)" in out


def test_a_sibling_test_that_passes_fails_the_run(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memgraph.py": PASSING_MEMGRAPH})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memgraph.py::test_graph ran with no Memgraph: it must skip, with a reason" in out
    assert "2 passed" in out  # the tests themselves passed; the check failed the run


XFAILS = [
    "@pytest.mark.xfail(reason='needs Memgraph')\ndef test_graph():\n    assert False\n",
    "@pytest.mark.xfail(reason='needs Memgraph')\ndef test_graph():\n    pass\n",
    "@pytest.mark.xfail(run=False, reason='needs Memgraph')\ndef test_graph():\n    pass\n",
    ("@pytest.fixture\ndef g():\n    raise ConnectionError('no Memgraph')\n\n\n"
     "@pytest.mark.xfail(reason='needs Memgraph')\ndef test_graph(g):\n    pass\n"),
]


@pytest.mark.parametrize("body", XFAILS)
def test_a_sibling_test_that_runs_as_an_xfail_fails_the_run(tmp_path, body):
    # Beside a test that skips with a reason, so the module has a skip.
    skipped = "\n\n@pytest.mark.skip(reason='set AGENTXDR_TEST_MEMGRAPH_URI')\ndef test_other():\n    pass\n"
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memgraph.py": "import pytest\n\n\n" + body + skipped})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memgraph.py::test_graph ran with no Memgraph" in out


@pytest.mark.parametrize("body", ['import pytest\npytest.skip("", allow_module_level=True)\n',
                                  "import pytest\n\n\n@pytest.mark.skip\ndef test_rollback():\n    pass\n"])
def test_a_skip_with_no_reason_fails_the_run(tmp_path, body):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memory_rollback_e2e.py": body})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memory_rollback_e2e.py was skipped with no reason" in out


@pytest.mark.parametrize("files", [
    {k: v for k, v in SKIPPING.items() if k != "tests/test_contain_e2e.py"},           # left out
    {**SKIPPING, "tests/test_contain_e2e.py": "# no tests\n"},                          # collected, nothing in it
    {**{k: v for k, v in SKIPPING.items() if k != "tests/test_contain_e2e.py"},
     "tests/other/test_contain_e2e.py": SKIPPING["tests/test_contain_e2e.py"]},              # same name elsewhere
])
def test_a_sibling_module_that_is_not_skipped_fails_the_run(tmp_path, files):
    rc, out = run(tmp_path, {**files, **PLAIN})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert ("zero-siblings: tests/test_contain_e2e.py (needs authz-broker) was not skipped: "
            "it must be in the run and skip") in out


def test_a_run_where_no_test_passes_fails(tmp_path):
    rc, out = run(tmp_path, SKIPPING)
    assert rc != 0, out
    assert "zero-siblings: no test passed (outside the sibling modules and tests/test_zero_siblings.py)" in out


def test_a_pass_of_the_checks_own_tests_does_not_count(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, "tests/test_zero_siblings.py": "def test_guard():\n    pass\n"})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: no test passed (outside the sibling modules" in out


SKIP_CALL = '''import pytest
from _pytest.runner import call_and_report


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item, nextitem):
    if item.name != "test_more":
        return None
    item.ihook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    call_and_report(item, "setup", log=True)
    call_and_report(item, "teardown", log=True, nextitem=nextitem)
    item.ihook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True
'''


@pytest.mark.parametrize("plugin", [
    "def pytest_collection_modifyitems(config, items):\n    items[:] = [i for i in items if i.name != 'test_more']\n",
    "def pytest_collection_finish(session):\n    session.items[:] = [i for i in session.items if i.name != 'test_more']\n",
    ("import pytest\n\n\n@pytest.hookimpl(wrapper=True, tryfirst=True)\n"
     "def pytest_collection_modifyitems(items):\n    items[:] = [i for i in items if i.name != 'test_more']\n"
     "    return (yield)\n"),
    SKIP_CALL,
])
def test_a_test_dropped_silently_after_collection_fails_the_run(tmp_path, plugin):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_more.py": "def test_more():\n    pass\n",
                             "zs_plugin.py": plugin}, args=("-p", "zs_plugin"))
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: 1 collected tests never ran (tests/test_more.py::test_more): run the whole suite" in out


def test_a_module_left_out_of_collection_fails_the_run(tmp_path):
    plugin = "collect_ignore = ['test_more.py']\n"
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_more.py": "def test_more():\n    pass\n"},
                  extra="\n" + plugin)
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: 1 test modules were not collected (tests/test_more.py): run the whole suite" in out


@pytest.mark.parametrize("body", [
    "import pytest\n\n\n@pytest.mark.parametrize('x', [])\ndef test_graph(x):\n    pass\n",
    "import pytest\n\n\n@pytest.mark.parametrize('memgraph', [])\ndef test_graph(memgraph):\n    pass\n",
    "import pytest\n\npytest.skip('too slow for CI', allow_module_level=True)\n",
    "import pytest\n\npytest.skip('out of memory', allow_module_level=True)\n",
    "import pytest\n\npytest.skip('Memgraph tests quarantined for flakiness', allow_module_level=True)\n",
])
def test_a_sibling_skip_for_another_reason_fails_the_run(tmp_path, body):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memgraph.py": body})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memgraph.py was skipped for another reason" in out
    assert "its skip must say 'set AGENTXDR_TEST_MEMGRAPH_URI'" in out


def test_a_sibling_test_that_skips_from_its_body_fails_the_run(tmp_path):
    body = "import pytest\n\n\ndef test_graph():\n    x = 1  # the body ran\n    pytest.skip('no Memgraph')\n"
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memgraph.py": body})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memgraph.py::test_graph ran with no Memgraph" in out


def test_a_sibling_test_whose_setup_fails_is_named(tmp_path):
    body = ("import pytest\n\n\n@pytest.fixture\ndef g():\n    raise ConnectionError('no Memgraph')\n\n\n"
            "def test_graph(g):\n    pass\n\n\n@pytest.mark.skip(reason='set AGENTXDR_TEST_MEMGRAPH_URI')\ndef test_other():\n    pass\n")
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN, "tests/test_memgraph.py": body})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_memgraph.py::test_graph ran with no Memgraph" in out


@pytest.mark.parametrize("raise_", ["raise unittest.SkipTest()", "raise unittest.SkipTest('')"])
def test_a_bare_unittest_skip_has_no_reason(tmp_path, raise_):
    files = {**SKIPPING, "tests/test_contain_e2e.py": f"import unittest\n{raise_}\n"}
    rc, out = run(tmp_path, {**files, **PLAIN})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: tests/test_contain_e2e.py was skipped with no reason" in out


def test_a_unittest_skip_with_a_reason_counts(tmp_path):
    files = {**SKIPPING, "tests/test_contain_e2e.py": "import unittest\nraise unittest.SkipTest('authz-broker not installed')\n"}
    rc, out = run(tmp_path, {**files, **PLAIN})
    assert rc == 0, out
    assert "zero-siblings: tests/test_contain_e2e.py skipped (needs authz-broker): authz-broker not installed" in out


def test_an_xpass_is_not_a_passing_test(tmp_path):
    xpass = "import pytest\n\n\n@pytest.mark.xfail(reason='flaky')\ndef test_alone():\n    pass\n"
    rc, out = run(tmp_path, {**SKIPPING, "tests/test_plain.py": xpass})
    assert rc == pytest.ExitCode.TESTS_FAILED, out
    assert "zero-siblings: no test passed" in out


def test_a_run_from_a_subfolder_stops(tmp_path):
    rc, out = run(tmp_path, {**SKIPPING, **PLAIN}, cwd="tests")
    assert rc == pytest.ExitCode.USAGE_ERROR, out
    assert "zero-siblings: run from " in out and "run the whole suite from" in out


def test_the_network_check_needs_linux(monkeypatch):
    monkeypatch.setattr(zs, "sys", types.SimpleNamespace(platform="darwin"))
    assert zs._network_problems() == [
        "the network check needs Linux, not darwin: run it through scripts/zero-siblings.sh"]


def _interfaces(monkeypatch, flags):
    """The network check as on Linux, seeing interfaces lo and zs0 with ``flags`` (SIOCGIFFLAGS)."""
    fcntl = pytest.importorskip("fcntl")
    import struct

    def ioctl(fd, request, arg):
        assert request == 0x8913 and len(arg) >= 18
        name = arg[:16].rstrip(b"\0")
        return arg[:16] + struct.pack("H", 0x1 if name == b"lo" else flags) + arg[18:]

    monkeypatch.setattr(zs, "sys", types.SimpleNamespace(platform="linux"))
    monkeypatch.setattr(zs.socket, "if_nameindex", lambda: [(1, "lo"), (2, "zs0")])
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    return [p for p in zs._network_problems() if "interface" in p]


def test_the_network_check_reports_an_interface_that_is_up(monkeypatch):
    assert _interfaces(monkeypatch, 0x1 | 0x40) == [
        "network interface zs0 is up: run it through scripts/zero-siblings.sh"]


def test_the_network_check_passes_an_interface_that_is_down(monkeypatch):
    assert _interfaces(monkeypatch, 0x0) == []  # a fresh namespace has tunnel devices like this one


def test_the_network_check_fails_when_it_cannot_read_the_interfaces(monkeypatch):
    pytest.importorskip("fcntl")
    def broken():
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(zs, "sys", types.SimpleNamespace(platform="linux"))
    monkeypatch.setattr(zs.socket, "if_nameindex", broken)
    assert "could not read the network interfaces: [Errno 1] Operation not permitted" in zs._network_problems()


def needs_a_sibling(source: str) -> bool:
    """A module needs a sibling if it names a sibling test gate (as a whole string, not in
    a docstring or comment), or imports or importorskips a sibling's package."""
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and node.value in zs.SIBLING_TEST_GATES:
            return True
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in zs.SIBLING_PACKAGES for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in zs.SIBLING_PACKAGES:
            return True
        if (isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "importorskip"
                and node.args and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).split(".")[0] in zs.SIBLING_PACKAGES):
            return True
    return False


@pytest.mark.parametrize("source,needs", [
    ("import os, neo4j\n", True),
    ("from aab.server import create_app\n", True),
    ("import pytest\nneo4j = pytest.importorskip('neo4j')\n", True),
    ("import os\nURI = os.environ.get('AGENTXDR_TEST_MEMGRAPH_URI')\n", True),
    ('"""Set AGENTXDR_TEST_MEMGRAPH_URI to run this."""\n# needs AGENTXDR_E2E_REQUIRED\n', False),
    ("import types\nfake = types.ModuleType('neo4j')\n", False),
])
def test_what_counts_as_needing_a_sibling(source, needs):
    assert needs_a_sibling(source) is needs


def test_the_sibling_module_list_matches_the_suite():
    files = {*HERE.rglob("test_*.py"), *HERE.rglob("*_test.py")}
    gated = {p.relative_to(ROOT).as_posix() for p in files
             if p.name != Path(__file__).name and needs_a_sibling(p.read_text(encoding="utf-8"))}
    assert gated == set(zs.SIBLING_MODULES), "update SIBLING_MODULES in tests/conftest.py"


@pytest.mark.parametrize("reason,word,names", [
    ("authz-broker not installed (set AGENTXDR_E2E_REQUIRED=1 to fail instead)", "authz-broker not installed", True),
    ("no memory stack (run scripts/memory-rollback-e2e.sh)", "no memory stack", True),
    ("set AGENTXDR_TEST_MEMGRAPH_URI to a disposable Memgraph", "set AGENTXDR_TEST_MEMGRAPH_URI", True),
    ("Memgraph tests quarantined for flakiness", "set AGENTXDR_TEST_MEMGRAPH_URI", False),
    ("got empty parameter set ['x'], function test_memgraph_steps at /src/tests/test_memgraph.py:4", "memgraph", False),
    ("set AGENTXDR_TEST_MEMGRAPH_URI", "memgraph", False),
    ("out of memory", "memory stack", False),
    ("memory stacks exhausted", "memory stack", False),
    ("broker busy", "authz-broker", False),
])
def test_a_reason_names_its_sibling_only_as_a_word_of_its_own(reason, word, names):
    assert zs._names(reason, word) is names
