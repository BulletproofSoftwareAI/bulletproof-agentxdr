"""The zero-sibling run: the whole suite with AgentXDR alone.

Off unless ``AGENTXDR_ZERO_SIBLINGS=1``. The CI job ``zero-siblings`` sets it and
runs the suite through ``scripts/zero-siblings.sh``, inside a network namespace that
has only loopback. With it on, this file:

1. stops the run before any test is collected when it is not the whole suite (paths,
   ``-k``, ``-m``, ``--deselect``, ``--ignore``, ``--ignore-glob``, ``--lf``, ``--ff``,
   ``--sw``, ``--sw-skip``, ``--sw-reset``, ``--collect-only``, ``--setup-only``,
   ``--setup-plan``, ``-o``, ``-c``, ``--rootdir`` or ``--confcutdir`` given, a run
   from a subfolder, a config file other than pyproject.toml, ``testpaths`` other than
   :data:`TEST_PATHS`, or pytest's discovery settings changed), or when a
   sibling could be reached: a setting the node reads for a broker, event-router, memory
   bridge, Memgraph, judge, webhook, SIEM or feed is present (under either prefix,
   ``AGENTXDR_`` or the pre-0.4.0 ``AGENTDR_``, even empty), or a sibling test gate is;
   a sibling's Python package is importable; a network interface besides loopback is
   up, or the kernel has a route off the host; or something answers on a sibling's
   default loopback port (IPv4 or IPv6);
2. fails the run at the end unless every module that needs a sibling
   (:data:`SIBLING_MODULES`) was skipped, at collection or setup, with a reason that
   names the sibling, and ran no test (a test that reaches its call, fails in setup,
   or is an xfail, counts as run); every test module under the test paths was
   collected; every collected test was run or skipped, none deselected; and at least
   one other test passed.

Not safe under pytest-xdist: each worker would keep its own tally.

So the job proves AgentXDR's suite passes alone, and a test that needs a sibling is
skipped by name rather than passing without one. ``tests/test_zero_siblings.py``
checks this file and keeps its lists in step with the code and the tests.
"""

import errno
import importlib.util
import os
import re
import socket
import sys

import pytest

SWITCH = "AGENTXDR_ZERO_SIBLINGS"

# Settings Config.from_env reads to reach another service (docs/OPERATIONS.md), each
# under AGENTXDR_ and the pre-0.4.0 AGENTDR_ prefix. The rest are the node's own
# (tests/test_zero_siblings.py keeps the two lists covering config.py).
SIBLING_SETTINGS = (
    "BROKER_URL", "BROKER_TOKEN", "BROKER_CONTAIN_TOKEN",
    "ROUTER_URL", "ROUTER_TOKEN", "FEED_INTERVAL_S",
    "MEMORY_URL", "MEMORY_KEY", "MEMORY_ROLLBACK",
    "MEMGRAPH_URI", "MEMGRAPH_USER", "MEMGRAPH_PASSWORD",
    "JUDGE_URL", "JUDGE_MODEL", "JUDGE_TIMEOUT_S", "JUDGE_NUM_CTX",
    "ALERT_WEBHOOK", "ALERT_WEBHOOK_TOKEN",
    "SIEM_OTLP_URL", "SIEM_OTLP_HEADERS",
    "SIEM_SYSLOG_URL", "SIEM_SYSLOG_FACILITY", "SIEM_SYSLOG_CA_FILE",
)

# Variables that point a test at a sibling, or make a missing sibling a failure.
SIBLING_TEST_GATES = (
    "AGENTXDR_E2E_REQUIRED",
    "AGENTXDR_TEST_MEMGRAPH_URI",
    "AGENTXDR_MEMORY_E2E_URL",
    "AGENTXDR_MEMORY_E2E_REQUIRED",
    "AGENTXDR_MEMORY_E2E_KEY",
    "AGENTXDR_MEMORY_E2E_NOGRANT_KEY",
    "AGENTXDR_MEMORY_E2E_SCOPED_KEY",
    "AGENTXDR_MEMORY_E2E_WRITER_KEY",
)

# Python packages that bring a sibling into the test process.
SIBLING_PACKAGES = {
    "aab": "the authz-broker (bulletproof-authz-broker)",
    "neo4j": "the Memgraph driver (the memgraph extra)",
}

# Each sibling's default port, which must not answer on loopback: the broker's and the
# event-router's API ports as their installers publish them, the memory bridge's as
# scripts/memory-rollback-e2e.sh runs it, Qdrant's, Memgraph's and Ollama's own.
SIBLING_PORTS = {
    8440: "authz-broker",
    8085: "event-router",
    5681: "memory bridge",
    6333: "Qdrant HTTP (memory stack)",
    6334: "Qdrant gRPC (memory stack)",
    7687: "Memgraph (bolt)",
    11434: "Ollama judge",
}

# Test modules that need a sibling (path from the rootdir), and the sibling each needs.
SIBLING_MODULES = {
    "tests/test_contain_e2e.py": "authz-broker",
    "tests/test_memory_rollback_e2e.py": "bulletproof-memory stack",
    "tests/test_memgraph.py": "Memgraph",
}

# This check's own tests: they pass with or without AgentXDR working, so a pass of
# theirs is not the "another test passed" the check asks for.
SELF_TESTS = "tests/test_zero_siblings.py"

# What each module's skip reason must say (any case, as words of their own): its own
# missing-dependency message, so that a skip for some other reason (an empty parameter
# set, out of memory, a quarantine that names the sibling) is not taken for a missing
# sibling. tests/test_zero_siblings.py checks the real modules still say it.
SIBLING_REASONS = {
    "tests/test_contain_e2e.py": "authz-broker not installed",
    "tests/test_memory_rollback_e2e.py": "no memory stack",
    "tests/test_memgraph.py": "set AGENTXDR_TEST_MEMGRAPH_URI",
}

# Where the suite is. Kept here, not read from pyproject.toml: a testpaths that lists only
# some modules would otherwise narrow the run and the inventory it is checked against.
TEST_PATHS = ["tests"]

# pytest's discovery defaults: narrowing them in a config file is a partial run too.
DISCOVERY_DEFAULTS = {
    "norecursedirs": ["*.egg", ".*", "_darcs", "build", "CVS", "dist", "node_modules", "venv", "{arch}"],
    "python_files": ["test_*.py", "*_test.py"],
    "python_classes": ["Test"],
    "python_functions": ["test"],
}
CONFIG_FILE = "pyproject.toml"

# Reasons that say nothing about a missing sibling.
EMPTY_REASONS = {"", "unconditional skip"}

# errno values that mean "no route" or "nothing there", as opposed to a failed probe.
_NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}
_REFUSED = {errno.ECONNREFUSED, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.ENETUNREACH}


def _enabled() -> bool:
    return os.environ.get(SWITCH) == "1"


def _selection_problems(config) -> list[str]:
    problems = []
    if config.args_source == pytest.Config.ArgsSource.ARGS:
        problems.append(f"paths given ({' '.join(config.args)}): run the whole suite")
    elif config.invocation_params.dir != config.rootpath:
        problems.append(f"run from {config.invocation_params.dir}: run the whole suite from {config.rootpath}")
    for opt, flag in (("keyword", "-k"), ("markexpr", "-m"), ("deselect", "--deselect"),
                      ("ignore", "--ignore"), ("ignore_glob", "--ignore-glob"), ("lf", "--lf"),
                      ("failedfirst", "--ff"), ("stepwise", "--sw"), ("stepwise_skip", "--sw-skip"),
                      ("stepwise_reset", "--sw-reset"), ("collectonly", "--collect-only"),
                      ("setuponly", "--setup-only"), ("setupplan", "--setup-plan"),
                      ("override_ini", "-o"), ("inifilename", "-c"), ("rootdir", "--rootdir"),
                      ("confcutdir", "--confcutdir")):
        if getattr(config.option, opt, None):
            problems.append(f"{flag} given: run the whole suite")
    if config.inipath != config.rootpath / CONFIG_FILE:
        problems.append(f"configured by {config.inipath}, not {CONFIG_FILE}: run the whole suite")
    if list(config.getini("testpaths")) != TEST_PATHS:
        problems.append(f"testpaths is {config.getini('testpaths')}, not {TEST_PATHS}: run the whole suite")
    for name, default in DISCOVERY_DEFAULTS.items():
        if list(config.getini(name)) != default:
            problems.append(f"{name} is {config.getini(name)}, not pytest's default: run the whole suite")
    return problems


def _setting_problems() -> list[str]:
    names = [f"{p}{s}" for s in SIBLING_SETTINGS for p in ("AGENTXDR_", "AGENTDR_")]
    return [f"{n} is set" for n in (*names, *SIBLING_TEST_GATES) if n in os.environ]


def _package_problems() -> list[str]:
    return [f"{name} is importable ({what})" for name, what in SIBLING_PACKAGES.items()
            if importlib.util.find_spec(name) is not None]


def _network_problems() -> list[str]:
    if not sys.platform.startswith("linux"):
        return [f"the network check needs Linux, not {sys.platform}: run it through scripts/zero-siblings.sh"]
    import fcntl
    import struct

    problems = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for _, name in socket.if_nameindex():
                # struct ifreq: the name in 16 bytes, then ifr_flags; zero-padded past its size.
                req = struct.pack("64s", name.encode()[:15])
                flags = struct.unpack_from("H", fcntl.ioctl(s, 0x8913, req), 16)[0]  # SIOCGIFFLAGS
                if name != "lo" and flags & 0x1:  # IFF_UP
                    problems.append(f"network interface {name} is up: run it through scripts/zero-siblings.sh")
    except OSError as e:
        problems.append(f"could not read the network interfaces: {e}")
    # Connecting a UDP socket sends nothing; it only asks the kernel for a route. The
    # addresses are the documentation ranges, which nothing answers.
    for family, addr in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((addr, 9))
            problems.append(f"a route out exists (to {addr}): run it through scripts/zero-siblings.sh")
        except OSError as e:
            if e.errno not in _NO_ROUTE:
                problems.append(f"the route probe to {addr} failed: {e}")
    return problems


def _port_problems() -> list[str]:
    problems = []
    for port, what in SIBLING_PORTS.items():
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            try:
                with socket.socket(family, socket.SOCK_STREAM) as s:
                    s.settimeout(1)
                    s.connect((host, port))
                problems.append(f"{host} port {port} answers ({what})")
            except OSError as e:
                if e.errno not in _REFUSED:
                    problems.append(f"{host} port {port} did not refuse ({what}): {e or type(e).__name__}")
    return problems


def _module(nodeid: str) -> str:
    return nodeid.split("::", 1)[0]


# pytest's "Skipped: why", and unittest's "unittest.case.SkipTest: why"; either bare.
_SKIP_TEXT = re.compile(r"(?:Skipped|(?:[\w.]+\.)?SkipTest)(?::\s*(?P<why>.*))?", re.S)


def _reason(report) -> str:
    longrepr = report.longrepr
    text = longrepr[2] if isinstance(longrepr, tuple) and len(longrepr) == 3 else str(longrepr or "")
    text = text.strip()
    m = _SKIP_TEXT.fullmatch(text)
    return (m.group("why") or "").strip() if m else text


class _Tally:
    def __init__(self):
        self.skipped: dict[str, list[str]] = {m: [] for m in SIBLING_MODULES}
        self.ran: dict[str, list[str]] = {m: [] for m in SIBLING_MODULES}
        self.others_passed = 0
        self.modules: set[str] = set()
        self.collected: list[str] = []
        self.deselected: set[str] = set()
        self.finished: set[str] = set()
        self.problems: list[str] = []

    def finish(self, config):
        for module, sibling in SIBLING_MODULES.items():
            for nodeid in self.ran[module]:
                self.problems.append(f"{nodeid} ran with no {sibling}: it must skip, with a reason")
            if not self.skipped[module] and not self.ran[module]:
                self.problems.append(f"{module} (needs {sibling}) was not skipped: it must be in the run and skip")
            if any(r in EMPTY_REASONS for r in self.skipped[module]):
                self.problems.append(f"{module} was skipped with no reason")
            says = SIBLING_REASONS[module]
            other = {r for r in self.skipped[module] if r not in EMPTY_REASONS and not _names(r, says)}
            for r in sorted(other):
                self.problems.append(f"{module} was skipped for another reason ({r!r}): its skip must say {says!r}")
        missing = sorted(set(_test_modules(config)) - self.modules)
        if missing:
            self.problems.append(f"{len(missing)} test modules were not collected ({', '.join(missing[:5])}): "
                                 "run the whole suite")
        if self.deselected:
            self.problems.append(f"{len(self.deselected)} tests were deselected: run the whole suite")
        never = [i for i in self.collected if i not in self.finished and i not in self.deselected]
        if never:
            self.problems.append(f"{len(never)} collected tests never ran ({', '.join(never[:5])}): "
                                 "run the whole suite")
        if not self.others_passed:
            self.problems.append(f"no test passed (outside the sibling modules and {SELF_TESTS})")


def _names(reason: str, words: str) -> bool:
    """Whether ``reason`` holds ``words`` (any case) on their own, not in a path or a name."""
    text = re.sub(r"\S*[/\\]\S*|\S+\.py\S*", " ", reason.lower())
    return re.search(rf"(?<![a-z0-9_]){re.escape(words.lower())}(?![a-z0-9_])", text) is not None


def _is_venv(path) -> bool:
    return (path / "pyvenv.cfg").is_file() or (path / "conda-meta" / "history").is_file()


def _test_modules(config) -> list[str]:
    """Every file under the test paths that pytest would collect as a test module: test
    paths may be globs; a file named directly is collected whatever its name; folders
    matching ``norecursedirs`` (patterns matched as pytest matches them) or holding a
    virtual environment (``pyvenv.cfg``, ``conda-meta/history``) are not entered."""
    # pytest's own matcher for python_files and norecursedirs; imported here, so a pytest
    # that moves it breaks only the zero-siblings run, not every run of the suite.
    from _pytest.pathlib import fnmatch_ex

    patterns = config.getini("python_files")
    skip_dirs = config.getini("norecursedirs")
    root = config.rootpath
    found = set()
    for entry in config.getini("testpaths") or ["."]:
        bases = sorted(root.glob(entry)) if any(c in entry for c in "*?[") else [root / entry]
        for base in bases:
            if base.is_file():
                found.add(base.relative_to(root).as_posix())
                continue
            for path in base.rglob("*.py") if base.is_dir() else ():
                rel = path.relative_to(root)
                dirs = [p for p in path.parents if p != base and base in p.parents]
                if any(d.name == "__pycache__" or any(fnmatch_ex(p, d) for p in skip_dirs) or _is_venv(d)
                       for d in dirs):
                    continue
                if any(fnmatch_ex(p, path) for p in patterns):
                    found.add(rel.as_posix())
    return sorted(found)


_TALLY = pytest.StashKey[_Tally]()
# Reports carry no config; the run's tally is kept here from configure to finish.
_CURRENT: dict = {}


def pytest_configure(config):
    if not _enabled():
        return
    problems = (_selection_problems(config) + _setting_problems() + _package_problems()
                + _network_problems() + _port_problems())
    if problems:
        pytest.exit("zero-siblings: " + "; ".join(problems), returncode=pytest.ExitCode.USAGE_ERROR)
    _CURRENT["tally"] = _Tally()


def pytest_itemcollected(item):
    # Every item as it is collected, before any plugin can change the list: each must
    # later run or skip, or be reported deselected.
    tally = _CURRENT.get("tally")
    if tally is not None:
        tally.collected.append(item.nodeid)


def pytest_deselected(items):
    tally = _CURRENT.get("tally")
    if tally is not None:
        tally.deselected.update(i.nodeid for i in items)


def pytest_collectreport(report):
    tally = _CURRENT.get("tally")
    if tally is None:
        return
    module = _module(report.nodeid)
    if module.endswith(".py") and "::" not in report.nodeid:
        tally.modules.add(module)
    if module in SIBLING_MODULES and report.skipped:
        tally.skipped[module].append(_reason(report))


def pytest_runtest_logreport(report):
    tally = _CURRENT.get("tally")
    if tally is None:
        return
    module = _module(report.nodeid)
    xfail = hasattr(report, "wasxfail")
    if report.when == "call" or (report.when == "setup" and not report.passed):
        tally.finished.add(report.nodeid)  # reached its call, or stopped at setup
    if module not in SIBLING_MODULES:
        if report.when == "call" and report.passed and not xfail and module != SELF_TESTS:
            tally.others_passed += 1
        return
    if report.when == "setup" and report.skipped and not xfail:
        tally.skipped[module].append(_reason(report))
    elif report.when == "call" or xfail or report.failed:
        # The test reached its body (a skip from inside it comes too late), is an xfail,
        # which runs it or was set not to, or its setup or teardown failed (it tried to
        # reach the sibling): none of these is a skip for a missing sibling.
        if report.nodeid not in tally.ran[module]:
            tally.ran[module].append(report.nodeid)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    tally = _CURRENT.pop("tally", None)
    if tally is None:
        return
    tally.finish(session.config)
    session.config.stash[_TALLY] = tally
    if tally.problems and session.exitstatus == pytest.ExitCode.OK:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter, config):
    tally = config.stash.get(_TALLY, None)
    if tally is None:
        return
    if tally.problems:
        terminalreporter.section("zero-siblings: FAILED", red=True)
        for p in tally.problems:
            terminalreporter.line(f"zero-siblings: {p}")
        return
    terminalreporter.section("zero-siblings")
    terminalreporter.line("zero-siblings: no sibling setting, package, interface, route or port; whole suite")
    for module, sibling in SIBLING_MODULES.items():
        terminalreporter.line(f"zero-siblings: {module} skipped (needs {sibling}): {tally.skipped[module][0]}")
