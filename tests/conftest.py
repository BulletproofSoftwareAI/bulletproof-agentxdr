"""The zero-sibling run: the whole suite with AgentXDR alone.

Off unless ``AGENTXDR_ZERO_SIBLINGS=1``. The CI job ``zero-siblings`` sets it and
runs the suite through ``scripts/zero-siblings.sh``, inside a network namespace that
has only loopback. With it on, this file:

1. stops the run before any test is collected when it is not the whole suite (paths,
   ``-k``, ``-m``, ``--deselect``, ``--ignore``, ``--lf``, ``--ff``, ``--sw``,
   ``--collect-only``, ``--setup-only``, ``-o``, ``-c``, ``--rootdir`` or
   ``--confcutdir`` given), or when a
   sibling could be reached: a setting the node reads for a broker, event-router, memory
   bridge, Memgraph, judge, webhook, SIEM or feed is present (under either prefix,
   ``AGENTXDR_`` or the pre-0.4.0 ``AGENTDR_``, even empty), or a sibling test gate is;
   a sibling's Python package is importable; a network interface besides loopback is
   up, or the kernel has a route off the host; or something answers on a sibling's
   default loopback port (IPv4 or IPv6);
2. fails the run at the end unless every module that needs a sibling
   (:data:`SIBLING_MODULES`) was skipped with a reason, at collection or setup, and ran
   no test (a test that reaches its call, or an xfail, counts as run); no test was
   deselected or dropped after collection; and at least one other test passed.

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
    "JUDGE_URL", "JUDGE_MODEL", "JUDGE_TIMEOUT_S",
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

# Each sibling's default port (its install default; the memory bridge's as
# scripts/memory-rollback-e2e.sh runs it), which must not answer on loopback.
SIBLING_PORTS = {
    8440: "authz-broker",
    8085: "event-router",
    5681: "memory bridge",
    6333: "Qdrant (memory stack)",
    7687: "Memgraph (bolt)",
    11434: "Ollama judge",
}

# Test modules that need a sibling (path from the rootdir), and the sibling each needs.
SIBLING_MODULES = {
    "tests/test_contain_e2e.py": "authz-broker",
    "tests/test_memory_rollback_e2e.py": "bulletproof-memory stack",
    "tests/test_memgraph.py": "Memgraph",
}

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
        self.deselected = 0
        self.dropped = 0
        self.problems: list[str] = []

    def finish(self):
        for module, sibling in SIBLING_MODULES.items():
            for nodeid in self.ran[module]:
                self.problems.append(f"{nodeid} ran with no {sibling}: it must skip, with a reason")
            if not self.skipped[module] and not self.ran[module]:
                self.problems.append(f"{module} (needs {sibling}) was not skipped: it must be in the run and skip")
            if any(r in EMPTY_REASONS for r in self.skipped[module]):
                self.problems.append(f"{module} was skipped with no reason")
        if self.deselected:
            self.problems.append(f"{self.deselected} tests were deselected: run the whole suite")
        if self.dropped > self.deselected:
            self.problems.append(f"{self.dropped - self.deselected} tests were dropped after collection: "
                                 "run the whole suite")
        if not self.others_passed:
            self.problems.append("no test passed")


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


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_collection_modifyitems(session, config, items):
    # Outermost: sees every item collected, and what is left after every other plugin.
    before = len(items)
    result = yield
    tally = _CURRENT.get("tally")
    if tally is not None:
        tally.dropped += max(0, before - len(items))
    return result


def pytest_deselected(items):
    tally = _CURRENT.get("tally")
    if tally is not None:
        tally.deselected += len(items)


def pytest_collectreport(report):
    tally = _CURRENT.get("tally")
    module = _module(report.nodeid)
    if tally is not None and module in SIBLING_MODULES and report.skipped:
        tally.skipped[module].append(_reason(report))


def pytest_runtest_logreport(report):
    tally = _CURRENT.get("tally")
    if tally is None:
        return
    module = _module(report.nodeid)
    xfail = hasattr(report, "wasxfail")
    if module not in SIBLING_MODULES:
        if report.when == "call" and report.passed and not xfail:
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
    tally.finish()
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
