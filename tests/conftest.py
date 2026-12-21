"""The zero-sibling run: the whole suite with AgentXDR alone.

Off unless ``AGENTXDR_ZERO_SIBLINGS=1``. The CI job ``zero-siblings`` sets it and
runs the suite through ``scripts/zero-siblings.sh``, inside a network namespace that
has only loopback. With it on, this file:

1. stops the run before any test is collected when a sibling could be reached: a
   setting that points the node or a test at a broker, event-router, memory bridge,
   Memgraph, judge, webhook or SIEM is set (under either prefix, ``AGENTXDR_`` or the
   pre-0.4.0 ``AGENTDR_``); a sibling's Python package is importable; the kernel has a
   route off the host; or something answers on a sibling's default loopback port;
2. fails the run at the end unless every module that needs a sibling
   (:data:`SIBLING_MODULES`) was run, skipped with a reason, and passed no test.

So the job proves AgentXDR's suite passes alone, and a test that needs a sibling is
skipped by name rather than passing without one. ``tests/test_zero_siblings.py``
checks this file and keeps :data:`SIBLING_MODULES` in step with the tests.
"""

import importlib.util
import os
import socket
from pathlib import Path

import pytest

SWITCH = "AGENTXDR_ZERO_SIBLINGS"

# Node settings that reach another service (docs/OPERATIONS.md); config.py reads each
# under AGENTXDR_ and the pre-0.4.0 AGENTDR_ prefix.
SIBLING_SETTINGS = (
    "BROKER_URL", "BROKER_TOKEN", "BROKER_CONTAIN_TOKEN",
    "ROUTER_URL", "ROUTER_TOKEN",
    "MEMORY_URL", "MEMORY_KEY",
    "MEMGRAPH_URI", "MEMGRAPH_USER", "MEMGRAPH_PASSWORD",
    "JUDGE_URL",
    "ALERT_WEBHOOK", "ALERT_WEBHOOK_TOKEN",
    "SIEM_OTLP_URL", "SIEM_SYSLOG_URL",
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

# Each sibling's default port, which must not answer on loopback.
SIBLING_PORTS = {
    8440: "authz-broker",
    8085: "event-router",
    7687: "Memgraph (bolt)",
    11434: "Ollama judge",
    6333: "Qdrant (memory stack)",
}

# Test modules that need a sibling, by file name, and the sibling each needs.
SIBLING_MODULES = {
    "test_contain_e2e.py": "authz-broker",
    "test_memory_rollback_e2e.py": "bulletproof-memory stack",
    "test_memgraph.py": "Memgraph",
}


def _enabled() -> bool:
    return os.environ.get(SWITCH) == "1"


def _setting_problems() -> list[str]:
    names = [f"{p}{s}" for s in SIBLING_SETTINGS for p in ("AGENTXDR_", "AGENTDR_")]
    return [f"{n} is set" for n in (*names, *SIBLING_TEST_GATES) if os.environ.get(n)]


def _package_problems() -> list[str]:
    return [f"{name} is importable ({what})" for name, what in SIBLING_PACKAGES.items()
            if importlib.util.find_spec(name) is not None]


def _route_problems() -> list[str]:
    # Connecting a UDP socket sends nothing; it only asks the kernel for a route. In a
    # namespace with only loopback there is none (ENETUNREACH). The addresses are the
    # documentation ranges, which nothing answers.
    problems = []
    for family, addr in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((addr, 9))
                problems.append(f"a route out exists (to {addr}): run it through scripts/zero-siblings.sh")
        except OSError:
            pass
    return problems


def _port_problems() -> list[str]:
    problems = []
    for port, what in SIBLING_PORTS.items():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                problems.append(f"127.0.0.1:{port} answers ({what})")
        except OSError:
            pass
    return problems


def _module(nodeid: str) -> str:
    return Path(nodeid.split("::", 1)[0]).name


def _reason(report) -> str:
    longrepr = report.longrepr
    text = longrepr[2] if isinstance(longrepr, tuple) and len(longrepr) == 3 else str(longrepr or "")
    text = text.strip()
    return text[len("Skipped:"):].strip() if text.startswith("Skipped:") else ("" if text == "Skipped" else text)


class _Tally:
    def __init__(self):
        self.skipped: dict[str, list[str]] = {m: [] for m in SIBLING_MODULES}
        self.passed: dict[str, list[str]] = {m: [] for m in SIBLING_MODULES}
        self.seen: set[str] = set()
        self.problems: list[str] = []

    def skip(self, module, reason):
        self.seen.add(module)
        self.skipped[module].append(reason)

    def finish(self):
        for module, sibling in SIBLING_MODULES.items():
            if module not in self.seen:
                self.problems.append(f"{module} (needs {sibling}) was not run: run the whole suite")
            for nodeid in self.passed[module]:
                self.problems.append(f"{nodeid} passed with no {sibling}: it must skip, with a reason")
            if any(not r for r in self.skipped[module]):
                self.problems.append(f"{module} was skipped with no reason")


_TALLY = pytest.StashKey[_Tally]()
# Reports carry no config; the run's tally is kept here from configure to finish.
_CURRENT: dict = {}


def pytest_configure(config):
    if not _enabled():
        return
    problems = _setting_problems() + _package_problems() + _route_problems() + _port_problems()
    if problems:
        pytest.exit("zero-siblings: " + "; ".join(problems), returncode=pytest.ExitCode.USAGE_ERROR)
    _CURRENT["tally"] = _Tally()


def pytest_collectreport(report):
    tally = _CURRENT.get("tally")
    module = _module(report.nodeid)
    if tally is None or module not in SIBLING_MODULES:
        return
    if report.skipped:
        tally.skip(module, _reason(report))
    elif report.passed:
        tally.seen.add(module)


def pytest_runtest_logreport(report):
    tally = _CURRENT.get("tally")
    module = _module(report.nodeid)
    if tally is None or module not in SIBLING_MODULES:
        return
    tally.seen.add(module)
    if report.skipped:
        tally.skip(module, _reason(report))
    elif report.when == "call" and report.passed:
        tally.passed[module].append(report.nodeid)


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
    terminalreporter.line("zero-siblings: no sibling setting, package, route off the host or port")
    for module, sibling in SIBLING_MODULES.items():
        terminalreporter.line(f"zero-siblings: {module} skipped (needs {sibling}): {tally.skipped[module][0]}")
