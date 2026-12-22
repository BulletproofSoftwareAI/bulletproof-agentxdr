"""A setting the node refuses: one line that says which setting, what is allowed and where to change it.

A container restarts for as long as the setting is wrong, and its log is all the operator sees."""

import sys

import pytest

from agentxdr.cli import main

WHERE = "Change it in the settings file (.env beside compose.yaml) or wherever this node gets its environment"
BAD = [
    ("AGENTXDR_MODE", "on", "shadow or enforce"),
    ("AGENTDR_MODE", "on", "shadow or enforce"),  # the old name, which is the one to look for
    ("AGENTXDR_MEMORY_ROLLBACK", "experimental", "set it to off"),
    ("AGENTXDR_JUDGE_TIMEOUT_S", "abc", "a number of seconds"),
    *(("AGENTXDR_JUDGE_NUM_CTX", v, "a whole number from 1024 to 1048576") for v in ("abc", "8192.5", "1023", "0", "-1", "1048577")),
    ("AGENTXDR_FEED_INTERVAL_S", "5s", "a number of seconds"),
    ("AGENTXDR_CONSOLE_IDLE_MINUTES", "x", "a whole number from 0 to 1440"),
    ("AGENTXDR_CONSOLE_IDLE_MINUTES", "2000", "a whole number from 0 to 1440"),
    ("AGENTXDR_CONSOLE_ORIGINS", "foo", "scheme://host[:port]"),
    ("AGENTXDR_CONSOLE_ORIGINS", "http://[x", "scheme://host[:port]"),
    ("AGENTXDR_ALERT_THRESHOLD", "loud", "low, medium or high"),
    ("AGENTXDR_SIEM_OTLP_URL", "ftp://x", "http(s) URL"),
    ("AGENTXDR_SIEM_SYSLOG_URL", "http://x", "udp://"),
    ("AGENTXDR_SIEM_SYSLOG_FACILITY", "nope", "local0"),
    ("AGENTXDR_SIEM_OTLP_HEADERS", "novalue", "key=value"),
    ("AGENTXDR_MEMGRAPH_URI", "bolt://127.0.0.1:1", "bulletproof-agentxdr[memgraph]"),
]


@pytest.fixture(autouse=True)
def _no_memgraph_driver(monkeypatch):
    monkeypatch.setitem(sys.modules, "neo4j", None)  # as in the standalone image


def _refused(monkeypatch, capsys, tmp_path, **env):
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "node"))
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert main(["serve", "--port", "1"]) == 2
    lines = [l for l in capsys.readouterr().err.splitlines() if not l.startswith("warning: no tokens file")]
    assert len(lines) == 1 and lines[0].startswith("error: "), lines
    return lines[0]


@pytest.mark.parametrize("name,value,allowed", BAD)
def test_the_line_names_the_setting_what_is_allowed_and_where_to_change_it(monkeypatch, capsys, tmp_path, name, value, allowed):
    line = _refused(monkeypatch, capsys, tmp_path, **{name: value})
    assert name in line and allowed in line and WHERE in line, line
    assert not (tmp_path / "node").exists()  # refused before a key or a ledger is made


def test_an_unreadable_ca_file_is_refused_before_any_file_is_made(monkeypatch, capsys, tmp_path):
    line = _refused(monkeypatch, capsys, tmp_path, AGENTXDR_SIEM_SYSLOG_URL="tls://127.0.0.1:9",
                    AGENTXDR_SIEM_SYSLOG_CA_FILE=str(tmp_path / "missing.pem"))
    assert "AGENTXDR_SIEM_SYSLOG_CA_FILE" in line and WHERE in line and not (tmp_path / "node").exists()


def test_a_password_in_the_console_origins_is_not_printed(monkeypatch, capsys, tmp_path):
    line = _refused(monkeypatch, capsys, tmp_path, AGENTXDR_CONSOLE_ORIGINS="https://ok.example, https://bob:hunter2@h.example/x")
    assert "entry 2 is not" in line and "hunter2" not in line and "bob" not in line, line


def test_a_refused_state_root_has_the_same_form(monkeypatch, capsys, tmp_path):
    line = _refused(monkeypatch, capsys, tmp_path, AGENTXDR_STATE_ROOT=str(tmp_path / "nowhere"))
    assert "AGENTXDR_STATE_ROOT" in line and WHERE in line


def test_two_different_modes_name_every_place(monkeypatch, capsys, tmp_path):
    line = _refused(monkeypatch, capsys, tmp_path, AGENTXDR_COMPOSE_MODE="shadow", AGENTXDR_MODE="enforce")
    for part in ("shadow (in front of the compose command", "enforce (in compose.override.yaml", ".env", WHERE):
        assert part in line, line
