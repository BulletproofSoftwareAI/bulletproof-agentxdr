"""A setting the node refuses: one line that says which setting, what is allowed and where to change it.

A container restarts for as long as the setting is wrong, and its log is all the operator sees."""

import sys

import pytest

from agentxdr.cli import main
from agentxdr.config import Config

WHERE = "Change it in the settings file (.env beside compose.yaml) or wherever this node gets its environment"
BAD = [
    ("AGENTXDR_MODE", "on", "shadow or enforce"),
    ("AGENTDR_MODE", "on", "shadow or enforce"),  # the old name, which is the one to look for
    ("AGENTXDR_MEMORY_ROLLBACK", "experimental", "set it to off"),
    ("AGENTXDR_JUDGE_TIMEOUT_S", "abc", "a number of seconds"),
    *(("AGENTXDR_JUDGE_NUM_CTX", v, "a whole number from 1024 to 1048576") for v in ("abc", "8192.5", "1023", "0", "-1", "1048577")),
    ("AGENTXDR_FEED_INTERVAL_S", "5s", "a number of seconds"),
    *((name, v, "a number of seconds from 0 to") for name in ("AGENTXDR_FEED_INTERVAL_S", "AGENTXDR_JUDGE_TIMEOUT_S")
      for v in ("nan", "-1", "inf", "-inf", "1e300")),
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
    # Under the old name the line names the old one: it is the one to look for.
    ("AGENTDR_ALERT_THRESHOLD", "loud", "low, medium or high"),
    ("AGENTDR_SIEM_OTLP_URL", "ftp://x", "http(s) URL"),
    ("AGENTDR_SIEM_SYSLOG_URL", "http://x", "udp://"),
    ("AGENTDR_SIEM_SYSLOG_FACILITY", "nope", "local0"),
    *(("AGENTDR_SIEM_OTLP_HEADERS", v, "") for v in ("novalue", "a=1,a=2", "a=%ff", "a=%0a")),
    ("AGENTDR_MEMGRAPH_URI", "bolt://127.0.0.1:1", "bulletproof-agentxdr[memgraph]"),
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


def test_the_ca_file_under_its_old_name_is_named_so(monkeypatch, capsys, tmp_path):
    line = _refused(monkeypatch, capsys, tmp_path, AGENTDR_SIEM_SYSLOG_URL="tls://127.0.0.1:9",
                    AGENTDR_SIEM_SYSLOG_CA_FILE=str(tmp_path / "missing.pem"))
    assert "AGENTDR_SIEM_SYSLOG_CA_FILE" in line


@pytest.mark.parametrize("value,seconds", [("0", 0.0), ("0.5", 0.5), ("86400", 86400.0)])
def test_a_number_of_seconds_is_taken(monkeypatch, value, seconds):
    monkeypatch.setenv("AGENTXDR_JUDGE_TIMEOUT_S", value)
    assert Config.from_env().judge_timeout_s == seconds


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


BROKEN_TOKENS = {
    "not YAML": (b"tokens:\n  - {name: EXAMPLE-secret\n", "is not valid YAML (line "),
    "a tab": (b"tokens:\n\t- EXAMPLE-secret\n", "is not valid YAML (line 2)"),
    "not UTF-8": (b"tokens: [EXAMPLE-secret\xff]\n", "is not valid YAML"),
    "a control character": (b"tokens: [EXAMPLE-secret\x01]\n", "is not valid YAML"),
    "nested too deep": (b"[" * 20000, "is not valid YAML"),
    "roles of a wrong type": (b"tokens:\n  - {name: a, sha256: " + b"a" * 64 + b", roles: [{x: EXAMPLE-secret}]}\n", "token a: roles must be"),
}


@pytest.mark.parametrize("command", [["serve", "--port", "1"], ["token", "create", "--name", "n", "--role", "auditor"]],
                         ids=["serve", "token create"])
@pytest.mark.parametrize("case", BROKEN_TOKENS)
def test_a_broken_tokens_file_is_one_error_line_that_shows_none_of_it(monkeypatch, capsys, tmp_path, command, case):
    content, said = BROKEN_TOKENS[case]
    (tmp_path / "tokens.yaml").write_bytes(content)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path))
    assert main(command) == 2
    out = capsys.readouterr()
    lines = [l for l in out.err.splitlines() if not l.startswith("warning: ")]
    assert len(lines) == 1 and lines[0].startswith("error: ") and said in lines[0], lines
    assert "EXAMPLE-secret" not in out.out + out.err
    assert (tmp_path / "tokens.yaml").read_bytes() == content


@pytest.mark.parametrize("command", [["init", "node"], ["serve", "--port", "1"], ["verify-ledger"],
                                     ["token", "create", "--name", "n", "--role", "auditor"]], ids=lambda c: c[0])
def test_a_data_folder_whose_path_runs_through_a_file_is_one_error_line(monkeypatch, capsys, tmp_path, command):
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "file" / "node"))
    assert main(command) != 0
    out = capsys.readouterr()
    lines = [l for l in out.err.splitlines() if not l.startswith("warning: ")]
    assert len(lines) <= 1 and str(tmp_path / "file") in out.out + out.err, (out.out, out.err)


def test_a_tokens_file_that_is_a_folder_is_one_error_line(monkeypatch, capsys, tmp_path):
    (tmp_path / "tokens.yaml").mkdir()
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path))
    assert main(["serve", "--port", "1"]) == 2
    line, = capsys.readouterr().err.splitlines()
    assert line.startswith("error: tokens file ") and "cannot be read" in line
