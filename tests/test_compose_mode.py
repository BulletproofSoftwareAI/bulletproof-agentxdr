"""The mode named in front of a compose command (``AGENTXDR_MODE=shadow docker compose up``).

Compose uses that value only to fill in its own file; the service gets the one in its env
files. So the compose file hands it over as AGENTXDR_COMPOSE_MODE, never as AGENTXDR_MODE:
an ``environment:`` entry, even an empty one, would hide the mode of an env file
(tests/test_install.py).

Compose fills it from ``.env`` too when nothing stands in front of the command. So a mode in
``.env`` and another one in the operator's own override also arrive as two modes, and the node
cannot tell which place said what beyond that: it refuses, and names all three places."""

import itertools
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

ROOT = Path(__file__).resolve().parents[1]


NAMES = {"AGENTXDR_MODE": "AGENTXDR_COMPOSE_MODE", "AGENTDR_MODE": "AGENTXDR_COMPOSE_OLD_MODE"}
PLACES = ("front", "file", "override")  # in front of the command, .env, compose.override.yaml
MISSING = None


def _container(setup):
    """What the container gets from Compose for ``setup``: {(name, place): value}. An override replaces
    the entry of .env; the compose file fills its own entries from the shell, else from .env."""
    env = {}
    for name, handed_over in NAMES.items():
        front, file, override = (setup.get((name, p), MISSING) for p in PLACES)
        env[handed_over] = (file if front is MISSING else front) or ""
        got = file if override is MISSING else override
        if got is not MISSING:
            env[name] = got
    return env


def _mode(monkeypatch, env):
    for name in (*NAMES, *NAMES.values()):
        monkeypatch.setenv(name, env[name]) if name in env else monkeypatch.delenv(name, raising=False)
    try:
        return Config.from_env().mode, ""
    except ValueError as err:
        return "refused", str(err)


def _hidden(setup, name, place):
    """Places Compose tells the container nothing about: .env under both others, an empty shell variable
    (it passes for a missing one), and an empty entry in .env under an override."""
    value = setup[(name, place)]
    if place == "front":
        return value == ""
    if place == "file":
        return setup[(name, "override")] is not MISSING and (value == "" or setup[(name, "front")] is not MISSING)
    return False


def _rule(places):
    """The rule itself: different modes, or an emptied name while another place sets one, are refused."""
    values = [v for v in places.values() if v is not MISSING]
    said = {v for v in values if v}
    if len(said) > 1 or (said and "" in values):
        return "refused"
    return said.pop() if said else "shadow"


def test_every_combination_of_names_places_and_values_follows_the_rule(monkeypatch):
    keys = [(n, p) for n in NAMES for p in PLACES]
    outcomes, unseen = {"refused": 0, "shadow": 0, "enforce": 0}, set()
    for values in itertools.product(("shadow", "enforce", "", MISSING), repeat=len(keys)):
        setup = dict(zip(keys, values))
        seen = {k: v for k, v in setup.items() if not (v is not MISSING and _hidden(setup, *k))}
        want = _rule(seen)
        got, text = _mode(monkeypatch, _container(setup))
        assert got == want, (setup, got, want, text)
        outcomes[got] += 1
        if got != _rule(setup):  # the rule on all places would refuse: only a place nobody can see may differ
            unseen |= {(p, setup[(n, p)]) for n, p in keys if setup[(n, p)] is not MISSING and _hidden(setup, n, p)}
            # What runs is what the places say that Compose lets win, never the hidden one.
            assert got in {v for v in seen.values() if v} | {"shadow"}, setup
    assert all(outcomes.values()), outcomes
    assert unseen <= {("front", ""), ("file", ""), ("file", "shadow"), ("file", "enforce")}, unseen


#: The three setups of the second review: refused, with the variable name used in each place.
REVIEW = [
    ({("AGENTXDR_MODE", "file"): "shadow", ("AGENTDR_MODE", "override"): "enforce"},
     ["AGENTXDR_MODE is shadow (in", "AGENTDR_MODE is enforce (in compose.override.yaml"]),
    ({("AGENTXDR_MODE", "file"): "shadow", ("AGENTDR_MODE", "front"): "enforce"},
     ["AGENTXDR_MODE is shadow (in", "AGENTDR_MODE is enforce (in front of the compose command, or else in .env)"]),
    ({("AGENTDR_MODE", "file"): "enforce", ("AGENTDR_MODE", "override"): ""},
     ["AGENTDR_MODE is enforce (in front of the compose command, or else in .env)", "AGENTDR_MODE is empty (in compose.override.yaml"]),
    ({("AGENTXDR_MODE", "file"): "enforce", ("AGENTXDR_MODE", "override"): "shadow"},
     ["AGENTXDR_MODE is enforce (in front of the compose command, or else in .env)", "AGENTXDR_MODE is shadow (in compose.override.yaml"]),
]


@pytest.mark.parametrize("setup,parts", REVIEW)
def test_the_refusal_names_each_place_with_the_name_used_there(monkeypatch, setup, parts):
    got, text = _mode(monkeypatch, _container(setup))
    assert got == "refused" and "only one of these places" in text, text
    for part in parts:
        assert part in text, text


def test_without_the_compose_file_the_places_are_the_environments_own_names(monkeypatch):
    got, text = _mode(monkeypatch, {"AGENTXDR_MODE": "shadow", "AGENTDR_MODE": "enforce"})
    assert got == "refused" and "AGENTDR_MODE is enforce (in this node's environment)" in text
    assert _mode(monkeypatch, {"AGENTXDR_MODE": "", "AGENTDR_MODE": "enforce"})[0] == "refused"
    assert _mode(monkeypatch, {"AGENTXDR_MODE": " Enforce ", "AGENTDR_MODE": "enforce"}) == ("enforce", "")
    assert _mode(monkeypatch, {"AGENTDR_MODE": "enforce"}) == ("enforce", "")


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("place", PLACES)
def test_a_misspelt_mode_is_refused_under_the_name_it_was_given(monkeypatch, name, place):
    got, text = _mode(monkeypatch, _container({(name, place): "enfroce"}))
    assert got == "refused" and f"{name} must be shadow or enforce" in text


@pytest.mark.parametrize("compose,mode,want,disposition", [
    ("enforce", "", "enforce", "hold"), ("", "enforce", "enforce", "hold"), ("shadow", "", "shadow", "allow")])
def test_the_running_node_acts_in_that_mode(tmp_path, monkeypatch, compose, mode, want, disposition):
    # The engine read AGENTXDR_MODE itself: the settings said enforce, the node ran in shadow.
    _mode(monkeypatch, {"AGENTXDR_COMPOSE_MODE": compose, **({"AGENTXDR_MODE": mode} if mode else {})})
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "node"))
    config = Config.from_env()
    token = add_token(config.tokens_path, "collector", ["ingest"])
    client = TestClient(build_app(config))
    assert client.get("/health").json()["mode"] == want
    step = {"category": "agent", "type": "tool_call", "source": "orchestrator", "timestamp": "2026-12-10T00:00:00Z",
            "correlation_id": "trc_1", "payload": {"kind": "tool_call", "tool": "send_email",
                                                   "consequence": "irreversible", "origin": "tool_content"}}
    answer = client.post("/v1/ingest/router", json=step, headers={"Authorization": f"Bearer {token}"}).json()
    assert answer["disposition"]["action"] == disposition, answer


def test_compose_hands_over_the_mode_under_a_name_of_its_own():
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0]
    for text in ((ROOT / "compose.yaml").read_text(), embedded):
        entries = yaml.safe_load(text)["services"]["agentxdr"]["environment"]
        for name, handed_over in NAMES.items():
            assert entries[handed_over] == "${" + name + ":-}" and name not in entries


FRONT = "in front of the compose command, or else in .env"
INSIDE = "in compose.override.yaml or an env_file it names, or else in .env"


@pytest.mark.parametrize("env,line", [
    ({}, "mode: shadow (the default; no place names a mode)"),
    ({"AGENTXDR_MODE": "Enforce"}, "mode: enforce, from AGENTXDR_MODE (in this node's environment)"),
    ({"AGENTDR_MODE": "enforce"}, "mode: enforce, from AGENTDR_MODE (in this node's environment)"),
    ({"AGENTXDR_COMPOSE_MODE": "", "AGENTXDR_COMPOSE_OLD_MODE": ""}, "mode: shadow (the default; no place names a mode)"),
    ({"AGENTXDR_COMPOSE_MODE": "enforce"}, f"mode: enforce, from AGENTXDR_MODE ({FRONT})"),
    ({"AGENTXDR_COMPOSE_MODE": "", "AGENTDR_MODE": "shadow"}, f"mode: shadow, from AGENTDR_MODE ({INSIDE})"),
    ({"AGENTXDR_COMPOSE_MODE": "shadow", "AGENTXDR_MODE": "shadow"},
     f"mode: shadow, from AGENTXDR_MODE ({FRONT}) and AGENTXDR_MODE ({INSIDE})"),
])
def test_every_start_logs_the_mode_and_where_it_came_from(monkeypatch, tmp_path, capsys, env, line):
    import uvicorn

    from agentxdr.cli import main

    for name in (*NAMES, *NAMES.values()):
        monkeypatch.setenv(name, env[name]) if name in env else monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTXDR_BROKER_TOKEN", "do-not-print")
    started = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: started.append(app))
    for _ in range(2):
        assert main(["serve"]) == 0
        out = capsys.readouterr()
        assert [l for l in out.err.splitlines() if l.startswith("mode:")] == [line]
        assert "do-not-print" not in out.out + out.err
    assert len(started) == 2
    with TestClient(started[-1]) as client:
        assert client.get("/health").json()["mode"] == line.split()[1].rstrip(",")


def test_a_uvicorn_factory_logs_the_mode_and_the_business_unit_warning_too(monkeypatch, tmp_path, capsys):
    # `uvicorn --factory agentxdr.server:build_app` never goes through `agentxdr serve`.
    for name in (*NAMES, *NAMES.values()):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTXDR_MODE", "enforce")
    add_token(tmp_path / "tokens.yaml", "a", ["auditor"])
    build_app()
    err = capsys.readouterr().err
    assert err.splitlines() == ["mode: enforce, from AGENTXDR_MODE (in this node's environment)"]
    add_token(tmp_path / "tokens.yaml", "b", ["auditor"], tenant="acme")
    build_app()
    err = capsys.readouterr().err
    assert err.count("mode: enforce, from") == 1 and err.count("enforce mode with 1 business unit(s)") == 1


def test_a_configuration_given_in_code_is_not_logged_as_the_environments(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("AGENTXDR_MODE", raising=False)
    build_app(Config(data_dir=tmp_path, mode="enforce", broker_url=None, broker_token=None))
    assert "mode:" not in capsys.readouterr().err
