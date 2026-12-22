"""The mode named in front of a compose command (``AGENTXDR_MODE=shadow docker compose up``).

Compose uses that value only to fill in its own file; the service gets the one in its env
files. So the compose file hands it over as AGENTXDR_COMPOSE_MODE, never as AGENTXDR_MODE:
an ``environment:`` entry, even an empty one, would hide the mode of an env file
(tests/test_install.py).

Compose fills it from ``.env`` too when nothing stands in front of the command. So a mode in
``.env`` and another one in the operator's own override also arrive as two modes, and the node
cannot tell which place said what beyond that: it refuses, and names all three places."""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

ROOT = Path(__file__).resolve().parents[1]


def _set(monkeypatch, compose, mode="", old=""):
    for name, value in (("AGENTXDR_COMPOSE_MODE", compose), ("AGENTXDR_MODE", mode), ("AGENTDR_MODE", old)):
        monkeypatch.setenv(name, value) if value else monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("compose,mode,old,want", [
    ("", "", "", "shadow"), ("", "enforce", "", "enforce"), ("enforce", "", "", "enforce"),
    ("shadow", "shadow", "", "shadow"), ("Enforce ", "enforce", "", "enforce"), ("enforce", "", "enforce", "enforce")])
def test_the_mode_of_the_compose_command_is_used(monkeypatch, compose, mode, old, want):
    _set(monkeypatch, compose, mode, old)
    assert Config.from_env().mode == want


@pytest.mark.parametrize("compose,mode,want,disposition", [
    ("enforce", "", "enforce", "hold"), ("", "enforce", "enforce", "hold"), ("shadow", "", "shadow", "allow")])
def test_the_running_node_acts_in_that_mode(tmp_path, monkeypatch, compose, mode, want, disposition):
    # The engine read AGENTXDR_MODE itself: the settings said enforce, the node ran in shadow.
    _set(monkeypatch, compose, mode)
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


@pytest.mark.parametrize("compose,mode,old", [("shadow", "enforce", ""), ("enforce", "shadow", ""), ("shadow", "", "enforce")])
def test_two_different_modes_are_refused(monkeypatch, compose, mode, old):
    # With enforce in the settings file, `AGENTXDR_MODE=shadow docker compose up` enforced, without a word.
    _set(monkeypatch, compose, mode, old)
    with pytest.raises(ValueError) as err:
        Config.from_env()
    text = str(err.value)
    assert f"{compose} (in front of the compose command, or else in .env)" in text, text
    assert f"{mode or old} (in compose.override.yaml or an env_file it names, or else in .env)" in text, text
    assert "only one of these places" in text, text


def test_an_override_that_empties_the_mode_is_refused_when_another_place_says_enforce(monkeypatch):
    # Compose hands over enforce from .env, the override an empty AGENTXDR_MODE. On 0.4.9 that ran in shadow.
    _set(monkeypatch, "enforce")
    monkeypatch.setenv("AGENTXDR_MODE", "")
    with pytest.raises(ValueError) as err:
        Config.from_env()
    assert "empty, which means shadow (in compose.override.yaml" in str(err.value)


@pytest.mark.parametrize("compose", ["", "shadow"])
def test_an_emptied_mode_is_shadow_where_nothing_says_enforce(monkeypatch, compose):
    _set(monkeypatch, compose)
    monkeypatch.setenv("AGENTXDR_MODE", "")
    assert Config.from_env().mode == "shadow"


def test_a_misspelt_mode_in_the_compose_command_is_refused(monkeypatch):
    _set(monkeypatch, "enfroce")
    with pytest.raises(ValueError, match="AGENTXDR_MODE must be shadow or enforce"):
        Config.from_env()


def test_compose_hands_over_the_mode_under_a_name_of_its_own():
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0]
    for text in ((ROOT / "compose.yaml").read_text(), embedded):
        entries = yaml.safe_load(text)["services"]["agentxdr"]["environment"]
        assert entries["AGENTXDR_COMPOSE_MODE"] == "${AGENTXDR_MODE:-${AGENTDR_MODE:-}}" and "AGENTXDR_MODE" not in entries
