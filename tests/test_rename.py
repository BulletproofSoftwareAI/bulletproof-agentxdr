"""The AgentDR → AgentXDR rename (0.4.0) keeps the old names working until 0.6.0.

The agentdr package and command, AGENTDR_* variables, a .agentdr data dir and
/.well-known/agentdr-node.json all still answer; the new names win.
"""

import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

from fastapi.testclient import TestClient

from agentxdr import __version__
from agentxdr.config import Config
from agentxdr.server import build_app

ROOT = Path(__file__).resolve().parents[1]
WARNING = "the agentdr package is now agentxdr; the alias will be removed in 0.6.0"


def run_fresh(code):
    """Run ``code`` in a new interpreter, so the import (and its warning) happens for real."""
    proc = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_import_agentdr_still_works_and_warns():
    run_fresh(f"""
        import warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            import agentdr
        import agentxdr
        assert agentdr is agentxdr and agentdr.__version__ == agentxdr.__version__
        got = [str(w.message) for w in caught if issubclass(w.category, DeprecationWarning)]
        assert {WARNING!r} in got, got
    """)


def test_agentdr_submodules_are_the_agentxdr_modules_not_copies():
    run_fresh(f"""
        import sys, warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            from agentdr.server import build_app
            import agentdr.config
        import agentxdr.config, agentxdr.server
        assert build_app is agentxdr.server.build_app
        assert sys.modules["agentdr.server"] is agentxdr.server
        assert agentdr.config.Config is agentxdr.config.Config
        assert agentxdr.server.__spec__.name == "agentxdr.server"
        assert {WARNING!r} in [str(w.message) for w in caught]
    """)


def test_agentdr_warning_is_an_error_under_W_error():
    proc = subprocess.run([sys.executable, "-W", "error::DeprecationWarning", "-c", "import agentdr"],
                          capture_output=True, text=True)
    assert proc.returncode != 0 and "DeprecationWarning" in proc.stderr


def test_both_console_scripts_are_declared():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert project["project"]["name"] == "bulletproof-agentxdr"
    scripts = project["project"]["scripts"]
    assert scripts["agentxdr"] == "agentxdr.cli:main"
    assert scripts["agentdr"] == "agentxdr.cli:main"
    assert project["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "agentxdr.__version__"}
    assert {"agentxdr*", "agentdr"} <= set(project["tool"]["setuptools"]["packages"]["find"]["include"])


def test_old_env_name_is_honoured_when_the_new_one_is_unset(monkeypatch):
    monkeypatch.delenv("AGENTXDR_JUDGE_MODEL", raising=False)
    monkeypatch.setenv("AGENTDR_JUDGE_MODEL", "old-model")
    monkeypatch.delenv("AGENTXDR_MODE", raising=False)
    monkeypatch.setenv("AGENTDR_MODE", "enforce")
    cfg = Config.from_env()
    assert cfg.judge_model == "old-model" and cfg.mode == "enforce"


def test_new_env_name_wins_when_both_are_set(monkeypatch):
    monkeypatch.setenv("AGENTDR_JUDGE_MODEL", "old-model")
    monkeypatch.setenv("AGENTXDR_JUDGE_MODEL", "new-model")
    monkeypatch.setenv("AGENTDR_DATA_DIR", "/old/dir")
    monkeypatch.setenv("AGENTXDR_DATA_DIR", "/new/dir")
    cfg = Config.from_env()
    assert cfg.judge_model == "new-model" and cfg.data_dir == Path("/new/dir")


def test_neither_env_name_gives_the_default(monkeypatch):
    monkeypatch.delenv("AGENTXDR_JUDGE_MODEL", raising=False)
    monkeypatch.delenv("AGENTDR_JUDGE_MODEL", raising=False)
    assert Config.from_env().judge_model == "llama3.2"


def test_default_data_dir_falls_back_to_an_existing_agentdr(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTXDR_DATA_DIR", raising=False)
    monkeypatch.delenv("AGENTDR_DATA_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    assert Config.from_env().data_dir == Path(".agentxdr")  # neither exists: the new name
    (tmp_path / ".agentdr").mkdir()
    assert Config.from_env().data_dir == Path(".agentdr")  # only the old one: keep it
    (tmp_path / ".agentxdr").mkdir()
    assert Config.from_env().data_dir == Path(".agentxdr")  # both: the new one wins


def test_both_well_known_paths_serve_the_same_document(tmp_path):
    client = TestClient(build_app(Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)))
    new = client.get("/.well-known/agentxdr-node.json")
    old = client.get("/.well-known/agentdr-node.json")
    assert new.status_code == 200 and old.status_code == 200
    assert new.json() == old.json()
    assert new.json()["component"] == "agentxdr" and new.json()["version"] == __version__


def test_health_names_agentxdr(tmp_path):
    client = TestClient(build_app(Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None)))
    assert client.get("/health").json()["name"] == "agentxdr"


def test_a_mode_other_than_shadow_or_enforce_is_refused(monkeypatch):
    import pytest
    monkeypatch.delenv("AGENTDR_MODE", raising=False)
    for bad in ("enforcing", "on", "true"):
        monkeypatch.setenv("AGENTXDR_MODE", bad)
        with pytest.raises(ValueError, match="AGENTXDR_MODE must be shadow or enforce"):
            Config.from_env()


def test_mode_ignores_case_and_spaces_and_blank_is_shadow(monkeypatch):
    from agentxdr.detect.engine import Engine
    monkeypatch.delenv("AGENTDR_MODE", raising=False)
    for value, want in ((" Enforce \n", "enforce"), ("SHADOW", "shadow"), ("", "shadow")):
        monkeypatch.setenv("AGENTXDR_MODE", value)
        assert Config.from_env().mode == want
        assert Engine().mode() == want
