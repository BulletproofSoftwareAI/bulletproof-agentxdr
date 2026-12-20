"""The standalone install: install.sh, compose.yaml and the Dockerfile agree with the package."""

import re
from pathlib import Path

from agentxdr import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_install_embeds_exactly_the_repo_compose_file():
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0] + "\n"
    assert embedded == (ROOT / "compose.yaml").read_text()


def test_install_and_compose_pin_the_package_version():
    assert re.search(r"^VERSION=(\S+)$", (ROOT / "install.sh").read_text(), re.M).group(1) == __version__
    assert f"bulletproof-agentxdr:${{AGENTXDR_VERSION:-{__version__}}}" in (ROOT / "compose.yaml").read_text()


def test_install_verifies_the_release_workflow_identity():
    script = (ROOT / "install.sh").read_text()
    assert "cosign verify --certificate-identity-regexp" in script
    assert "bulletproof-agentxdr/\\.github/workflows/release\\.yml@refs/tags/v" in script
    assert (ROOT / ".github/workflows/release.yml").exists()


def test_compose_publishes_on_loopback_only_and_drops_privileges():
    compose = (ROOT / "compose.yaml").read_text()
    assert '"127.0.0.1:${AGENTXDR_PORT:-8701}:8701"' in compose
    assert "read_only: true" in compose and "cap_drop: [ALL]" in compose and "no-new-privileges:true" in compose


def test_compose_passes_the_memory_link_settings_into_the_service():
    # Compose reads .env for interpolation only: a setting reaches the service only when
    # its environment names it (docs/OPERATIONS.md tells operators to set these in .env).
    import yaml
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0]
    for text in ((ROOT / "compose.yaml").read_text(), embedded):
        env = yaml.safe_load(text)["services"]["agentxdr"]["environment"]
        for var in ("AGENTXDR_MEMORY_URL", "AGENTXDR_MEMORY_KEY", "AGENTXDR_MEMORY_ROLLBACK"):
            assert env[var] == f"${{{var}:-${{AGENTDR_{var[9:]}:-}}}}"


def test_image_base_is_pinned_by_digest_and_runs_unprivileged():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64}$", dockerfile, re.M)
    assert re.search(r"^USER 10001:10001$", dockerfile, re.M)
    assert "--require-hashes" in dockerfile


DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]


def _found(pattern):
    """(file, captured version) for every match of ``pattern`` in the README and docs/."""
    return [(p.relative_to(ROOT).as_posix(), m) for p in DOCS for m in re.findall(pattern, p.read_text(), re.M)]


def test_readme_and_docs_name_the_version_being_released():
    # The README at v0.4.2 still downloaded the v0.4.0 install.sh, so anyone following it
    # installed a version without the 0.4.1 and 0.4.2 fixes. Every release a reader is told
    # to download, verify or call "released" must be the package version; the release
    # workflow refuses a tag other than v<__version__>, so a stale README cannot ship.
    # (CHANGELOG.md is history and is not checked.)
    installs = _found(r"releases/download/v([\w.+-]+)/install\.sh")
    downloads = _found(r"releases/download/v([\w.+-]+)/")
    images = _found(r"bulletproof-agentxdr:(\d[\w.+-]*)")
    released = _found(r"^Released: \*\*([^*]+)\*\*")
    for name, found in (("install.sh download", installs), ("image tag", images), ("Released line", released)):
        assert any(f == "README.md" for f, _ in found), f"README has no {name}"
    stale = sorted({(f, v) for f, v in downloads + images + released if v != __version__})
    assert not stale, f"these name a release other than {__version__}: {stale}"


# Not passed by the standalone compose file. The data paths live on the /data volume
# and are set by the Dockerfile. The Memgraph settings need the optional `memgraph`
# extra (the neo4j driver), which the standalone image does not install.
_CONTAINER_ONLY = {"AGENTXDR_DATA_DIR", "AGENTXDR_TOKENS_FILE",
                   "AGENTXDR_MEMGRAPH_URI", "AGENTXDR_MEMGRAPH_USER", "AGENTXDR_MEMGRAPH_PASSWORD"}


def _compose_environments():
    import yaml
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0]
    return [yaml.safe_load(t)["services"]["agentxdr"]["environment"]
            for t in ((ROOT / "compose.yaml").read_text(), embedded)]


def test_compose_passes_every_setting_the_config_reads():
    # Compose reads the settings file beside it for interpolation only, so a setting the
    # environment block does not name never reaches AgentXDR: AGENTXDR_MODE=enforce there
    # did nothing and AgentXDR stayed in shadow. Every setting Config.from_env reads is passed.
    source = (ROOT / "src" / "agentxdr" / "config.py").read_text()
    read = {f"AGENTXDR_{n}" for n in re.findall(r'_env\("([A-Z_]+)"', source)} - _CONTAINER_ONLY
    assert "AGENTXDR_MODE" in read
    for env in _compose_environments():
        missing = sorted(read - set(env))
        assert not missing, f"compose does not pass {missing}"
        assert not _CONTAINER_ONLY & set(env)


# Defaults compose must fill in itself: an image older than the empty-is-unset _env
# (0.4.5 and before) would get "" and fail (float("")) or run with an empty model.
_COMPOSE_DEFAULTS = {"AGENTXDR_FEED_INTERVAL_S": "5", "AGENTXDR_JUDGE_TIMEOUT_S": "20",
                     "AGENTXDR_JUDGE_MODEL": "llama3.2", "AGENTXDR_ALERT_THRESHOLD": "high"}


def test_compose_resolves_the_old_name_and_leaves_mode_blank():
    # Compose reads the settings file itself, so it must resolve the pre-0.4.0 AGENTDR_
    # name there: the container never sees that file. MODE has no compose default, so an
    # AGENTDR_MODE=enforce supplied another way (env_file, an override) is not masked by
    # AGENTXDR_MODE=shadow; empty counts as unset and _env falls back to it.
    for env in _compose_environments():
        for var, value in env.items():
            old = "AGENTDR_" + var.removeprefix("AGENTXDR_")
            assert value == f"${{{var}:-${{{old}:-{_COMPOSE_DEFAULTS.get(var, '')}}}}}", (var, value)
        assert env["AGENTXDR_MODE"] == "${AGENTXDR_MODE:-${AGENTDR_MODE:-}}"


def test_compose_defaults_match_the_config_defaults(monkeypatch):
    from agentxdr.config import Config
    for var in list(_compose_environments()[0]) + ["AGENTDR_" + v[9:] for v in _compose_environments()[0]]:
        monkeypatch.delenv(var, raising=False)
    cfg = Config.from_env()
    assert (str(int(cfg.feed_interval_s)), str(int(cfg.judge_timeout_s)), cfg.judge_model, cfg.alert_threshold) \
        == tuple(_COMPOSE_DEFAULTS[k] for k in ("AGENTXDR_FEED_INTERVAL_S", "AGENTXDR_JUDGE_TIMEOUT_S",
                                                 "AGENTXDR_JUDGE_MODEL", "AGENTXDR_ALERT_THRESHOLD"))


def test_a_setting_compose_passes_blank_falls_back_to_the_old_name_then_the_default(monkeypatch):
    from agentxdr.config import Config
    blank = {var: "" for var in _compose_environments()[0]}
    for var, value in blank.items():
        monkeypatch.setenv(var, value)
        monkeypatch.delenv("AGENTDR_" + var.removeprefix("AGENTXDR_"), raising=False)
    cfg = Config.from_env()
    assert (cfg.mode, cfg.judge_model, cfg.alert_threshold) == ("shadow", "llama3.2", "high")
    assert (cfg.feed_interval_s, cfg.judge_timeout_s, cfg.broker_url) == (5.0, 20.0, None)
    monkeypatch.setenv("AGENTDR_MODE", "enforce")
    assert Config.from_env().mode == "enforce"
