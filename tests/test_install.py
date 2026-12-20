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
            assert env[var] == f"${{{var}:-}}"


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


# Paths inside the container, tied to the /data volume and set by the Dockerfile:
# an operator never sets them, and a blank value would move the node's data.
_CONTAINER_ONLY = {"AGENTXDR_DATA_DIR", "AGENTXDR_TOKENS_FILE"}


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
        for var in read:
            assert re.fullmatch(rf"\$\{{{var}:-[^}}]*\}}", env[var]), (var, env[var])


def test_compose_defaults_keep_the_config_defaults():
    for env in _compose_environments():
        assert env["AGENTXDR_MODE"] == "${AGENTXDR_MODE:-shadow}"
        assert env["AGENTXDR_FEED_INTERVAL_S"] == "${AGENTXDR_FEED_INTERVAL_S:-5}"
        assert env["AGENTXDR_JUDGE_TIMEOUT_S"] == "${AGENTXDR_JUDGE_TIMEOUT_S:-20}"
        assert not _CONTAINER_ONLY & set(env)
