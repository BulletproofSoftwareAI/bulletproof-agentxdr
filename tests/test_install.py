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


def _compose_services():
    import yaml
    script = (ROOT / "install.sh").read_text()
    embedded = script.split("cat > compose.yaml <<'COMPOSE'\n", 1)[1].split("\nCOMPOSE\n", 1)[0]
    return [yaml.safe_load(t)["services"]["agentxdr"] for t in ((ROOT / "compose.yaml").read_text(), embedded)]


def test_compose_loads_the_settings_file_into_the_container():
    # Compose reads the settings file beside it for interpolation only, so before 0.4.6 a
    # setting the environment block did not name never reached AgentXDR:
    # AGENTXDR_MODE=enforce there did nothing and AgentXDR stayed in shadow. Loading the
    # file as an env_file delivers every setting as written, old AGENTDR_ names included.
    for svc in _compose_services():
        assert svc["env_file"] == [{"path": ".env", "required": False}]


def test_install_refuses_a_compose_too_old_for_env_file_required():
    script = (ROOT / "install.sh").read_text()
    assert "docker compose version --short" in script
    assert "2.24 or later is needed" in script


def test_compose_leaves_mode_and_timings_to_the_env_files():
    # An environment entry beats every env_file, even with no value, so listing these would
    # mask an AGENTXDR_MODE=enforce (or a custom interval) that a deployment supplies in a
    # service env_file of its own, as 0.4.5 allowed: enforcement would silently stop.
    for svc in _compose_services():
        env = svc["environment"]
        for var in ("AGENTXDR_MODE", "AGENTDR_MODE", "AGENTXDR_FEED_INTERVAL_S", "AGENTXDR_JUDGE_TIMEOUT_S"):
            assert var not in env, var


def test_compose_environment_is_unchanged_from_0_4_5():
    # The entries 0.4.5 listed keep their precedence; 0.4.6 changes delivery, not them.
    for svc in _compose_services():
        assert set(svc["environment"]) == {
            "AGENTXDR_JUDGE_URL", "AGENTXDR_JUDGE_MODEL", "AGENTXDR_BROKER_URL", "AGENTXDR_BROKER_TOKEN",
            "AGENTXDR_BROKER_CONTAIN_TOKEN", "AGENTXDR_ROUTER_URL", "AGENTXDR_ROUTER_TOKEN",
            "AGENTXDR_ALERT_THRESHOLD", "AGENTXDR_ALERT_WEBHOOK", "AGENTXDR_ALERT_WEBHOOK_TOKEN",
            "AGENTXDR_DATA_DIR", "AGENTXDR_TOKENS_FILE", "AGENTXDR_MEMGRAPH_URI", "AGENTDR_MEMGRAPH_URI"}


def test_an_empty_setting_falls_back_to_the_old_name_then_the_default(monkeypatch):
    from agentxdr.config import Config
    for name in ("MODE", "FEED_INTERVAL_S", "JUDGE_TIMEOUT_S", "JUDGE_MODEL"):
        monkeypatch.setenv("AGENTXDR_" + name, "")
        monkeypatch.delenv("AGENTDR_" + name, raising=False)
    cfg = Config.from_env()
    assert (cfg.mode, cfg.feed_interval_s, cfg.judge_timeout_s, cfg.judge_model) == ("shadow", 5.0, 20.0, "llama3.2")
    monkeypatch.setenv("AGENTDR_MODE", "enforce")
    assert Config.from_env().mode == "enforce"




def test_compose_pins_the_data_paths_and_memgraph_off_over_the_env_file():
    # The env_file delivers whatever the settings file holds; an AGENTXDR_DATA_DIR there
    # would put the node key in the container's tmpfs and lose it. environment: wins.
    for svc in _compose_services():
        env = svc["environment"]
        assert env["AGENTXDR_DATA_DIR"] == "/data"
        assert env["AGENTXDR_TOKENS_FILE"] == "/data/tokens.yaml"
        assert env["AGENTXDR_MEMGRAPH_URI"] == ""
        assert env["AGENTDR_MEMGRAPH_URI"] == ""


def _path_check(tmp_path, env, existing=True):
    # Runs the installer's path check with `docker compose run` stood in for by running the
    # probe under `env`, which is what the current container would see.
    import os
    import subprocess
    script = (ROOT / "install.sh").read_text()
    block = script.split("# BEGIN path-check\n", 1)[1].split("# END path-check\n", 1)[0]
    if existing:
        (tmp_path / "compose.yaml").write_text("services: {}\n")
    fake = 'docker() { for a; do s=$a; done; sh -c "$s"; }\n'
    prog = "die() { printf 'install.sh: %s\\n' \"$*\" >&2; exit 1; }\nHOME_DIR=.\n" + fake + block
    clean = {k: v for k, v in os.environ.items() if "DATA_DIR" not in k and "TOKENS_FILE" not in k}
    return subprocess.run(["sh", "-c", prog], cwd=tmp_path, capture_output=True, text=True, env={**clean, **env})


def test_install_refuses_an_upgrade_that_would_move_the_node_files(tmp_path):
    # Upgrading a node whose settings put its files elsewhere must not silently start a new
    # identity and ledger at /data.
    for env in ({"AGENTXDR_DATA_DIR": "/data/node"}, {"AGENTDR_DATA_DIR": "/srv/x"},
                {"AGENTXDR_TOKENS_FILE": "/tmp/t.yaml"}, {"AGENTDR_TOKENS_FILE": "/data/other.yaml"}):
        r = _path_check(tmp_path, env)
        assert r.returncode == 1, env
        assert "always live at /data" in r.stderr, env


def test_install_accepts_the_default_paths_and_a_shadowed_old_name(tmp_path):
    for env in ({}, {"AGENTXDR_DATA_DIR": "/data"}, {"AGENTXDR_DATA_DIR": "", "AGENTXDR_TOKENS_FILE": ""},
                {"AGENTXDR_TOKENS_FILE": "/data/tokens.yaml", "AGENTDR_TOKENS_FILE": "/data/old.yaml"},
                {"AGENTXDR_DATA_DIR": "/data", "AGENTDR_DATA_DIR": "/srv/old"}):
        r = _path_check(tmp_path, env)
        assert r.returncode == 0, (env, r.stderr)


def test_install_skips_the_path_check_on_a_first_install(tmp_path):
    r = _path_check(tmp_path, {"AGENTXDR_DATA_DIR": "/data/node"}, existing=False)
    assert r.returncode == 0, r.stderr
