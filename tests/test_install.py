"""The standalone install: install.sh, compose.yaml and the Dockerfile agree with the package."""

import re
from pathlib import Path

import pytest
import yaml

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


def test_release_scans_every_platform_before_it_pushes_any():
    """Each platform of the push is built, loaded and scanned by the same rule first; none can be skipped."""
    steps = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]["image"]["steps"]

    def at(action):
        return [i for i, s in enumerate(steps) if s.get("uses", "").startswith(action + "@")]

    builds = at("docker/build-push-action")
    pushes = [i for i in builds if steps[i]["with"].get("push")]
    assert len(pushes) == 1
    push = pushes[0]
    assert all(not re.search(r"docker push|--push", s.get("run", "")) for s in steps)
    assert at("docker/login-action")[0] > max(at("aquasecurity/trivy-action"))

    scanned = []
    for i in at("aquasecurity/trivy-action"):
        scan = dict(steps[i]["with"])
        ref = scan.pop("image-ref")
        assert scan == {"severity": "HIGH,CRITICAL", "ignore-unfixed": True, "exit-code": "1"}
        built = [b for b in builds if b < i and steps[b]["with"].get("tags") == ref]
        assert len(built) == 1, f"{ref} is not built exactly once before its scan"
        build = steps[built[0]]["with"]
        # Apart from where the result goes and what describes it, both builds have the same inputs.
        output = {"load", "push", "tags", "labels", "platforms", "provenance"}
        same = [{k: v for k, v in b.items() if k not in output} for b in (build, steps[push]["with"])]
        assert build["load"] is True and same[0] == same[1]
        assert at("docker/setup-qemu-action")[0] < built[0] and i < push
        for step in (steps[built[0]], steps[i], steps[push]):
            assert "if" not in step and "continue-on-error" not in step
        scanned.append(build["platforms"])
    assert sorted(scanned) == sorted(steps[push]["with"]["platforms"].split(","))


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
        for var in ("AGENTXDR_MODE", "AGENTDR_MODE", "AGENTXDR_FEED_INTERVAL_S", "AGENTXDR_JUDGE_TIMEOUT_S", "AGENTXDR_JUDGE_NUM_CTX"):
            assert var not in env, var


def test_compose_environment_keeps_its_listed_entries():
    # The entries 0.4.5 listed keep their precedence; 0.4.6 changes delivery, not them.
    for svc in _compose_services():
        assert set(svc["environment"]) == {
            "AGENTXDR_JUDGE_URL", "AGENTXDR_JUDGE_MODEL", "AGENTXDR_BROKER_URL", "AGENTXDR_BROKER_TOKEN",
            "AGENTXDR_BROKER_CONTAIN_TOKEN", "AGENTXDR_COMPOSE_MODE", "AGENTXDR_COMPOSE_OLD_MODE", "AGENTXDR_ROUTER_URL", "AGENTXDR_ROUTER_TOKEN",
            "AGENTXDR_ALERT_THRESHOLD", "AGENTXDR_ALERT_WEBHOOK", "AGENTXDR_ALERT_WEBHOOK_TOKEN",
            "AGENTXDR_MEMGRAPH_URI", "AGENTDR_MEMGRAPH_URI"}


def test_compose_hides_no_old_name_behind_a_default(monkeypatch):
    # An entry with a default of its own always reaches the container, so the app never looked
    # at the pre-0.4.0 name in the settings file. Empty = the old name, then the app's default.
    from agentxdr.config import Config
    for svc in _compose_services():
        for name in ("AGENTDR_JUDGE_MODEL", "AGENTDR_ALERT_THRESHOLD"):
            monkeypatch.delenv(name, raising=False)
        for name, value in svc["environment"].items():  # as Compose fills it in when nothing is set
            monkeypatch.setenv(name, re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", value))
        cfg = Config.from_env()
        assert (cfg.judge_model, cfg.alert_threshold) == ("llama3.2", "high")
        monkeypatch.setenv("AGENTDR_JUDGE_MODEL", "old-name")
        monkeypatch.setenv("AGENTDR_ALERT_THRESHOLD", "low")
        cfg = Config.from_env()
        assert (cfg.judge_model, cfg.alert_threshold) == ("old-name", "low")


def test_an_empty_setting_falls_back_to_the_old_name_then_the_default(monkeypatch):
    from agentxdr.config import Config
    # Not the mode: an emptied one is refused when another place sets it (tests/test_compose_mode.py).
    for name in ("FEED_INTERVAL_S", "JUDGE_TIMEOUT_S", "JUDGE_NUM_CTX", "JUDGE_MODEL"):
        monkeypatch.setenv("AGENTXDR_" + name, "")
        monkeypatch.delenv("AGENTDR_" + name, raising=False)
    cfg = Config.from_env()
    assert (cfg.feed_interval_s, cfg.judge_timeout_s, cfg.judge_num_ctx, cfg.judge_model) == (5.0, 20.0, 8192, "llama3.2")
    monkeypatch.setenv("AGENTDR_JUDGE_MODEL", "old-name")
    assert Config.from_env().judge_model == "old-name"


def _path_check(tmp_path, env):
    # Runs the installer's path check with `docker compose run` stood in for by running the
    # probe under `env`, which is what the pinned, verified image would see.
    import os
    import subprocess
    script = (ROOT / "install.sh").read_text()
    block = script.split("# BEGIN path-check\n", 1)[1].split("# END path-check\n", 1)[0]
    fake = 'docker() { for a; do s=$a; done; sh -c "$s"; }\n'
    prog = "die() { printf 'install.sh: %s\\n' \"$*\" >&2; exit 1; }\n" + fake + block + 'echo "D=$D T=$T"\n'
    clean = {k: v for k, v in os.environ.items() if "DATA_DIR" not in k and "TOKENS_FILE" not in k}
    image = {"AGENTXDR_DATA_DIR": "/data"}  # the image's own default
    return subprocess.run(["sh", "-c", prog], cwd=tmp_path, capture_output=True, text=True,
                          env={**clean, **image, **env})


def test_install_refuses_node_files_off_the_data_volume(tmp_path):
    for env in ({"AGENTXDR_DATA_DIR": "/tmp/agentxdr"}, {"AGENTXDR_DATA_DIR": ""},
                {"AGENTXDR_DATA_DIR": "", "AGENTDR_DATA_DIR": "/srv/x"},
                {"AGENTXDR_TOKENS_FILE": "/tmp/t.yaml"}, {"AGENTDR_TOKENS_FILE": "/etc/t.yaml"},
                {"AGENTXDR_DATA_DIR": "/data/../etc"}):
        r = _path_check(tmp_path, env)
        assert r.returncode == 1, env
        assert "not on the agentxdr-data volume" in r.stderr, env


def test_install_keeps_whatever_the_node_uses_on_the_volume(tmp_path):
    # No path is pinned: an upgrade keeps the node's own folder, so nothing is stranded.
    for env, want in (({}, "D=/data T=/data/tokens.yaml"),
                      ({"AGENTXDR_DATA_DIR": "/data/node"}, "D=/data/node T=/data/node/tokens.yaml"),
                      ({"AGENTXDR_DATA_DIR": "/data/"}, "D=/data"),
                      ({"AGENTXDR_TOKENS_FILE": "/data/operator.yaml"}, "D=/data T=/data/operator.yaml"),
                      ({"AGENTXDR_TOKENS_FILE": "", "AGENTDR_TOKENS_FILE": "/data/old.yaml"},
                       "D=/data T=/data/old.yaml")):
        r = _path_check(tmp_path, env)
        assert r.returncode == 0, (env, r.stderr)
        assert want in r.stdout, (env, r.stdout)


def test_compose_pins_no_node_path():
    for svc in _compose_services():
        for var in ("AGENTXDR_DATA_DIR", "AGENTXDR_TOKENS_FILE", "AGENTDR_DATA_DIR", "AGENTDR_TOKENS_FILE"):
            assert var not in svc["environment"], var


def test_install_checks_paths_with_the_verified_image_and_never_inits_over_files():
    script = (ROOT / "install.sh").read_text()
    check = script.index("# BEGIN path-check")
    assert script.index("cosign verify") < script.index("docker compose pull --quiet") < check
    key = script.index('test -f "$1/node' + '.key"')
    assert script.index("-c 'test -f \"$1\"' sh \"$T\"", key) < script.index("find /data -mindepth 1")
    guard = script.index("find /data -mindepth 1")
    init = script.rindex("init_node '")  # the first-start call; the function runs `agentxdr init node`
    assert check < key < guard < init
    assert "Not starting a new identity over them" in script


def test_install_refuses_a_multi_line_path_setting(tmp_path):
    r = _path_check(tmp_path, {"AGENTXDR_DATA_DIR": "/data/a\n/data/b"})
    assert r.returncode == 1
    assert "more than one line" in r.stderr


def _probe(cwd, data, tokens=None):
    """What the installer's probe prints for these settings, run in ``cwd``: (data folder, tokens file)."""
    import os
    import subprocess
    probe = (ROOT / "install.sh").read_text().split("NODE_PATHS='", 1)[1].split("'\n", 1)[0]
    env = {"PATH": os.environ["PATH"], "AGENTXDR_DATA_DIR": str(data), **({"AGENTXDR_TOKENS_FILE": str(tokens)} if tokens else {})}
    r = subprocess.run(["sh", "-c", probe], cwd=cwd, capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == 0 and not r.stderr, r.stderr
    return tuple(r.stdout.splitlines())


def test_install_follows_symlinks_inside_the_container(tmp_path):
    # The probe resolves paths where the app runs, so a symlink out of the volume is caught,
    # also when folders behind it, or its own target, are not there yet.
    base = tmp_path.resolve()
    vol, out = base / "vol", base / "out"
    vol.mkdir(); out.mkdir()
    (vol / "export").symlink_to(out)
    (vol / "later").symlink_to(out / "not" / "yet")
    (vol / "up").symlink_to("../out/new")
    (vol / "here").symlink_to("node")
    (vol / "chain").symlink_to("later")
    for given, want in (("export", out), ("export/new", out / "new"), ("export/new/deep", out / "new" / "deep"),
                        ("later", out / "not" / "yet"), ("later/", out / "not" / "yet"), ("later/x", out / "not" / "yet" / "x"),
                        ("chain/x", out / "not" / "yet" / "x"), ("up/x", out / "new" / "x"), ("here/x", vol / "node" / "x"),
                        ("new/node", vol / "new" / "node"), ("", vol), ("with space/x", vol / "with space" / "x")):
        assert _probe(base, f"{vol}/{given}") == (str(want), str(want / "tokens.yaml")), given
        assert _probe(base, vol, f"{vol}/{given}/t.yaml") == (str(vol), str(want / "t.yaml")), given


def test_install_resolves_a_relative_path_through_a_missing_folder(tmp_path):
    base = tmp_path.resolve()
    (base / "app").mkdir(); (base / "data").mkdir()
    assert _probe(base / "app", "../data/new/node") == (f"{base}/data/new/node", f"{base}/data/new/node/tokens.yaml")
    assert _probe(base / "app", "node/new")[0] == f"{base}/app/node/new"
    assert _probe(base, "/") == ("/", "/tokens.yaml")  # not empty, which has a message of its own


def test_install_refuses_a_loop_of_links(tmp_path):
    (tmp_path / "a").symlink_to("b")
    (tmp_path / "b").symlink_to("a")
    said = _probe(tmp_path, tmp_path / "a" / "x")
    assert all(s.startswith("a loop of links at ") for s in said)  # not a path under /data: refused
    r = _path_check(tmp_path, {"AGENTXDR_DATA_DIR": str(tmp_path / "a" / "x")})
    assert r.returncode == 1 and "a loop of links" in r.stderr


def test_install_creates_missing_tokens_for_an_existing_node():
    script = (ROOT / "install.sh").read_text()
    assert "Existing node found, but no tokens file at" in script


def test_install_restarts_the_service_after_creating_tokens():
    # The service loads its tokens at startup, so newly printed tokens only work once it is
    # recreated; a plain `up -d` would leave the old container running.
    script = (ROOT / "install.sh").read_text()
    assert "NEW_TOKENS=1" in script
    assert 'if [ "${NEW_TOKENS:-}" = 1 ]; then docker compose up -d --force-recreate' in script


def test_compose_keeps_memgraph_off_for_the_stock_image():
    # The stock image has no neo4j driver, so a Memgraph URI from .env must not reach it.
    for svc in _compose_services():
        assert svc["environment"]["AGENTXDR_MEMGRAPH_URI"] == ""
        assert svc["environment"].get("AGENTDR_MEMGRAPH_URI") == ""  # the pre-0.4.0 name does the same


DOCKER_STUB = '''#!{python}
# Stands in for `docker compose` as install.sh calls it. The data volume is $FAKE_DATA:
# programs run with --entrypoint sh see it at /data. `init node` creates the node and
# prints tokens the way the app does.
import json, os, subprocess, sys
args, data = sys.argv[1:], os.environ["FAKE_DATA"]
log = open(os.environ["FAKE_LOG"], "a")
assert args[0] == "compose", args
args = args[1:]
if args[0] == "version":
    print("2.29.1" if "--short" in args else "Docker Compose version v2.29.1")
    sys.exit(0)
log.write(" ".join(args) + "\\n")
if args[0] in ("pull", "up"):
    sys.exit(1 if args[0] == "pull" and os.environ.get("FAKE_PULL_FAILS") else 0)
assert args[0] == "run", args
args, entrypoint = args[1:], None
while args[0] != "agentxdr":
    if args[0] == "--entrypoint":
        entrypoint, args = args[1], args[2:]
    else:
        args = args[1:]
args = args[1:]
if entrypoint is None:
    assert args == ["init", "node"], args
    os.makedirs(data, exist_ok=True)
    for name in ("node.key", "tokens.yaml"):
        open(os.path.join(data, name), "w").close()
    print("created node key at /data/node.key")
    print("tokens (shown once, stored only as hashes):")
    print("  collector  [ingest]    adr_COLLECTOR_TOKEN")
    print("  operator   [operator]  adr_OPERATOR_TOKEN")
    sys.exit(0)
if entrypoint == "python":  # the settings check: the app's own code, with the container's settings
    if os.environ.get("FAKE_CHECK_FAILS"):
        sys.exit(125)
    sys.exit(subprocess.run([sys.executable, *args], env={{**os.environ, **json.loads(os.environ["FAKE_SETTINGS"])}}).returncode)
assert entrypoint == "sh" and args[0] == "-c", args
to_fake = lambda s: s.replace("/data", data)
env = {{**os.environ, "AGENTXDR_DATA_DIR": "/data"}}  # the image's own default
sys.exit(subprocess.run(["sh", "-c", to_fake(args[1]), *map(to_fake, args[2:])], env=env).returncode)
'''


def _install(tmp_path, *args, data=None, settings=None, check_fails=False, pull_fails=False, home=None):
    """Runs install.sh end to end against stub `docker` and `curl`; the volume is ``data``."""
    import json
    import os
    import subprocess
    import sys
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    (stubs / "docker").write_text(DOCKER_STUB.format(python=sys.executable))
    (stubs / "curl").write_text("#!/bin/sh\nexit 0\n")
    for stub in ("docker", "curl"):
        (stubs / stub).chmod(0o755)
    if data is None:  # an empty volume, as Docker creates it
        data = tmp_path / "volume"
        data.mkdir(exist_ok=True)
    log = tmp_path / "docker.log"
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTXDR_", "AGENTDR_"))}
    env = {**clean, "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path),
           "AGENTXDR_HOME": str(home or tmp_path / "home"), "AGENTXDR_SKIP_VERIFY": "1",
           "FAKE_DATA": str(data), "FAKE_LOG": str(log), "PYTHONPATH": str(ROOT / "src"),
           "FAKE_SETTINGS": json.dumps(settings or {}), **({"FAKE_CHECK_FAILS": "1"} if check_fails else {}),
           **({"FAKE_PULL_FAILS": "1"} if pull_fails else {})}
    r = subprocess.run(["sh", str(ROOT / "install.sh"), *args], cwd=tmp_path, capture_output=True,
                       text=True, env=env)
    return r, (log.read_text() if log.exists() else "")


TWO_MODES = {"AGENTXDR_COMPOSE_MODE": "enforce", "AGENTXDR_MODE": "shadow"}


def _existing_node(tmp_path):
    data = tmp_path / "volume"
    data.mkdir()
    for name in ("node.key", "tokens.yaml"):
        (data / name).touch()
    home = tmp_path / "home"
    home.mkdir()
    (home / "compose.yaml").write_text("# the old version's file\n")
    return data, home


def test_install_stops_on_two_modes_and_leaves_the_old_version_running(tmp_path):
    data, home = _existing_node(tmp_path)
    r, log = _install(tmp_path, data=data, settings=TWO_MODES)
    assert r.returncode == 1
    # The line the node itself would write, and nothing touched: no `up`, the old compose file back.
    assert "error: two different modes: AGENTXDR_MODE is enforce (in front of the compose command" in r.stderr
    assert "nothing was changed" in r.stderr
    assert not [l for l in log.splitlines() if l.startswith("up") or "init node" in l], log
    assert (home / "compose.yaml").read_text() == "# the old version's file\n"
    assert sorted(p.name for p in home.iterdir()) == ["compose.yaml"]
    # Put right, the same command goes through.
    r, log = _install(tmp_path, data=data, settings={"AGENTXDR_COMPOSE_MODE": "enforce", "AGENTXDR_MODE": "enforce"})
    assert r.returncode == 0 and "up -d" in log, r.stderr
    assert "AGENTXDR_COMPOSE_MODE" in (home / "compose.yaml").read_text()
    assert sorted(p.name for p in home.iterdir()) == ["compose.yaml"]


def test_install_puts_the_old_compose_file_back_on_every_exit_before_the_check_passed(tmp_path):
    # The first run breaks off at the pull; the second is refused. Neither may cost the old file.
    data, home = _existing_node(tmp_path)
    for kw in ({"pull_fails": True}, {"settings": TWO_MODES}):
        r, log = _install(tmp_path, data=data, **kw)
        assert r.returncode != 0
        assert (home / "compose.yaml").read_text() == "# the old version's file\n", kw
        assert sorted(p.name for p in home.iterdir()) == ["compose.yaml"]
        assert not [l for l in log.splitlines() if l.startswith("up")]


def test_install_keeps_a_linked_compose_file_a_link(tmp_path):
    data, home = _existing_node(tmp_path)
    (home / "compose.yaml").rename(tmp_path / "real.yaml")
    (home / "compose.yaml").symlink_to(tmp_path / "real.yaml")
    r, _ = _install(tmp_path, data=data, settings=TWO_MODES)
    assert r.returncode == 1 and (home / "compose.yaml").is_symlink()
    assert (tmp_path / "real.yaml").read_text() == "# the old version's file\n"


BOTH_SHADOW = {"AGENTXDR_COMPOSE_MODE": "shadow", "AGENTXDR_MODE": "shadow"}


@pytest.mark.parametrize("line,name", [
    ("AGENTXDR_MODE=enforce", "AGENTXDR_MODE"), ("AGENTDR_MODE=enforce", "AGENTDR_MODE"),
    ('export AGENTXDR_MODE = "Enforce"  # since May', "AGENTXDR_MODE"), ("AGENTXDR_MODE='enforce'\r", "AGENTXDR_MODE"),
    ("AGENTXDR_MODE=shadow\nAGENTXDR_MODE=enforce", "AGENTXDR_MODE"),
    ("AGENTXDR_MODE=shadow\nexport AGENTXDR_MODE=enforce", "AGENTXDR_MODE"),
    ("NOTE=it's\nAGENTXDR_MODE=enforce", "AGENTXDR_MODE"), ("# it's\nAGENTXDR_MODE=enforce", "AGENTXDR_MODE"),
    ("NOTE='a\nb'\nAGENTXDR_MODE=enforce", "AGENTXDR_MODE"), ('NOTE="a\\\\"\nAGENTXDR_MODE=enforce', "AGENTXDR_MODE")])
def test_install_stops_on_a_mode_in_the_settings_file_that_compose_hides(tmp_path, line, name):
    # The override and the front of the command both say shadow, so the node never hears of enforce.
    data, home = _existing_node(tmp_path)
    (home / ("." + "env")).write_text(f"AGENTXDR_BROKER_TOKEN=do-not-print\n{line}\nOTHER_MODE=enforce\n")
    r, log = _install(tmp_path, data=data, settings=BOTH_SHADOW)
    assert r.returncode == 1 and not [l for l in log.splitlines() if l.startswith("up")], r.stderr
    assert f"error: two different modes: {name} is enforce (in .env), and the node would run in shadow" in r.stderr
    assert "do-not-print" not in r.stdout + r.stderr + log
    assert (home / "compose.yaml").read_text() == "# the old version's file\n"


@pytest.mark.parametrize("text", ["", "AGENTXDR_MODE=shadow\n", "AGENTXDR_MODE=\n", "# AGENTXDR_MODE=enforce\n",
                                  "AGENTXDR_MODE=${ELSEWHERE}\n", "MY_AGENTXDR_MODE=enforce\n",
                                  "AGENTXDR_MODE=enforce\nAGENTXDR_MODE=shadow\n",
                                  "export AGENTXDR_MODE=enforce\nAGENTXDR_MODE=shadow\n",
                                  "NOTE='first\nAGENTXDR_MODE=enforce\nlast'\n",
                                  'NOTE = "a \\" b\nAGENTXDR_MODE=enforce\n"\n'])
def test_install_goes_on_when_the_settings_file_names_no_other_mode(tmp_path, text):
    data, home = _existing_node(tmp_path)
    (home / ("." + "env")).write_text(text)
    r, log = _install(tmp_path, data=data, settings=BOTH_SHADOW)
    assert r.returncode == 0 and "up -d" in log, r.stderr


def test_install_stops_on_a_setting_only_the_start_checks(tmp_path):
    data, _ = _existing_node(tmp_path)
    r, log = _install(tmp_path, data=data, settings={"AGENTXDR_ALERT_THRESHOLD": "loud"})
    assert r.returncode == 1 and "AGENTXDR_ALERT_THRESHOLD must be low, medium or high" in r.stderr
    assert not [l for l in log.splitlines() if l.startswith("up")]


@pytest.mark.parametrize("case", ["a file links off the volume", "the tokens folder is a mount of its own"])
def test_install_stops_on_a_state_file_off_the_volume_before_the_running_node_is_replaced(tmp_path, case):
    # The path check looks at two paths only. The node refuses these at its start, which would
    # be after the old version was taken down.
    data, home = _existing_node(tmp_path)
    settings = {"AGENTXDR_STATE_ROOT": str(data), "AGENTXDR_DATA_DIR": str(data)}
    r, log = _install(tmp_path, data=data, settings=settings)
    assert r.returncode == 0 and "up -d" in log, r.stderr  # negative control
    (tmp_path / "docker.log").unlink()
    (home / "compose.yaml").write_text("# the old version's file\n")
    if case == "a file links off the volume":
        (data / "ledger.db").symlink_to(tmp_path / "ledger.db")
        said = "the ledger resolves to"
    else:  # /dev is a mount of its own on every system the tests run on
        (data / "dev").symlink_to("/dev")
        settings["AGENTXDR_TOKENS_FILE"] = str(data / "dev" / "tokens.yaml")
        said = "the tokens file resolves to /dev/tokens.yaml"
    r, log = _install(tmp_path, data=data, settings=settings)
    assert r.returncode == 1 and f"error: {said}" in r.stderr and "nothing was changed" in r.stderr, r.stderr
    assert not [l for l in log.splitlines() if l.startswith("up")], log
    assert (home / "compose.yaml").read_text() == "# the old version's file\n"


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() == 0, reason="root can write anywhere")
@pytest.mark.parametrize("case", ["no folder can be made", "the folder is a file", "the folder", "the compose file"])
def test_install_says_when_its_folder_cannot_be_written(tmp_path, case):
    home = tmp_path / "home"
    locked = {"no folder can be made": tmp_path / "locked", "the folder is a file": home, "the folder": home,
              "the compose file": home / "compose.yaml"}[case]
    if case == "no folder can be made":
        locked.mkdir()
        home = locked / "home"
    elif case == "the folder is a file":
        home.write_text("")
    else:
        home.mkdir()
    if case == "the compose file":
        locked.write_text("# the old version's file\n")
    mode = locked.stat().st_mode
    locked.chmod(0o500 if locked.is_dir() else 0o400)
    try:
        r, log = _install(tmp_path, home=home)
    finally:
        locked.chmod(mode)
    assert r.returncode == 1 and log == "", (r.stderr, log)
    last = r.stderr.strip().splitlines()[-1]
    assert last.startswith("install.sh: cannot ") and str(home) in last and last.endswith("Nothing was changed."), r.stderr


def test_a_first_install_on_two_modes_leaves_no_compose_file(tmp_path):
    r, log = _install(tmp_path, settings=TWO_MODES)
    assert r.returncode == 1 and "two different modes" in r.stderr
    assert "init node" not in log and not list((tmp_path / "home").iterdir())


def test_install_goes_on_and_says_so_when_the_settings_check_cannot_run(tmp_path):
    data, _ = _existing_node(tmp_path)
    r, log = _install(tmp_path, data=data, settings=TWO_MODES, check_fails=True)
    assert r.returncode == 0 and "up -d" in log, r.stderr
    assert "could not check the settings" in r.stderr


def test_install_prints_first_run_tokens_once_without_tokens_out(tmp_path):
    r, log = _install(tmp_path)
    assert r.returncode == 0, r.stderr
    assert "These tokens are shown ONCE" in r.stdout and "adr_OPERATOR_TOKEN" in r.stdout
    assert "run --rm --no-deps agentxdr init node" in log


def test_install_writes_first_run_tokens_to_the_tokens_out_file(tmp_path):
    # bulletproofsoftware#176: automation logs the installer's output, so with --tokens-out
    # the tokens go to a 0600 file and the output names only the file.
    r, log = _install(tmp_path, "--tokens-out", "first-run-tokens")
    assert r.returncode == 0, r.stderr
    out = tmp_path / "first-run-tokens"
    assert "adr_" not in r.stdout + r.stderr
    assert f"First-run tokens written to {out} (mode 0600)" in r.stdout
    assert "adr_COLLECTOR_TOKEN" in out.read_text() and "adr_OPERATOR_TOKEN" in out.read_text()
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    assert "run --rm --no-deps -T agentxdr init node" in log  # no terminal: plain lines in the file


def test_install_writes_new_tokens_for_an_existing_node_to_the_tokens_out_file(tmp_path):
    (tmp_path / "volume").mkdir()
    (tmp_path / "volume" / "node.key").write_text("")
    r, _ = _install(tmp_path, "--tokens-out=tokens.txt")
    assert r.returncode == 0, r.stderr
    assert "no tokens file at /data/tokens.yaml" in r.stdout and "adr_" not in r.stdout
    assert "adr_OPERATOR_TOKEN" in (tmp_path / "tokens.txt").read_text()


def test_install_writes_no_tokens_out_file_when_the_node_keeps_its_tokens(tmp_path):
    (tmp_path / "volume").mkdir()
    for name in ("node.key", "tokens.yaml"):
        (tmp_path / "volume" / name).write_text("")
    r, log = _install(tmp_path, "--tokens-out", "tokens.txt")
    assert r.returncode == 0, r.stderr
    assert "Existing node found: keeping" in r.stdout
    assert not (tmp_path / "tokens.txt").exists() and "init node" not in log


def test_install_refuses_a_tokens_out_file_or_link_that_already_exists(tmp_path):
    (tmp_path / "old").write_text("keep me\n")
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    for name in ("old", "link"):
        r, log = _install(tmp_path, "--tokens-out", name)
        assert r.returncode == 1, name
        assert "already exists; no tokens were created" in r.stderr, name
        assert "init node" not in log, name
    assert (tmp_path / "old").read_text() == "keep me\n"
    assert not (tmp_path / "elsewhere").exists()


def test_install_rejects_unknown_arguments_before_doing_anything(tmp_path):
    for args, message in ((["--token-out", "x"], "unknown option: --token-out"),
                          (["--tokens-out"], "--tokens-out needs a file name"),
                          (["--tokens-out="], "--tokens-out needs a file name"),
                          (["install"], "unknown option: install")):
        r, log = _install(tmp_path, *args)
        assert r.returncode == 1, args
        assert message in r.stderr, args
        assert log == "" and not (tmp_path / "home").exists(), args


def test_install_refuses_a_path_setting_that_ends_in_a_line_break(tmp_path):
    # #25 item 4: command substitution strips a trailing line break, so before 0.4.9 the
    # check saw "/data/node" while the app would use "/data/node\n".
    for env in ({"AGENTXDR_DATA_DIR": "/data/node\n"}, {"AGENTXDR_TOKENS_FILE": "/data/tokens.yaml\n"},
                {"AGENTXDR_DATA_DIR": "", "AGENTDR_DATA_DIR": "/data/old\n\n"}):
        r = _path_check(tmp_path, env)
        assert r.returncode == 1, env
        assert "ends in a line break" in r.stderr, env


def test_install_says_how_to_move_a_node_at_the_relative_default_onto_the_volume(tmp_path):
    # #25 item 5: an empty data dir means the app's relative default, off the volume.
    r = _path_check(tmp_path, {"AGENTXDR_DATA_DIR": ""})
    assert r.returncode == 1
    assert "app's relative default" in r.stderr
    assert "docker compose exec agentxdr sh -c 'cp -a .agentxdr/. /data/'" in r.stderr
    assert "remove AGENTXDR_DATA_DIR from .env" in r.stderr


def test_install_counts_a_file_named_only_with_line_breaks_as_holding_files(tmp_path):
    # Codex round 7 on #25: `L=$(ls -A /data)` stripped such a name to nothing, so the guard
    # saw an empty volume and would have started a new node beside the file.
    (tmp_path / "volume").mkdir()
    (tmp_path / "volume" / "\n\n").write_text("old node\n")
    r, log = _install(tmp_path)
    assert r.returncode == 1
    assert "holds files (or cannot be listed)" in r.stderr and "init node" not in log


def test_install_fails_closed_when_the_volume_cannot_be_listed(tmp_path):
    r, log = _install(tmp_path, data=tmp_path / "missing")
    assert r.returncode == 1
    assert "holds files (or cannot be listed)" in r.stderr and "init node" not in log
