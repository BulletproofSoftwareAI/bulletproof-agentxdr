"""AGENTXDR_STATE_ROOT: every state file must resolve onto the state root's own mount."""
import os

import pytest

from agentxdr import config as cfg
from agentxdr.cli import main
from agentxdr.config import Config, check_state_root


def _paths(data, tokens=None):
    data = os.fspath(data)
    return {"data folder": data, "node key": os.path.join(data, "node.key"),
            "privacy key": os.path.join(data, "privacy.key"), "ledger": os.path.join(data, "ledger.db"),
            "tokens file": os.fspath(tokens) if tokens else os.path.join(data, "tokens.yaml")}


def test_paths_under_the_root_pass_including_a_subfolder_that_does_not_exist_yet(tmp_path):
    check_state_root(str(tmp_path), _paths(tmp_path))
    check_state_root(str(tmp_path), _paths(tmp_path / "node" / "new"))


def test_a_path_outside_the_root_is_refused(tmp_path):
    (tmp_path / "root").mkdir()
    with pytest.raises(ValueError, match="outside"):
        check_state_root(str(tmp_path / "root"), _paths(tmp_path / "elsewhere"))


def test_a_lookalike_prefix_is_refused(tmp_path):
    (tmp_path / "data").mkdir()
    with pytest.raises(ValueError, match="outside"):
        check_state_root(str(tmp_path / "data"), _paths(tmp_path / "data2"))


def test_a_symlink_out_of_the_root_is_refused_even_through_missing_folders(tmp_path):
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir(); out.mkdir()
    (root / "link").symlink_to(out)
    with pytest.raises(ValueError, match="outside"):
        check_state_root(str(root), _paths(root, tokens=root / "link" / "new" / "tokens.yaml"))


def test_a_state_file_symlinked_out_of_the_root_is_refused(tmp_path):
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir(); out.mkdir()
    (root / "ledger.db").symlink_to(out / "ledger.db")
    with pytest.raises(ValueError, match="ledger resolves"):
        check_state_root(str(root), _paths(root))


def test_a_relative_path_is_resolved_from_the_working_folder(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir(); (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    check_state_root(str(tmp_path / "data"), _paths("../data/node"))
    with pytest.raises(ValueError, match="outside"):
        check_state_root(str(tmp_path / "data"), _paths(".agentxdr"))


def test_a_line_break_in_a_path_is_refused(tmp_path):
    with pytest.raises(ValueError, match="line break"):
        check_state_root(str(tmp_path), _paths(tmp_path, tokens=str(tmp_path / "tokens.yaml") + "\n"))


def test_a_folder_on_another_mount_under_the_root_is_refused(tmp_path, monkeypatch):
    (tmp_path / "runtime").mkdir()
    real = cfg._device
    other = str(tmp_path / "runtime")
    monkeypatch.setattr(cfg, "_mount_points", lambda: None)  # the device-number fallback
    monkeypatch.setattr(cfg, "_device", lambda p: -1 if p == other else real(p))
    with pytest.raises(ValueError, match="different mount"):
        check_state_root(str(tmp_path), _paths(tmp_path / "runtime"))


def test_no_root_means_no_check(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTXDR_STATE_ROOT", raising=False)
    monkeypatch.delenv("AGENTDR_STATE_ROOT", raising=False)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "anywhere"))
    Config.from_env().check_state_paths()


def test_init_refuses_to_start_off_the_state_root(tmp_path, monkeypatch, capsys):
    (tmp_path / "data").mkdir()
    monkeypatch.setenv("AGENTXDR_STATE_ROOT", str(tmp_path / "data"))
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "tmpfs"))
    assert main(["init", "node"]) == 2
    assert "outside" in capsys.readouterr().err
    assert not (tmp_path / "tmpfs").exists()


def test_the_image_sets_the_state_root_to_its_volume():
    from pathlib import Path
    dockerfile = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text()
    assert "AGENTXDR_STATE_ROOT=/data" in dockerfile and 'VOLUME ["/data"]' in dockerfile


def test_a_tokens_file_symlinked_in_from_outside_is_refused(tmp_path):
    # The token store replaces the file by renaming a sibling over the name as given, so a
    # link outside the root pointing in would leave the new tokens outside.
    root, out = tmp_path / "root", tmp_path / "out"
    root.mkdir(); out.mkdir()
    (root / "tokens.yaml").write_text("tokens: []\n")
    (out / "tokens.yaml").symlink_to(root / "tokens.yaml")
    with pytest.raises(ValueError, match="written in resolves"):
        check_state_root(str(root), _paths(root, tokens=out / "tokens.yaml"))


def test_a_mount_on_the_same_filesystem_is_told_apart_by_its_mount_point(tmp_path, monkeypatch):
    (tmp_path / "node").mkdir()
    points = ["/", str(tmp_path), str(tmp_path / "node")]
    monkeypatch.setattr(cfg, "_mount_points", lambda: points)
    with pytest.raises(ValueError, match="different mount"):
        check_state_root(str(tmp_path), _paths(tmp_path / "node"))
    check_state_root(str(tmp_path), _paths(tmp_path / "other"))


def test_mountinfo_escapes_are_decoded(monkeypatch, tmp_path):
    info = tmp_path / "mountinfo"
    info.write_text("36 35 98:0 / /data rw - ext4 /dev/x rw\n37 36 98:0 / /data/my\\040node rw - ext4 /dev/x rw\n")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(info, *a, **k) if p == "/proc/self/mountinfo" else real_open(p, *a, **k))
    assert cfg._mount_points() == ["/data", "/data/my node"]


def test_a_symlink_loop_is_refused_cleanly(tmp_path):
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    with pytest.raises(ValueError):
        check_state_root(str(tmp_path), _paths(tmp_path, tokens=tmp_path / "loop" / "tokens.yaml"))


def test_mountinfo_keeps_non_ascii_mount_names(monkeypatch, tmp_path):
    info = tmp_path / "mountinfo"
    info.write_text("36 35 98:0 / /data rw - ext4 /dev/x rw\n37 36 98:0 / /data/caf\u00e9 rw - ext4 /dev/x rw\n", encoding="utf-8")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(info, *a, **k) if p == "/proc/self/mountinfo" else real_open(p, *a, **k))
    assert cfg._mount_points() == ["/data", "/data/caf\u00e9"]


def test_a_parent_with_a_link_then_dotdot_is_resolved_as_the_os_does(tmp_path, monkeypatch):
    root, out = tmp_path / "root", tmp_path / "out" / "deep"
    root.mkdir(); out.mkdir(parents=True)
    (root / "link").symlink_to(out)
    # root/link/../tokens.yaml is out/tokens.yaml to the OS, not root/tokens.yaml
    with pytest.raises(ValueError, match="outside"):
        check_state_root(str(root), _paths(root, tokens=str(root / "link" / ".." / "tokens.yaml")))


def test_the_token_store_ignores_a_planted_tmp_link(tmp_path):
    from agentxdr.auth import add_token
    out = tmp_path / "out"
    out.mkdir()
    store = tmp_path / "tokens.yaml"
    (tmp_path / "tokens.yaml.tmp").symlink_to(out / "stolen.yaml")
    add_token(store, "collector", ["ingest"])
    assert store.is_file() and not store.is_symlink()
    assert not (out / "stolen.yaml").exists()
    assert oct(store.stat().st_mode & 0o777) == "0o600"


def test_the_feed_cursor_ignores_a_planted_tmp_link(tmp_path):
    # Codex round 3 on 0.4.8: _save() wrote a fixed "feeds.tmp" sibling, so a link planted
    # there sent cursor writes off the volume.
    from agentxdr.collector.feeds import FeedPuller
    out = tmp_path / "out"
    out.mkdir()
    state = tmp_path / "feeds.json"
    (tmp_path / "feeds.tmp").symlink_to(out / "stolen.json")
    puller = FeedPuller(lambda event: None, state)
    puller._cursors["broker"] = 3
    puller._save()
    assert state.is_file() and not state.is_symlink() and state.read_text() == '{"broker": 3}'
    assert not (out / "stolen.json").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["feeds.json", "feeds.tmp", "out"]


def test_the_feed_cursor_temp_file_is_removed_when_the_write_fails(tmp_path, monkeypatch):
    from agentxdr.collector import feeds
    puller = feeds.FeedPuller(lambda event: None, tmp_path / "feeds.json")
    puller._cursors["broker"] = 3

    def full(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(feeds.os, "replace", full)
    with pytest.raises(OSError):
        puller._save()
    assert list(tmp_path.iterdir()) == []


def test_state_temp_files_are_made_in_the_folder_the_os_writes_to(tmp_path, monkeypatch):
    # mkstemp applies abspath to dir=, which collapses root/link/.. to root while the OS
    # (and the state-root check) resolve it to the link's parent: pass the real folder.
    from agentxdr.auth import add_token
    from agentxdr.collector.feeds import FeedPuller
    root, out = tmp_path / "root", tmp_path / "out" / "deep"
    root.mkdir(); out.mkdir(parents=True)
    (root / "link").symlink_to(out)
    real_replace, moved = os.replace, []
    monkeypatch.setattr(os, "replace", lambda src, dst: (moved.append(src), real_replace(src, dst))[1])
    add_token(str(root / "link" / ".." / "tokens.yaml"), "collector", ["ingest"])
    puller = FeedPuller(lambda event: None, root / "link" / ".." / "feeds.json")
    puller._cursors["broker"] = 1
    puller._save()
    assert [os.path.dirname(src) for src in moved] == [str(out.parent.resolve())] * 2
    assert (out.parent / "tokens.yaml").is_file() and (out.parent / "feeds.json").is_file()


def test_mountinfo_decodes_mount_names_that_are_not_utf8(monkeypatch, tmp_path):
    # Codex round 3 on 0.4.8: a strict UTF-8 read of mountinfo raised on one such name,
    # anywhere on the host, and stopped the check.
    info = tmp_path / "mountinfo"
    info.write_bytes(b"36 35 98:0 / /data rw - ext4 /dev/x rw\n"
                     b"37 36 98:0 / /media/caf\xe9\\040disk rw - ext4 /dev/y rw\n")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(info, *a, **k) if p == "/proc/self/mountinfo" else real_open(p, *a, **k))
    assert cfg._mount_points() == ["/data", os.fsdecode(b"/media/caf\xe9 disk")]
    check_state_root(str(tmp_path), _paths(tmp_path))


def test_the_uvicorn_factory_runs_the_state_root_check_before_opening_state(tmp_path, monkeypatch):
    # agentxdr.server:build_app started as a Uvicorn factory never goes through cli.main.
    from agentxdr.server import build_app
    (tmp_path / "data").mkdir()
    monkeypatch.setenv("AGENTXDR_STATE_ROOT", str(tmp_path / "data"))
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "tmpfs"))
    with pytest.raises(ValueError, match="outside"):
        build_app()
    with pytest.raises(ValueError, match="outside"):
        build_app(Config.from_env())
    assert not (tmp_path / "tmpfs").exists()
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "data" / "node"))
    assert build_app().state.plane.config.data_dir == tmp_path / "data" / "node"
