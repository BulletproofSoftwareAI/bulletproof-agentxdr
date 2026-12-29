"""Any damage to a stored record, at the start of a node: every column of every kind of record in
turn, with every kind of wrong value. A node without business units starts and shows the break; one
with business units refuses in one line, unless only the signature of an earlier record is damaged,
which the records after it make up for. Neither ends in a traceback."""

import dataclasses
import os
import shutil
import sqlite3

import pytest
from fastapi.testclient import TestClient

from agentxdr import cli
from agentxdr._core import crypto
from agentxdr._core.crypto import SigningKey
from agentxdr._core.ledger import Ledger
from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app

#: The kinds a start reads back, the two of the owner check, and one of the rest.
PAYLOADS = {
    "ledger_owner": {"tenant": "default"},
    "agent_event": {"trace_id": "trc_1", "span_id": "spn_1"},
    "check": {"span_id": "spn_1"},
    "hold": {"record_id": "rec_1"},
    "detections": {"record_id": "rec_1"},
    "alert": {"alert_id": "alr_1", "trace_id": "trc_1", "severity": "high"},
    "response": {"playbook": "p", "steps": [{"action": "contain", "target": {"agent_class": "a"}, "outcome": "contained"}]},
    "memory_intent": {"state": "intended", "request_id": "req_1"},
    "verdict": {"broker_record_id": "b_1", "decision_id": "d_1"},
    "triage": {"alert_id": "alr_1", "state": "ack"},
    "case": {"event": "open", "title": "t", "alert_ids": ["alr_1"]},
}
COLUMNS = ("seq", "record_id", "ts", "kind", "body", "prev_hash", "hash", "signature")
WRONG = {
    "empty": "''", "a number": "7", "bytes": "x'fffe00'", "invalid UTF-8": "CAST(x'22fffe22' AS TEXT)",
    "not JSON": "'{\"payload\": '", "a list": "'[1]'", "null": "'null'", "no payload": "'{\"x\": 1}'",
    "payload not an object": "'{\"payload\": [1]}'", "empty payload": "'{\"payload\": {}}'",
    "wrong types": "'{\"payload\": {\"event\": \"open\", \"alert_ids\": 5, \"alert_id\": [], \"steps\": 5, \"broker_record_id\": {}, \"tenant\": 5}}'",
    "another tenant": "json_set(body, '$.payload.tenant', 'acme')",
    "deep": "'" + "[" * 5000 + "'",
}


def _kinds() -> list[str]:
    from agentxdr.respond.playbooks import MEMORY_INTENT
    return [MEMORY_INTENT if k == "memory_intent" else k for k in PAYLOADS]


def _node(folder, units: bool):
    """A node whose default ledger holds one record of each kind, and one more at the end."""
    cfg = Config(data_dir=folder, mode="shadow", broker_url=None, broker_token=None)
    folder.mkdir(parents=True)
    token = add_token(cfg.tokens_path, "all", ["auditor", "ingest"])
    if units:
        add_token(cfg.tokens_path, "acme", ["auditor"], tenant="acme")
    ledger = Ledger(cfg.ledger_path, SigningKey.load_or_create(cfg.key_path))
    for kind, payload in zip(_kinds(), PAYLOADS.values()):
        ledger.append(kind, payload)
    ledger._db.close()
    return cfg, token


def _damage(path, seq: int, column: str, value: str) -> None:
    db = sqlite3.connect(path)
    # As by an editor of the file: no trigger, no index (the start makes them again).
    for kind, name in db.execute("SELECT type, name FROM sqlite_master WHERE sql IS NOT NULL AND type IN ('index', 'trigger')").fetchall():
        db.execute(f"DROP {kind} {name}")
    db.execute(f"UPDATE records SET {column} = {value} WHERE seq = {seq}")
    db.commit()
    db.close()


def _serve(cfg, monkeypatch, capsys):
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    capsys.readouterr()
    rc, err = cli._serve(cfg, "127.0.0.1", 0), capsys.readouterr().err
    mode = "mode: shadow (the default; no place names a mode)\n"  # the one line of every start
    assert err.count(mode) == (rc == 0), err
    return rc, err.replace(mode, "")


def _cases():
    for column in COLUMNS:
        for name, value in ({"gap": "seq + 1000", "zero": "0", "negative": "-5"} if column == "seq" else WRONG).items():
            yield pytest.param(column, value, id=f"{column}-{name}")


@pytest.fixture(scope="module", params=[False, True], ids=["single tenant", "business units"])
def ready(request, tmp_path_factory):
    folder = tmp_path_factory.mktemp("ready") / "node"
    return folder, *_node(folder, request.param), request.param


@pytest.mark.parametrize("column,value", _cases())
def test_a_damaged_record_of_any_kind(ready, tmp_path, monkeypatch, capsys, column, value):
    folder, cfg, token, units = ready
    wrong = []
    for seq, kind in enumerate(PAYLOADS, 1):
        shutil.copytree(folder, tmp_path / f"n{seq}")
        cfg = dataclasses.replace(cfg, data_dir=tmp_path / f"n{seq}")
        _damage(cfg.ledger_path, seq, column, value)
        try:
            if units:
                code, err = _serve(cfg, monkeypatch, capsys)
                if column == "signature" and value != WRONG["bytes"] and seq < len(PAYLOADS):
                    # Its content is proven all the same: the next record holds its hash, and the last signature
                    # covers that. So the node starts, and only the full check names the record. A response is
                    # acted on, so it needs its own: it is left out, and the start says so.
                    told = f" 1 response record(s) are not as this node signed them and were left out: {seq}." in err
                    acted_on = kind in ("response", "memory_intent")
                    if (code, err.count("\n"), told, cli._verify_ledger(cfg)) != (0, int(acted_on), acted_on, 1):
                        wrong.append((kind, code, err[:200]))
                    continue
                if code != 2 or err.count("\n") != 1 or not err.startswith(f"error: {cfg.ledger_path}: the chain is broken"):
                    wrong.append((kind, code, err[:200]))
                continue
            client, auth = TestClient(build_app(cfg)), {"Authorization": f"Bearer {token}"}
            shown = client.get("/v1/ledger/verify", headers=auth).json()["intact"]
            sent = client.post("/v1/ingest/otel", headers=auth, json={
                "context": {"trace_id": "trc_2", "span_id": "spn_2"}, "start_time": "2026-12-20T00:00:00Z",
                "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "search", "gen_ai.agent.id": "a"}}).status_code
            checked = cli._verify_ledger(cfg)
            if shown is not False or sent != 200 or checked != 1:
                wrong.append((kind, shown, sent, checked))
        except Exception as exc:  # noqa: BLE001 - every kind is reported, not only the first
            wrong.append((kind, type(exc).__name__, str(exc)[:120]))
    assert wrong == []


def test_control_the_same_nodes_undamaged(tmp_path, monkeypatch, capsys):
    for units in (False, True):
        cfg, _ = _node(tmp_path / f"n{units}", units)
        _damage(cfg.ledger_path, 1, "ts", "ts")  # the indexes and triggers gone, nothing changed
        assert _serve(cfg, monkeypatch, capsys) == (0, "")
        assert cli._verify_ledger(cfg) == 0


def test_the_records_beside_a_damaged_one_are_still_read_back(tmp_path, capsys):
    cfg, _ = _node(tmp_path / "n", False)
    ledger = Ledger(cfg.ledger_path, SigningKey.load(cfg.key_path))
    ledger.append("triage", {"alert_id": "alr_2", "state": "ack"})
    ledger._db.close()
    _damage(cfg.ledger_path, 10, "body", WRONG["not JSON"])
    capsys.readouterr()
    plane = build_app(cfg).state.plane
    assert "1 record(s) cannot be read and were left out: 10." in capsys.readouterr().err
    assert list(plane._triage) == ["alr_2"]
    assert len(plane._cases) == 1 and plane._verdicts_seen == {"b_1"} and plane.responses.link.contained == {"a"}


@pytest.mark.parametrize("which", ["node.key", "privacy.key", "ledger.db"])
def test_init_node_with_a_file_it_cannot_use_is_one_line(tmp_path, monkeypatch, capsys, which):
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path))
    (tmp_path / which).write_text("junk " * 400)
    assert cli.main(["init", "node"]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and err.startswith("error: ") and which in err and str(tmp_path) in err, err


def test_a_key_file_is_there_whole_or_not_at_all(tmp_path, monkeypatch):
    """The write fails part-way, as on a full disk: no key file, and an earlier one is as it was."""
    real = os.fsync

    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(crypto.os, "fsync", full)
    with pytest.raises(ValueError, match="No space left"):
        SigningKey.load_or_create(tmp_path / "node.key")
    assert list(tmp_path.iterdir()) == []
    monkeypatch.setattr(crypto.os, "fsync", real)
    crypto.write_private(tmp_path / "k", b"before")
    monkeypatch.setattr(crypto.os, "fsync", full)
    with pytest.raises(OSError):
        crypto.write_private(tmp_path / "k", b"after")
    assert (tmp_path / "k").read_bytes() == b"before" and [p.name for p in tmp_path.iterdir()] == ["k"]


def _start(how, cfg, monkeypatch, capsys):
    """``(exit code, stderr)`` of ``serve`` or ``init node``."""
    if how == "serve":
        return _serve(cfg, monkeypatch, capsys)
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    capsys.readouterr()
    return cli.main(["init", "node"]), capsys.readouterr().err


@pytest.mark.parametrize("how", ["serve", "init node"])
@pytest.mark.parametrize("whose", ["the default tenant's", "a business unit's"])
def test_a_ledger_with_records_and_no_node_key_is_refused(tmp_path, monkeypatch, capsys, how, whose):
    cfg, _ = _node(tmp_path / "n", False)
    ledger = cfg.ledger_path
    if whose == "a business unit's":  # only that one was restored
        ledger = cfg.tenant_ledger_path("acme")
        ledger.parent.mkdir(parents=True)
        cfg.ledger_path.rename(ledger)
    before, kept = ledger.read_bytes(), cfg.key_path.rename(tmp_path / "kept")
    code, err = _start(how, cfg, monkeypatch, capsys)
    assert code == 2 and err.count("\n") == 1 and err.startswith("error: "), err
    assert f"{cfg.key_path} is missing, but {ledger} is not an empty ledger" in err and "restore node.key" in err
    assert not cfg.key_path.exists() and ledger.read_bytes() == before
    kept.rename(cfg.key_path)  # what the line asks for
    assert _start(how, cfg, monkeypatch, capsys) == (0, "")


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads a folder whatever its mode, and Windows has no owner")
@pytest.mark.parametrize("how", ["serve", "init node"])
@pytest.mark.parametrize("which", ["the tenants folder", "a business unit's folder"])
def test_a_folder_that_may_hold_a_ledger_and_cannot_be_read_is_refused(tmp_path, monkeypatch, capsys, how, which):
    cfg, _ = _node(tmp_path / "n", False)
    ledger = cfg.tenant_ledger_path("acme")
    ledger.parent.mkdir(parents=True)
    cfg.ledger_path.rename(ledger)
    cfg.key_path.unlink()
    closed = cfg.tenants_dir if which == "the tenants folder" else ledger.parent
    closed.chmod(0)
    try:
        code, err = _start(how, cfg, monkeypatch, capsys)
    finally:
        closed.chmod(0o700)
    assert code == 2 and err.count("\n") == 1 and err.startswith("error: "), err
    assert f"{cfg.key_path} is missing, but {closed}" in err and "cannot be read (Permission denied)" in err, err
    assert not cfg.key_path.exists()


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 0)() == 0, reason="root reads a folder whatever its mode, and Windows has no owner")
@pytest.mark.parametrize("how", ["serve", "init node"])
def test_a_tokens_file_in_a_folder_that_cannot_be_read_is_refused(tmp_path, monkeypatch, capsys, how):
    """On Python 3.12 the look for the file ended a start in a traceback; 3.14 took it as absent."""
    cfg, _ = _node(tmp_path / "n", False)
    closed = tmp_path / "closed"
    closed.mkdir()
    cfg = dataclasses.replace(cfg, tokens_file=cfg.tokens_path.rename(closed / "tokens.yaml"))
    monkeypatch.setenv("AGENTXDR_TOKENS_FILE", str(cfg.tokens_path))  # for init node
    closed.chmod(0)
    try:
        code, err = _start(how, cfg, monkeypatch, capsys)
    finally:
        closed.chmod(0o700)
    assert (code, err) == (2, f"error: tokens file {cfg.tokens_path} cannot be read: Permission denied\n")
    assert _serve(cfg, monkeypatch, capsys) == (0, "")
    cfg.tokens_path.unlink()
    code, err = _serve(cfg, monkeypatch, capsys)
    assert code == 0 and err.startswith("warning: no tokens file at"), err


@pytest.mark.parametrize("how", ["serve", "init node"])
def test_a_records_table_named_in_capitals_counts_too(tmp_path, monkeypatch, capsys, how):
    """SQLite finds a table whatever the case of its name, so the node would use this one."""
    cfg, _ = _node(tmp_path / "n", False)
    db = sqlite3.connect(cfg.ledger_path)
    db.execute("ALTER TABLE records RENAME TO records_")
    db.execute("ALTER TABLE records_ RENAME TO RECORDS")
    db.commit()
    db.close()
    cfg.key_path.unlink()
    code, err = _start(how, cfg, monkeypatch, capsys)
    assert code == 2 and f"{cfg.ledger_path} is not an empty ledger" in err, err
    assert not cfg.key_path.exists()


@pytest.mark.parametrize("how", ["serve", "init node"])
@pytest.mark.parametrize("ledger", ["none", "no bytes", "no records", "a unit's folder without one"])
def test_control_a_first_start_makes_a_node_key(tmp_path, monkeypatch, capsys, how, ledger):
    cfg, _ = _node(tmp_path / "n", False)
    cfg.ledger_path.unlink()
    if ledger == "no bytes":
        cfg.ledger_path.touch()
    elif ledger == "no records":
        Ledger(cfg.ledger_path, SigningKey.load(cfg.key_path))._db.close()
    elif ledger == "a unit's folder without one":
        cfg.tenant_dir("acme").mkdir(parents=True)
        (cfg.tenants_dir / "a file").touch()
    cfg.key_path.unlink()
    assert _start(how, cfg, monkeypatch, capsys) == (0, "")
    assert cfg.key_path.exists()


@pytest.mark.parametrize("units", [False, True])
@pytest.mark.parametrize("since", [False, True], ids=["nothing recorded since", "a record since"])
def test_a_ledger_from_before_the_node_key_was_replaced(tmp_path, monkeypatch, capsys, units, since):
    cfg, _ = _node(tmp_path / "n", units)
    cfg.key_path.unlink()
    new = SigningKey.load_or_create(cfg.key_path)
    if since:
        ledger = Ledger(cfg.ledger_path, new)
        ledger.append("check", {"span_id": "spn_2"})
        ledger._db.close()
    assert cli._verify_ledger(cfg) == 1 and "BROKEN at seq 1\n" in capsys.readouterr().err  # the check before a start
    code, err = _serve(cfg, monkeypatch, capsys)
    if units and not since:
        assert code == 2 and f"the chain is broken at record {len(PAYLOADS)}" in err, err
    else:
        assert code == 0 and "2 response record(s) are not as this node signed them and were left out: 7, 8." in err, err
