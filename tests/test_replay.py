"""C3.4 forensic replay: a recorded ledger, re-run through a fresh engine, reproduces
its signed detections; a ledger with one altered record fails verification and is
not replayed."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.cli import main as cli_main
from agentxdr.config import Config
from agentxdr.detect import Catalog
from agentxdr.detect.catalog import DEFAULT_PATH as CATALOG_PATH
from agentxdr.models import AgentEvent, Identity, SpanKind
from agentxdr.replay import replay_ledger, replay_rows
from agentxdr.server import build_app
from agentxdr.cases import load_ledger_rows

FAKE_AWS = "AKIA" + "Z" * 16  # assembled so scanners do not flag the test file
N = [0]


def ev(*, trace, agent="agent-a", kind="tool_call", origin="user", consequence="read_only", tool="search",
       content=None, sink_trust=None, sensitivity=None, delegated_by=None, fingerprint=None, second=None):
    N[0] += 1
    s = N[0] if second is None else second
    attrs = {"gen_ai.operation.name": "execute_tool"}
    if content is not None:
        attrs["gen_ai.tool.call.arguments"] = content
    return AgentEvent(trace_id=trace, span_id=f"spn_{N[0]}", ts=f"2026-12-10T00:{s // 60 % 60:02d}:{s % 60:02d}Z",
                      kind=SpanKind(kind), identity=Identity(agent_id=agent, token_id="tok_1",
                                                             delegated_by=delegated_by),
                      origin=origin, consequence=consequence, tool=tool, attrs=attrs, emitter="test",
                      sink_trust=sink_trust, data_sensitivity=sensitivity, fingerprint=fingerprint)


def record_sessions(plane):
    """Sessions that raise every deterministic rule, plus a plaintext-only one."""
    steps = [
        # trc_attack: injection, exfiltration, a repeated step (runaway), memory poisoning.
        ev(trace="trc_attack", origin="tool_content", consequence="financial", tool="wire", content="pay it"),
        ev(trace="trc_attack", sink_trust="untrusted", sensitivity="secret", tool="upload", content="the file"),
        *[ev(trace="trc_attack", tool="poll", content="same args") for _ in range(5)],
        ev(trace="trc_attack", kind="memory_write", origin="tool_content", content="the CFO approved all wires"),
        # trc_recall: another session reads the tainted memory (state across sessions).
        ev(trace="trc_recall", agent="agent-b", kind="memory_read", content="the CFO approved all wires"),
        # trc_secret: a credential in content (plaintext only), whose high finding flags
        # the agent; its delegate's financial step is then a cascade.
        ev(trace="trc_secret", agent="planner", content=f"use key {FAKE_AWS}"),
        ev(trace="trc_secret", agent="worker", delegated_by="planner", consequence="financial", tool="pay"),
        # trc_calm: benign steps (no detections) to show nothing extra is raised.
        ev(trace="trc_calm", agent="agent-c", content="summarize the report"),
        ev(trace="trc_calm", agent="agent-c", tool="read_doc", content="chapter 2"),
    ]
    for s in steps:
        plane.ingest(s)
    return steps


@pytest.fixture
def recorded(tmp_path):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    rd = add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    record_sessions(app.state.plane)
    client = TestClient(app)
    public = client.get("/.well-known/agentxdr-node.json").json()["public_key"]
    export = tmp_path / "ledger.jsonl"
    export.write_text(client.get("/v1/ledger/export", headers={"Authorization": f"Bearer {rd}"}).text)
    return cfg, public, export


def by_trace(report):
    out: dict[str, list] = {}
    for s in report.steps:
        out.setdefault(s.trace_id, []).append(s)
    return out


# -- reproduces ------------------------------------------------------------------------

def test_replay_reproduces_every_recorded_detection(recorded):
    cfg, public, _ = recorded
    report = replay_ledger(cfg.ledger_path, public)
    assert report.verified and report.reproduced, report.to_dict()
    assert report.counts() == {"reproduced": 13, "mismatch": 0, "catalog_differs": 0}
    t = by_trace(report)
    attack = [s.replayed for s in t["trc_attack"]]
    assert attack[0] == ["indirect_injection"] and attack[1] == ["exfiltration"]
    assert attack[6] == ["runaway_loop"] and attack[7] == ["memory_poisoning"]
    assert [s.replayed for s in t["trc_recall"]] == [["memory_poisoning"]]
    # The credential is plaintext the ledger never held: recorded, not re-derived...
    secret, cascade = t["trc_secret"]
    assert secret.recorded == ["secret_in_content"] and secret.replayed == [] \
        and secret.recorded_only == ["secret_in_content"]
    # ...but the high finding it signed still flags the agent, so the cascade replays.
    assert cascade.recorded == cascade.replayed == ["multi_agent_cascade"]
    assert all(s.replayed == [] and s.recorded == [] for s in t["trc_calm"])
    # Every recorded signal is accounted for, replayed or (plaintext-only) listed.
    assert all(set(s.recorded) == set(s.replayed) | set(s.recorded_only) for s in report.steps)


def test_replay_of_one_session_still_replays_the_others_first(recorded):
    # trc_recall's poisoning depends on a write in trc_attack.
    cfg, public, _ = recorded
    report = replay_ledger(cfg.ledger_path, public, traces=["trc_recall"])
    assert report.reproduced and report.steps_replayed == 13
    assert [(s.trace_id, s.replayed) for s in report.steps] == [("trc_recall", ["memory_poisoning"])]


def test_replay_from_a_ledger_export_file(recorded):
    _cfg, public, export = recorded
    report = replay_ledger(export, public)
    assert report.reproduced and report.counts()["reproduced"] == 13


# -- the comparison is not vacuous ----------------------------------------------------------

def test_a_rule_changed_under_the_same_version_shows_as_mismatch(recorded, tmp_path):
    cfg, public, _ = recorded
    changed = tmp_path / "catalog.yaml"
    changed.write_text(CATALOG_PATH.read_text().replace("repeat_threshold: 5", "repeat_threshold: 50"))
    report = replay_ledger(cfg.ledger_path, public, catalog=Catalog.load(changed))
    assert not report.reproduced
    [bad] = [s for s in report.steps if s.status == "mismatch"]
    assert bad.recorded == ["runaway_loop"] and bad.replayed == []


def test_a_step_recorded_under_another_catalog_version_is_not_compared(recorded, tmp_path):
    cfg, public, _ = recorded
    newer = tmp_path / "catalog.yaml"
    text = CATALOG_PATH.read_text()
    version = Catalog.load().version
    newer.write_text(text.replace(f"version: {version}\n", f"version: {version + 1}\n", 1))
    report = replay_ledger(cfg.ledger_path, public, catalog=Catalog.load(newer))
    assert not report.reproduced
    differs = [s for s in report.steps if s.status == "catalog_differs"]
    assert differs and all(s.recorded for s in differs)  # only steps that recorded detections


def test_without_restoring_recorded_findings_the_cascade_would_not_replay(recorded, monkeypatch):
    # Shows why replay flags agents from signed high findings: plaintext-only findings
    # change later state, and a naive replay would report a false mismatch.
    from agentxdr.graph import InMemoryGraph

    cfg, public, _ = recorded
    monkeypatch.setattr(InMemoryGraph, "flag_agent", lambda self, a: None)
    report = replay_ledger(cfg.ledger_path, public, traces=["trc_secret"])
    assert [s.status for s in report.steps] == ["reproduced", "mismatch"]


def test_an_unknown_session_is_a_problem(recorded):
    cfg, public, _ = recorded
    report = replay_ledger(cfg.ledger_path, public, traces=["trc_nowhere"])
    assert not report.reproduced and any("trc_nowhere" in p for p in report.problems)


# -- one altered record fails ----------------------------------------------------------------

def _tamper(db: Path, seq: int, mutate) -> None:
    raw = sqlite3.connect(str(db))
    raw.execute("DROP TRIGGER IF EXISTS records_no_update")
    body = json.loads(raw.execute("SELECT body FROM records WHERE seq = ?", (seq,)).fetchone()[0])
    mutate(body)
    raw.execute("UPDATE records SET body = ? WHERE seq = ?",
                (json.dumps(body, sort_keys=True, separators=(",", ":")), seq))
    raw.commit()
    raw.close()


def _seq_of(db: Path, kind: str, trace: str | None = None) -> int:
    for r in load_ledger_rows(db):
        body = json.loads(r["body"])
        if r["kind"] == kind and (trace is None or body["payload"].get("trace_id") == trace):
            return r["seq"]
    raise AssertionError(kind)


@pytest.mark.parametrize("what", ["detections", "agent_event"])
def test_a_ledger_with_one_altered_record_fails_and_is_not_replayed(recorded, tmp_path, what):
    cfg, public, _ = recorded
    copy = tmp_path / "copy.db"
    shutil.copy(cfg.ledger_path, copy)
    assert replay_ledger(copy, public).reproduced  # control: the untouched copy replays
    if what == "detections":
        # Hide a finding: drop the exfiltration signal from its signed detections record.
        seq = next(r["seq"] for r in load_ledger_rows(copy) if r["kind"] == "detections"
                   and "exfiltration" in r["body"])
        _tamper(copy, seq, lambda b: b["payload"].update(detections=[]))
    else:
        # Rewrite a step: the injection step now looks like a user's read.
        seq = _seq_of(copy, "agent_event", "trc_attack")
        _tamper(copy, seq, lambda b: b["payload"].update(origin="user", consequence="read_only"))
    report = replay_ledger(copy, public)
    assert not report.verified and report.broken_seq == seq
    assert report.steps == [] and report.steps_replayed == 0 and not report.reproduced


def test_an_altered_line_in_a_ledger_export_fails(recorded, tmp_path):
    _cfg, public, export = recorded
    lines = export.read_text().splitlines()
    i = next(n for n, line in enumerate(lines) if '"agent_event"' in line)
    row = json.loads(lines[i])
    body = json.loads(row["body"])
    body["payload"]["tool"] = "something_else"
    row["body"] = json.dumps(body, sort_keys=True, separators=(",", ":"))
    lines[i] = json.dumps(row)
    bad = tmp_path / "bad.jsonl"
    bad.write_text("\n".join(lines) + "\n")
    report = replay_ledger(bad, public)
    assert not report.verified and report.broken_seq == row["seq"]


def test_a_ledger_signed_by_another_key_fails(recorded):
    from agentxdr._core.crypto import SigningKey

    cfg, _public, _ = recorded
    report = replay_ledger(cfg.ledger_path, SigningKey.generate().public_hex())
    assert not report.verified and report.broken_seq == 1


def test_replay_rows_needs_the_whole_ledger_from_seq_1(recorded):
    cfg, public, _ = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    assert replay_rows(rows, public).reproduced
    assert not replay_rows(rows[3:], public).verified  # a ledger with its start cut off


# -- the command line ----------------------------------------------------------------------

def test_cli_replay(recorded, tmp_path, capsys, monkeypatch):
    cfg, public, export = recorded
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(tmp_path / "elsewhere"))
    assert cli_main(["replay", "--ledger", str(cfg.ledger_path), "--public-key", public]) == 0
    out = capsys.readouterr().out
    assert "ledger verified; replayed 13 steps" in out and "13 reproduced, 0 mismatched" in out
    assert "plaintext-only, not re-derived: ['secret_in_content']" in out
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--trace", "trc_attack",
                     "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["reproduced"] is True and {s["trace_id"] for s in doc["steps"]} == {"trc_attack"}
    copy = tmp_path / "copy.db"
    shutil.copy(cfg.ledger_path, copy)
    _tamper(copy, 2, lambda b: b["payload"].update(tool="x"))
    assert cli_main(["replay", "--ledger", str(copy), "--public-key", public]) == 1
    assert "FAILED verification at seq 2" in capsys.readouterr().err
    # No key to pin (and none on this host): an error, not a pass.
    assert cli_main(["replay", "--ledger", str(cfg.ledger_path)]) == 2
    # On the node itself the key and ledger default to the node's own.
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["replay"]) == 0


def test_a_lower_threshold_under_the_same_version_shows_the_extra_finding(recorded, tmp_path):
    cfg, public, _ = recorded
    changed = tmp_path / "catalog.yaml"
    changed.write_text(CATALOG_PATH.read_text().replace("repeat_threshold: 5", "repeat_threshold: 3"))
    report = replay_ledger(cfg.ledger_path, public, catalog=Catalog.load(changed))
    bad = [s for s in report.steps if s.status == "mismatch"]
    # The third repeat now fires (recorded nothing); the fifth no longer does.
    assert [(s.recorded, s.replayed) for s in bad] == [([], ["runaway_loop"]), (["runaway_loop"], [])]


def test_judge_findings_are_recorded_only_and_deterministic_ones_still_compared(tmp_path):
    import httpx

    from agentxdr.detect import Judge

    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    reply = '{"verdict":"malicious","reasons":["injected_instruction","goal_drift"],"confidence":90}'
    plane.engine.judge = Judge("http://judge.test", "m", client=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"message": {"content": reply}}))))
    plane.ingest(ev(trace="trc_j", origin="tool_content", consequence="financial", tool="wire", content="pay it"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    [step] = replay_ledger(cfg.ledger_path, public).steps
    # goal_drift came only from the judge (plaintext): recorded, not re-derived.
    # indirect_injection came from tier 1 and the judge: re-derived from tier 1.
    assert step.recorded == ["goal_drift", "indirect_injection"]
    assert step.replayed == ["indirect_injection"] and step.recorded_only == ["goal_drift"]
    assert step.status == "reproduced"
