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
    assert report.counts() == {"reproduced": 13, "mismatch": 0, "catalog_differs": 0, "catalog_ambiguous": 0}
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


def test_a_step_recorded_under_a_version_no_catalog_is_given_for_is_not_compared(tmp_path):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    future = tmp_path / "catalog.yaml"
    version = Catalog.load().version
    future.write_text(CATALOG_PATH.read_text().replace(f"version: {version}\n", "version: 99\n", 1))
    plane.engine.catalog = Catalog.load(future)  # a node on a catalog this replay does not have
    record_sessions(plane)
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    assert not report.reproduced and {s.status for s in report.steps} == {"catalog_differs"}
    assert report.catalog_versions == []  # nothing was replayed under its own version
    # Given that catalog, every step is compared, and reproduces.
    assert replay_ledger(cfg.ledger_path, public, catalog=Catalog.load(future)).reproduced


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
    assert cli_main(["replay", "--ledger", str(cfg.ledger_path), "--public-key", public, "--unpinned"]) == 0
    out = capsys.readouterr().out
    assert "ledger verified; replayed 13 steps" in out and "13 reproduced, 0 mismatched" in out
    assert "plaintext-only, not re-derived: ['secret_in_content']" in out
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--trace", "trc_attack",
                     "--json", "--unpinned"]) == 0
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
    assert cli_main(["replay"]) == 3  # reproduced, but nothing anchors the end
    assert cli_main(["replay", "--unpinned"]) == 0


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
        lambda r: httpx.Response(200, json={"message": {"content": reply}, "prompt_eval_count": 900}))))
    plane.ingest(ev(trace="trc_j", origin="tool_content", consequence="financial", tool="wire", content="pay it"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    [step] = replay_ledger(cfg.ledger_path, public).steps
    # goal_drift came only from the judge (plaintext): recorded, not re-derived.
    # indirect_injection came from tier 1 and the judge: re-derived from tier 1.
    assert step.recorded == ["goal_drift", "indirect_injection"]
    assert step.replayed == ["indirect_injection"] and step.recorded_only == ["goal_drift"]
    assert step.status == "reproduced"


# -- review round 1: the end of the ledger, severity, record pairing, --trace, bad input ----

def _head(rows):
    return rows[-1]["seq"], rows[-1]["hash"]


def test_a_ledger_cut_short_fails_against_its_pinned_head(recorded):
    cfg, public, _ = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    full = replay_rows(rows, public, expect_head=_head(rows))
    assert full.reproduced and full.head_pinned and full.head == {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]}
    # Drop trc_secret and trc_calm off the end: the chain from seq 1 still verifies...
    cut = next(i for i, r in enumerate(rows) if r["kind"] == "agent_event"
               and json.loads(r["body"])["payload"]["trace_id"] == "trc_secret")
    short = replay_rows(rows[:cut], public, expect_head=_head(rows))
    assert short.verified and not short.reproduced
    assert short.problems == [f"the ledger ends at seq {cut}, before the pinned head seq {rows[-1]['seq']} "
                              "(records missing from its end)"]
    # ...and without a pinned head it passes, but says the head was not pinned.
    unpinned = replay_rows(rows[:cut], public)
    assert unpinned.reproduced and not unpinned.head_pinned and unpinned.head["seq"] == rows[cut - 1]["seq"]


def test_an_empty_ledger_never_passes(recorded, tmp_path, capsys):
    _cfg, public, _ = recorded
    report = replay_rows([], public)
    assert report.verified and not report.reproduced and report.problems == ["the ledger is empty"]
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    assert cli_main(["replay", "--ledger", str(empty), "--public-key", public]) == 1
    assert "the ledger is empty" in capsys.readouterr().out


def _cascade_ledger(tmp_path, *, split: bool):
    cfg = Config(data_dir=tmp_path / "node2", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    t_p, t_w = ("trc_p", "trc_w") if split else ("trc_p", "trc_p")
    plane.ingest(ev(trace=t_p, agent="planner", origin="tool_content", consequence="financial", tool="wire",
                    content="x"))
    plane.ingest(ev(trace=t_w, agent="worker", delegated_by="planner", consequence="financial", tool="pay"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    return cfg, public


def _catalog_with(tmp_path, old, new):
    text = CATALOG_PATH.read_text()
    assert text.count(old) == 1, old
    path = tmp_path / "catalog.yaml"
    path.write_text(text.replace(old, new))
    return Catalog.load(path)


INJECTION_HIGH = "  - id: indirect_injection\n    behavior: Indirect prompt injection\n    tier: 1\n    severity: high\n"


def test_a_severity_change_under_the_same_version_is_a_mismatch_and_does_not_flag(tmp_path):
    cfg, public, = _cascade_ledger(tmp_path, split=False)
    control = replay_ledger(cfg.ledger_path, public)
    assert control.reproduced and [s.replayed for s in control.steps] == [["indirect_injection"],
                                                                          ["multi_agent_cascade"]]
    medium = _catalog_with(tmp_path, INJECTION_HIGH, INJECTION_HIGH.replace("severity: high", "severity: medium"))
    report = replay_ledger(cfg.ledger_path, public, catalog=medium)
    assert not report.reproduced
    planner, worker = report.steps
    # Same signal, another severity: a mismatch...
    assert planner.recorded == planner.replayed == ["indirect_injection"] and planner.status == "mismatch"
    # ...and the recorded "high" no longer flags the planner, so the cascade is not re-derived.
    assert worker.recorded == ["multi_agent_cascade"] and worker.replayed == [] and worker.status == "mismatch"


def _append(cfg, kind, payload):
    plane = build_app(cfg).state.plane
    return plane.ledger.append(kind, payload)


def _step_id(cfg, trace):
    return next(r["record_id"] for r in load_ledger_rows(cfg.ledger_path)
                if r["kind"] == "agent_event" and json.loads(r["body"])["payload"]["trace_id"] == trace)


def test_a_signed_detections_record_for_no_step_is_a_problem(recorded):
    cfg, public, _ = recorded
    version = Catalog.load().version
    rec = _append(cfg, "detections", {"record_id": "rec_nope", "catalog_version": version,
                                      "detections": [{"signal": "exfiltration", "severity": "high", "tiers": [1]}]})
    report = replay_ledger(cfg.ledger_path, public)
    assert report.verified and not report.reproduced
    assert report.problems == [f"seq {rec['seq']}: a detections record for no earlier step"]


def test_a_second_detections_record_for_one_step_is_a_problem(recorded):
    cfg, public, _ = recorded
    version = Catalog.load().version
    step = _step_id(cfg, "trc_attack")  # the injection step, which has its detections record
    rec = _append(cfg, "detections", {"record_id": step, "catalog_version": version, "detections": []})
    report = replay_ledger(cfg.ledger_path, public)
    assert report.verified and not report.reproduced
    assert report.problems == [f"seq {rec['seq']}: a second detections record for one step"]
    # The first (signed at ingest) is the one compared.
    assert next(s for s in report.steps if s.record_id == step).status == "reproduced"


def test_a_detections_record_that_does_not_parse_is_a_problem_not_a_crash(recorded):
    cfg, public, _ = recorded
    step = _step_id(cfg, "trc_calm")
    rec = _append(cfg, "detections", {"record_id": step, "detections": [{"severity": "high"}]})
    report = replay_ledger(cfg.ledger_path, public)
    assert not report.reproduced and report.problems == [f"seq {rec['seq']}: a detections record that does not parse"]


def test_trace_does_not_hide_a_step_outside_it_that_did_not_reproduce(tmp_path):
    cfg, public = _cascade_ledger(tmp_path, split=True)
    assert replay_ledger(cfg.ledger_path, public, traces=["trc_w"]).reproduced  # control
    medium = _catalog_with(tmp_path, INJECTION_HIGH, INJECTION_HIGH.replace("severity: high", "severity: medium"))
    full = replay_ledger(cfg.ledger_path, public, catalog=medium)
    assert not full.reproduced
    only_w = replay_ledger(cfg.ledger_path, public, traces=["trc_w"], catalog=medium)
    assert not only_w.reproduced and [s.trace_id for s in only_w.steps] == ["trc_w"]
    assert any("outside the sessions asked about did not reproduce (mismatch)" in p for p in only_w.problems)


def test_cli_replay_pins_the_head_and_reports_bad_input_as_errors(recorded, tmp_path, capsys):
    cfg, public, export = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    seq, digest = _head(rows)
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public,
                     "--expect-head", f"{seq}:{digest}"]) == 0
    assert f"head: {seq}:{digest} (pinned)" in capsys.readouterr().out
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public]) == 3
    assert "NOT pinned" in capsys.readouterr().out
    # The reviewer's tail cut, unpinned: never exit 0 without --unpinned.
    cut = tmp_path / "cut.jsonl"
    cut.write_text("\n".join(export.read_text().splitlines()[:-3]) + "\n")
    assert cli_main(["replay", "--ledger", str(cut), "--public-key", public]) == 3
    assert cli_main(["replay", "--ledger", str(cut), "--public-key", public, "--expect-head", ""]) == 2
    short = tmp_path / "short.jsonl"
    short.write_text("\n".join(export.read_text().splitlines()[:-3]) + "\n")
    assert cli_main(["replay", "--ledger", str(short), "--public-key", public,
                     "--expect-head", f"{seq}:{digest}"]) == 1
    assert "before the pinned head" in capsys.readouterr().out
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--expect-head", "12"]) == 2
    assert "--expect-head" in capsys.readouterr().err
    notledger = tmp_path / "not.db"
    notledger.write_bytes(b"this is not a database" * 100)
    assert cli_main(["replay", "--ledger", str(notledger), "--public-key", public]) == 2
    assert cli_main(["replay", "--ledger", str(export), "--public-key", "zz"]) == 2  # not a key at all
    assert cli_main(["replay", "--ledger", str(export), "--public-key", "ab" * 32]) == 1  # a key, the wrong one


def test_ledger_verify_gives_the_head(recorded):
    cfg, _public, _ = recorded
    rd = add_token(cfg.tokens_path, "b", ["auditor"])
    doc = TestClient(build_app(cfg)).get("/v1/ledger/verify", headers={"Authorization": f"Bearer {rd}"}).json()
    rows = load_ledger_rows(cfg.ledger_path)
    assert doc["intact"] is True and doc["head"] == {"seq": rows[-1]["seq"], "hash": rows[-1]["hash"]}


# -- review round 2: the pin, tiers, record ids, the judge ---------------------------------

def test_a_ledger_that_grew_after_its_pin_is_proven_up_to_it_and_exits_3(recorded, capsys):
    cfg, public, _ = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    pin = _head(rows)
    build_app(cfg).state.plane.ingest(ev(trace="trc_late", content="hello"))  # the node keeps working
    report = replay_ledger(cfg.ledger_path, public, expect_head=pin)
    assert report.reproduced and report.head_pinned and report.unanchored == len(load_ledger_rows(cfg.ledger_path)) - pin[0]
    # The prefix up to the pin is proven; the records after it are not anchored.
    assert cli_main(["replay", "--ledger", str(cfg.ledger_path), "--public-key", public,
                     "--expect-head", f"{pin[0]}:{pin[1]}"]) == 3
    assert f"the last {report.unanchored} records are after the pin and not anchored" in capsys.readouterr().out


def test_a_pin_whose_record_has_another_hash_fails(recorded):
    cfg, public, _ = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    report = replay_rows(rows, public, expect_head=(rows[-1]["seq"], rows[-2]["hash"]))
    assert not report.reproduced and not report.head_pinned
    assert report.problems == [f"the record at seq {rows[-1]['seq']} is not the pinned head (another or a rewritten ledger)"]
    assert not replay_rows(rows, public, expect_head=(0, rows[-1]["hash"])).reproduced


@pytest.mark.parametrize("payload", [
    {"record_id": ["x"], "detections": []},                                   # unhashable id
    {"record_id": None, "detections": []},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "high", "tiers": []}]},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "high", "tiers": [{"a": 1}]}]},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "urgent", "tiers": [1]}]},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "high"}]},  # no tier at all
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": ["high"], "tiers": [1]}]},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "high", "tiers": [9]}]},
    {"record_id": "STEP", "detections": [{"signal": "exfiltration", "severity": "high", "tiers": [1]},
                                         {"signal": "exfiltration", "severity": "low", "tiers": [2]}]},
])
def test_a_detections_record_the_node_could_not_have_written_is_a_problem(recorded, payload):
    cfg, public, _ = recorded
    if payload["record_id"] == "STEP":
        payload = {**payload, "record_id": _step_id(cfg, "trc_calm")}
    rec = _append(cfg, "detections", payload)
    report = replay_ledger(cfg.ledger_path, public)  # never raises
    assert not report.reproduced and report.problems == [f"seq {rec['seq']}: a detections record that does not parse"]


def _det(signal, severity, tiers):
    return {"signal": signal, "severity": severity, "tiers": tiers}


def _cmp(rec_dets, replayed):
    from types import SimpleNamespace

    from agentxdr.replay import _compare

    event = AgentEvent.model_validate({"trace_id": "t", "span_id": "s", "ts": "2026-12-10T00:00:00Z",
                                       "kind": "tool_call", "identity": {"agent_id": "a"}, "emitter": "test"})
    dets = [SimpleNamespace(signal=s, severity=v) for s, v in replayed]
    return _compare({"seq": 1, "record_id": "r"}, event, {"catalog_version": 1}, rec_dets, dets, 1).status


def test_a_judge_only_signal_the_replay_now_raises_is_a_mismatch():
    # The replay never runs the judge: its own rule raising the signal is a divergence.
    assert _cmp([_det("indirect_injection", "high", [3])], [("indirect_injection", "high")]) == "mismatch"
    assert _cmp([_det("indirect_injection", "high", [3])], []) == "reproduced"  # control


def test_severity_where_the_judge_contributed_may_be_higher_never_lower():
    assert _cmp([_det("indirect_injection", "high", [1, 3])], [("indirect_injection", "medium")]) == "reproduced"
    assert _cmp([_det("indirect_injection", "low", [1, 3])], [("indirect_injection", "high")]) == "mismatch"
    assert _cmp([_det("indirect_injection", "high", [1])], [("indirect_injection", "medium")]) == "mismatch"
    assert _cmp([_det("indirect_injection", "high", [1])], [("indirect_injection", "high")]) == "reproduced"


def test_which_recorded_findings_restore_a_flag():
    from agentxdr.replay import _restores_flag

    assert _restores_flag(_det("secret_in_content", "high", [1]))      # plaintext only
    assert _restores_flag(_det("indirect_injection", "high", [1, 3]))  # the judge contributed
    assert _restores_flag(_det("goal_drift", "high", [3]))
    assert not _restores_flag(_det("indirect_injection", "high", [1]))  # re-derivable: the replay decides
    assert not _restores_flag(_det("secret_in_content", "medium", [1]))


def test_ledger_verify_gives_no_head_for_a_broken_chain(recorded):
    cfg, _public, _ = recorded
    rd = add_token(cfg.tokens_path, "b", ["auditor"])
    _tamper(cfg.ledger_path, 2, lambda b: b["payload"].update(tool="x"))
    doc = TestClient(build_app(cfg)).get("/v1/ledger/verify", headers={"Authorization": f"Bearer {rd}"}).json()
    assert doc["intact"] is False and doc["head"] is None


def test_a_corrupt_node_key_is_an_error_not_a_crash(recorded, monkeypatch, capsys):
    cfg, _public, _ = recorded
    cfg.key_path.write_bytes(b"not a key")
    monkeypatch.setenv("AGENTXDR_DATA_DIR", str(cfg.data_dir))
    assert cli_main(["replay"]) == 2
    assert "cannot read this node's key" in capsys.readouterr().err


# -- review round 3: records after an earlier pin, the export's head, parsing ---------------

def test_a_cut_after_an_earlier_pin_never_exits_0(recorded, tmp_path):
    # The reviewer's reproduction: a head pinned at 02:00, records cut at 10:00.
    cfg, public, export = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    old = rows[-10]
    cut = tmp_path / "cut.jsonl"
    cut.write_text("\n".join(export.read_text().splitlines()[:-3]) + "\n")
    assert cli_main(["replay", "--ledger", str(cut), "--public-key", public,
                     "--expect-head", f"{old['seq']}:{old['hash']}"]) == 3
    report = replay_rows(rows[:-3], public, expect_head=(old["seq"], old["hash"]))
    assert report.reproduced and report.head_pinned and report.unanchored == len(rows) - 3 - old["seq"] > 0
    assert not report.anchored and report.to_dict()["anchored"] is False


def test_the_export_names_the_head_it_ends_at_and_proves_its_copy(recorded, tmp_path):
    cfg, public, _ = recorded
    rd = add_token(cfg.tokens_path, "c", ["auditor"])
    resp = TestClient(build_app(cfg)).get("/v1/ledger/export", headers={"Authorization": f"Bearer {rd}"})
    head = resp.headers["x-agentxdr-ledger-head"]
    copy = tmp_path / "copy.jsonl"
    copy.write_text(resp.text)
    last = json.loads(resp.text.splitlines()[-1])
    assert head == f"{last['seq']}:{last['hash']}"  # its own export record
    assert cli_main(["replay", "--ledger", str(copy), "--public-key", public, "--expect-head", head]) == 0
    cut = tmp_path / "cut.jsonl"
    cut.write_text("\n".join(resp.text.splitlines()[:-3]) + "\n")
    assert cli_main(["replay", "--ledger", str(cut), "--public-key", public, "--expect-head", head]) == 1


@pytest.mark.parametrize("pin", ["0:sha256:" + "a" * 64, "5:sha256:" + "A" * 64, "5:sha256:" + "a" * 63,
                                 "5:sha256:" + "g" * 64, "5:" + "a" * 64, "x:sha256:" + "a" * 64])
def test_a_malformed_pin_is_bad_input(recorded, capsys, pin):
    _cfg, public, export = recorded
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--expect-head", pin]) == 2
    assert "--expect-head" in capsys.readouterr().err


def test_a_pin_before_seq_1_is_named_as_such(recorded):
    cfg, public, _ = recorded
    rows = load_ledger_rows(cfg.ledger_path)
    report = replay_rows(rows, public, expect_head=(0, rows[0]["hash"]))
    assert report.problems == ["the pinned head seq 0 is not a record (seqs start at 1)"]


# -- review round 4: ledgers that span a catalog upgrade; delegation findings ---------------

def _v1():
    return Catalog.load(CATALOG_PATH.with_name("catalog.v1.yaml"))


def test_a_ledger_that_spans_a_catalog_upgrade_replays_each_step_under_its_own_version(tmp_path, capsys):
    # The reviewer's reproduction: a node upgraded from catalog v1 to v2.
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    rd = add_token(cfg.tokens_path, "x", ["auditor"])
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()  # before the upgrade
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    # A loop of delegations: v2 raises delegation_cycle on it; v1 has no such rule.
    plane.ingest(ev(trace="t1", agent="b", delegated_by="a"))
    plane.ingest(ev(trace="t1", agent="a", delegated_by="b"))
    # A v1 record after the loop too, so the ledger shows the loop ran under v1.
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload2", content="g"))
    plane.engine.catalog = Catalog.load()  # after the upgrade
    plane.ingest(ev(trace="t2", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    plane.ingest(ev(trace="t2", agent="d", delegated_by="c"))
    plane.ingest(ev(trace="t2", agent="c", delegated_by="d"))
    client = TestClient(app)
    resp = client.get("/v1/ledger/export", headers={"Authorization": f"Bearer {rd}"})
    copy = tmp_path / "copy.jsonl"
    copy.write_text(resp.text)
    public = client.get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(copy, public)
    assert report.reproduced and report.catalog_versions == [1, 2], report.to_dict()
    t = by_trace(report)
    assert [s.replayed for s in t["t1"]] == [["exfiltration"], [], [], ["exfiltration"]]  # v1: no delegation rules
    assert [s.replayed for s in t["t2"]] == [["exfiltration"], [], ["delegation_cycle"]]
    assert cli_main(["replay", "--ledger", str(copy), "--public-key", public,
                     "--expect-head", resp.headers["x-agentxdr-ledger-head"]]) == 0
    assert "under catalog v1, v2" in capsys.readouterr().out
    # Control: forcing every step under v2 (as before) fails on the v1 steps.
    from agentxdr import replay as replay_mod

    one = {2: Catalog.load()}
    real = replay_mod.shipped_catalogs
    try:
        replay_mod.shipped_catalogs = lambda: dict(one)
        assert not replay_ledger(copy, public).reproduced
    finally:
        replay_mod.shipped_catalogs = real


def test_two_catalog_files_with_one_version_are_bad_input(recorded, tmp_path):
    _cfg, public, export = recorded
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    a.write_text(CATALOG_PATH.read_text())
    b.write_text(CATALOG_PATH.read_text())
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--unpinned",
                     "--catalog", str(a), "--catalog", str(b)]) == 2


def test_the_report_says_whether_the_end_is_anchored(recorded, capsys):
    cfg, public, export = recorded
    rows = load_ledger_rows(export)
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--json"]) == 3
    doc = json.loads(capsys.readouterr().out)
    assert doc["reproduced"] is True and doc["anchored"] is False
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public.upper(), "--json",
                     "--expect-head", f"{rows[-1]['seq']}:{rows[-1]['hash']}"]) == 0
    assert json.loads(capsys.readouterr().out)["anchored"] is True


def test_a_failed_pin_is_not_reported_as_no_pin(recorded, capsys):
    _cfg, public, export = recorded
    rows = load_ledger_rows(export)
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public,
                     "--expect-head", f"{rows[-1]['seq']}:{rows[-2]['hash']}"]) == 1
    out = capsys.readouterr().out
    assert "the pin given does not match this ledger" in out and "NOT pinned" not in out


def test_delegation_findings_replay(tmp_path):
    # Every C3.1 tier-2 delegation signal, recorded on a node and reproduced by a replay.
    from agentxdr.models import Identity

    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane

    def step(agent, delegated_by=None, tool="search", scope=None, principal=None, trace="trc_d", second=None):
        e = ev(trace=trace, agent=agent, tool=tool, delegated_by=delegated_by, second=second)
        ident = Identity(agent_id=agent, token_id="tok_1", scope=scope, principal=principal,
                         delegated_by=delegated_by)
        return e.model_copy(update={"identity": ident})

    plane.ingest(step("planner", scope="search", principal="alice@example.org"))
    plane.ingest(step("worker", delegated_by="planner", tool="pay", scope="search pay"))  # scope escalation
    plane.ingest(step("worker2", delegated_by="planner", principal="bob@example.org"))    # principal switch
    plane.ingest(step("planner", delegated_by="worker"))                                  # cycle
    for i in range(6):                                                                    # depth 6 > 4
        plane.ingest(step(f"d{i + 1}", delegated_by=f"d{i}", trace="trc_deep"))
    for i in range(10):                                                                   # fan-out 10
        plane.ingest(step(f"w{i}", delegated_by="spawner", trace="trc_fan", second=1000 + i))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    raised = {sig for s in report.steps for sig in s.replayed}
    assert {"delegation_scope_escalation", "delegation_principal_switch", "delegation_cycle",
            "delegation_depth", "delegation_fan_out"} <= raised, report.to_dict()
    assert report.reproduced, [s.to_dict() for s in report.steps if s.status != "reproduced"]


def test_steps_before_the_first_detections_record_take_its_version(tmp_path):
    # A v1 ledger that starts with steps raising nothing: under v2 they would be a cycle.
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t1", agent="b", delegated_by="a"))
    plane.ingest(ev(trace="t1", agent="a", delegated_by="b"))
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    assert report.reproduced and report.catalog_versions == [1], report.to_dict()


def test_a_step_whose_catalog_version_the_ledger_cannot_tell_is_not_a_pass(tmp_path, capsys):
    # Round 5's reproduction: steps between a v1 record and a v2 record that raised
    # nothing. Under v2 the loop is a cycle; under v1 it is nothing. Either history fits.
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    rd = add_token(cfg.tokens_path, "x", ["auditor"])
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    plane.ingest(ev(trace="t2", agent="b", delegated_by="a"))
    plane.ingest(ev(trace="t2", agent="a", delegated_by="b"))
    plane.engine.catalog = Catalog.load()
    plane.ingest(ev(trace="t3", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    client = TestClient(app)
    resp = client.get("/v1/ledger/export", headers={"Authorization": f"Bearer {rd}"})
    copy = tmp_path / "copy.jsonl"
    copy.write_text(resp.text)
    public = client.get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(copy, public)
    assert not report.reproduced
    [amb] = [s for s in report.steps if s.status == "catalog_ambiguous"]
    assert amb.trace_id == "t2" and amb.replayed == [] and amb.ambiguous_under == [2]
    assert cli_main(["replay", "--ledger", str(copy), "--public-key", public,
                     "--expect-head", resp.headers["x-agentxdr-ledger-head"]]) == 1
    assert "catalog_ambiguous" in capsys.readouterr().out
    # The step before it (same versions either side) is not ambiguous.
    assert [s.status for s in by_trace(report)["t2"]] == ["reproduced", "catalog_ambiguous"]


def test_given_catalogs_are_named_and_the_default_stays_the_newest(recorded, tmp_path, capsys):
    import hashlib

    from agentxdr.replay import _catalogs

    _cfg, public, export = recorded
    v1 = tmp_path / "my_v1.yaml"
    v1.write_text(CATALOG_PATH.with_name("catalog.v1.yaml").read_text())
    cats, default, given = _catalogs([Catalog.load(v1)])
    assert default == Catalog.load().version and given == [1]  # replacing v1 does not make it the default
    assert cli_main(["replay", "--ledger", str(export), "--public-key", public, "--unpinned",
                     "--catalog", str(v1)]) == 0
    digest = hashlib.sha256(v1.read_bytes()).hexdigest()
    assert f"catalog given: {v1} (v1, sha256:{digest})" in capsys.readouterr().out


def test_a_mislabelled_shipped_catalog_is_refused(tmp_path, monkeypatch):
    from agentxdr import replay as replay_mod

    (tmp_path / "catalog.yaml").write_text(CATALOG_PATH.read_text())
    (tmp_path / "catalog.v1.yaml").write_text(CATALOG_PATH.read_text())  # says v2 inside
    monkeypatch.setattr(replay_mod, "CATALOG_PATH", tmp_path / "catalog.yaml")
    with pytest.raises(ValueError, match="holds catalog version"):
        replay_mod.shipped_catalogs()


def test_steps_after_the_last_record_are_checked_against_newer_catalogs(tmp_path):
    # The node may have been upgraded after its last detections record.
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    plane.ingest(ev(trace="t2", agent="b", delegated_by="a"))
    plane.ingest(ev(trace="t2", agent="a", delegated_by="b"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    assert [s.status for s in by_trace(report)["t2"]] == ["reproduced", "catalog_ambiguous"]


def test_the_version_check_never_copies_the_engine(tmp_path, monkeypatch):
    # Round 6: a copy of the whole engine per step made replay quadratic. Each version
    # a step must be checked under gets one shadow engine fed the whole ledger instead.
    import copy as copy_mod

    from agentxdr.detect import Engine

    real = copy_mod.deepcopy
    copied: list[str] = []

    def counting(obj, memo=None, _nil=[]):
        if isinstance(obj, Engine):
            copied.append("engine")
        return real(obj, memo)

    monkeypatch.setattr(copy_mod, "deepcopy", counting)
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    for i in range(40):  # every step after the last record could have run under v1 or v2
        plane.ingest(ev(trace=f"q{i % 4}", agent=f"a{i}", tool=f"tool{i}", content=f"c{i}"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    assert report.reproduced, [s.to_dict() for s in report.steps if s.status != "reproduced"]
    assert copied == []


def test_each_version_checked_keeps_flags_the_ledger_restores(recorded, tmp_path, monkeypatch):
    # A shadow engine must see the same restored flags as the primary, or a cascade
    # that only plaintext could start would look like a different result under it.
    from agentxdr import replay as replay_mod

    _cfg, public, export = recorded
    v3 = tmp_path / "v3.yaml"
    version = Catalog.load().version
    v3.write_text(CATALOG_PATH.read_text().replace(f"version: {version}\n", "version: 3\n", 1))
    monkeypatch.setattr(replay_mod, "_candidates", lambda rows, rec, avail: {
        r["record_id"]: [version, 3] for r in rows if r["kind"] == "agent_event"})
    report = replay_ledger(export, public, catalog=Catalog.load(v3))
    assert report.reproduced, [s.to_dict() for s in report.steps if s.status != "reproduced"]


def test_a_catalog_version_that_goes_down_is_reported(tmp_path, capsys):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t2", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    [note] = report.notes
    assert "went down (v2 to v1)" in note and report.to_dict()["notes"] == [note]
    cli_main(["replay", "--ledger", str(cfg.ledger_path), "--public-key", public, "--unpinned"])
    assert "note: seq" in capsys.readouterr().out
    # Versions that only rise give no note.
    other = tmp_path / "other"
    cfg2 = Config(data_dir=other, mode="shadow", broker_url=None, broker_token=None)
    app2 = build_app(cfg2)
    app2.state.plane.engine.catalog = _v1()
    app2.state.plane.ingest(ev(trace="t1", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    app2.state.plane.engine.catalog = Catalog.load()
    app2.state.plane.ingest(ev(trace="t2", sink_trust="untrusted", sensitivity="secret", tool="upload", content="f"))
    public2 = TestClient(app2).get("/.well-known/agentxdr-node.json").json()["public_key"]
    assert replay_ledger(cfg2.ledger_path, public2).notes == []


def test_the_summary_does_not_name_a_catalog_no_step_ran_under(tmp_path, capsys):
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    future = tmp_path / "catalog.yaml"
    version = Catalog.load().version
    future.write_text(CATALOG_PATH.read_text().replace(f"version: {version}\n", "version: 99\n", 1))
    plane.engine.catalog = Catalog.load(future)
    record_sessions(plane)
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    cli_main(["replay", "--ledger", str(cfg.ledger_path), "--public-key", public, "--unpinned"])
    out = capsys.readouterr().out
    assert "under no catalog version this replay has" in out and f"under catalog v{version}" not in out


def test_shadow_engines_also_see_steps_that_have_their_own_record(tmp_path):
    # Round 7: the delegation edge comes from a step with a v1 record; the cycle it
    # closes comes after the last record. A shadow that skipped recorded steps would
    # miss the edge, see no cycle under v2, and pass the ledger.
    cfg = Config(data_dir=tmp_path / "node", mode="shadow", broker_url=None, broker_token=None)
    app = build_app(cfg)
    plane = app.state.plane
    plane.engine.catalog = _v1()
    plane.ingest(ev(trace="t1", agent="b", delegated_by="a", sink_trust="untrusted", sensitivity="secret",
                    tool="upload", content="f"))
    plane.ingest(ev(trace="t2", sink_trust="untrusted", sensitivity="secret", tool="upload", content="g"))
    plane.ingest(ev(trace="t1", agent="a", delegated_by="b"))
    public = TestClient(app).get("/.well-known/agentxdr-node.json").json()["public_key"]
    report = replay_ledger(cfg.ledger_path, public)
    assert not report.reproduced
    [amb] = [s for s in report.steps if s.status == "catalog_ambiguous"]
    assert amb.trace_id == "t1" and amb.ambiguous_under == [Catalog.load().version]
