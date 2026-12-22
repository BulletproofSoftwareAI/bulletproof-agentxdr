"""C3.2 SIEM federation: alerts reach a local OTLP collector stand-in and syslog
sinks (UDP, TCP, TLS); with export off, nothing is sent."""

from __future__ import annotations

import datetime as dt
import errno
import json
import os
import random
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from agentxdr.auth import add_token
from agentxdr.config import Config
from agentxdr.server import build_app
from agentxdr.siem import (SD_ID, UDP_MAX_BYTES, SiemConfigError, SiemExporter, SyslogTarget, export_document,
                           parse_otlp_headers, parse_syslog_url, syslog_message)

COLLECTOR_HEADER = "x-collector-key"
COLLECTOR_VALUE = "not-a-real-credential"


def _span(span_id, trace="trc_siem", consequence="financial", origin="tool_content"):
    # Tool content driving a financial step: indirect_injection, severity high (an alert).
    return {"context": {"trace_id": trace, "span_id": span_id}, "start_time": "2026-12-10T00:00:00Z",
            "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "wire",
                           "gen_ai.agent.id": "agent-siem", "gen_ai.tool.call.arguments": "pay the invoice",
                           "bulletproof.origin": origin, "bulletproof.consequence": consequence,
                           "bulletproof.token_id": "tok_1"}}


# -- local ports --------------------------------------------------------------------

# Asked for port 0, or for a connection without one, the system hands out a port of a range every
# process shares (from 32768 on Linux, 49152 on macOS), and a closed connection keeps its port for
# up to a minute. A socket-heavy suite beside this one can use the range up; connections then fail,
# which says nothing about the exporter. Here and in the node started below, each such port comes
# from below that range instead: TCP and UDP, both ends.
OWN_PORTS = range(20000, 32000)


def use_own_ports(setattr=setattr):
    bind, connect = socket.socket.bind, socket.socket.connect

    def own_bind(sock, address):
        if sock.family not in (socket.AF_INET, socket.AF_INET6) or address[1]:
            return bind(sock, address)
        for _ in range(200):
            try:
                return bind(sock, (address[0], random.choice(OWN_PORTS)))
            except OSError as err:
                if err.errno != errno.EADDRINUSE:
                    raise
        raise AssertionError("no free port in OWN_PORTS")

    def own_connect(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and not sock.getsockname()[1]:
            own_bind(sock, ("", 0))
        return connect(sock, address)
    setattr(socket.socket, "bind", own_bind)
    setattr(socket.socket, "connect", own_connect)


@pytest.fixture(autouse=True)
def own_ports(monkeypatch):
    use_own_ports(monkeypatch.setattr)


#: ``agentxdr`` with these ports. Without uvloop, whose sockets are not Python's.
NODE = [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(Path(__file__).parent)!r}); sys.modules['uvloop'] = None; "
        "import test_siem; test_siem.use_own_ports(); from agentxdr.cli import main; sys.exit(main())"]


@pytest.fixture
def dead_port():
    """A port that refuses connections: it is held, so that nobody else can listen there."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        yield s.getsockname()[1]


def test_these_tests_use_no_shared_port(collector, tcp, udp):
    exp = SiemExporter(otlp_url=collector.url, syslog=SyslogTarget("tcp", "127.0.0.1", tcp.port))
    exp.emit({**ALERT}, _rec())
    exp.drain()
    assert exp.stats() == {"siem_otlp_sent": 1, "siem_syslog_sent": 1}
    over_udp = SiemExporter(syslog=SyslogTarget("udp", "127.0.0.1", udp.port))
    over_udp.emit({**ALERT}, _rec())
    over_udp.drain()
    assert wait_for(lambda: udp.peers)
    ports = {collector.server.server_address[1], tcp.port, udp.port, *collector.peers, *udp.peers,
             exp._syslog._sock.getsockname()[1]}
    assert len(ports) == 6 and ports <= set(OWN_PORTS)


# -- stand-ins ----------------------------------------------------------------------

class Collector:
    """A local OTLP/HTTP collector stand-in: records every POST."""

    def __init__(self, status=200, answer=b"{}"):
        self.posts: list[dict] = []
        self.peers: list[int] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                outer.peers.append(self.client_address[1])
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                outer.posts.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                    "body": json.loads(body)})
                self.send_response(status)
                self.send_header("content-length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1/logs"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class UdpSink:
    def __init__(self):
        self.messages: list[bytes] = []
        self.peers: list[int] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stop.is_set():
            try:
                message, peer = self.sock.recvfrom(65535)
                self.peers.append(peer[1])
                self.messages.append(message)
            except OSError:
                continue

    def close(self):
        self._stop.set()
        self.sock.close()


def read_frames(stream: bytes) -> list[bytes]:
    """Split RFC 6587 octet-counted frames; fail on anything else."""
    out = []
    while stream:
        m = re.match(rb"^([1-9][0-9]*) ", stream)
        assert m, stream[:40]
        n = int(m.group(1))
        start = m.end()
        out.append(stream[start:start + n])
        assert len(out[-1]) == n
        stream = stream[start + n:]
    return out


class StreamSink:
    """TCP (or, with ``tls``, TLS) syslog receiver. Each connection's bytes are recorded
    as they arrive; the connection stays open (as a real receiver's does) unless
    ``close_after_first``, which hangs up after each complete message."""

    def __init__(self, tls_ctx: ssl.SSLContext | None = None, close_after_first=False):
        self.connections: list[bytearray] = []
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                if tls_ctx is not None:
                    try:
                        sock = tls_ctx.wrap_socket(sock, server_side=True)
                    except (OSError, ssl.SSLError):
                        return
                buf = bytearray()
                outer.connections.append(buf)
                sock.settimeout(20)
                while True:
                    try:
                        chunk = sock.recv(65535)
                    except (OSError, ssl.SSLError):
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if close_after_first and complete_frames(bytes(buf)):
                        break

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def frames(self) -> list[bytes]:
        return [f for c in list(self.connections) for f in complete_frames(bytes(c))]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def complete_frames(buf: bytes) -> list[bytes]:
    """The complete octet-counted frames at the start of a stream (a partial last one is left)."""
    out = []
    while True:
        m = re.match(rb"^([1-9][0-9]*) ", buf)
        if not m or len(buf) < m.end() + int(m.group(1)):
            return out
        n = int(m.group(1))
        out.append(buf[m.end():m.end() + n])
        buf = buf[m.end() + n:]


RFC5424 = re.compile(rb"^<(\d{1,3})>1 (\S+) (\S+) agentxdr (\S+) alert (\[.*?[^\\]\]) \xef\xbb\xbf(.*)$", re.S)


def parse_syslog(msg: bytes) -> dict:
    m = RFC5424.match(msg)
    assert m, msg[:120]
    pri, ts, host, _pid, sd, body = m.groups()
    params = dict(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', sd.decode()))
    dt.datetime.fromisoformat(ts.decode().replace("Z", "+00:00"))
    return {"pri": int(pri), "host": host.decode(), "sd": sd.decode(), "params": params, "body": json.loads(body)}


def wait_for(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


@pytest.fixture
def collector():
    c = Collector()
    yield c
    c.close()


@pytest.fixture
def udp():
    s = UdpSink()
    yield s
    s.close()


@pytest.fixture
def tcp():
    s = StreamSink()
    yield s
    s.close()


def node(tmp_path, **siem):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None, **siem)
    ing = add_token(cfg.tokens_path, "c", ["ingest"])
    rd = add_token(cfg.tokens_path, "a", ["auditor"])
    app = build_app(cfg)
    return app, TestClient(app), {"Authorization": f"Bearer {ing}"}, {"Authorization": f"Bearer {rd}"}


def ledger_alerts(client, rd):
    rows = [json.loads(line) for line in client.get("/v1/ledger/export", headers=rd).text.splitlines() if line]
    return [r for r in rows if r["kind"] == "alert"]


# -- the done check ------------------------------------------------------------------

@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_an_alert_reaches_the_collector_and_the_syslog_sink(tmp_path, collector, udp, tcp, transport):
    sink_port = udp.port if transport == "udp" else tcp.port
    app, client, ing, rd = node(tmp_path, siem_otlp_url=collector.url,
                                siem_otlp_headers=f"{COLLECTOR_HEADER}={COLLECTOR_VALUE}",
                                siem_syslog_url=f"{transport}://127.0.0.1:{sink_port}",
                                siem_syslog_facility="local4")
    r = client.post("/v1/ingest/otel", json=_span("spn_1"), headers=ing).json()
    assert r["alert"] is True
    # A step under the threshold is not an alert and is not exported (control).
    calm = client.post("/v1/ingest/otel", json=_span("spn_2", consequence="read_only", origin="user"),
                       headers=ing).json()
    assert calm["alert"] is False
    app.state.plane.siem.drain()
    received = (lambda: udp.messages) if transport == "udp" else tcp.frames
    assert wait_for(lambda: len(received()) >= 1)

    [rec] = ledger_alerts(client, rd)
    body = json.loads(rec["body"])

    # OTLP: one POST to /v1/logs with the configured header, one log record for the alert.
    assert len(collector.posts) == 1
    post = collector.posts[0]
    assert post["path"] == "/v1/logs" and post["headers"][COLLECTOR_HEADER] == COLLECTOR_VALUE
    assert post["headers"]["content-type"] == "application/json"
    [rl] = post["body"]["resourceLogs"]
    res = {a["key"]: a["value"]["stringValue"] for a in rl["resource"]["attributes"]}
    assert res["service.name"] == "agentxdr"
    [log] = rl["scopeLogs"][0]["logRecords"]
    attrs = {a["key"]: a["value"] for a in log["attributes"]}
    assert attrs["agentxdr.alert_id"]["stringValue"] == rec["record_id"]
    assert attrs["agentxdr.ledger.seq"]["intValue"] == str(rec["seq"])
    assert attrs["agentxdr.ledger.hash"]["stringValue"] == rec["hash"]
    assert attrs["agentxdr.record_id"]["stringValue"] == r["record_id"]
    assert [v["stringValue"] for v in attrs["agentxdr.signals"]["arrayValue"]["values"]] == ["indirect_injection"]
    assert log["severityNumber"] == 17 and log["severityText"] == "HIGH"
    exported = json.loads(log["body"]["stringValue"])
    assert {k: v for k, v in exported.items() if k not in ("alert_id", "ledger_seq", "ledger_hash", "ts")} \
        == body["payload"]

    # Syslog: one RFC 5424 message, local4 (20) * 8 + error (3), same ids and payload.
    time.sleep(0.2)
    frames = received()
    assert len(frames) == 1, frames
    raw = frames[0]
    msg = parse_syslog(raw)
    assert msg["pri"] == 20 * 8 + 3
    assert msg["sd"].startswith(f"[{SD_ID} ")
    assert msg["params"]["alert_id"] == rec["record_id"] and msg["params"]["seq"] == str(rec["seq"])
    assert msg["params"]["hash"] == rec["hash"] and msg["params"]["signals"] == "indirect_injection"
    assert msg["body"] == exported

    # Content never leaves: the step's tool arguments are in neither export.
    assert "pay the invoice" not in json.dumps(post["body"]) and b"pay the invoice" not in raw
    stats = client.get("/v1/stats", headers=rd).json()
    assert stats["counters"]["siem_otlp_sent"] == 1 and stats["counters"]["siem_syslog_sent"] == 1
    assert stats["siem"] == {"otlp": True, "syslog": transport}
    health = {c["name"]: c for c in client.get("/health").json()["checks"]}
    assert health["siem_otlp"]["status"] == "ok" and health["siem_syslog"]["status"] == "ok"


def test_with_export_off_nothing_is_sent(tmp_path, collector, udp, tcp):
    # The same stand-ins are listening; the node is not configured to export.
    app, client, ing, rd = node(tmp_path)
    for i in range(3):
        assert client.post("/v1/ingest/otel", json=_span(f"spn_{i}"), headers=ing).json()["alert"] is True
    plane = app.state.plane
    assert plane.siem.enabled is False
    plane.siem.drain()
    time.sleep(0.5)
    assert collector.posts == [] and udp.messages == [] and tcp.connections == []
    assert len(ledger_alerts(client, rd)) == 3  # the alerts exist; they were not exported
    stats = client.get("/v1/stats", headers=rd).json()
    assert not any(k.startswith("siem_") for k in stats["counters"])
    assert stats["siem"] == {"otlp": False, "syslog": None}
    health = {c["name"]: c["status"] for c in client.get("/health").json()["checks"]}
    assert health["siem_otlp"] == "off" and health["siem_syslog"] == "off"
    # No sink, so no exporter thread, client or socket.
    assert plane.siem._sinks == {} and plane.siem._client is None and plane.siem._syslog is None


def test_export_is_configured_from_the_environment(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(("AGENTXDR_", "AGENTDR_")):
            monkeypatch.delenv(k)
    off = Config.from_env()
    assert (off.siem_otlp_url, off.siem_syslog_url) == (None, None)
    assert SiemExporter.from_config(off).enabled is False
    monkeypatch.setenv("AGENTXDR_SIEM_OTLP_URL", "http://127.0.0.1:4318/v1/logs")
    monkeypatch.setenv("AGENTXDR_SIEM_OTLP_HEADERS", "authorization=Bearer%20abc, x-tenant = t1")
    monkeypatch.setenv("AGENTXDR_SIEM_SYSLOG_URL", "tls://siem.example:6514")
    monkeypatch.setenv("AGENTXDR_SIEM_SYSLOG_FACILITY", "authpriv")
    on = Config.from_env()
    assert parse_otlp_headers(on.siem_otlp_headers) == {"authorization": "Bearer abc", "x-tenant": "t1"}
    assert parse_syslog_url(on.siem_syslog_url) == SyslogTarget("tls", "siem.example", 6514)


@pytest.mark.parametrize("field,value", [
    ("siem_otlp_url", "ftp://collector/v1/logs"),
    ("siem_otlp_url", "collector:4318"),
    ("siem_otlp_headers", "no-equals-sign"),
    ("siem_otlp_headers", "bad header=x"),
    ("siem_otlp_headers", "k=a%0d%0aInjected: 1"),
    ("siem_syslog_url", "http://127.0.0.1:514"),
    ("siem_syslog_url", "udp://"),
    ("siem_syslog_url", "tcp://127.0.0.1:99999"),
    ("siem_syslog_url", "udp://127.0.0.1:514/path"),
    ("siem_syslog_facility", "nope"),
])
def test_a_bad_setting_stops_the_node(tmp_path, field, value):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None, **{field: value})
    with pytest.raises(SiemConfigError) as err:
        build_app(cfg)
    assert "a%0d" not in str(err.value) and "Injected" not in str(err.value)


def test_a_down_collector_degrades_health_and_never_blocks_ingest(tmp_path, udp, dead_port):
    dead = dead_port
    app, client, ing, rd = node(tmp_path, siem_otlp_url=f"http://127.0.0.1:{dead}/v1/logs",
                                siem_otlp_headers=f"authorization=Bearer%20{COLLECTOR_VALUE}",
                                siem_syslog_url=f"udp://127.0.0.1:{udp.port}")
    assert client.post("/v1/ingest/otel", json=_span("spn_1"), headers=ing).json()["alert"] is True
    app.state.plane.siem.drain()
    stats = client.get("/v1/stats", headers=rd).json()["counters"]
    assert stats["siem_otlp_failed"] == 1 and stats["siem_syslog_sent"] == 1  # one sink down, the other still sends
    doc = client.get("/health").json()
    health = {c["name"]: c for c in doc["checks"]}
    assert health["siem_otlp"]["status"] == "degraded" and health["siem_syslog"]["status"] == "ok"
    assert COLLECTOR_VALUE not in json.dumps(doc) and str(dead) not in json.dumps(health["siem_otlp"])


def test_a_collector_answering_an_error_counts_as_failed(tmp_path):
    bad = Collector(status=500)
    try:
        app, client, ing, rd = node(tmp_path, siem_otlp_url=bad.url)
        client.post("/v1/ingest/otel", json=_span("spn_1"), headers=ing)
        app.state.plane.siem.drain()
        assert len(bad.posts) == 1
        assert client.get("/v1/stats", headers=rd).json()["counters"]["siem_otlp_failed"] == 1
    finally:
        bad.close()


def test_a_full_queue_drops_and_counts(collector):
    exp = SiemExporter(otlp_url=collector.url, max_queue=1)
    gate = threading.Event()
    real_post = exp._client.post

    def slow_post(*a, **k):
        gate.wait(5)
        return real_post(*a, **k)

    exp._client.post = slow_post
    rec = {"record_id": "rec_a", "seq": 1, "hash": "h", "ts": "2026-12-10T00:00:00Z"}
    alert = {"record_id": "rec_s", "trace_id": "t", "agent_id": "a", "mode": "shadow", "signals": ["x"],
             "severity": "high", "detections": []}
    for _ in range(5):
        exp.emit(alert, rec)
    gate.set()
    exp.drain()
    assert exp.counters["siem_otlp_dropped"] >= 3
    assert exp.counters["siem_otlp_sent"] + exp.counters["siem_otlp_dropped"] == 5


# -- message format -----------------------------------------------------------------

DOC = export_document({"record_id": "rec_s", "trace_id": "t", "agent_id": 'evil"] agent\\x', "mode": "shadow",
                       "signals": ["a", "b"], "severity": "medium", "detections": []},
                      {"record_id": "rec_a", "seq": 7, "hash": "sha256:00", "ts": "2026-12-10T00:00:00Z"})


def test_structured_data_is_escaped_and_the_header_is_one_token_per_field():
    raw = syslog_message(DOC, "host with spaces\nand newline", 16)
    msg = parse_syslog(raw)
    assert msg["host"] == "hostwithspacesandnewline"
    assert msg["params"]["agent_id"] == 'evil\\"\\] agent\\\\x'
    assert msg["pri"] == 16 * 8 + 4
    assert msg["body"]["agent_id"] == DOC["agent_id"]


def test_a_udp_message_too_large_drops_its_detections_and_says_so():
    big = {**DOC, "agent_id": "a", "detections": [{"signal": "x", "note": "n" * 200}] * 100}
    small = syslog_message(big, "h", 16, UDP_MAX_BYTES)
    assert len(small) <= UDP_MAX_BYTES
    msg = parse_syslog(small)
    assert msg["params"]["truncated"] == "detections" and "detections" not in msg["body"]
    # Control: on a stream there is no limit, and nothing is dropped.
    full = parse_syslog(syslog_message(big, "h", 16, None))
    assert "truncated" not in full["params"] and len(full["body"]["detections"]) == 100


def test_tls_receiver_gets_the_alert_and_an_untrusted_one_gets_nothing(tmp_path, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(k, hashes.SHA256()))
    cert_file, key_file = tmp_path / "receiver-cert.pem", tmp_path / "receiver-k.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    sink = StreamSink(tls_ctx=ctx)
    try:
        alert = {k2: v for k2, v in DOC.items() if k2 not in ("alert_id", "ledger_seq", "ledger_hash", "ts")}
        rec = {"record_id": "rec_a", "seq": 7, "hash": "sha256:00", "ts": "2026-12-10T00:00:00Z"}
        trusted = SiemExporter(syslog=SyslogTarget("tls", "localhost", sink.port), syslog_ca_file=str(cert_file))
        trusted.emit(alert, rec)
        trusted.drain()
        assert wait_for(lambda: len(sink.frames()) == 1)
        assert parse_syslog(sink.frames()[0])["params"]["alert_id"] == "rec_a"
        # Control: without the receiver's CA the certificate is not trusted and nothing is sent.
        untrusted = SiemExporter(syslog=SyslogTarget("tls", "localhost", sink.port))
        untrusted.emit(alert, rec)
        untrusted.drain()
        assert untrusted.counters["siem_syslog_failed"] == 1 and untrusted.syslog_ok is False
        time.sleep(0.3)
        assert len(sink.frames()) == 1
    finally:
        sink.close()


def test_a_tcp_stream_the_receiver_closed_is_reopened():
    sink = StreamSink(close_after_first=True)  # the receiver hangs up after each message
    try:
        exp = SiemExporter(syslog=SyslogTarget("tcp", "127.0.0.1", sink.port))
        alert = {k: v for k, v in DOC.items() if k not in ("alert_id", "ledger_seq", "ledger_hash", "ts")}
        for i in range(3):
            exp.emit(alert, {"record_id": f"rec_{i}", "seq": i + 1, "hash": "h", "ts": "t"})
            exp.drain()
            time.sleep(0.2)
        exp.emit(alert, {"record_id": "rec_last", "seq": 9, "hash": "h", "ts": "t"})
        exp.drain()
        exp._syslog.close()
        assert wait_for(lambda: "rec_last" in {parse_syslog(f)["params"]["alert_id"] for f in sink.frames()})
        assert exp.counters["siem_syslog_failed"] == 0
    finally:
        sink.close()


# -- the real process ----------------------------------------------------------------

def test_agentxdr_serve_exports_with_the_env_settings(tmp_path, collector, udp):
    data = tmp_path / "node"
    cfg = Config(data_dir=data, mode="shadow", broker_url=None, broker_token=None)
    ing = add_token(cfg.tokens_path, "c", ["ingest"])
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTXDR_", "AGENTDR_"))}
    env.update({"AGENTXDR_DATA_DIR": str(data), "AGENTXDR_SIEM_OTLP_URL": collector.url,
                "AGENTXDR_SIEM_SYSLOG_URL": f"udp://127.0.0.1:{udp.port}"})
    log = tmp_path / "serve.log"
    with log.open("wb") as out:
        proc = subprocess.Popen([*NODE, "serve", "--port", "0"], env=env,
                                stdout=subprocess.DEVNULL, stderr=out, cwd=str(tmp_path))
    try:
        # A port picked here and given back could be another process's by the time the node binds it.
        listening = re.compile(r"Uvicorn running on (http://127\.0\.0\.1:(\d+))")
        assert wait_for(lambda: listening.search(log.read_text()), timeout=20), log.read_text()[-4000:]
        base, port = listening.search(log.read_text()).groups()
        assert _up(base)
        r = httpx.post(f"{base}/v1/ingest/otel", json=_span("spn_1"), headers={"Authorization": f"Bearer {ing}"})
        assert r.json()["alert"] is True
        assert wait_for(lambda: len(collector.posts) == 1 and len(udp.messages) == 1, timeout=10)
        alert_id = parse_syslog(udp.messages[0])["params"]["alert_id"]
        attrs = {a["key"]: a["value"] for a in collector.posts[0]["body"]["resourceLogs"][0]["scopeLogs"][0]
                 ["logRecords"][0]["attributes"]}
        assert attrs["agentxdr.alert_id"]["stringValue"] == alert_id
        assert {int(port), *collector.peers, *udp.peers} <= set(OWN_PORTS)
    finally:
        proc.terminate()
        proc.wait(10)


def _up(base):
    try:
        return httpx.get(f"{base}/health", timeout=1).status_code == 200
    except httpx.HTTPError:
        return False


def test_docs_list_every_setting():
    ops = (Path(__file__).parent.parent / "docs" / "OPERATIONS.md").read_text()
    for name in ("AGENTXDR_SIEM_OTLP_URL", "AGENTXDR_SIEM_OTLP_HEADERS", "AGENTXDR_SIEM_SYSLOG_URL",
                 "AGENTXDR_SIEM_SYSLOG_FACILITY", "AGENTXDR_SIEM_SYSLOG_CA_FILE"):
        assert name in ops, name


# -- independent review, round 1: regressions ------------------------------------------

ALERT = {"record_id": "r", "trace_id": "t", "agent_id": "a", "mode": "shadow", "signals": ["x"],
         "severity": "high", "detections": []}


def _rec(i=1):
    return {"record_id": f"rec_{i}", "seq": i, "hash": "sha256:00", "ts": "2026-12-10T00:00:00.123Z"}


def test_a_caller_cannot_start_a_new_syslog_message():
    # Reviewer's reproduction: CR/LF in agent_id or trace_id used to reach the wire raw.
    forged = 'a\r\n<163>1 2026-12-10T00:00:00.000000Z forged agentxdr 1 alert [agentxdr@32473 alert_id="fake"] \ufeff{}'
    doc = export_document({**ALERT, "trace_id": "t\r\ninj\x00", "agent_id": forged}, _rec())
    for max_bytes in (None, UDP_MAX_BYTES):
        raw = syslog_message(doc, "host", 16, max_bytes)
        assert not any(c in raw for c in (b"\r", b"\n", b"\x00")), raw[:200]
        msg = parse_syslog(raw)
        assert msg["params"]["alert_id"] == "rec_1"
        assert msg["body"]["agent_id"] == forged  # the JSON body still carries the exact value


def test_one_slow_sink_never_costs_the_other_its_alerts(udp):
    # Reviewer's reproduction: a timing-out collector used to fill a shared queue.
    class Slow(httpx.BaseTransport):
        def handle_request(self, request):
            time.sleep(0.3)
            raise httpx.ReadTimeout("timeout")

    exp = SiemExporter(otlp_url="http://127.0.0.1:4318/v1/logs", syslog=SyslogTarget("udp", "127.0.0.1", udp.port),
                       max_queue=5, client=httpx.Client(transport=Slow()))
    for i in range(15):  # paced like ingest: the healthy sink keeps up, the slow one cannot
        exp.emit(ALERT, _rec(i + 1))
        time.sleep(0.03)
    assert wait_for(lambda: len(udp.messages) == 15)
    exp.drain(10)
    c = exp.stats()
    assert c["siem_syslog_sent"] == 15 and "siem_syslog_dropped" not in c
    assert c["siem_otlp_dropped"] >= 1  # the slow one drops its own


@pytest.mark.parametrize("trace,expected", [("a" * 32, "a" * 32), ("a" * 32 + "\n", None), ("0" * 32, None),
                                            ("A" * 32, None), ("trc_x", None)])
def test_trace_id_is_only_sent_when_it_is_a_valid_w3c_id(trace, expected):
    from agentxdr.siem import otlp_body

    log = otlp_body(export_document({**ALERT, "trace_id": trace}, _rec()), "h")["resourceLogs"][0]["scopeLogs"][0][
        "logRecords"][0]
    assert log.get("traceId") == expected
    assert {a["key"]: a["value"]["stringValue"] for a in log["attributes"]
            if "stringValue" in a["value"]}["agentxdr.trace_id"] == trace


@pytest.mark.parametrize("field,value", [
    ("siem_otlp_url", "http://127.0.0.1:99999/v1/logs"),
    ("siem_otlp_url", "http://127.0.0.1:abc/v1/logs"),
    ("siem_otlp_url", "http://127.0.0.1:0/v1/logs"),
    ("siem_otlp_url", "http://127.0.0.1:4318/v1/logs\r\nX-Evil: 1"),
    ("siem_otlp_url", "http://[::1/v1/logs"),
    ("siem_otlp_url", "http://user:pw@collector/v1/logs"),
    ("siem_otlp_headers", "k=a%00b"),
    ("siem_otlp_headers", "k=a%0bb"),
    ("siem_otlp_headers", "k=%20padded"),
    ("siem_otlp_headers", "k=caf%C3%A9"),
    ("siem_otlp_headers", "content-type=text/plain"),
    ("siem_otlp_headers", "x-a=1,X-A=2"),
    ("siem_syslog_url", "tcp://127.0.0.1:0"),
    ("siem_syslog_url", "udp://[::1"),
    ("siem_syslog_url", "tcp://127.0.0.1:514\n"),
])
def test_more_bad_settings_stop_the_node(tmp_path, field, value):
    extra = {"siem_otlp_url": "http://127.0.0.1:4318/v1/logs"} if field == "siem_otlp_headers" else {}
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None, **{field: value}, **extra)
    with pytest.raises(SiemConfigError):
        build_app(cfg)


def test_an_unreadable_ca_bundle_stops_the_node(tmp_path):
    junk = tmp_path / "ca-bundle.txt"
    junk.write_text("not a certificate")
    for ca in (str(tmp_path / "missing.txt"), str(junk)):
        cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None,
                     siem_syslog_url="tls://127.0.0.1:6514", siem_syslog_ca_file=ca)
        with pytest.raises(SiemConfigError):
            build_app(cfg)


def test_a_huge_id_still_fits_one_udp_datagram_and_is_delivered(udp):
    big = {**ALERT, "agent_id": "A" * 5000, "trace_id": "\n" * 3000}
    raw = syslog_message(export_document(big, _rec()), "h", 16, UDP_MAX_BYTES)
    assert len(raw) <= UDP_MAX_BYTES
    msg = parse_syslog(raw)
    assert msg["params"]["truncated"] == "detections,fields"
    assert msg["params"]["agent_id"] == "A" * 256 and msg["body"]["agent_id"] == "A" * 256
    exp = SiemExporter(syslog=SyslogTarget("udp", "127.0.0.1", udp.port))
    exp.emit(big, _rec())
    exp.drain()
    assert wait_for(lambda: len(udp.messages) == 1) and exp.stats()["siem_syslog_sent"] == 1


def _tls_receiver(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(k, hashes.SHA256()))
    cert_file, key_file = tmp_path / "rx-cert.txt", tmp_path / "rx-k.txt"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # TLS 1.3 by default: sends session tickets
    ctx.load_cert_chain(cert_file, key_file)
    return ctx, cert_file


@pytest.mark.parametrize("transport", ["tcp", "tls"])
def test_a_healthy_stream_is_kept_for_many_alerts(tmp_path, transport):
    # TLS 1.3 session tickets used to make every stream look closed (one connection per alert).
    ctx, cert_file = _tls_receiver(tmp_path) if transport == "tls" else (None, None)
    sink = StreamSink(tls_ctx=ctx)
    try:
        exp = SiemExporter(syslog=SyslogTarget(transport, "localhost" if ctx else "127.0.0.1", sink.port),
                           syslog_ca_file=str(cert_file) if cert_file else None)
        for i in range(5):
            exp.emit(ALERT, _rec(i + 1))
            exp.drain()
            time.sleep(0.05)
        assert wait_for(lambda: len(sink.frames()) == 5)
        assert len(sink.connections) == 1 and exp.stats()["siem_syslog_sent"] == 5
        exp.close()
    finally:
        sink.close()


def test_a_down_receiver_is_tried_once_per_alert(dead_port):
    from agentxdr.siem import _SyslogSender

    sender = _SyslogSender(SyslogTarget("tcp", "127.0.0.1", dead_port), None, 1.0)
    calls = []
    real = sender._connect
    sender._connect = lambda: (calls.append(1), real())[1]
    with pytest.raises(OSError):
        sender.send(b"x")
    assert len(calls) == 1


def test_exports_carry_the_alert_records_time():
    from agentxdr.siem import otlp_body

    doc = export_document(ALERT, _rec())
    log = otlp_body(doc, "h")["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
    assert log["timeUnixNano"] == str(int(dt.datetime(2026, 12, 10, 0, 0, 0, 123000, dt.timezone.utc)
                                          .timestamp() * 1_000_000) * 1000)
    assert int(log["observedTimeUnixNano"]) > int(log["timeUnixNano"])
    assert syslog_message(doc, "h", 16).split(b" ")[1] == b"2026-12-10T00:00:00.123000Z"


def test_shutdown_sends_what_is_queued_and_closes(collector, tmp_path):
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None,
                 siem_otlp_url=collector.url)
    ing = add_token(cfg.tokens_path, "c", ["ingest"])
    app = build_app(cfg)
    with TestClient(app) as client:  # runs the lifespan
        client.post("/v1/ingest/otel", json=_span("spn_1"), headers={"Authorization": f"Bearer {ing}"})
    assert len(collector.posts) == 1
    assert not app.state.plane.siem._sinks["otlp"]._thread.is_alive()


# -- independent review, round 2: regressions ------------------------------------------


class _SlowFail(httpx.BaseTransport):
    def __init__(self, delay):
        self.delay, self.calls = delay, 0

    def handle_request(self, request):
        self.calls += 1
        time.sleep(self.delay)
        raise httpx.ReadTimeout("slow")


def test_shutdown_takes_at_most_its_timeout_in_all_and_closes_nothing_under_a_send(udp):
    # Reviewer's reproduction: a full queue cost put() + join() per sink, sinks one after
    # another, and the client was closed while its worker still used it.
    t = _SlowFail(0.4)
    client = httpx.Client(transport=t)
    exp = SiemExporter(otlp_url="http://127.0.0.1:4318/v1/logs", syslog=SyslogTarget("udp", "127.0.0.1", udp.port),
                       max_queue=2, client=client)
    exp.emit(ALERT, _rec(1))
    assert wait_for(lambda: t.calls == 1)
    exp.emit(ALERT, _rec(2))
    exp.emit(ALERT, _rec(3))  # otlp queue full; syslog sends at once
    t0 = time.monotonic()
    exp.close(timeout_s=0.5)
    assert time.monotonic() - t0 < 0.7
    assert not client.is_closed  # its worker was mid-send at the deadline
    assert wait_for(lambda: not exp._sinks["otlp"]._thread.is_alive(), 3)
    c = exp.stats()
    assert c["siem_syslog_sent"] == 3
    assert c.get("siem_otlp_failed", 0) + c.get("siem_otlp_dropped", 0) == 3 and c["siem_otlp_dropped"] >= 1


def test_shutdown_sends_what_is_queued_when_there_is_time(collector, udp):
    exp = SiemExporter(otlp_url=collector.url, syslog=SyslogTarget("udp", "127.0.0.1", udp.port))
    for i in range(5):
        exp.emit(ALERT, _rec(i + 1))
    exp.close(timeout_s=5)
    assert len(collector.posts) == 5 and wait_for(lambda: len(udp.messages) == 5)
    assert exp._client.is_closed and exp._syslog._sock is None
    assert not any(s._thread.is_alive() for s in exp._sinks.values())


@pytest.mark.parametrize("field,value", [
    ("siem_otlp_url", "http://@collector:4318/v1/logs"),
    ("siem_otlp_url", "http://:@collector:4318/v1/logs"),
    ("siem_otlp_url", "http://collector:/v1/logs"),
    ("siem_otlp_url", "http://collector\x85:4318/v1/logs"),
    ("siem_otlp_url", "http://\u2603.com/v1/logs"),  # not a valid IDNA name: only the client's parser says so
    ("siem_syslog_url", "tcp://@127.0.0.1:601"),
    ("siem_syslog_url", "tcp://127.0.0.1:"),
    ("siem_syslog_url", "udp://host\x85:514"),
    ("siem_otlp_headers", "k=a\r\n"),
    ("siem_otlp_headers", "k=\r\na"),
])
def test_round_two_bad_settings_stop_the_node(tmp_path, field, value):
    extra = {"siem_otlp_url": "http://127.0.0.1:4318/v1/logs"} if field == "siem_otlp_headers" else {}
    cfg = Config(data_dir=tmp_path / "n", mode="shadow", broker_url=None, broker_token=None, **{field: value}, **extra)
    with pytest.raises(SiemConfigError):
        build_app(cfg)


def test_legitimate_settings_still_start():
    from agentxdr.siem import check_otlp_url, parse_otlp_headers, parse_syslog_url

    for url in ("http://collector:4318/v1/logs", "https://otel.example.com/v1/logs", "http://[::1]:4318/v1/logs",
                "http://xn--mnchen-3ya.example/v1/logs"):
        assert check_otlp_url(url) == url
    assert parse_syslog_url("tls://[::1]").port == 6514
    assert parse_otlp_headers("authorization=Bearer%20YWJjZA==, x-api-key=abc=def") == {
        "authorization": "Bearer YWJjZA==", "x-api-key": "abc=def"}


def test_a_direct_caller_cannot_override_the_content_type():
    with pytest.raises(SiemConfigError):
        SiemExporter(otlp_url="http://127.0.0.1:4318/v1/logs", otlp_headers={"Content-Type": "text/plain"})


def test_del_and_c1_controls_are_escaped_in_structured_data():
    raw = syslog_message(export_document({**ALERT, "agent_id": "a\x7fb\x85c\x9fd"}, _rec()), "h", 16)
    sd = raw.split(b"\xef\xbb\xbf")[0]
    assert b"a\\u007fb\\u0085c\\u009fd" in sd
    assert not any(ch in sd.decode("utf-8") for ch in "\x7f\x85\x9f")


def test_a_receiver_that_talks_then_closes_is_seen_as_closed():
    # A non-syslog peer (or proxy) that sends bytes and then closes: the bytes are read
    # and dropped, the EOF behind them is seen, and the alert goes on a new connection.
    from agentxdr.siem import _SyslogSender

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    got = []

    def serve():
        first, _ = srv.accept()
        first.recv(65535)
        first.sendall(b"hello")
        first.close()
        second, _ = srv.accept()
        second.settimeout(3)
        got.append(second.recv(65535))
        second.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    sender = _SyslogSender(SyslogTarget("tcp", "127.0.0.1", port), None, 2.0)
    sender.send(b"one")
    time.sleep(0.2)
    sender.send(b"two")
    th.join(5)
    sender.close()
    srv.close()
    assert got == [b"3 two"]


def test_two_slow_sinks_share_one_shutdown_deadline(udp):
    t = _SlowFail(0.4)
    exp = SiemExporter(otlp_url="http://127.0.0.1:4318/v1/logs", syslog=SyslogTarget("udp", "127.0.0.1", udp.port),
                       max_queue=2, client=httpx.Client(transport=t))
    slow_syslog = []

    def slow(doc):
        slow_syslog.append(doc)
        time.sleep(0.4)
        raise OSError("slow receiver")

    exp._sinks["syslog"]._send = slow
    exp.emit(ALERT, _rec(1))
    assert wait_for(lambda: t.calls == 1 and len(slow_syslog) == 1)
    exp.emit(ALERT, _rec(2))
    exp.emit(ALERT, _rec(3))  # both queues full, both sinks mid-send
    t0 = time.monotonic()
    exp.close(timeout_s=0.5)
    assert time.monotonic() - t0 < 0.7  # one deadline for both, not 0.5 s each


@pytest.mark.parametrize("answer,sent", [
    (b'{"partialSuccess": {"rejectedLogRecords": "1", "errorMessage": "no"}}', False),
    (b'{"partialSuccess": {"rejectedLogRecords": 1}}', False),
    (b'{"partialSuccess": {"rejectedLogRecords": "0", "errorMessage": "a hint"}}', True),
    (b'{"partialSuccess": {}}', True), (b'{"partialSuccess": null}', True), (b"{}", True), (b"", True),
    (b"[]", True), (b"\x0a\x00", True), (b'{"partialSuccess": {"rejectedLogRecords": "many"}}', True)])
def test_an_alert_the_collector_rejects_counts_as_failed(answer, sent):
    # OTLP answers 200 and says in the body that it took nothing. Anything else unclear stays "sent".
    collector = Collector(answer=answer)
    exp = SiemExporter(otlp_url=collector.url)
    try:
        exp.emit(ALERT, _rec(1))
        exp.drain()
        assert exp.stats() == ({"siem_otlp_sent": 1} if sent else {"siem_otlp_failed": 1})
        check, = [c for c in exp.health() if c["name"] == "siem_otlp"]
        assert check["status"] == ("ok" if sent else "degraded")
    finally:
        exp.close()
        collector.close()


@pytest.mark.parametrize("queue", ["webhook", "siem"])
def test_a_notice_stays_out_of_a_queue_that_is_more_than_half_full(queue):
    """Only a detection may take the second half: a notice about the feed never costs a detection its place."""
    from agentxdr.alerts import Alerter
    from agentxdr.siem import _Sink

    busy, hold, sent, dropped = threading.Event(), threading.Event(), [], []

    def send(what):
        busy.set()
        hold.wait(20)
        sent.append(what)

    if queue == "siem":
        sink = _Sink("otlp", lambda doc: send(doc["n"]), 10, dropped.append)
        put, wait = (lambda n, notice=False: sink.put({"n": n}, notice)), sink.join
    else:
        alerter = Alerter("high", "http://hook.test", max_queue=10, client=httpx.Client(transport=httpx.MockTransport(
            lambda r: (send(json.loads(r.content)["payload"]["n"]), httpx.Response(200))[1])))
        put, wait = (lambda n, notice=False: alerter.emit({"n": n, "trace_id": "t"}, notice)), alerter.drain
    put(0)
    assert busy.wait(5)  # the worker holds this one; the queue itself is empty
    for n in range(1, 6):
        put(n)
    put("fits", True)
    put("too late", True)
    for n in range(6, 10):
        put(n)
    hold.set()
    wait(20)
    assert sent == [0, 1, 2, 3, 4, 5, "fits", 6, 7, 8, 9]
    assert (dropped.count("siem_otlp_dropped") if queue == "siem" else alerter.counters["alerts_dropped"]) == 1
