"""SIEM federation: alerts exported to a generic OpenTelemetry collector and to syslog.

Off unless configured. With ``AGENTXDR_SIEM_OTLP_URL`` set, each alert is POSTed as
one OTLP/HTTP JSON log record (``…/v1/logs``); with ``AGENTXDR_SIEM_SYSLOG_URL`` set
(``udp://``, ``tcp://`` or ``tls://host[:port]``), each alert is sent as one RFC 5424
syslog message (octet-counted framing, RFC 6587/5425, on TCP and TLS). Any SIEM that
reads OTLP or syslog takes them from there; nothing here is specific to one product.

Exported alerts are the ones the node already writes as signed ``alert`` records,
and each carries that record's id, ``seq`` and ``hash``, so a SIEM entry can be
checked against the node's ledger. Like the webhook, export is best effort: each
sink has its own bounded queue and thread, so it never blocks ingest and a slow or
down sink never holds up the other. A full queue or a failed send is counted
(``GET /v1/stats``) and shown in ``/health``, not retried. Content never leaves:
alerts hold ids, signals and digests, never prompt or tool text.
"""

from __future__ import annotations

import json
import os
import queue
import re
import socket
import ssl
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Optional
from urllib.parse import unquote, urlsplit

import httpx

from . import __version__
from .alerts import room_for_notice
from .config import SettingError, _named

#: OTLP severity numbers (logs data model): INFO, WARN, ERROR.
OTLP_SEVERITY = {"low": 9, "medium": 13, "high": 17}
#: Syslog severities (RFC 5424): notice, warning, error.
SYSLOG_SEVERITY = {"low": 5, "medium": 4, "high": 3}
SYSLOG_FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
    "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12, "security": 13, "console": 14,
    "solaris-cron": 15, **{f"local{i}": 16 + i for i in range(8)},
}
SYSLOG_DEFAULT_PORTS = {"udp": 514, "tcp": 601, "tls": 6514}
#: Structured-data id. 32473 is the private enterprise number IANA reserves for
#: examples (RFC 5612); a site with its own number can rewrite the id downstream.
SD_ID = "agentxdr@32473"
#: Largest UDP datagram sent. An alert over it goes without its detections list and,
#: if still over, with its free-text ids cut to ``UDP_FIELD_CHARS`` characters.
UDP_MAX_BYTES = 8192
UDP_FIELD_CHARS = 256
#: Reads (4 KiB each) a stream check makes before calling a chatty stream open.
_STALE_READS = 16
_TRACE_HEX = re.compile(r"[0-9a-f]{32}")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
#: A header value: visible ASCII, inner spaces or tabs allowed, none at the ends.
_HEADER_VALUE = re.compile(r"(?:[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?)?")
#: Headers the exporter sets itself (OTLP/HTTP JSON needs its own content type).
_RESERVED_HEADERS = {"content-type", "content-length", "host", "transfer-encoding", "connection"}
_C1 = re.compile(r"[\x7f-\x9f]")
_CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")


class SiemConfigError(SettingError):
    pass


def parse_otlp_headers(value: Optional[str]) -> dict[str, str]:
    """``key=value,key2=value2`` (the ``OTEL_EXPORTER_OTLP_HEADERS`` form), values URL-decoded."""
    out: dict[str, str] = {}
    for item in (value or "").split(","):
        if not item.strip(" \t"):
            continue
        key, sep, val = item.partition("=")
        key = key.strip(" \t")
        if not sep or not _HEADER_NAME.fullmatch(key):
            raise SiemConfigError(f"{_named('SIEM_OTLP_HEADERS')} must be key=value pairs separated by commas")
        if key.lower() in _RESERVED_HEADERS or key.lower() in {k.lower() for k in out}:
            raise SiemConfigError(f"{_named('SIEM_OTLP_HEADERS')} names a header twice or one the exporter sets")
        try:
            val = unquote(val.strip(" \t"), errors="strict")
        except UnicodeDecodeError as err:
            raise SiemConfigError(f"{_named('SIEM_OTLP_HEADERS')} values must be ASCII") from err
        if not _HEADER_VALUE.fullmatch(val):
            raise SiemConfigError(f"{_named('SIEM_OTLP_HEADERS')} values must be visible ASCII "
                                  "(no control characters or line breaks)")
        out[key] = val
    return out


def check_otlp_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    bad = SiemConfigError(f"{_named('SIEM_OTLP_URL')} must be an http(s) URL, e.g. http://collector:4318/v1/logs")
    if _CONTROL.search(url):
        raise bad
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as err:
        raise bad from err
    if parts.scheme not in ("http", "https") or not parts.hostname or port == 0 or "@" in parts.netloc \
            or parts.netloc.endswith(":"):
        raise bad
    try:
        httpx.URL(url)  # the client's own parser (IDNA host names, for one)
    except (httpx.InvalidURL, ValueError) as err:
        raise bad from err
    return url


@dataclass(frozen=True)
class SyslogTarget:
    transport: str  # udp | tcp | tls
    host: str
    port: int


def parse_syslog_url(url: Optional[str]) -> Optional[SyslogTarget]:
    if not url:
        return None
    bad = SiemConfigError(f"{_named('SIEM_SYSLOG_URL')} must be udp://, tcp:// or tls://host[:port]")
    if _CONTROL.search(url):
        raise bad
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as err:
        raise bad from err
    if parts.scheme not in SYSLOG_DEFAULT_PORTS or not parts.hostname or parts.path not in ("", "/") \
            or parts.query or parts.fragment or "@" in parts.netloc or parts.netloc.endswith(":") or port == 0:
        raise bad
    return SyslogTarget(parts.scheme, parts.hostname, port if port is not None else SYSLOG_DEFAULT_PORTS[parts.scheme])


def parse_facility(value: Optional[str]) -> int:
    name = (value or "local0").strip().lower()
    if name not in SYSLOG_FACILITIES:
        raise SiemConfigError(f"{_named('SIEM_SYSLOG_FACILITY')} must be one of {sorted(SYSLOG_FACILITIES)}")
    return SYSLOG_FACILITIES[name]


def tls_context(ca_file: Optional[str]) -> ssl.SSLContext:
    """The context that verifies a ``tls://`` receiver (certificate and name), built once."""
    try:
        return ssl.create_default_context(cafile=ca_file)
    except (OSError, ssl.SSLError, ValueError) as err:
        raise SiemConfigError(f"{_named('SIEM_SYSLOG_CA_FILE')} is not a readable CA bundle") from err


def _ascii_token(value: str, limit: int) -> str:
    """An RFC 5424 header field: printable US-ASCII without spaces, or the nil value."""
    out = "".join(c for c in value if 33 <= ord(c) <= 126)[:limit]
    return out or "-"


def _sd_escape(value: Any) -> str:
    """A PARAM-VALUE: control characters (a CR or LF would end the message for a
    line-based receiver) written as JSON escapes, then '\\', '"' and ']' escaped."""
    text = json.dumps(str(value), ensure_ascii=False)[1:-1]  # escapes C0 controls, '"' and '\\'
    text = _C1.sub(lambda m: f"\\u{ord(m.group()):04x}", text)
    return text.replace("]", "\\]")


def _record_ns(ts: Any) -> int:
    """The alert record's time (when the node signed it), in ns since the epoch."""
    try:
        return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1_000_000) * 1000
    except ValueError:
        return time.time_ns()


def _rfc3339(ts_ns: int) -> str:
    secs, ns = divmod(ts_ns, 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(secs)) + f".{ns // 1000:06d}Z"


def export_document(alert: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """The alert as exported: its payload plus the signed ledger record it is (id, seq, hash)."""
    return {"alert_id": record["record_id"], "ledger_seq": record["seq"], "ledger_hash": record["hash"],
            "ts": record["ts"], **alert}


def otlp_body(doc: dict[str, Any], host: str) -> dict[str, Any]:
    """One OTLP/HTTP JSON ``ExportLogsServiceRequest`` holding the alert as one log record."""
    def s(v: Any) -> dict[str, Any]:
        return {"stringValue": str(v)}

    attrs = [
        {"key": "event.name", "value": s("agentxdr.alert")},
        {"key": "agentxdr.alert_id", "value": s(doc["alert_id"])},
        {"key": "agentxdr.record_id", "value": s(doc["record_id"])},
        {"key": "agentxdr.trace_id", "value": s(doc["trace_id"])},
        {"key": "agentxdr.agent_id", "value": s(doc["agent_id"])},
        {"key": "agentxdr.severity", "value": s(doc["severity"])},
        {"key": "agentxdr.mode", "value": s(doc["mode"])},
        {"key": "agentxdr.signals", "value": {"arrayValue": {"values": [s(x) for x in doc["signals"]]}}},
        {"key": "agentxdr.ledger.seq", "value": {"intValue": str(doc["ledger_seq"])}},
        {"key": "agentxdr.ledger.hash", "value": s(doc["ledger_hash"])},
    ]
    if "tenant" in doc:  # C3.3: a business unit's alert
        attrs.append({"key": "agentxdr.tenant", "value": s(doc["tenant"])})
    record: dict[str, Any] = {
        "timeUnixNano": str(_record_ns(doc["ts"])), "observedTimeUnixNano": str(time.time_ns()),
        "severityNumber": OTLP_SEVERITY.get(doc["severity"], 9), "severityText": str(doc["severity"]).upper(),
        "body": s(json.dumps(doc, sort_keys=True, separators=(",", ":"))), "attributes": attrs,
    }
    trace = str(doc["trace_id"])
    if _TRACE_HEX.fullmatch(trace) and trace != "0" * 32:  # a valid W3C trace id only
        record["traceId"] = trace
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": s("agentxdr")},
                                    {"key": "service.version", "value": s(__version__)},
                                    {"key": "host.name", "value": s(host)}]},
        "scopeLogs": [{"scope": {"name": "agentxdr.alerts", "version": __version__}, "logRecords": [record]}],
    }]}


def syslog_message(doc: dict[str, Any], host: str, facility: int, max_bytes: Optional[int] = None) -> bytes:
    """One RFC 5424 message: structured data with the alert's ids, and the alert as JSON.
    With ``max_bytes`` (UDP), an alert too large to fit drops its detections list, then
    cuts its free-text ids, and says what it dropped."""
    pri = facility * 8 + SYSLOG_SEVERITY.get(doc["severity"], 5)
    header = (f"<{pri}>1 {_rfc3339(_record_ns(doc['ts']))} {_ascii_token(host, 255)} agentxdr "
              f"{_ascii_token(str(os.getpid()), 128)} alert")

    def build(d: dict[str, Any], truncated: Optional[str]) -> bytes:
        params = {"alert_id": d["alert_id"], "record_id": d["record_id"], "trace_id": d["trace_id"],
                  "agent_id": d["agent_id"], "severity": d["severity"], "mode": d["mode"],
                  "signals": ",".join(d["signals"]), "seq": d["ledger_seq"], "hash": d["ledger_hash"]}
        if "tenant" in d:  # C3.3: a business unit's alert
            params["tenant"] = d["tenant"]
        if truncated:
            params["truncated"] = truncated
        sd = "[" + SD_ID + "".join(f' {k}="{_sd_escape(v)}"' for k, v in params.items()) + "]"
        msg = json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return f"{header} {sd} ".encode("utf-8") + b"\xef\xbb\xbf" + msg.encode("utf-8")

    out = build(doc, None)
    if max_bytes is None or len(out) <= max_bytes:
        return out
    slim = {k: v for k, v in doc.items() if k != "detections"}
    out = build(slim, "detections")
    if len(out) <= max_bytes:
        return out
    cut = {k: (v[:UDP_FIELD_CHARS] if isinstance(v, str) and k not in ("ts", "ledger_hash") else v)
           for k, v in slim.items()}
    cut["signals"] = [str(x)[:64] for x in slim.get("signals", [])][:32]
    out = build(cut, "detections,fields")
    if len(out) <= max_bytes:
        return out
    # Ids full of characters that escape long: keep the node's own ids only.
    return build({**cut, "trace_id": "-", "agent_id": "-", "record_id": str(cut["record_id"])[:64]},
                 "detections,fields")


class _SyslogSender:
    def __init__(self, target: SyslogTarget, ctx: Optional[ssl.SSLContext], timeout_s: float):
        self.target = target
        self._ctx = ctx
        self._timeout = timeout_s
        self._sock: Optional[socket.socket] = None

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def _connect(self) -> socket.socket:
        t = self.target
        if t.transport == "udp":
            last: Optional[OSError] = None
            for family, _type, proto, _name, addr in socket.getaddrinfo(t.host, t.port, type=socket.SOCK_DGRAM):
                sock = socket.socket(family, socket.SOCK_DGRAM, proto)
                try:
                    sock.settimeout(self._timeout)
                    sock.connect(addr)
                    return sock
                except OSError as err:
                    sock.close()
                    last = err
            raise last or OSError("no address for the syslog receiver")
        sock = socket.create_connection((t.host, t.port), timeout=self._timeout)
        if t.transport == "tls":
            assert self._ctx is not None
            try:
                sock = self._ctx.wrap_socket(sock, server_hostname=t.host)
            except OSError:
                sock.close()
                raise
        return sock

    def _stale(self) -> bool:
        """Whether the far end has closed the stream. A syslog receiver sends nothing
        back, so a non-blocking read that returns EOF (or fails) means closed, and one
        that would block means open. On TLS the read also takes in the receiver's
        post-handshake messages (TLS 1.3 session tickets), which are not a close.
        Writing to a closed stream would 'succeed' into the local buffer and lose the
        message, so a closed stream is reopened first."""
        sock = self._sock
        if sock is None or self.target.transport == "udp":
            return False
        try:
            sock.setblocking(False)
            try:
                for _ in range(_STALE_READS):  # bytes a receiver sent are read and dropped
                    if sock.recv(4096) == b"":
                        return True
            finally:
                sock.settimeout(self._timeout)
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return False
        except (OSError, ValueError):
            return True
        return False

    def send(self, message: bytes) -> None:
        frame = message if self.target.transport == "udp" else str(len(message)).encode() + b" " + message
        if self._stale():
            self.close()
        reopened = self._sock is not None  # an open stream may still have died unseen: one more try
        for attempt in (1, 2):
            try:
                if self._sock is None:
                    self._sock = self._connect()
                if self.target.transport == "udp":
                    self._sock.send(frame)
                else:
                    self._sock.sendall(frame)
                return
            except OSError:
                self.close()
                if attempt == 2 or not reopened or self.target.transport == "udp":
                    raise


class _Sink:
    """One export destination with its own bounded queue and thread."""

    def __init__(self, name: str, send: Callable[[dict[str, Any]], None], max_queue: int,
                 count: Callable[[str], None]):
        self.name = name
        self.ok: Optional[bool] = None  # outcome of the last send (None: none yet)
        self._send = send
        self._count = count
        self._q: queue.Queue[Optional[dict[str, Any]]] = queue.Queue(maxsize=max_queue)
        self._stopping = threading.Event()  # finish what is queued, then end
        self._abandon = threading.Event()  # past the shutdown deadline: drop what is left
        self._thread = threading.Thread(target=self._worker, name=f"agentxdr-siem-{name}", daemon=True)
        self._thread.start()

    def put(self, doc: dict[str, Any], notice: bool = False) -> None:
        try:
            if notice and not room_for_notice(self._q):
                raise queue.Full
            self._q.put_nowait(doc)
        except queue.Full:
            self._count(f"siem_{self.name}_dropped")

    def _worker(self) -> None:
        while True:
            if self._stopping.is_set() and self._q.empty():
                return  # asked to stop and nothing is left (the stop marker may not fit a full queue)
            doc = self._q.get()
            try:
                if doc is None:
                    return
                if self._abandon.is_set():
                    self._count(f"siem_{self.name}_dropped")
                    continue
                try:
                    self._send(doc)
                    self._count(f"siem_{self.name}_sent")
                    self.ok = True
                except Exception:  # noqa: BLE001 - best effort; the reason is not kept (it may echo config)
                    self._count(f"siem_{self.name}_failed")
                    self.ok = False
            finally:
                self._q.task_done()

    def join(self, timeout_s: float) -> None:
        done = threading.Event()

        def _join() -> None:
            self._q.join()
            done.set()

        threading.Thread(target=_join, daemon=True).start()
        done.wait(timeout_s)

    def begin_stop(self) -> None:
        """Ask the worker to end once its queue is sent; never blocks."""
        self._stopping.set()
        try:
            self._q.put_nowait(None)  # wakes a worker waiting on an empty queue
        except queue.Full:
            pass  # not waiting: it sees _stopping when the queue empties

    def finish(self, deadline: float) -> bool:
        """Wait for the worker until ``deadline`` (monotonic); past it, what is still
        queued is dropped (and counted). True when the worker has ended."""
        self._thread.join(max(0.0, deadline - time.monotonic()))
        if self._thread.is_alive():
            self._abandon.set()
            return False
        return True


class SiemExporter:
    """Alert export to an OTLP collector and/or a syslog receiver (both optional)."""

    def __init__(self, otlp_url: Optional[str] = None, otlp_headers: Optional[dict[str, str]] = None,
                 syslog: Optional[SyslogTarget] = None, syslog_facility: int = SYSLOG_FACILITIES["local0"],
                 syslog_ca_file: Optional[str] = None, max_queue: int = 1000, timeout_s: float = 5.0,
                 client: Optional[httpx.Client] = None, hostname: Optional[str] = None):
        self.otlp_url = check_otlp_url(otlp_url)
        self.syslog = syslog
        self.counters: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()
        if any(k.lower() in _RESERVED_HEADERS for k in (otlp_headers or {})):
            raise SiemConfigError("OTLP headers may not set a header the exporter sets (such as content-type)")
        self._headers = {"Content-Type": "application/json", **(otlp_headers or {})}
        self._facility = syslog_facility
        self._host = hostname or socket.gethostname()
        self._client = client or (httpx.Client(timeout=timeout_s) if self.otlp_url else None)
        ctx = tls_context(syslog_ca_file) if syslog and syslog.transport == "tls" else None
        self._syslog = _SyslogSender(syslog, ctx, timeout_s) if syslog else None
        self._sinks: dict[str, _Sink] = {}
        if self.otlp_url:
            self._sinks["otlp"] = _Sink("otlp", self._send_otlp, max_queue, self._count)
        if self._syslog is not None:
            self._sinks["syslog"] = _Sink("syslog", self._send_syslog, max_queue, self._count)

    @classmethod
    def from_config(cls, config: Any) -> "SiemExporter":
        return cls(otlp_url=config.siem_otlp_url, otlp_headers=parse_otlp_headers(config.siem_otlp_headers),
                   syslog=parse_syslog_url(config.siem_syslog_url),
                   syslog_facility=parse_facility(config.siem_syslog_facility),
                   syslog_ca_file=config.siem_syslog_ca_file)

    @property
    def enabled(self) -> bool:
        return bool(self._sinks)

    @property
    def otlp_ok(self) -> Optional[bool]:
        sink = self._sinks.get("otlp")
        return sink.ok if sink else None

    @property
    def syslog_ok(self) -> Optional[bool]:
        sink = self._sinks.get("syslog")
        return sink.ok if sink else None

    def _count(self, name: str) -> None:
        with self._lock:
            self.counters[name] += 1

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self.counters)

    def emit(self, alert: dict[str, Any], record: dict[str, Any], notice: bool = False) -> None:
        """Queue one alert on each sink (``record``: its signed ledger record). A no-op when off."""
        if not self._sinks:
            return
        doc = export_document(alert, record)
        for sink in self._sinks.values():
            sink.put(doc, notice)

    def _send_otlp(self, doc: dict[str, Any]) -> None:
        assert self._client is not None and self.otlp_url is not None
        r = self._client.post(self.otlp_url, json=otlp_body(doc, self._host), headers=self._headers).raise_for_status()
        try:  # a collector can answer 200 and say in the body that it took nothing
            rejected = int(r.json()["partialSuccess"]["rejectedLogRecords"])
        except (ValueError, TypeError, LookupError):
            return  # no such statement
        if rejected > 0:
            raise ValueError("the collector rejected the alert")

    def _send_syslog(self, doc: dict[str, Any]) -> None:
        assert self._syslog is not None
        udp = self._syslog.target.transport == "udp"
        self._syslog.send(syslog_message(doc, self._host, self._facility, UDP_MAX_BYTES if udp else None))

    def drain(self, timeout_s: float = 5.0) -> None:
        """Wait for queued exports (tests, shutdown)."""
        for sink in self._sinks.values():
            sink.join(timeout_s)

    def close(self, timeout_s: float = 5.0) -> None:
        """Send what is queued, for up to ``timeout_s`` in all (both sinks at once), then
        stop. Past that, what is left is dropped and counted. A sink still busy with a
        send at the deadline keeps its connection (its daemon thread ends with the
        process); a connection is never closed under a send."""
        deadline = time.monotonic() + timeout_s
        for sink in self._sinks.values():
            sink.begin_stop()
        ended = {name: sink.finish(deadline) for name, sink in self._sinks.items()}
        if self._syslog is not None and ended.get("syslog"):
            self._syslog.close()
        if self._client is not None and ended.get("otlp", self.otlp_url is None):
            self._client.close()

    def health(self) -> list[dict[str, str]]:
        checks = []
        for name, where in (("otlp", "OTLP collector"), ("syslog", "syslog receiver")):
            sink = self._sinks.get(name)
            if sink is None:
                checks.append({"name": f"siem_{name}", "status": "off", "detail": "not configured"})
            elif sink.ok is False:
                checks.append({"name": f"siem_{name}", "status": "degraded", "detail": f"last send to the {where} failed"})
            else:
                checks.append({"name": f"siem_{name}", "status": "ok", "detail": "exporting"})
        return checks


def check_siem_settings(config: Any) -> None:
    """Refuse a bad SIEM setting, opening nothing: the checks :class:`SiemExporter` makes itself."""
    check_otlp_url(config.siem_otlp_url)
    parse_otlp_headers(config.siem_otlp_headers)
    parse_facility(config.siem_syslog_facility)
    target = parse_syslog_url(config.siem_syslog_url)
    if target is not None and target.transport == "tls":
        tls_context(config.siem_syslog_ca_file)
