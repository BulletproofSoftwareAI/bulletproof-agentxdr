"""SIEM federation: alerts exported to a generic OpenTelemetry collector and to syslog.

Off unless configured. With ``AGENTXDR_SIEM_OTLP_URL`` set, each alert is POSTed as
one OTLP/HTTP JSON log record (``…/v1/logs``); with ``AGENTXDR_SIEM_SYSLOG_URL`` set
(``udp://``, ``tcp://`` or ``tls://host[:port]``), each alert is sent as one RFC 5424
syslog message (octet-counted framing, RFC 6587/5425, on TCP and TLS). Any SIEM that
reads OTLP or syslog takes them from there; nothing here is specific to one product.

Exported alerts are the ones the node already writes as signed ``alert`` records,
and each carries that record's id, ``seq`` and ``hash``, so a SIEM entry can be
checked against the node's ledger. Like the webhook, export is best effort from a
bounded background queue: it never blocks ingest, and a full queue or a failed
send is counted (``GET /v1/stats``) and shown in ``/healthz``, not retried forever.
Content never leaves: alerts hold ids, signals and digests, never prompt or tool text.
"""

from __future__ import annotations

import json
import os
import queue
import re
import select
import socket
import ssl
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

from . import __version__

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
#: Largest UDP datagram sent; an alert over it goes without its detections list.
UDP_MAX_BYTES = 8192
_TRACE_HEX = re.compile(r"^[0-9a-f]{32}$")
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class SiemConfigError(ValueError):
    pass


def parse_otlp_headers(value: Optional[str]) -> dict[str, str]:
    """``key=value,key2=value2`` (the ``OTEL_EXPORTER_OTLP_HEADERS`` form), values URL-decoded."""
    from urllib.parse import unquote

    out: dict[str, str] = {}
    for item in (value or "").split(","):
        if not item.strip():
            continue
        key, sep, val = item.partition("=")
        key = key.strip()
        if not sep or not _HEADER_NAME.match(key):
            raise SiemConfigError("AGENTXDR_SIEM_OTLP_HEADERS must be key=value pairs separated by commas")
        val = unquote(val.strip())
        if any(c in val for c in "\r\n"):
            raise SiemConfigError("AGENTXDR_SIEM_OTLP_HEADERS values cannot hold line breaks")
        out[key] = val
    return out


def check_otlp_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SiemConfigError("AGENTXDR_SIEM_OTLP_URL must be an http(s) URL, e.g. http://collector:4318/v1/logs")
    return url


@dataclass(frozen=True)
class SyslogTarget:
    transport: str  # udp | tcp | tls
    host: str
    port: int


def parse_syslog_url(url: Optional[str]) -> Optional[SyslogTarget]:
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme not in SYSLOG_DEFAULT_PORTS or not parts.hostname or parts.path not in ("", "/") \
            or parts.query or parts.fragment or parts.username or parts.password:
        raise SiemConfigError("AGENTXDR_SIEM_SYSLOG_URL must be udp://, tcp:// or tls://host[:port]")
    try:
        port = parts.port or SYSLOG_DEFAULT_PORTS[parts.scheme]
    except ValueError as err:
        raise SiemConfigError("AGENTXDR_SIEM_SYSLOG_URL has a bad port") from err
    return SyslogTarget(parts.scheme, parts.hostname, port)


def parse_facility(value: Optional[str]) -> int:
    name = (value or "local0").strip().lower()
    if name not in SYSLOG_FACILITIES:
        raise SiemConfigError(f"AGENTXDR_SIEM_SYSLOG_FACILITY must be one of {sorted(SYSLOG_FACILITIES)}")
    return SYSLOG_FACILITIES[name]


def _ascii_token(value: str, limit: int) -> str:
    """An RFC 5424 header field: printable US-ASCII without spaces, or the nil value."""
    out = "".join(c for c in value if 33 <= ord(c) <= 126)[:limit]
    return out or "-"


def _sd_escape(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _rfc3339(ts_ns: int) -> str:
    secs, ns = divmod(ts_ns, 1_000_000_000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(secs)) + f".{ns // 1000:06d}Z"


def export_document(alert: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """The alert as exported: its payload plus the signed ledger record it is (id, seq, hash)."""
    return {"alert_id": record["record_id"], "ledger_seq": record["seq"], "ledger_hash": record["hash"],
            "ts": record["ts"], **alert}


def otlp_body(doc: dict[str, Any], ts_ns: int, host: str) -> dict[str, Any]:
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
    record: dict[str, Any] = {
        "timeUnixNano": str(ts_ns), "observedTimeUnixNano": str(time.time_ns()),
        "severityNumber": OTLP_SEVERITY.get(doc["severity"], 9), "severityText": str(doc["severity"]).upper(),
        "body": s(json.dumps(doc, sort_keys=True, separators=(",", ":"))), "attributes": attrs,
    }
    if _TRACE_HEX.match(str(doc["trace_id"])):
        record["traceId"] = doc["trace_id"]
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": s("agentxdr")},
                                    {"key": "service.version", "value": s(__version__)},
                                    {"key": "host.name", "value": s(host)}]},
        "scopeLogs": [{"scope": {"name": "agentxdr.alerts", "version": __version__}, "logRecords": [record]}],
    }]}


def syslog_message(doc: dict[str, Any], ts_ns: int, host: str, facility: int,
                   max_bytes: Optional[int] = None) -> bytes:
    """One RFC 5424 message: structured data with the alert's ids, and the alert as JSON.
    With ``max_bytes``, an alert too large to fit drops its detections list (and says so)."""
    pri = facility * 8 + SYSLOG_SEVERITY.get(doc["severity"], 5)
    header = (f"<{pri}>1 {_rfc3339(ts_ns)} {_ascii_token(host, 255)} agentxdr "
              f"{_ascii_token(str(os.getpid()), 128)} alert")

    def build(body: dict[str, Any], truncated: bool) -> bytes:
        params = {"alert_id": doc["alert_id"], "record_id": doc["record_id"], "trace_id": doc["trace_id"],
                  "agent_id": doc["agent_id"], "severity": doc["severity"], "mode": doc["mode"],
                  "signals": ",".join(doc["signals"]), "seq": doc["ledger_seq"], "hash": doc["ledger_hash"]}
        if truncated:
            params["truncated"] = "detections"
        sd = "[" + SD_ID + "".join(f' {k}="{_sd_escape(v)}"' for k, v in params.items()) + "]"
        msg = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return f"{header} {sd} ".encode("utf-8") + b"\xef\xbb\xbf" + msg.encode("utf-8")

    out = build(doc, False)
    if max_bytes is not None and len(out) > max_bytes:
        out = build({k: v for k, v in doc.items() if k != "detections"}, True)
    return out


class _SyslogSender:
    def __init__(self, target: SyslogTarget, ca_file: Optional[str], timeout_s: float):
        self.target = target
        self._ca_file = ca_file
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
            info = socket.getaddrinfo(t.host, t.port, type=socket.SOCK_DGRAM)[0]
            sock = socket.socket(info[0], socket.SOCK_DGRAM)
            sock.settimeout(self._timeout)
            sock.connect(info[4])
            return sock
        sock = socket.create_connection((t.host, t.port), timeout=self._timeout)
        if t.transport == "tls":
            ctx = ssl.create_default_context(cafile=self._ca_file)
            sock = ctx.wrap_socket(sock, server_hostname=t.host)
        return sock

    def _stale(self) -> bool:
        """A syslog receiver never sends on the stream, so a readable stream means the far
        end closed it (EOF, reset or TLS close). Writing to it would 'succeed' into the
        local buffer and the message would be lost, so it is reopened first."""
        if self._sock is None or self.target.transport == "udp":
            return False
        try:
            readable, _, _ = select.select([self._sock], [], [], 0)
        except (OSError, ValueError):
            return True
        return bool(readable)

    def send(self, message: bytes) -> None:
        frame = message if self.target.transport == "udp" else str(len(message)).encode() + b" " + message
        for attempt in (1, 2):  # a stream the far end closed is reopened once
            try:
                if self._stale():
                    self.close()
                if self._sock is None:
                    self._sock = self._connect()
                if self.target.transport == "udp":
                    self._sock.send(frame)
                else:
                    self._sock.sendall(frame)
                return
            except OSError:
                self.close()
                if attempt == 2 or self.target.transport == "udp":
                    raise


class SiemExporter:
    """Alert export to an OTLP collector and/or a syslog receiver (both optional)."""

    def __init__(self, otlp_url: Optional[str] = None, otlp_headers: Optional[dict[str, str]] = None,
                 syslog: Optional[SyslogTarget] = None, syslog_facility: int = SYSLOG_FACILITIES["local0"],
                 syslog_ca_file: Optional[str] = None, max_queue: int = 1000, timeout_s: float = 5.0,
                 client: Optional[httpx.Client] = None, hostname: Optional[str] = None):
        self.otlp_url = check_otlp_url(otlp_url)
        self.syslog = syslog
        self.counters: dict[str, int] = defaultdict(int)
        #: Outcome of the last send per sink (None: none yet).
        self.otlp_ok: Optional[bool] = None
        self.syslog_ok: Optional[bool] = None
        self._headers = {"Content-Type": "application/json", **(otlp_headers or {})}
        self._facility = syslog_facility
        self._host = hostname or socket.gethostname()
        self._client = client or (httpx.Client(timeout=timeout_s) if self.otlp_url else None)
        self._syslog = _SyslogSender(syslog, syslog_ca_file, timeout_s) if syslog else None
        self._q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max_queue)
        if self.enabled:
            threading.Thread(target=self._worker, name="agentxdr-siem", daemon=True).start()

    @classmethod
    def from_config(cls, config: Any) -> "SiemExporter":
        return cls(otlp_url=config.siem_otlp_url, otlp_headers=parse_otlp_headers(config.siem_otlp_headers),
                   syslog=parse_syslog_url(config.siem_syslog_url),
                   syslog_facility=parse_facility(config.siem_syslog_facility),
                   syslog_ca_file=config.siem_syslog_ca_file)

    @property
    def enabled(self) -> bool:
        return bool(self.otlp_url or self.syslog)

    def emit(self, alert: dict[str, Any], record: dict[str, Any]) -> None:
        """Queue one alert (``record``: its signed ledger record). A no-op when export is off."""
        if not self.enabled:
            return
        try:
            self._q.put_nowait(export_document(alert, record))
        except queue.Full:
            self.counters["siem_dropped"] += 1

    def _worker(self) -> None:
        while True:
            doc = self._q.get()
            ts_ns = time.time_ns()
            try:
                if self.otlp_url and self._client is not None:
                    try:
                        self._client.post(self.otlp_url, json=otlp_body(doc, ts_ns, self._host),
                                          headers=self._headers).raise_for_status()
                        self.counters["siem_otlp_sent"] += 1
                        self.otlp_ok = True
                    except Exception:  # noqa: BLE001 - best effort; the reason is not kept (it may echo headers)
                        self.counters["siem_otlp_failed"] += 1
                        self.otlp_ok = False
                if self._syslog is not None:
                    try:
                        udp = self._syslog.target.transport == "udp"
                        self._syslog.send(syslog_message(doc, ts_ns, self._host, self._facility,
                                                         UDP_MAX_BYTES if udp else None))
                        self.counters["siem_syslog_sent"] += 1
                        self.syslog_ok = True
                    except Exception:  # noqa: BLE001 - best effort
                        self.counters["siem_syslog_failed"] += 1
                        self.syslog_ok = False
            finally:
                self._q.task_done()

    def drain(self, timeout_s: float = 5.0) -> None:
        """Wait for queued exports (tests, shutdown)."""
        done = threading.Event()

        def _join() -> None:
            self._q.join()
            done.set()

        threading.Thread(target=_join, daemon=True).start()
        done.wait(timeout_s)

    def health(self) -> list[dict[str, str]]:
        checks = []
        for name, configured, ok, where in (
                ("siem_otlp", bool(self.otlp_url), self.otlp_ok, "OTLP collector"),
                ("siem_syslog", bool(self.syslog), self.syslog_ok, "syslog receiver")):
            if not configured:
                checks.append({"name": name, "status": "off", "detail": "not configured"})
            elif ok is False:
                checks.append({"name": name, "status": "degraded", "detail": f"last send to the {where} failed"})
            else:
                checks.append({"name": name, "status": "ok", "detail": "exporting"})
        return checks
