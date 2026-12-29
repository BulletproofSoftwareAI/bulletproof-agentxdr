"""The AgentXDR node: a FastAPI control plane mirroring the broker's shape.

Phase 0 surface (role required; see :mod:`agentxdr.auth`):
  GET  /health                         public (health/v1: status ok, degraded or down, per-check detail)
  GET  /.well-known/agentxdr-node.json  public
  GET  /.well-known/agentdr-node.json   public, same document (pre-0.4.0 path, until 0.6.0)
  GET  /console                        public page; it asks for a token
  GET  /console/cases                  the same page, opened on the Cases view
  GET  /console/{app.js,console.css}   public static assets (strict CSP)
  POST /v1/ingest/router   ingest              ingest one bulletproof-event-router event
  POST /v1/ingest/otel     ingest              ingest one OTel GenAI span
  POST /v1/check           ingest              hold check before a decision (router shape; not recorded as a step)
  "reader" below is auditor | analyst | operator.
  GET  /v1/records/{id}    reader              read one signed ledger record
  GET  /v1/ledger/verify   reader              verify the hash chain
  GET  /v1/ledger/export   reader              the ledger as JSON lines (recorded)
  GET  /v1/feed            reader              recent agent-events
  GET  /v1/alerts          reader              recent alerts with their triage status (?status= filters)
  POST /v1/alerts/{id}/triage  analyst | operator  set one alert's triage status (signed triage record)
  POST /v1/alerts/triage   analyst | operator  one status on up to 200 alerts (a record per alert)
                           (both triage routes: at most Config.triage_per_minute alerts per token, else 429)
  GET  /v1/holds           reader              steps held (enforce) or that would be held (shadow)
  GET  /v1/verdicts        reader              people's approve/reject of held steps, read from the broker feed
  GET  /v1/responses       reader              playbook responses, and the classes contained / owed now
  GET  /v1/playbooks       reader              the loaded response playbooks
  POST /v1/release         operator + step-up  unfreeze an agent class this node froze, or cancel an owed freeze
  GET  /v1/memory/rollbacks, POST /v1/memory/rollbacks/{id}/undo  501: memory rollback is not available in this version
  GET  /v1/cases           reader              cases (?status= open | closed)
  POST /v1/cases           analyst | operator  open a case from alerts and/or sessions (signed case record)
  GET  /v1/cases/{id}      reader              one case: state, notes, and its timeline from the ledger
  POST /v1/cases/{id}/notes|links|status  analyst | operator  add a note, link alerts or sessions, close or reopen
  GET  /v1/cases/{id}/export  reader           the case's records as stored, verifiable offline (recorded)
                           (case writes: at most Config.case_writes_per_minute per token, else 429)
  GET  /v1/stats           reader              engine, judge and alert counters
  GET  /v1/catalog         reader              the loaded detection catalog
  GET  /v1/whoami          any role            who this token is
  POST /v1/console/signin|signout  reader      console sessions (signed console records)

Tenants (C3.3): every /v1 route reads and writes only the plane of the caller's token's
tenant (:class:`Tenants`, :func:`scoped`); a token with no tenant is the default tenant's.

With AGENTXDR_BROKER_URL or AGENTXDR_ROUTER_URL set, a background puller also
ingests the broker's decision feed and event-router's routing log
(:mod:`agentxdr.collector.feeds`).
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from collections import deque
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Optional
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from . import __version__
from ._core.crypto import SigningKey
from ._core.ledger import Ledger, first_not_empty, verify_row, verify_rows
from .alerts import Alerter, check_threshold
from .siem import SiemExporter, check_siem_settings
from .auth import ROLES, StepUpError, TokenEntry, TokenStore, check_step_up
from .cases import (CASE_KIND, EXPORT_FORMAT, apply_case_record, case_summary, gather_case, records_digest,
                    timeline_entry)
from .collector import Collector
from .collector.feeds import ROW_ERRORS, FeedPuller, UnrecordableRow
from .respond.verdicts import BrokerVerdict
from .config import Config, mode_line, normalize_origin
from .detect import Engine, Judge, detection_dict
from .detect.engine import content_text, merge_detections
from .graph import GraphStore, InMemoryGraph
from .notices import Notices
from .normalizer import from_otel_span, from_router_event
from .privacy import ContentHasher
from .respond.actions import Responder, broker_refusal
from .respond.memory import (AlreadyUndone, MemoryBridgeError, MemoryLinkOff, MemoryRollback,
                             MemoryRollbackOff, NotRolledBackHere)
from .respond.hold import decide
from .respond.playbooks import MEMORY_INTENT, Link, MemoryLink, PlaybookRunner, Playbooks
from .tenancy import DEFAULT_TENANT, LEDGER_OWNER, check_ledger_owner, tenant_name

from ._core.wire import RouterEvent

BROKER_EMITTER = "authz-broker"  # from_broker_record's emitter; only the broker feed maps to it
CONSOLE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
               "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
CONSOLE_ASSETS = {"kit.js": "text/javascript", "app.js": "text/javascript", "console.css": "text/css"}
#: Roles that may sign in to the console (ingest is a machine role).
CONSOLE_ROLES = ("auditor", "analyst", "operator")
#: Roles that read everything the node shows (feed, records, alerts, holds, responses, export...).
READER_ROLES = ("auditor", "analyst", "operator")
#: Roles that may triage alerts.
TRIAGE_ROLES = ("analyst", "operator")
#: Ledger kind for console activity: sign-in, sign-out, export. Nothing is enforced from it.
CONSOLE_KIND = "console"
CROSS_SITE_REFUSED = "cross-site request refused"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
#: One sign-in or sign-out record per token per this many seconds; repeats are answered but not
#: recorded again, so a read-only token cannot flood the signed ledger.
CONSOLE_RECORD_COALESCE_S = 60.0
#: One ledger export per token per this many seconds (each export is recorded).
EXPORT_MIN_INTERVAL_S = 10.0
#: The window of the per-token triage limit (Config.triage_per_minute).
TRIAGE_WINDOW_S = 60.0
#: Record kinds the node acts on after a start (an owed freeze is sent): each needs its own valid signature.
ACTED_ON = ("response", MEMORY_INTENT)
EXPORT_PAGE = 1000


def cross_site_refusal(method: str, headers, allowed_origins: frozenset[str]) -> str | None:
    """Why a state-changing request looks cross-site, or None to let it through.

    Defense in depth: tokens travel in the Authorization header, which a cross-site form
    cannot set. This also refuses a write a browser marks as from another site
    (Sec-Fetch-Site) or, without that header, whose Origin is not this host. Requests with
    neither header (ingest clients, the broker, the CLI) pass. ``allowed_origins`` come from
    AGENTXDR_CONSOLE_ORIGINS only. Kept the same as the authz broker's rule.
    """
    if method.upper() in _SAFE_METHODS:
        return None
    origin = headers.get("origin")
    parts = None
    if origin is not None:
        try:
            parts = urlsplit(origin)
        except ValueError:
            return f"{CROSS_SITE_REFUSED} (Origin)"
        if (parts.scheme in ("http", "https") and parts.netloc and not parts.path
                and normalize_origin(parts.scheme, parts.netloc) in allowed_origins):
            return None
    site = headers.get("sec-fetch-site")
    if site is not None:
        return None if site in ("same-origin", "none") else f"{CROSS_SITE_REFUSED} (Sec-Fetch-Site: {site[:20]})"
    if origin is None:
        return None
    host = headers.get("host") or ""
    if (parts is not None and parts.scheme in ("http", "https") and parts.netloc and not parts.path and host
            and normalize_origin(parts.scheme, parts.netloc) == normalize_origin(parts.scheme, host)):
        return None
    return f"{CROSS_SITE_REFUSED} (Origin)"
# health/v1 statuses, best to worst; "off" (not configured) never lowers the result.
HEALTH_RANK = {"off": 0, "ok": 0, "degraded": 1, "down": 2}


class SignoutBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # user: signed out; idle: the idle limit passed; unload: the page was closed or
    # reloaded; error: the console could not load after signing in.
    cause: Literal["user", "idle", "unload", "error"] = "user"


class StepUpBody(BaseModel):
    """The re-entered token and typed reason; checked by :func:`agentxdr.auth.check_step_up`.
    No length rules here: every refusal is that helper's 403, never a 422 that echoes input."""
    model_config = ConfigDict(extra="forbid")
    token: Any = None
    reason: Any = None


class ReleaseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_class: str = Field(..., min_length=1, max_length=128)
    # Missing step_up is a 403 ("step-up required"), not a 422.
    step_up: Optional[StepUpBody] = None


class UndoBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Missing step_up is a 403 ("step-up required"), not a 422.
    step_up: Optional[StepUpBody] = None


TriageStatus = Literal["new", "acknowledged", "false_positive", "escalated"]
#: Alerts one bulk triage request may name.
TRIAGE_BULK_MAX = 200
TRIAGE_NOTE_MAX = 1000


class TriageBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: TriageStatus
    note: Optional[str] = Field(None, max_length=TRIAGE_NOTE_MAX)


_Id = Annotated[str, StringConstraints(min_length=1, max_length=128)]


class BulkTriageBody(TriageBody):
    alert_ids: list[_Id] = Field(..., min_length=1, max_length=TRIAGE_BULK_MAX)


#: Case limits: a title, a note, and how many alerts and sessions one request may name.
CASE_TITLE_MAX = 200
CASE_NOTE_MAX = 4000
CASE_ALERTS_MAX = TRIAGE_BULK_MAX
CASE_TRACES_MAX = 50
CASE_TIMELINE_MAX = 2000
_Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=CASE_NOTE_MAX)]


class CaseOpenBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=CASE_TITLE_MAX)]
    alert_ids: list[_Id] = Field(default_factory=list, max_length=CASE_ALERTS_MAX)
    trace_ids: list[_Id] = Field(default_factory=list, max_length=CASE_TRACES_MAX)
    note: Optional[_Note] = None


class CaseLinkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_ids: list[_Id] = Field(default_factory=list, max_length=CASE_ALERTS_MAX)
    trace_ids: list[_Id] = Field(default_factory=list, max_length=CASE_TRACES_MAX)


class CaseNoteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: _Note


class CaseStatusBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "closed"]
    note: Optional[_Note] = None


def _signed_as_response(body: Any) -> Optional[bool]:
    """Whether a stored body names itself a record the node acts on, whatever its ``kind`` column says. None if it
    cannot be read: a word somewhere in it does not say what it was."""
    try:
        return json.loads(body).get("kind") in ACTED_ON
    except Exception:  # noqa: BLE001 - damaged
        return None


class UnknownId(KeyError):
    """An id a request names that this tenant's ledger does not hold. Its text says where in the
    request the id was, never the id: what a caller sent may be a token pasted in the wrong field."""


class CaseClosed(Exception):
    """A note or link on a closed case (reopen it first)."""


def parse_body(model: type[BaseModel], raw: Any) -> Any:
    """Validate a JSON body, answering 422 with each error's location and message only.

    FastAPI's default 422 echoes the offending input back; for a body that may carry a
    re-entered token (step_up), nothing the caller sent is repeated.
    """
    try:
        return model.model_validate(raw)
    except ValidationError as err:
        # An unknown field's name is the caller's input too: name none of them.
        raise HTTPException(422, [{"loc": ["body"] if e["type"] == "extra_forbidden" else list(e["loc"]),
                                   "msg": e["msg"], "type": e["type"]}
                                  for e in err.errors(include_input=False, include_url=False)]) from None


class Plane:
    """Holds the node's ledger, collector, detection engine and correlator."""

    def __init__(self, config: Config, broker_client: httpx.Client | None = None,
                 memory_client: httpx.Client | None = None, *, tenant: str = DEFAULT_TENANT,
                 key: SigningKey | None = None):
        """One tenant's plane (C3.3). The default tenant's is the single-tenant node, with
        the node-wide links (feeds, containment, memory rollback); another tenant's keeps
        its own ledger, privacy key, graph, detection state, alerts and cases under
        ``<data dir>/tenants/<id>/`` and its own SIEM exporter (queue and counters), shares
        the node ``key``, and has no links: its steps come over HTTP ingest only, so it is
        alert-and-case only."""
        self.config = config
        self.tenant = tenant
        node_links = tenant == DEFAULT_TENANT
        try:
            config.data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as err:
            raise ValueError(f"the data folder {config.data_dir} cannot be used: {err.strerror}") from None
        if not node_links:
            # Its folder and files must be its own (no link, no other tenant's file) and its
            # folder 0700, whether new or already there; checked before anything is opened.
            config.check_tenant(tenant, start=True)
        self.key = key or SigningKey.load_or_create(config.key_path, lambda: first_not_empty(config.ledger_paths()))
        ledger_path, privacy_path = config.tenant_ledger_path(tenant), config.tenant_privacy_key_path(tenant)
        try:  # tried, not predicted: a node that cannot record would answer and lose every event
            self.ledger = Ledger(ledger_path, self.key)
            self.ledger.check_writable()
            self.ledger.begin(LEDGER_OWNER, {"tenant": tenant})
        except (sqlite3.Error, OverflowError) as err:
            raise ValueError(f"{ledger_path} does not take a write: {err} (see \"A ledger or folder the node "
                             f"refuses\" in docs/OPERATIONS.md)") from None
        self._owner_records = len(self.ledger.find(LEDGER_OWNER))  # in the ledger, but nothing that happened: not counted
        if node_links:
            check_ledger_owner([r for r in self.ledger.find(LEDGER_OWNER) + self.ledger.find("alert")
                                if verify_row(r, self.key.public_hex())], tenant, ledger_path)
        else:
            self.check_chain_and_owner()
        try:
            hasher = ContentHasher.load_or_create(privacy_path)
        except (OSError, ValueError) as err:
            raise ValueError(f"{privacy_path} cannot be used: {getattr(err, 'strerror', None) or 'not a privacy key'}") from None
        self.collector = Collector(self.ledger, hasher)
        self.graph = self._graph(config, tenant)
        judge = (Judge(config.judge_url, config.judge_model, config.judge_timeout_s, num_ctx=config.judge_num_ctx)
                 if config.judge_url else None)
        self.engine = Engine(graph=self.graph, judge=judge)
        # The alert webhook is the operator's channel, the default tenant's: it may be an
        # event-router this node pulls, so a business unit's alert sent there could come back
        # into the default ledger. A business unit's alerts go to its SIEM exporter (tagged
        # with its tenant) and its API instead.
        self.alerter = Alerter(config.alert_threshold, config.alert_webhook if node_links else None,
                               config.alert_webhook_token if node_links else None)
        # C3.2: alerts to an OTLP collector and/or syslog; off unless configured,
        # and a bad setting stops the node rather than silently exporting nothing.
        # One exporter per tenant, so no tenant's alerts fill another's queue or counters.
        self.siem = SiemExporter.from_config(config)
        # Containment needs both a broker URL and its own responder-role token;
        # without them every playbook is alert-only (C2.1). The Responder always
        # calls the broker: the runner decides whether enforce mode lets it.
        link = Link()
        if node_links and config.broker_url and config.broker_contain_token:
            link.responder = Responder(config.broker_url, config.broker_contain_token, enforce=True,
                                       client=broker_client)
        # Memory rollback (C2.4) is not available in this version: no setting makes
        # config.memory_rollback true, no shipped playbook names it, and both routes answer 501.
        memory = MemoryLink(enabled=config.memory_rollback)
        if node_links and config.memory_url and config.memory_key:
            memory.client = MemoryRollback(config.memory_url, config.memory_key, client=memory_client)
        self.responses = PlaybookRunner(Playbooks.load(self.engine.catalog), link, self.ledger.append,
                                        self.engine.counters, memory=memory)
        # One ingest at a time: the HTTP routes run in a threadpool and the feed
        # puller on its own thread, and the graph and session state they update
        # are not thread-safe.
        self._ingest_lock = threading.Lock()
        self._clock = time.time
        self.notices = Notices(self._send_notice, lambda: self._clock())  # used under the lock
        # C2.5: verdicts already recorded, by the broker record they came from,
        # so a page re-read after a crash never records one twice.
        self._verdicts_seen: set[str] = set()
        # Latest triage per alert id, rebuilt from the signed ``triage`` records.
        self._triage_lock = threading.Lock()
        self._triage: dict[str, dict[str, Any]] = {}
        # Cases (C2.6), rebuilt from the signed ``case`` records.
        self._case_lock = threading.Lock()
        self._cases: dict[str, dict[str, Any]] = {}
        self._left_out: list[int] = []  # response records that are not as this node signed them
        self._unreadable: list[int] = []  # records whose content cannot be read, and whose kind is not response
        self._not_kept: list[str] = []  # classes owed a freeze in the ledger, more than are kept
        self._read_back()
        self.feeds = FeedPuller(lambda event: self.ingest(event, inline=False),
                                config.tenant_dir(tenant) / "feeds.json", config.feed_interval_s,
                                verdict=self.record_verdict, unreadable=self.record_unreadable_rows)
        # The broker and event-router feeds are the operator's: they feed the default tenant.
        if node_links and config.broker_url:
            self.feeds.add_broker(broker_client or httpx.Client(timeout=10.0), config.broker_url, config.broker_token)
        if node_links and config.router_url:
            self.feeds.add_router(httpx.Client(timeout=10.0), config.router_url, config.router_token)

    def _read_back(self) -> None:
        """Rebuild the state above from the ledger, in its order. A damaged record is left out if it cannot be
        read back, and does not stop the start: the chain check shows it (or, with business units, refuses it).
        A response is acted on (an owed freeze is sent), so it also needs its own signature. That a later record is
        chained to it is not enough: this node goes on recording after a damaged record."""
        public_hex = self.key.public_hex()
        for r in self.ledger:
            response = _signed_as_response(r["body"])
            if (r["kind"] in ACTED_ON or response) and not verify_row(r, public_hex):
                self._left_out.append(r["seq"])
                continue
            if response is None:
                self._unreadable.append(r["seq"])
                continue
            with suppress(Exception):
                kind = r["kind"]
                payload = json.loads(r["body"])["payload"] if kind in (*ACTED_ON, "verdict", "triage", CASE_KIND) else None
                if kind in ACTED_ON:  # and the memory rollback's write-ahead retire intents
                    self.responses.restore([payload])
                elif kind == "verdict":
                    self._verdicts_seen.add(payload["broker_record_id"])
                elif kind == "triage":
                    self._triage[payload["alert_id"]] = {**payload, "record_id": r["record_id"], "ts": r["ts"]}
                elif kind == CASE_KIND:
                    apply_case_record(self._cases, r["record_id"], r["ts"], payload)
        self._not_kept = self.responses.drop_excess()

    def report_left_out(self) -> None:
        """Say which records and owed freezes :meth:`_read_back` left out, once the start is not refused."""
        if self._left_out:
            named = ", ".join(map(str, self._left_out))
            print(f"warning: {self.config.tenant_ledger_path(self.tenant)}: {len(self._left_out)} response record(s) are not as "
                  f"this node signed them and were left out: {named}. A freeze owed in one is not sent, and a release or a "
                  f"cancellation in one does not count (see \"An altered response record\" in docs/OPERATIONS.md)", file=sys.stderr)
        if self._unreadable:
            print(f"warning: {self.config.tenant_ledger_path(self.tenant)}: {len(self._unreadable)} record(s) cannot be read "
                  f"and were left out: {', '.join(map(str, self._unreadable))}. What they were is not known (see \"An altered "
                  f"response record\" in docs/OPERATIONS.md)", file=sys.stderr)
        if self._not_kept:
            print(f"warning: {self.config.tenant_ledger_path(self.tenant)}: {len(self._not_kept)} owed freeze(s) are more than "
                  f"the node keeps and are left out until the next start (see \"An altered response record\" in "
                  f"docs/OPERATIONS.md): {', '.join(map(ascii, self._not_kept))}", file=sys.stderr)

    @staticmethod
    def _graph(config: Config, tenant: str = DEFAULT_TENANT) -> GraphStore:
        if config.memgraph_uri:
            from .graph.memgraph import MemgraphGraph

            # Each tenant under its own label prefix on the shared Memgraph.
            return MemgraphGraph(config.memgraph_uri, config.memgraph_user, config.memgraph_password, tenant=tenant)
        return InMemoryGraph()

    def ingest(self, raw, *, inline: bool = True) -> dict[str, Any]:
        """Ingest one step. ``inline`` is True when the caller waits on the
        answer (the HTTP ingest routes); feed pulls pass False, since a step read
        from a log has already happened and cannot be held."""
        with self._ingest_lock:
            return self._ingest(raw, inline)

    def _ingest(self, raw, inline: bool = True) -> dict[str, Any]:
        # The raw event (with plaintext) is only ever held here, in memory: the
        # collector signs the minimized copy, the engine reads plaintext for
        # credential patterns and the judge, and emits enum/id-only detections.
        # A freeze an earlier broker outage left owed (no-op unless one is
        # pending and the back-off window has passed).
        self.responses.retry_pending(self.engine.mode())
        try:
            stored, record = self.collector.ingest_event(raw)
        except ROW_ERRORS as exc:
            if inline:
                raise
            raise UnrecordableRow("the step cannot be recorded") from exc
        self.graph.add_event(stored)
        evaluation = self.engine.evaluate(raw, stored)
        detections = [detection_dict(d) for d in evaluation.detections]
        alerted = False
        if detections:
            # Shadow by default: detections are recorded, not acted on.
            self.ledger.append("detections", {"record_id": record["record_id"],
                                               "mode": self.engine.mode(),
                                               "catalog_version": self.engine.catalog.version,
                                               "detections": detections})
            qualifying = self.alerter.qualifies(detections)
            if qualifying:
                alert = self.alerter.build(record_id=record["record_id"], trace_id=stored.trace_id,
                                           agent_id=stored.identity.agent_id, mode=self.engine.mode(),
                                           detections=qualifying,
                                           tenant=None if self.tenant == DEFAULT_TENANT else self.tenant)
                alert_record = self.ledger.append("alert", alert)
                self.alerter.emit(alert)
                self.siem.emit(alert, alert_record)
                alerted = True
            # C2.1: each playbook a detection fires runs and is recorded,
            # including a step taken from a feed (containment after the fact).
            self.responses.run(record_id=record["record_id"], trace_id=stored.trace_id,
                               agent_id=stored.identity.agent_id, agent_class=stored.identity.agent_class,
                               # Only a step pulled from the broker's feed carries an
                               # identity the broker verified; HTTP ingest is inline and
                               # its source/emitter is whatever the caller wrote.
                               identity_verified=(not inline and stored.emitter == BROKER_EMITTER),
                               mode=self.engine.mode(),
                               detections=detections, alerted=alerted,
                               kind=stored.kind.value, memory_ids=stored.memory_ids or (),
                               # A pulled feed is one the operator configured; on HTTP
                               # ingest the memory ids are the caller's word.
                               from_feed=not inline)
        # DEC-07: irreversible, financial, exfiltration and unlabeled tool calls
        # wait for a verdict in enforce mode. Shadow records what it would hold.
        disposition = decide(raw, (d["signal"] for d in detections), enforce=self.engine.mode() == "enforce",
                             inline=inline)
        if disposition.would_hold:
            if inline:
                self.engine.counters["held" if disposition.held else "would_hold"] += 1
                self.ledger.append("hold", {"record_id": record["record_id"], "trace_id": stored.trace_id,
                                            "agent_id": stored.identity.agent_id, **disposition.to_dict()})
            else:
                # A step read from a feed already happened and can never be held,
                # and the broker's own pre-decision check (POST /v1/check) is
                # where its hold is recorded: count it, write no second hold.
                self.engine.counters["feed_would_hold"] += 1
        if raw.unread:
            self.ledger.append("unread_field", {"record_id": record["record_id"], "fields": raw.unread})
            self._report_unread(record["record_id"], raw)
        self._report_judge(record["record_id"], evaluation.judge)
        return {"record_id": record["record_id"], "seq": record["seq"],
                "detections": detections, "alert": alerted, "disposition": disposition.to_dict()}

    def _report_judge(self, record_id: str, judge: dict[str, Any] | None) -> None:
        """Sign what of a step the judge did not see or saw cleaned, and send the summaries that are due."""
        if judge:
            self.ledger.append("judge", {"record_id": record_id, **judge})
            if judge["state"] != "judged":
                # It says how much was checked, not that anybody attacks: never high.
                self.notices.add("judge", record_id, judge["why"], can_flood=False)
        for name in ("judge", "fields"):
            self.notices.report(name)

    def _report_unread(self, record_id: str, raw) -> None:
        """Count a step with a value that is none of ours, and alert at most once an hour. An unknown kind
        on a step that names no tool is ordinary: it is recorded and counted only."""
        self.engine.counters["unread_field"] += 1
        if raw.unsaid_tool_call or not set(raw.unread) <= {"kind", "gen_ai.operation.name"}:
            self.notices.add("fields", record_id, *raw.unread, can_flood=False)

    def _alert_notice(self, record_id: str, trace: str, signal: str, severity: str, maps_to: str, note: str) -> None:
        """An alert about the node's own sight, whatever the alert threshold."""
        alert = self.alerter.build(
            record_id=record_id, trace_id=trace, agent_id="unknown", mode=self.engine.mode(),
            detections=[{"signal": signal, "severity": severity, "maps_to": maps_to, "note": note, "tier": 1,
                         "catalog_version": self.engine.catalog.version, "tiers": [1]}],
            tenant=None if self.tenant == DEFAULT_TENANT else self.tenant)
        alert_record = self.ledger.append("alert", alert)
        self.alerter.emit(alert, notice=True)
        self.siem.emit(alert, alert_record, notice=True)

    def record_unreadable_rows(self, feed: str, rows: dict[str, Any], severity: str) -> None:
        """Sign that feed rows were skipped, and alert, whatever the alert threshold: somebody may send
        such rows on purpose. ``rows``: ``count``, the ``first`` few, the ``last`` and the ``errors``."""
        n = rows["count"]
        note = (f"row {rows['last']} of the feed {feed} could not be read and was skipped" if n == 1 else
                f"{n} rows of the feed {feed} could not be read and were skipped; the first: "
                f"{', '.join(map(str, rows['first']))}; the last: {rows['last']}")
        with self._ingest_lock:
            record = self.ledger.append("feed_skip", {"feed": feed, **rows})
            self._alert_notice(record["record_id"], f"feed:{feed}", "unreadable_feed_row", severity, "feed integrity", note)

    def _send_notice(self, name: str, rows: dict[str, Any], severity: str) -> None:
        """The alert for steps that were not fully checked; each has its own signed record already."""
        n = f"{rows['count']} step{'s' * (rows['count'] > 1)}"
        signal, note = {"judge": ("judge_incomplete", f"{n} not or only partly judged ({', '.join(rows['errors'])})"),
                        "fields": ("unknown_field_value", f"{n} with a value that is none of ours in: {', '.join(rows['errors'])}")}[name]
        self._alert_notice(rows["last"], f"node:{name}", signal, severity, "detection coverage", note)

    def record_verdict(self, v: BrokerVerdict) -> dict[str, Any] | None:
        """Sign a person's approve/reject of a broker escalation into this ledger (C2.5).

        Linked to the ``check`` record this node wrote when the broker asked
        about that decision (its ``span_id`` is the broker decision id) and to
        the ``hold`` record, if the check held it. An escalation that was not a
        hold of ours (a policy escalation, or the hold check off) is recorded
        too, with no link: the verdict is still a person's decision on an agent
        step. Returns None for a verdict already recorded.

        The verdict is what the broker feed returned: the broker's signature and
        signer are kept on it, but not verified here (no broker key is pinned),
        so the feed URL should be the broker's own, over a trusted network or TLS.
        The dedupe set is per process: run one node process per data directory.
        """
        with self._ingest_lock:
            if v.broker_record_id in self._verdicts_seen:
                return None
            # The earliest check for the decision id is the broker's own: it asked
            # before it decided, and the id is unguessable until the broker answers.
            # Any ingest token can post a check with that id afterwards, so later
            # ones are never linked, only counted (check_candidates > 1 is worth a look).
            checks = self.ledger.find("check", "$.payload.span_id", v.decision_id)
            check_id = checks[0]["record_id"] if checks else None
            holds = self.ledger.find("hold", "$.payload.record_id", check_id) if check_id else []
            try:
                record = self.ledger.append("verdict", {**v.payload(), "check_record_id": check_id,
                                                        "check_candidates": len(checks),
                                                        "hold_record_id": holds[0]["record_id"] if holds else None})
            except ROW_ERRORS as exc:
                raise UnrecordableRow("the verdict cannot be recorded") from exc
            self._verdicts_seen.add(v.broker_record_id)
            self.engine.counters["verdict_" + v.verdict] += 1
            return record

    def check(self, raw, caller: str | None = None) -> dict[str, Any]:
        """Answer "must this step wait for a verdict?" without recording it as a step.

        For a policy enforcement point that asks before it decides (the broker's
        hold check) and whose decision this node then reads from its feed: the
        step is recorded once, as the feed's agent_event, so session state,
        baselines and alerts count it once. The check runs the stateless tier-1
        rules only (no graph, no rate counters, no judge, no alert) and is
        itself a signed ``check`` record, so a check is never invisible.
        """
        with self._ingest_lock:
            dets = merge_detections(self.engine.tier1(raw, content_text(raw)))
            detections = [detection_dict(d) for d in dets]
            disposition = decide(raw, (d["signal"] for d in detections), enforce=self.engine.mode() == "enforce")
            self.engine.counters["checked"] += 1
            record = self.ledger.append("check", {
                "span_id": raw.span_id, "trace_id": raw.trace_id, "agent_id": raw.identity.agent_id,
                "caller": caller, "kind": raw.kind.value, "tool": raw.tool, "emitter": raw.emitter,
                "consequence": raw.consequence.value if raw.consequence else None,
                "sink_trust": raw.sink_trust.value if raw.sink_trust else None,
                "data_sensitivity": raw.data_sensitivity.value if raw.data_sensitivity else None,
                "catalog_version": self.engine.catalog.version,
                "detections": detections, "disposition": disposition.to_dict(),
                **({"unread_fields": raw.unread} if raw.unread else {})})
            if disposition.would_hold:
                self.engine.counters["held" if disposition.held else "would_hold"] += 1
                self.ledger.append("hold", {"record_id": record["record_id"], "trace_id": raw.trace_id,
                                            "agent_id": raw.identity.agent_id, **disposition.to_dict()})
            if raw.unread:
                self._report_unread(record["record_id"], raw)
            return {"record_id": record["record_id"], "seq": record["seq"],
                    "detections": detections, "disposition": disposition.to_dict()}

    def check_chain_and_owner(self) -> None:
        """``ValueError`` unless this ledger is whole and this tenant's. On a node with business
        units: an owner record says nothing about records that are not chained to it."""
        rows, path = list(self.ledger), self.config.tenant_ledger_path(self.tenant)
        broken = verify_rows(rows, self.key.public_hex(), head_only=True)
        if broken is not None:
            raise ValueError(f"{path}: the chain is broken at record {broken}, so it is not shown to be all of "
                             f"{tenant_name(self.tenant)}'s (see docs/OPERATIONS.md)")
        if check_ledger_owner(rows, self.tenant, path) is None:
            print(f"warning: nothing in {path} shows whose it is; make sure that it is the default tenant's "
                  f"(see docs/OPERATIONS.md)", file=sys.stderr)

    def health(self, counts: bool = True) -> dict[str, Any]:
        """The health/v1 document: one check per dependency, worst status wins.

        ``counts=False`` (a node with tenants, C3.3: the document is public) leaves out the
        record counts, feed cursors and contained/held/owed numbers, which would show one
        tenant's activity to anyone.

        The ledger is required (down if it cannot be read, or if the last write to it failed). The judge, each
        feed and the alert webhook are optional: "off" when not configured,
        "degraded" with the reason when configured and failing, never "down".
        Details carry counts, error class names and fixed messages
        (a broker refusal) only, never URLs or content.
        """
        checks: list[dict[str, str]] = []
        try:
            head = self.ledger.head()
            failed = self.ledger.write_error
            checks.append({"name": "ledger", "status": "down", "detail": f"the last write failed ({failed})"} if failed else
                          {"name": "ledger", "status": "ok", "detail": f"{head - self._owner_records} records" if counts else "readable"})
        except Exception as exc:  # noqa: BLE001 - a health probe reports, it does not raise
            checks.append({"name": "ledger", "status": "down", "detail": f"unreadable ({type(exc).__name__})"})
        judge = self.engine.judge
        no, partly = (self.engine.counters[k] for k in ("judge_not_judged", "judge_partly"))
        gaps = "" if not (no or partly) else (f"; {no} step{'s' * (no != 1)} not judged, {partly} only partly" if counts
                                              else "; not all steps were fully judged")
        if not (judge and judge.enabled):
            checks.append({"name": "judge", "status": "off", "detail": "not configured"})
        elif self.engine.judge_ok is False:
            checks.append({"name": "judge", "status": "degraded",
                           "detail": "last call failed; tier 3 is skipped until it answers" + gaps})
        else:
            checks.append({"name": "judge", "status": "ok",
                           "detail": f"{judge.model}" + ("" if self.engine.judge_ok or not counts
                                                         else ", not called yet") + gaps})
        feeds = self.feeds.stats()
        for name, label in (("broker", "broker_feed"), ("event_router", "router_feed")):
            f = feeds.get(name)
            if f is None:
                checks.append({"name": label, "status": "off", "detail": "not configured"})
            elif f["last_error"]:
                checks.append({"name": label, "status": "degraded",
                               "detail": f"last pull failed ({f['last_error']})"
                                         + (f"; cursor {f['cursor']}" if counts else "")})
            else:
                n = f["unreadable"]
                skipped = "" if not n else (f"; {n} unreadable row{'s' * (n > 1)} skipped, last at {f['last_unreadable']}"
                                            if counts else "; unreadable rows skipped")
                if f["foreign"]:
                    skipped += f"; {f['foreign']} events of other senders not read" if counts else "; events of other senders not read"
                checks.append({"name": label, "status": "ok",
                               "detail": (f"cursor {f['cursor']}" if counts else "pulling") + skipped})
        link = self.responses.link
        if not link.configured:
            checks.append({"name": "containment", "status": "off", "detail": "alert-only (no broker link)"})
        elif link.last_ok is False:
            checks.append({"name": "containment", "status": "degraded",
                           "detail": "last broker freeze or unfreeze failed"
                                     + (f": {link.last_refusal}" if link.last_refusal else "")})
        else:
            checks.append({"name": "containment", "status": "ok",
                           "detail": (f"{len(link.contained)} classes contained, {len(link.pending)} owed" if counts
                                      else "linked") + ("" if self.engine.mode() == "enforce"
                                                        else ", shadow: will not act")})
        memory = self.responses.memory
        if not memory.enabled:
            checks.append({"name": "memory_rollback", "status": "off",
                           "detail": "not available in this version"})
        elif not memory.configured:
            checks.append({"name": "memory_rollback", "status": "off", "detail": "not configured (no memory link)"})
        elif memory.last_ok is False:
            checks.append({"name": "memory_rollback", "status": "degraded",
                           "detail": "last memory bridge call failed"
                                     + (f": {memory.last_refusal}" if memory.last_refusal else "")})
        else:
            checks.append({"name": "memory_rollback", "status": "ok",
                           "detail": (f"{len(memory.rolled_back)} rollbacks held, {len(memory.pending)} owed" if counts
                                      else "linked")
                                     + ("" if self.engine.mode() == "enforce" else ", shadow: will not act")})
        if not self.alerter.webhook:
            checks.append({"name": "alert_webhook", "status": "off", "detail": "not configured"})
        elif self.alerter.delivery_ok is False:
            checks.append({"name": "alert_webhook", "status": "degraded", "detail": "last delivery failed"})
        else:
            checks.append({"name": "alert_webhook", "status": "ok", "detail": "delivering"})
        checks += self.siem.health()
        worst = max((HEALTH_RANK[c["status"]] for c in checks), default=0)
        status = next(s for s, r in HEALTH_RANK.items() if r == worst and s != "off")
        return {"contract": "health/v1", "name": "agentxdr", "version": __version__, "status": status,
                "checks": checks, "ok": status != "down", "mode": self.engine.mode()}

    def records(self, kind: str, limit: int, id_key: str | None = None) -> list[dict[str, Any]]:
        """The newest ``limit`` records of a kind, payload flattened. A payload's own
        ``record_id`` (the step it is about) wins over the record's; ``id_key`` adds the
        record's own id under that name. A record whose content cannot be read is left out: one
        damaged record must not hide the others, and ``verify-ledger`` finds the damage."""
        out: list[dict[str, Any]] = []
        for r in reversed([r for r in self.ledger if r["kind"] == kind]):
            if len(out) == limit:
                break
            with suppress(ValueError, KeyError, TypeError, RecursionError):
                out.append({"seq": r["seq"], "record_id": r["record_id"], "ts": r["ts"],
                            **json.loads(r["body"])["payload"], **({id_key: r["record_id"]} if id_key else {})})
        return out[::-1]

    def alerts(self, limit: int, status: str | None = None) -> list[dict[str, Any]]:
        """Alerts with their latest triage (``new`` when never triaged), newest last.

        ``alert_id`` is the alert record's own id (``record_id`` is the step it is
        about). With ``status``, only alerts whose latest triage is that status, and
        ``limit`` applies after the filter.
        """
        rows = self.records("alert", 10**9, id_key="alert_id")
        with self._triage_lock:
            for a in rows:
                t = self._triage.get(a["alert_id"])
                a["triage"] = ({"status": t["status"], "note": t["note"], "actor": t["actor"], "ts": t["ts"],
                                "record_id": t["record_id"]} if t else {"status": "new"})
        if status is not None:
            rows = [a for a in rows if a["triage"]["status"] == status]
        return rows[-limit:]

    def triage(self, alert_ids: list[str], status: str, note: str | None, caller: TokenEntry,
               skip_status: str | None = None) -> list[dict[str, Any]]:
        """Record a triage status on each alert: one signed ``triage`` record per alert.

        Every id must be an alert record, or nothing is written (:class:`UnknownId` says
        which place in the list the first unknown has). An alert whose latest triage already has this status and note
        (or, with ``skip_status``, already has that status) is not recorded again; its
        earlier record is returned with ``recorded: false``.
        """
        ids = list(dict.fromkeys(alert_ids))  # duplicates are triaged once
        with self._triage_lock:
            for aid in ids:
                rec = self.ledger.get(aid)
                if rec is None or rec["kind"] != "alert":
                    raise UnknownId(f"alert at alert_ids[{alert_ids.index(aid)}]")
            out = []
            for aid in ids:
                prev = self._triage.get(aid)
                if prev and ((prev["status"] == status and prev["note"] == note)
                             or (skip_status is not None and prev["status"] == skip_status)):
                    out.append({"alert_id": aid, "status": status, "record_id": prev["record_id"], "recorded": False})
                    continue
                payload = {"alert_id": aid, "status": status, "note": note, "actor": caller.name,
                           "roles": sorted(caller.roles), "previous_status": prev["status"] if prev else "new"}
                rec = self.ledger.append("triage", payload)
                self._triage[aid] = {**payload, "record_id": rec["record_id"], "ts": rec["ts"]}
                self.engine.counters["triaged_" + status] += 1
                out.append({"alert_id": aid, "status": status, "record_id": rec["record_id"], "recorded": True})
            return out

    # --- cases (C2.6) ---------------------------------------------------------------

    def cases(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Cases, oldest first (by when they were opened); with ``status``, only that status."""
        with self._case_lock:
            rows = [case_summary(c) for c in self._cases.values()]
        if status is not None:
            rows = [c for c in rows if c["status"] == status]
        return rows[-limit:]

    def case(self, case_id: str) -> dict[str, Any]:
        """A case's current state, or KeyError."""
        with self._case_lock:
            return case_summary(self._cases[case_id])

    def _check_links(self, alert_ids: list[str], trace_ids: list[str]) -> None:
        """Every id names an alert record or a session this ledger has seen, or KeyError."""
        with self.ledger.snapshot() as view:
            for aid in dict.fromkeys(alert_ids):  # each id is read once, however often it is named
                rec = view.get(aid)
                if rec is None or rec["kind"] != "alert":
                    raise UnknownId(f"alert at alert_ids[{alert_ids.index(aid)}]")
            for tid in dict.fromkeys(trace_ids):
                if not view.exists("trace_id", tid):
                    raise UnknownId(f"session at trace_ids[{trace_ids.index(tid)}]")

    def _case_append(self, payload: dict[str, Any]) -> dict[str, Any]:
        rec = self.ledger.append(CASE_KIND, payload)
        apply_case_record(self._cases, rec["record_id"], rec["ts"], payload)
        self.engine.counters["case_" + payload["event"]] += 1
        return rec

    def _escalate(self, case_id: str, alert_ids: list[str], caller: TokenEntry) -> list[dict[str, Any]]:
        """Alerts put on a case become ``escalated`` (one triage record each, noting the case),
        unless they already are: checked and written under the triage lock, so two cases
        taking one alert at once escalate it once."""
        if not alert_ids:
            return []
        return [t for t in self.triage(alert_ids, "escalated", f"case {case_id}", caller, skip_status="escalated")
                if t["recorded"]]

    @staticmethod
    def _who(caller: TokenEntry) -> dict[str, Any]:
        return {"actor": caller.name, "roles": sorted(caller.roles)}

    def open_case(self, title: str, alert_ids: list[str], trace_ids: list[str], note: str | None,
                  caller: TokenEntry) -> dict[str, Any]:
        """Open a case (one signed ``case`` record); KeyError for an unknown alert or session."""
        with self._case_lock:
            self._check_links(alert_ids, trace_ids)  # as sent, so a refusal names the caller's own place
            alert_ids, trace_ids = list(dict.fromkeys(alert_ids)), list(dict.fromkeys(trace_ids))
            rec = self._case_append({"event": "open", "title": title, "alert_ids": alert_ids,
                                     "trace_ids": trace_ids, "note": note, **self._who(caller)})
            case = case_summary(self._cases[rec["record_id"]])
        return {"case": case, "escalated": self._escalate(case["case_id"], alert_ids, caller)}

    def _open_case_or_raise(self, case_id: str) -> dict[str, Any]:
        case = self._cases[case_id]
        if case["status"] == "closed":
            raise CaseClosed(case_id)
        return case

    def link_case(self, case_id: str, alert_ids: list[str], trace_ids: list[str],
                  caller: TokenEntry) -> dict[str, Any]:
        """Add alerts or sessions to an open case; ids already on it are not recorded again.
        Every alert named is escalated if it is not already, so repeating a link repairs an
        escalation a crash cut short."""
        with self._case_lock:
            case = self._open_case_or_raise(case_id)
            self._check_links(alert_ids, trace_ids)
            new_a = [a for a in dict.fromkeys(alert_ids) if a not in case["alert_ids"]]
            new_t = [t for t in dict.fromkeys(trace_ids) if t not in case["trace_ids"]]
            recorded = None
            if new_a or new_t:
                recorded = self._case_append({"event": "link", "case_id": case_id, "alert_ids": new_a,
                                              "trace_ids": new_t, **self._who(caller)})["record_id"]
            case = case_summary(self._cases[case_id])
        return {"case": case, "recorded": recorded,
                "escalated": self._escalate(case_id, list(dict.fromkeys(alert_ids)), caller)}

    def note_case(self, case_id: str, text: str, caller: TokenEntry) -> dict[str, Any]:
        with self._case_lock:
            self._open_case_or_raise(case_id)
            rec = self._case_append({"event": "note", "case_id": case_id, "text": text, **self._who(caller)})
            return {"case": case_summary(self._cases[case_id]), "recorded": rec["record_id"]}

    def set_case_status(self, case_id: str, status: str, note: str | None, caller: TokenEntry) -> dict[str, Any]:
        """Close or reopen; the same status again (with no note) is answered and not recorded."""
        with self._case_lock:
            case = self._cases[case_id]
            if case["status"] == status and not note:
                return {"case": case_summary(case), "recorded": None}
            rec = self._case_append({"event": "status", "case_id": case_id, "status": status,
                                     "previous_status": case["status"], "note": note, **self._who(caller)})
            return {"case": case_summary(self._cases[case_id]), "recorded": rec["record_id"]}

    def case_detail(self, case_id: str, limit: int) -> dict[str, Any]:
        """A case, its notes, and its timeline (the newest ``limit`` records of it), all
        from one snapshot of the ledger, so they agree with each other."""
        with self.ledger.snapshot() as view:
            case, rows = gather_case(view, case_id)
        if case is None:
            raise KeyError(case_id)
        entries = [timeline_entry(r) for r in rows]
        notes = []
        for e in entries:
            p = e["payload"]
            if e["kind"] != CASE_KIND:
                continue
            text = p.get("text") if p.get("event") == "note" else p.get("note")
            if text:
                notes.append({"record_id": e["record_id"], "ts": e["ts"], "event": p.get("event"),
                              "actor": p.get("actor"), "text": text,
                              **({"status": p["status"]} if p.get("event") == "status" else {})})
        return {"case": case, "notes": notes, "timeline": entries[-limit:], "total": len(entries),
                "truncated": len(entries) > limit}

    def case_export(self, case_id: str, caller: TokenEntry) -> dict[str, Any]:
        """The case's records as stored, and a signed ``export`` record that lists them
        (count and digest). Verify with :func:`agentxdr.cases.verify_case_export`."""
        with self._case_lock:
            # One snapshot: the rows, the summary and the export record that lists them, with
            # no other append in between, so no record of the case can land before the export
            # record without being in it.
            with self.ledger.snapshot() as view:
                case, rows = gather_case(view, case_id)
                if case is None:
                    raise KeyError(case_id)
                payload = {"event": "export", "case_id": case_id, "record_count": len(rows),
                           "records_digest": records_digest(rows), **self._who(caller)}
                rec = view.append(CASE_KIND, payload)
                export_row = view.get(rec["record_id"])
            apply_case_record(self._cases, rec["record_id"], rec["ts"], payload)
            self.engine.counters["case_export"] += 1
        node_public = self.key.public_hex()
        return {"format": EXPORT_FORMAT, "case_id": case_id, "case": case,
                "node": {"component": "agentxdr", "version": __version__, "public_key": node_public},
                "records": rows, "export_record": export_row,
                "verify": "agentxdr verify-case <this file> --public-key <the node's public key>"
                          + ("" if self.tenant == DEFAULT_TENANT else
                             f" --ledger <this tenant's GET /v1/ledger/export file, or <data dir>/tenants/"
                             f"{self.tenant}/ledger.db>")
                          + "; take the key from /.well-known/agentxdr-node.json, not from this file"}


def role(*allowed: str):
    """FastAPI dependency: a bearer token holding one of ``allowed`` roles."""

    def dep(request: Request) -> TokenEntry:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header[:7].lower() == "bearer " else None
        entry = request.app.state.tokens.authenticate(token)
        if entry is None:
            raise HTTPException(401, "missing or invalid bearer token", headers={"WWW-Authenticate": "Bearer"})
        if not entry.roles & set(allowed):
            raise HTTPException(403, "token lacks the required role")
        return entry

    return dep


class Tenants:
    """Every tenant's :class:`Plane` on this node (C3.3), by tenant id.

    The default tenant's plane is built first and always exists (it is the single-tenant
    node). Each other tenant named in the tokens file gets its own plane at start; one
    first named later (a token store swapped in by a test or an embedding app) is built on
    first use. A plane is only ever picked from the authenticated token's tenant
    (:meth:`plane_for`), never from anything the caller sends.
    """

    def __init__(self, config: Config, tokens: TokenStore, broker_client: httpx.Client | None = None,
                 memory_client: httpx.Client | None = None):
        self.config = config
        # Before any plane opens a file; business units are known from the tokens.
        config.check_tenant(DEFAULT_TENANT, start=True,
                            multi_tenant=any(e.tenant != DEFAULT_TENANT for e in tokens.entries))
        self.default = Plane(config, broker_client=broker_client, memory_client=memory_client)
        self._planes: dict[str, Plane] = {DEFAULT_TENANT: self.default}
        self._failed: set[str] = set()  # admitted after start, and its state could not be used
        self._lock = threading.Lock()
        self._started = False
        for tenant in sorted({e.tenant for e in tokens.entries} - {DEFAULT_TENANT}):
            self.get(tenant)
        self._started = True
        for plane in self._planes.values():
            plane.report_left_out()

    def get(self, tenant: str) -> Plane:
        with self._lock:
            plane = self._planes.get(tenant)
            if plane is None:
                # A business unit admitted after start (a replaced token store) may be this
                # node's first: the default tenant's state is held to the multi-tenant rule
                # from now on. The plane checks its own.
                self._failed.add(tenant)  # until it is built, whatever stops that
                self.config.check_tenant(DEFAULT_TENANT, start=True)
                if len(self._planes) == 1:  # the first: the default tenant's ledger as well, from now on
                    self.default.check_chain_and_owner()
                plane = Plane(self.config, tenant=tenant, key=self.default.key)
                self._planes[tenant] = plane
                self._failed.discard(tenant)
                if self._started:
                    plane.report_left_out()
            return plane

    def plane_for(self, caller: TokenEntry) -> Plane:
        """The plane a request signed with ``caller`` reads and writes: its token's tenant's."""
        return self.get(caller.tenant)

    def failed(self, tokens: TokenStore) -> int:
        """How many tenants that still have a token could not be given a plane at the last try."""
        with self._lock:
            return len(self._failed & {e.tenant for e in tokens.entries})

    def planes(self) -> list[Plane]:
        with self._lock:
            return list(self._planes.values())


@dataclass(frozen=True)
class Scope:
    """An authenticated caller and the tenant plane every one of its reads and writes uses."""
    caller: TokenEntry
    plane: Plane


def scoped(*allowed: str):
    """FastAPI dependency: :func:`role`, then the caller's own tenant plane (C3.3).

    Every ``/v1`` route takes its data from ``Scope.plane`` and nowhere else, so a token
    of one tenant cannot name another tenant's record, alert, case, session or ledger: an
    id from elsewhere is simply not in its plane and answers as an unknown id does."""
    check = role(*allowed)

    def dep(request: Request) -> Scope:
        caller = check(request)
        return Scope(caller, request.app.state.tenants.plane_for(caller))

    return dep


def check_settings(config: Config) -> None:
    """Refuse the settings :meth:`Config.from_env` does not check itself. ``install.sh`` asks this too."""
    check_threshold(config.alert_threshold)
    check_siem_settings(config)
    if config.memgraph_uri:
        from .graph.memgraph import require_driver
        require_driver()


def build_app(config: Config | None = None, tokens: TokenStore | None = None,
              broker_client: httpx.Client | None = None, memory_client: httpx.Client | None = None) -> FastAPI:
    if config is None:  # a Uvicorn factory: `agentxdr serve` passes its config and logs this itself
        config = Config.from_env()
        print(mode_line(), file=sys.stderr, flush=True)
    # The same AGENTXDR_STATE_ROOT check as `agentxdr serve`, before any state is opened, so
    # starting this as a Uvicorn factory (agentxdr.server:build_app) cannot skip it.
    config.check_state_paths()
    check_settings(config)  # a refused setting stops the node before it makes a key or a ledger
    # Fail-closed: with no tokens file, no token authenticates.
    tokens = tokens if tokens is not None else TokenStore.load_or_empty(config.tokens_path)
    units = {e.tenant for e in tokens.entries} - {DEFAULT_TENANT}
    if config.mode == "enforce" and units:
        print(f"warning: enforce mode with {len(units)} business unit(s): verdicts come only from "
              "the default tenant's broker feed, so a business unit's held steps are never "
              "released (run a node with business units in shadow mode)", file=sys.stderr)
    tenants = Tenants(config, tokens, broker_client=broker_client, memory_client=memory_client)
    # The default tenant's plane: node-wide things only (health, the node key, feeds, SIEM).
    # Routes that read or write tenant data take their plane from scoped(), never this one.
    default_plane = tenants.default

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        default_plane.feeds.start()  # only the default tenant has feeds
        try:
            yield
        finally:
            default_plane.feeds.stop()
            for p in tenants.planes():
                p.siem.close()
                close = getattr(p.graph, "close", None)  # a Memgraph driver per tenant
                if close is not None:
                    close()

    app = FastAPI(title="AgentXDR", version=__version__, lifespan=lifespan)
    app.state.plane = default_plane
    app.state.tenants = tenants
    app.state.tokens = tokens
    # Per-credential state below is keyed by the whole token entry (name, hash, roles and
    # tenant), so it can never carry over to a token of another tenant (C3.3).
    console_last: dict[tuple[TokenEntry, str], tuple[float, str]] = {}
    console_last_lock = threading.Lock()

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default 422 echoes the offending input (and ctx) back; a body may carry a
        # token, so only each error's location, type and message are answered. Same as the broker's.
        errors = [{"loc": (["body"] if e.get("type") == "extra_forbidden"
                           else [str(p) for p in e.get("loc", ())][:8]),
                   "type": e.get("type"), "msg": str(e.get("msg", ""))[:200]}
                  for e in exc.errors()[:20]]
        return JSONResponse(status_code=422, content={"detail": errors})

    # Triage records charged to each token in the last TRIAGE_WINDOW_S: (monotonic time, alerts).
    triage_spent: dict[TokenEntry, deque[tuple[float, int]]] = {}
    triage_spent_lock = threading.Lock()

    def charge_triage(name: TokenEntry, n: int) -> None:
        """Charge ``n`` alerts to a token's triage budget, or 429 (nothing charged, nothing written)."""
        limit = config.triage_per_minute
        if limit <= 0:
            return
        now = time.monotonic()
        with triage_spent_lock:
            spent = triage_spent.setdefault(name, deque())
            while spent and now - spent[0][0] >= TRIAGE_WINDOW_S:
                spent.popleft()
            used = sum(k for _, k in spent)
            if used + n > limit:
                raise HTTPException(429, f"at most {limit} alerts triaged per token per minute "
                                         f"({used} in the last minute); nothing was recorded",
                                    headers={"Retry-After": str(int(TRIAGE_WINDOW_S))})
            spent.append((now, n))

    # Case writes charged to each token in the last minute (monotonic times), and each
    # token's last case export.
    case_spent: dict[TokenEntry, deque[float]] = {}
    case_exported: dict[TokenEntry, float] = {}
    case_spent_lock = threading.Lock()

    def charge_case(name: TokenEntry) -> None:
        """One case write against the token's per-minute budget, or 429 (nothing written)."""
        limit = config.case_writes_per_minute
        if limit <= 0:
            return
        now = time.monotonic()
        with case_spent_lock:
            spent = case_spent.setdefault(name, deque())
            while spent and now - spent[0] >= TRIAGE_WINDOW_S:
                spent.popleft()
            if len(spent) >= limit:
                raise HTTPException(429, f"at most {limit} case changes per token per minute; nothing was recorded",
                                    headers={"Retry-After": str(int(TRIAGE_WINDOW_S))})
            spent.append(now)

    @app.middleware("http")
    async def refuse_cross_site_writes(request: Request, call_next):
        why = cross_site_refusal(request.method, request.headers, config.console_origins)
        if why is not None:
            return JSONResponse({"detail": why}, status_code=403)
        return await call_next(request)

    # Each yields a Scope: the caller and its own tenant's plane (C3.3).
    ingester = Depends(scoped("ingest"))
    reader = Depends(scoped(*READER_ROLES))
    triager = Depends(scoped(*TRIAGE_ROLES))
    operator = Depends(scoped("operator"))

    @app.get("/health")
    def health():
        # health/v1: 200 while ok or degraded, 503 when down. Node-wide and public: the
        # default tenant's checks, plus one line for the other tenants' ledgers, with no
        # tenant's name or record count.
        others = [p for p in tenants.planes() if p is not default_plane]
        failed = tenants.failed(app.state.tokens)
        doc = default_plane.health(counts=not (others or failed))
        if others or failed:
            # Each tenant has its own judge client, alerter and SIEM exporter: a check is as
            # healthy as its worst tenant's (count-free details, no tenant named).
            for p in others:
                theirs = {c["name"]: c for c in p.health(counts=False)["checks"] if c["name"] != "ledger"}  # its own line below
                for c in doc["checks"]:
                    t = theirs.get(c["name"])
                    if t is not None and HEALTH_RANK[t["status"]] > HEALTH_RANK[c["status"]]:
                        c.update(t)
            worst = max((HEALTH_RANK[c["status"]] for c in doc["checks"]), default=0)
            doc["status"] = next(s for s, r in HEALTH_RANK.items() if r == worst and s != "off")
            doc["ok"] = doc["status"] != "down"
            unreadable = failed
            for p in others:
                try:
                    p.ledger.head()
                    unreadable += p.ledger.write_error is not None
                except Exception:  # noqa: BLE001 - a health probe reports, it does not raise
                    unreadable += 1
            doc["checks"].append({"name": "tenant_ledgers",
                                  "status": "down" if unreadable else "ok",
                                  "detail": f"{unreadable} unreadable or not taking writes" if unreadable else "all readable"})
            if unreadable:
                doc["status"], doc["ok"] = "down", False
        return JSONResponse(doc, status_code=503 if doc["status"] == "down" else 200,
                            headers={"Cache-Control": "no-store"})

    @app.get("/.well-known/agentxdr-node.json")
    @app.get("/.well-known/agentdr-node.json")  # pre-0.4.0 path, kept until 0.6.0
    def node() -> dict[str, Any]:
        # Every tenant's ledger is signed with this one node key.
        return {"component": "agentxdr", "version": __version__, "public_key": default_plane.key.public_hex()}

    def normalized(build):
        # A malformed event (bad enum value, missing field) is the caller's
        # error: 422, not a 500. Only the error type is echoed back.
        try:
            return build()
        except (ValueError, TypeError) as err:
            raise HTTPException(422, f"invalid event: {type(err).__name__}") from None

    @app.post("/v1/ingest/router")
    def ingest_router(body: dict, s: Scope = ingester) -> dict[str, Any]:
        plane = s.plane
        return plane.ingest(normalized(lambda: from_router_event(RouterEvent(**body))))

    @app.post("/v1/check")
    def check(body: dict, s: Scope = ingester) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        # Router-shaped, like /v1/ingest/router; evaluated, not recorded as a step.
        return plane.check(normalized(lambda: from_router_event(RouterEvent(**body))), caller=caller.name)

    @app.post("/v1/ingest/otel")
    def ingest_otel(body: dict, s: Scope = ingester) -> dict[str, Any]:
        plane = s.plane
        if (body.keys() & {"resourceSpans", "resource_spans", "scopeSpans", "scope_spans", "spans"}
                or (body.get("attributes") and isinstance(body["attributes"], list))):
            raise HTTPException(422, "this route takes one span per request, not an OTLP export: send each span with "
                                     'its name, its context and its attributes as an object, {"name": value}')
        return plane.ingest(normalized(lambda: from_otel_span(body)))

    @app.get("/v1/records/{record_id}")
    def record(record_id: str, s: Scope = reader):
        plane = s.plane
        rec = plane.ledger.get(record_id)
        return rec or JSONResponse({"error": "not_found"}, status_code=404)

    @app.get("/v1/ledger/verify")
    def verify(s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        last = plane.ledger.last()  # read first: the chain verified below always includes it
        broken = plane.ledger.verify(plane.key.public_hex())
        head = {"seq": last[0], "hash": last[1]} if last and broken is None else None  # never pin a broken chain
        return {"intact": broken is None, "first_broken_seq": broken, "head": head}

    @app.get("/v1/feed")
    def feed(limit: int = 100, include_console: bool = False, s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        # Console sign-in, sign-out and export records are left out unless asked for, so they
        # can never push agent activity out of a feed window (they are in the export). Whose
        # ledger it is, is no event at all.
        hidden = {LEDGER_OWNER} if include_console else {LEDGER_OWNER, CONSOLE_KIND}
        rows = [dict(r) for r in plane.ledger if r["kind"] not in hidden][-limit:]
        return {"events": rows}

    @app.get("/v1/alerts")
    def alerts(limit: int = 100, status: Optional[TriageStatus] = None, s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        return {"alerts": plane.alerts(max(1, min(limit, 1000)), status)}

    def triage_answer(plane: Plane, ids: list[str], b: TriageBody, caller: TokenEntry,
                      unknown: str | None = None) -> dict[str, Any]:
        note = b.note.strip() if b.note else None
        # Each distinct alert named counts against the token's budget, recorded or not.
        charge_triage(caller, len(set(ids)))
        try:
            return {"triaged": plane.triage(ids, b.status, note or None, caller)}
        except UnknownId as err:
            raise HTTPException(404, f"no {unknown or err.args[0]}; nothing was recorded") from None

    @app.post("/v1/alerts/triage")
    def triage_bulk(body: dict, s: Scope = triager) -> dict[str, Any]:
        """One status (and note) on up to 200 alerts; one signed ``triage`` record each."""
        caller, plane = s.caller, s.plane
        b = parse_body(BulkTriageBody, body)
        return triage_answer(plane, b.alert_ids, b, caller)

    @app.post("/v1/alerts/{alert_id}/triage")
    def triage_one(alert_id: str, body: dict, s: Scope = triager) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        b = parse_body(TriageBody, body)
        return triage_answer(plane, [alert_id], b, caller, unknown="such alert")

    @app.get("/v1/holds")
    def holds(limit: int = 100, s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        # hold_id: the hold record's own id (a verdict's hold_record_id); record_id is the step held.
        return {"holds": plane.records("hold", max(1, min(limit, 1000)), id_key="hold_id")}

    @app.get("/v1/verdicts")
    def verdicts(limit: int = 100, s: Scope = reader) -> dict[str, Any]:
        """People's approve/reject verdicts on broker escalations, read from the broker's feed (C2.5)."""
        plane = s.plane
        return {"verdicts": plane.records("verdict", max(1, min(limit, 1000)))}

    @app.get("/v1/responses")
    def responses(limit: int = 100, s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        link = plane.responses.link
        # contained: classes this node froze and has not released (what POST /v1/release can lift);
        # owed: freezes still to be made after a broker failure (release cancels them).
        return {"responses": plane.records("response", max(1, min(limit, 1000))),
                "containment_link": link.configured,
                "contained": sorted(link.contained), "owed": sorted(link.pending)}

    @app.get("/v1/playbooks")
    def playbooks(s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        p = plane.responses.playbooks
        return {"version": p.version, "containment_link": plane.responses.link.configured,
                **({"memory_link": plane.responses.memory.configured} if config.memory_rollback else {}),
                "playbooks": [{"id": pb.id, "signals": list(pb.signals), "actions": list(pb.actions),
                               "description": pb.description} for pb in p.playbooks]}

    def case_call(fn):
        try:
            return fn()
        except UnknownId as err:
            raise HTTPException(404, f"no {err.args[0]}; nothing was recorded") from None
        except KeyError:
            raise HTTPException(404, "no such case; nothing was recorded") from None
        except CaseClosed:
            raise HTTPException(409, "the case is closed; reopen it first") from None

    def known_case(plane: Plane, case_id: str) -> None:
        try:
            plane.case(case_id)
        except KeyError:
            raise HTTPException(404, "no such case") from None

    @app.get("/v1/cases")
    def cases(limit: int = 100, status: Optional[Literal["open", "closed"]] = None,
              s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        return {"cases": plane.cases(status, max(1, min(limit, 1000)))}

    @app.post("/v1/cases")
    def open_case(body: dict, s: Scope = triager) -> dict[str, Any]:
        """Open a case from alerts and/or sessions; its alerts become ``escalated``."""
        caller, plane = s.caller, s.plane
        b = parse_body(CaseOpenBody, body)
        charge_case(caller)
        if b.alert_ids:
            charge_triage(caller, len(set(b.alert_ids)))
        return case_call(lambda: plane.open_case(b.title, b.alert_ids, b.trace_ids, b.note, caller))

    @app.get("/v1/cases/{case_id}")
    def case_detail(case_id: str, limit: int = 500, s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        known_case(plane, case_id)
        return case_call(lambda: plane.case_detail(case_id, max(1, min(limit, CASE_TIMELINE_MAX))))

    @app.post("/v1/cases/{case_id}/notes")
    def case_note(case_id: str, body: dict, s: Scope = triager) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        known_case(plane, case_id)
        b = parse_body(CaseNoteBody, body)
        charge_case(caller)
        return case_call(lambda: plane.note_case(case_id, b.text, caller))

    @app.post("/v1/cases/{case_id}/links")
    def case_links(case_id: str, body: dict, s: Scope = triager) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        known_case(plane, case_id)
        b = parse_body(CaseLinkBody, body)
        if not b.alert_ids and not b.trace_ids:
            raise HTTPException(422, "name at least one alert_ids or trace_ids entry")
        charge_case(caller)
        if b.alert_ids:
            charge_triage(caller, len(set(b.alert_ids)))
        return case_call(lambda: plane.link_case(case_id, b.alert_ids, b.trace_ids, caller))

    @app.post("/v1/cases/{case_id}/status")
    def case_status(case_id: str, body: dict, s: Scope = triager) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        known_case(plane, case_id)
        b = parse_body(CaseStatusBody, body)
        charge_case(caller)
        return case_call(lambda: plane.set_case_status(case_id, b.status, b.note, caller))

    @app.get("/v1/cases/{case_id}/export")
    def case_export(case_id: str, s: Scope = reader) -> JSONResponse:
        """The case's records as stored plus a signed export record; recorded, like a ledger export."""
        caller, plane = s.caller, s.plane
        known_case(plane, case_id)
        now = time.monotonic()
        with case_spent_lock:
            last = case_exported.get(caller)
            if config.export_min_interval_s > 0 and last is not None and now - last < config.export_min_interval_s:
                raise HTTPException(429, "one case export every few seconds per token; try again shortly")
            case_exported[caller] = now
        doc = case_call(lambda: plane.case_export(case_id, caller))
        return JSONResponse(doc, headers={"Content-Disposition": f'attachment; filename="agentxdr-case-{case_id}.json"',
                                          "Cache-Control": "no-store"})

    def stepped_up(caller: TokenEntry, step_up: Optional[StepUpBody]) -> str:
        """The step-up reason for a destructive request, or 403. The one place it is checked."""
        try:
            return check_step_up(caller, step_up.model_dump() if step_up is not None else None)
        except StepUpError as err:
            raise HTTPException(403, str(err)) from None

    @app.post("/v1/release")
    def release(body: dict, s: Scope = operator) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        # A human's call, with step-up: unfreeze at the broker, recorded as a signed response
        # naming the caller and the step-up reason.
        if "reason" in body:
            # Through 0.4.9 the reason was a top-level field; it is now the step-up's.
            if body.get("step_up") is None:
                stepped_up(caller, None)  # 403 step-up required
            raise HTTPException(422, "the reason is step_up.reason; drop the top-level reason field")
        b = parse_body(ReleaseBody, body)
        reason = stepped_up(caller, b.step_up)
        try:
            return plane.responses.release(b.agent_class, actor=caller.name, reason=reason, step_up=True)
        except KeyError:
            raise HTTPException(409, "not contained by this node; lift a broker-side freeze at the broker") from None
        except LookupError:
            raise HTTPException(409, "containment link not configured "
                                     "(AGENTXDR_BROKER_URL and AGENTXDR_BROKER_CONTAIN_TOKEN)") from None
        except httpx.HTTPStatusError as err:
            refusal = broker_refusal(err)
            raise HTTPException(502, f"unfreeze failed: {refusal}" if refusal
                                else f"broker refused the unfreeze ({err.response.status_code})") from None
        except httpx.HTTPError as err:
            raise HTTPException(502, f"broker unreachable ({type(err).__name__})") from None

    def memory_rollback_or_501() -> None:
        if not config.memory_rollback:
            raise HTTPException(501, "memory rollback is not available in this version")

    @app.get("/v1/memory/rollbacks")
    def memory_rollbacks(s: Scope = reader) -> dict[str, Any]:
        """Memory rollbacks this node made and has not undone (what undo can restore here), and
        retires still owed after a bridge failure; rebuilt from the ledger at start (C2.4)."""
        memory_rollback_or_501()
        plane = s.plane
        held, owed = plane.responses.memory_snapshot()
        return {"memory_link": plane.responses.memory.configured,
                "held": [{"rollback_id": rid, **info} for rid, info in held.items()],
                "owed": [{"request_id": req, "playbook": o["playbook"], "record_id": o["record_id"],
                          "id_count": len(o["ids"]), "rollback_id": o.get("rollback_id")}
                         for req, o in owed.items()]}

    @app.post("/v1/memory/rollbacks/{rollback_id}/undo")
    def undo_rollback(rollback_id: str, body: dict, s: Scope = operator) -> dict[str, Any]:
        memory_rollback_or_501()
        caller, plane = s.caller, s.plane
        # A human's call, with step-up, like a release: restore at the memory bridge what one of
        # this node's rollbacks retired, recorded as a signed response naming the caller and reason.
        b = parse_body(UndoBody, body)
        reason = stepped_up(caller, b.step_up)
        try:
            return plane.responses.undo(rollback_id, actor=caller.name, reason=reason, step_up=True)
        except AlreadyUndone:
            raise HTTPException(409, "already undone by this node") from None
        except NotRolledBackHere:
            raise HTTPException(409, "not rolled back by this node; undo a rollback made elsewhere "
                                     "at the memory bridge") from None
        except MemoryRollbackOff:
            raise HTTPException(409, "memory rollback is off") from None
        except MemoryLinkOff:
            raise HTTPException(409, "memory link not configured (AGENTXDR_MEMORY_URL and AGENTXDR_MEMORY_KEY)") from None
        except MemoryBridgeError as err:
            raise HTTPException(502, f"undo failed: {err.refusal}" if err.refused
                                else f"memory bridge refused the undo ({err.name})") from None
        except Exception as err:  # noqa: BLE001 - recorded by the runner; answered with the class name only
            raise HTTPException(502, f"memory bridge unreachable ({type(err).__name__})") from None

    def console_record(plane: Plane, caller: TokenEntry, event: str, **extra: Any) -> dict[str, Any]:
        rec = plane.ledger.append(CONSOLE_KIND, {"event": event, "actor": caller.name,
                                                  "roles": sorted(caller.roles), **extra})
        with console_last_lock:
            console_last[(caller, event)] = (time.monotonic(), rec["record_id"])
        return rec

    def recent_console_record(caller: TokenEntry, event: str, window_s: float) -> str | None:
        with console_last_lock:
            hit = console_last.get((caller, event))
        return hit[1] if hit and time.monotonic() - hit[0] < window_s else None

    def me(plane: Plane, caller: TokenEntry) -> dict[str, Any]:
        # A business unit's console names the tenant it is signed in to: every view it
        # shows is that tenant's. The default tenant's answer keeps its single-tenant shape.
        return {"name": caller.name, "roles": sorted(caller.roles),
                **({} if caller.tenant == DEFAULT_TENANT else {"tenant": caller.tenant}),
                "mode": plane.engine.mode(), "idle_timeout_s": config.console_idle_s}

    @app.get("/v1/whoami")
    def whoami(s: Scope = Depends(scoped(*sorted(ROLES)))) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        return me(plane, caller)

    @app.post("/v1/console/signin")
    def console_signin(s: Scope = Depends(scoped(*CONSOLE_ROLES))) -> dict[str, Any]:
        """The console's sign-in: who this token is, recorded as a signed ``console`` record."""
        caller, plane = s.caller, s.plane
        if recent_console_record(caller, "signin", CONSOLE_RECORD_COALESCE_S) is None:
            console_record(plane, caller, "signin")
        return me(plane, caller)

    @app.post("/v1/console/signout")
    def console_signout(body: SignoutBody = SignoutBody(),
                        s: Scope = Depends(scoped(*CONSOLE_ROLES))) -> dict[str, Any]:
        caller, plane = s.caller, s.plane
        earlier = recent_console_record(caller, "signout", CONSOLE_RECORD_COALESCE_S)
        if earlier is not None:
            return {"recorded": earlier}
        rec = console_record(plane, caller, "signout", cause=body.cause)
        return {"recorded": rec["record_id"]}

    @app.get("/v1/ledger/export")
    def ledger_export(s: Scope = reader) -> StreamingResponse:
        """The whole ledger as JSON lines, each row as stored (verifiable offline with the node
        key). Recorded before the first byte, so the export lists its own record."""
        caller, plane = s.caller, s.plane
        if config.export_min_interval_s > 0 and recent_console_record(caller, "export", config.export_min_interval_s):
            raise HTTPException(429, "one ledger export every few seconds per token; try again shortly")
        own = console_record(plane, caller, "export")
        last = own["seq"]

        def lines():
            # Paged, so ingest is not held up while a large ledger streams out; it ends at the
            # export's own record.
            after = 0
            while after < last:
                page = plane.ledger.rows_after(after, EXPORT_PAGE)
                if not page:
                    return
                for r in page:
                    if r["seq"] > last:
                        return
                    after = r["seq"]
                    yield json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"

        # The head this export ends at (its own record): keep it apart from the file, and
        # `agentxdr replay --expect-head` proves later that the copy was not cut short.
        return StreamingResponse(lines(), media_type="application/x-ndjson",
                                 headers={"Content-Disposition": 'attachment; filename="agentxdr-ledger.jsonl"',
                                          "Cache-Control": "no-store",
                                          "X-AgentXDR-Ledger-Head": f"{own['seq']}:{own['hash']}"})

    @app.get("/v1/stats")
    def stats(s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        # Every counter here is the caller's tenant's own (each tenant has its own engine,
        # alerter and SIEM exporter); only the default tenant has feeds.
        node_wide = plane.tenant == DEFAULT_TENANT
        return {"mode": plane.engine.mode(),
                **({} if node_wide else {"tenant": plane.tenant}),
                "catalog_version": plane.engine.catalog.version,
                "graph": type(plane.graph).__name__,
                "judge": {"enabled": bool(plane.engine.judge and plane.engine.judge.enabled),
                          "model": plane.engine.judge.model if plane.engine.judge else None},
                "alert_threshold": plane.alerter.threshold,
                "counters": {**plane.engine.counters, **plane.alerter.counters, **plane.siem.stats()},
                "siem": {"otlp": bool(plane.siem.otlp_url),
                         "syslog": plane.siem.syslog.transport if plane.siem.syslog else None},
                "feeds": plane.feeds.stats()}

    @app.get("/v1/catalog")
    def catalog(s: Scope = reader) -> dict[str, Any]:
        plane = s.plane
        c = plane.engine.catalog
        return {"version": c.version, "detections": [e.__dict__ for e in c.entries.values()]}

    # The console is static: no inline script or style, so it is served under a
    # strict CSP that only lets it talk to this node.
    console_dir = Path(__file__).parent / "console"
    console_headers = {"Content-Security-Policy": CONSOLE_CSP, "X-Content-Type-Options": "nosniff",
                       "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

    @app.get("/console", include_in_schema=False)
    def console():
        return FileResponse(console_dir / "index.html", headers=console_headers)

    @app.get("/console/cases", include_in_schema=False)
    def console_cases():
        # The same page; it opens on the Cases view when loaded from this path.
        return FileResponse(console_dir / "index.html", headers=console_headers)

    @app.get("/console/{asset}", include_in_schema=False)
    def console_asset(asset: str):
        if asset not in CONSOLE_ASSETS:
            return JSONResponse({"error": "not_found"}, status_code=404)
        return FileResponse(console_dir / asset, media_type=CONSOLE_ASSETS[asset], headers=console_headers)

    return app
