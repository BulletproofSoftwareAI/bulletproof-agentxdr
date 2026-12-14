"""The AgentXDR node: a FastAPI control plane mirroring the broker's shape.

Phase 0 surface (role required; see :mod:`agentxdr.auth`):
  GET  /health                         public (health/v1: status ok, degraded or down, per-check detail)
  GET  /.well-known/agentxdr-node.json  public
  GET  /.well-known/agentdr-node.json   public, same document (pre-0.4.0 path, until 0.5.0)
  GET  /console                        public page; it asks for a token
  GET  /console/{app.js,console.css}   public static assets (strict CSP)
  POST /v1/ingest/router   ingest              ingest one bulletproof-event-router event
  POST /v1/ingest/otel     ingest              ingest one OTel GenAI span
  POST /v1/check           ingest              hold check before a decision (router shape; not recorded as a step)
  GET  /v1/records/{id}    auditor | operator  read one signed ledger record
  GET  /v1/ledger/verify   auditor | operator  verify the hash chain
  GET  /v1/feed            auditor | operator  recent agent-events
  GET  /v1/alerts          auditor | operator  recent alerts
  GET  /v1/holds           auditor | operator  steps held (enforce) or that would be held (shadow)
  GET  /v1/verdicts        auditor | operator  people's approve/reject of held steps, read from the broker feed
  GET  /v1/responses       auditor | operator  playbook responses (alert, contain, release)
  GET  /v1/playbooks       auditor | operator  the loaded response playbooks
  POST /v1/release         operator            unfreeze an agent class this node froze, or cancel an owed freeze
  GET  /v1/stats           auditor | operator  engine, judge and alert counters
  GET  /v1/catalog         auditor | operator  the loaded detection catalog

With AGENTXDR_BROKER_URL or AGENTXDR_ROUTER_URL set, a background puller also
ingests the broker's decision feed and event-router's routing log
(:mod:`agentxdr.collector.feeds`).
"""

from __future__ import annotations

import json
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from ._core.crypto import SigningKey
from ._core.ledger import Ledger
from .alerts import Alerter
from .auth import ROLES, TokenEntry, TokenStore
from .collector import Collector
from .collector.feeds import FeedPuller
from .respond.verdicts import BrokerVerdict
from .config import Config, normalize_origin
from .detect import Engine, Judge, detection_dict
from .detect.engine import content_text, merge_detections
from .graph import GraphStore, InMemoryGraph
from .normalizer import from_otel_span, from_router_event
from .privacy import ContentHasher
from .respond.actions import Responder
from .respond.hold import decide
from .respond.playbooks import Link, PlaybookRunner, Playbooks

from ._core.wire import RouterEvent

BROKER_EMITTER = "authz-broker"  # from_broker_record's emitter; only the broker feed maps to it
CONSOLE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
               "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
CONSOLE_ASSETS = {"kit.js": "text/javascript", "app.js": "text/javascript", "console.css": "text/css"}
#: Roles that may sign in to the console (ingest is a machine role).
CONSOLE_ROLES = ("auditor", "operator")
#: Ledger kind for console activity: sign-in, sign-out, export. Nothing is enforced from it.
CONSOLE_KIND = "console"
CROSS_SITE_REFUSED = "cross-site request refused"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
#: One sign-in or sign-out record per token per this many seconds; repeats are answered but not
#: recorded again, so a read-only token cannot flood the signed ledger.
CONSOLE_RECORD_COALESCE_S = 60.0
#: One ledger export per token per this many seconds (each export is recorded).
EXPORT_MIN_INTERVAL_S = 10.0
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


class ReleaseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_class: str = Field(..., min_length=1, max_length=128)
    reason: str = Field("", max_length=500)


class Plane:
    """Holds the node's ledger, collector, detection engine and correlator."""

    def __init__(self, config: Config, broker_client: httpx.Client | None = None):
        self.config = config
        config.data_dir.mkdir(parents=True, exist_ok=True)
        if config.key_path.exists():
            self.key = SigningKey.load(config.key_path)
        else:
            self.key = SigningKey.generate()
            self.key.save(config.key_path)
        self.ledger = Ledger(config.ledger_path, self.key)
        self.collector = Collector(self.ledger, ContentHasher.load_or_create(config.privacy_key_path))
        self.graph = self._graph(config)
        judge = Judge(config.judge_url, config.judge_model, config.judge_timeout_s) if config.judge_url else None
        self.engine = Engine(graph=self.graph, judge=judge)
        self.alerter = Alerter(config.alert_threshold, config.alert_webhook, config.alert_webhook_token)
        # Containment needs both a broker URL and its own responder-role token;
        # without them every playbook is alert-only (C2.1). The Responder always
        # calls the broker: the runner decides whether enforce mode lets it.
        link = Link()
        if config.broker_url and config.broker_contain_token:
            link.responder = Responder(config.broker_url, config.broker_contain_token, enforce=True,
                                       client=broker_client)
        self.responses = PlaybookRunner(Playbooks.load(self.engine.catalog), link, self.ledger.append,
                                        self.engine.counters)
        self.responses.restore(json.loads(r["body"])["payload"] for r in self.ledger if r["kind"] == "response")
        # One ingest at a time: the HTTP routes run in a threadpool and the feed
        # puller on its own thread, and the graph and session state they update
        # are not thread-safe.
        self._ingest_lock = threading.Lock()
        # C2.5: verdicts already recorded, by the broker record they came from,
        # so a page re-read after a crash never records one twice.
        self._verdicts_seen = {json.loads(r["body"])["payload"]["broker_record_id"]
                               for r in self.ledger.find("verdict")}
        self.feeds = FeedPuller(lambda event: self.ingest(event, inline=False), config.feeds_path, config.feed_interval_s,
                                verdict=self.record_verdict)
        if config.broker_url:
            self.feeds.add_broker(broker_client or httpx.Client(timeout=10.0), config.broker_url, config.broker_token)
        if config.router_url:
            self.feeds.add_router(httpx.Client(timeout=10.0), config.router_url, config.router_token)

    @staticmethod
    def _graph(config: Config) -> GraphStore:
        if config.memgraph_uri:
            from .graph.memgraph import MemgraphGraph

            return MemgraphGraph(config.memgraph_uri, config.memgraph_user, config.memgraph_password)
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
        stored, record = self.collector.ingest_event(raw)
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
                                           detections=qualifying)
                self.ledger.append("alert", alert)
                self.alerter.emit(alert)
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
                               detections=detections, alerted=alerted)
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
        return {"record_id": record["record_id"], "seq": record["seq"],
                "detections": detections, "alert": alerted, "disposition": disposition.to_dict()}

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
            record = self.ledger.append("verdict", {**v.payload(), "check_record_id": check_id,
                                                    "check_candidates": len(checks),
                                                    "hold_record_id": holds[0]["record_id"] if holds else None})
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
                "detections": detections, "disposition": disposition.to_dict()})
            if disposition.would_hold:
                self.engine.counters["held" if disposition.held else "would_hold"] += 1
                self.ledger.append("hold", {"record_id": record["record_id"], "trace_id": raw.trace_id,
                                            "agent_id": raw.identity.agent_id, **disposition.to_dict()})
            return {"record_id": record["record_id"], "seq": record["seq"],
                    "detections": detections, "disposition": disposition.to_dict()}

    def health(self) -> dict[str, Any]:
        """The health/v1 document: one check per dependency, worst status wins.

        The ledger is required (down if it cannot be read). The judge, each
        feed and the alert webhook are optional: "off" when not configured,
        "degraded" with the reason when configured and failing, never "down".
        Details carry counts and error class names only, never URLs or content.
        """
        checks: list[dict[str, str]] = []
        try:
            checks.append({"name": "ledger", "status": "ok", "detail": f"{self.ledger.head()} records"})
        except Exception as exc:  # noqa: BLE001 - a health probe reports, it does not raise
            checks.append({"name": "ledger", "status": "down", "detail": f"unreadable ({type(exc).__name__})"})
        judge = self.engine.judge
        if not (judge and judge.enabled):
            checks.append({"name": "judge", "status": "off", "detail": "not configured"})
        elif self.engine.judge_ok is False:
            checks.append({"name": "judge", "status": "degraded",
                           "detail": "last call failed; tier 3 is skipped until it answers"})
        else:
            checks.append({"name": "judge", "status": "ok",
                           "detail": f"{judge.model}" + ("" if self.engine.judge_ok else ", not called yet")})
        feeds = self.feeds.stats()
        for name, label in (("broker", "broker_feed"), ("event_router", "router_feed")):
            f = feeds.get(name)
            if f is None:
                checks.append({"name": label, "status": "off", "detail": "not configured"})
            elif f["last_error"]:
                checks.append({"name": label, "status": "degraded",
                               "detail": f"last pull failed ({f['last_error']}); cursor {f['cursor']}"})
            else:
                checks.append({"name": label, "status": "ok", "detail": f"cursor {f['cursor']}"})
        link = self.responses.link
        if not link.configured:
            checks.append({"name": "containment", "status": "off", "detail": "alert-only (no broker link)"})
        elif link.last_ok is False:
            checks.append({"name": "containment", "status": "degraded",
                           "detail": "last broker freeze or unfreeze failed"})
        else:
            checks.append({"name": "containment", "status": "ok",
                           "detail": f"{len(link.contained)} classes contained, {len(link.pending)} owed" + ("" if self.engine.mode() == "enforce"
                                                                         else ", shadow: will not act")})
        if not self.alerter.webhook:
            checks.append({"name": "alert_webhook", "status": "off", "detail": "not configured"})
        elif self.alerter.delivery_ok is False:
            checks.append({"name": "alert_webhook", "status": "degraded", "detail": "last delivery failed"})
        else:
            checks.append({"name": "alert_webhook", "status": "ok", "detail": "delivering"})
        worst = max((HEALTH_RANK[c["status"]] for c in checks), default=0)
        status = next(s for s, r in HEALTH_RANK.items() if r == worst and s != "off")
        return {"contract": "health/v1", "name": "agentxdr", "version": __version__, "status": status,
                "checks": checks, "ok": status != "down", "mode": self.engine.mode()}

    def records(self, kind: str, limit: int) -> list[dict[str, Any]]:
        rows = [r for r in self.ledger if r["kind"] == kind][-limit:]
        return [{"seq": r["seq"], "record_id": r["record_id"], "ts": r["ts"],
                 **json.loads(r["body"])["payload"]} for r in rows]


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


def build_app(config: Config | None = None, tokens: TokenStore | None = None,
              broker_client: httpx.Client | None = None) -> FastAPI:
    config = config or Config.from_env()
    plane = Plane(config, broker_client=broker_client)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        plane.feeds.start()
        try:
            yield
        finally:
            plane.feeds.stop()

    app = FastAPI(title="AgentXDR", version=__version__, lifespan=lifespan)
    app.state.plane = plane
    # Fail-closed: with no tokens file, no token authenticates.
    app.state.tokens = tokens if tokens is not None else TokenStore.load_or_empty(config.tokens_path)
    console_last: dict[tuple[str, str], tuple[float, str]] = {}
    console_last_lock = threading.Lock()

    @app.middleware("http")
    async def refuse_cross_site_writes(request: Request, call_next):
        why = cross_site_refusal(request.method, request.headers, config.console_origins)
        if why is not None:
            return JSONResponse({"detail": why}, status_code=403)
        return await call_next(request)

    ingester = Depends(role("ingest"))
    reader = Depends(role("auditor", "operator"))
    operator = Depends(role("operator"))

    @app.get("/health")
    def health():
        # health/v1: 200 while ok or degraded, 503 when down.
        doc = plane.health()
        return JSONResponse(doc, status_code=503 if doc["status"] == "down" else 200,
                            headers={"Cache-Control": "no-store"})

    @app.get("/.well-known/agentxdr-node.json")
    @app.get("/.well-known/agentdr-node.json")  # pre-0.4.0 path, kept until 0.5.0
    def node() -> dict[str, Any]:
        return {"component": "agentxdr", "version": __version__, "public_key": plane.key.public_hex()}

    def normalized(build):
        # A malformed event (bad enum value, missing field) is the caller's
        # error: 422, not a 500. Only the error type is echoed back.
        try:
            return build()
        except (ValueError, TypeError) as err:
            raise HTTPException(422, f"invalid event: {type(err).__name__}") from None

    @app.post("/v1/ingest/router")
    def ingest_router(body: dict, _c: TokenEntry = ingester) -> dict[str, Any]:
        return plane.ingest(normalized(lambda: from_router_event(RouterEvent(**body))))

    @app.post("/v1/check")
    def check(body: dict, _c: TokenEntry = ingester) -> dict[str, Any]:
        # Router-shaped, like /v1/ingest/router; evaluated, not recorded as a step.
        return plane.check(normalized(lambda: from_router_event(RouterEvent(**body))), caller=_c.name)

    @app.post("/v1/ingest/otel")
    def ingest_otel(body: dict, _c: TokenEntry = ingester) -> dict[str, Any]:
        return plane.ingest(normalized(lambda: from_otel_span(body)))

    @app.get("/v1/records/{record_id}")
    def record(record_id: str, _c: TokenEntry = reader):
        rec = plane.ledger.get(record_id)
        return rec or JSONResponse({"error": "not_found"}, status_code=404)

    @app.get("/v1/ledger/verify")
    def verify(_c: TokenEntry = reader) -> dict[str, Any]:
        broken = plane.ledger.verify(plane.key.public_hex())
        return {"intact": broken is None, "first_broken_seq": broken}

    @app.get("/v1/feed")
    def feed(limit: int = 100, include_console: bool = False, _c: TokenEntry = reader) -> dict[str, Any]:
        # Console sign-in, sign-out and export records are left out unless asked for, so they
        # can never push agent activity out of a feed window (they are in the export).
        rows = [dict(r) for r in plane.ledger if include_console or r["kind"] != CONSOLE_KIND][-limit:]
        return {"events": rows}

    @app.get("/v1/alerts")
    def alerts(limit: int = 100, _c: TokenEntry = reader) -> dict[str, Any]:
        return {"alerts": plane.records("alert", max(1, min(limit, 1000)))}

    @app.get("/v1/holds")
    def holds(limit: int = 100, _c: TokenEntry = reader) -> dict[str, Any]:
        return {"holds": plane.records("hold", max(1, min(limit, 1000)))}

    @app.get("/v1/verdicts")
    def verdicts(limit: int = 100, _c: TokenEntry = reader) -> dict[str, Any]:
        """People's approve/reject verdicts on broker escalations, read from the broker's feed (C2.5)."""
        return {"verdicts": plane.records("verdict", max(1, min(limit, 1000)))}

    @app.get("/v1/responses")
    def responses(limit: int = 100, _c: TokenEntry = reader) -> dict[str, Any]:
        return {"responses": plane.records("response", max(1, min(limit, 1000)))}

    @app.get("/v1/playbooks")
    def playbooks(_c: TokenEntry = reader) -> dict[str, Any]:
        p = plane.responses.playbooks
        return {"version": p.version, "containment_link": plane.responses.link.configured,
                "playbooks": [{"id": pb.id, "signals": list(pb.signals), "actions": list(pb.actions),
                               "description": pb.description} for pb in p.playbooks]}

    @app.post("/v1/release")
    def release(body: ReleaseBody, caller: TokenEntry = operator) -> dict[str, Any]:
        # A human's call: unfreeze at the broker, recorded as a signed response.
        try:
            return plane.responses.release(body.agent_class, actor=caller.name, reason=body.reason)
        except KeyError:
            raise HTTPException(409, "not contained by this node; lift a broker-side freeze at the broker") from None
        except LookupError:
            raise HTTPException(409, "containment link not configured "
                                     "(AGENTXDR_BROKER_URL and AGENTXDR_BROKER_CONTAIN_TOKEN)") from None
        except httpx.HTTPStatusError as err:
            raise HTTPException(502, f"broker refused the unfreeze ({err.response.status_code})") from None
        except httpx.HTTPError as err:
            raise HTTPException(502, f"broker unreachable ({type(err).__name__})") from None

    def console_record(caller: TokenEntry, event: str, **extra: Any) -> dict[str, Any]:
        rec = plane.ledger.append(CONSOLE_KIND, {"event": event, "actor": caller.name,
                                                  "roles": sorted(caller.roles), **extra})
        with console_last_lock:
            console_last[(caller.name, event)] = (time.monotonic(), rec["record_id"])
        return rec

    def recent_console_record(name: str, event: str, window_s: float) -> str | None:
        with console_last_lock:
            hit = console_last.get((name, event))
        return hit[1] if hit and time.monotonic() - hit[0] < window_s else None

    def me(caller: TokenEntry) -> dict[str, Any]:
        return {"name": caller.name, "roles": sorted(caller.roles), "mode": plane.engine.mode(),
                "idle_timeout_s": config.console_idle_s}

    @app.get("/v1/whoami")
    def whoami(caller: TokenEntry = Depends(role(*sorted(ROLES)))) -> dict[str, Any]:
        return me(caller)

    @app.post("/v1/console/signin")
    def console_signin(caller: TokenEntry = Depends(role(*CONSOLE_ROLES))) -> dict[str, Any]:
        """The console's sign-in: who this token is, recorded as a signed ``console`` record."""
        if recent_console_record(caller.name, "signin", CONSOLE_RECORD_COALESCE_S) is None:
            console_record(caller, "signin")
        return me(caller)

    @app.post("/v1/console/signout")
    def console_signout(body: SignoutBody = SignoutBody(),
                        caller: TokenEntry = Depends(role(*CONSOLE_ROLES))) -> dict[str, Any]:
        earlier = recent_console_record(caller.name, "signout", CONSOLE_RECORD_COALESCE_S)
        if earlier is not None:
            return {"recorded": earlier}
        rec = console_record(caller, "signout", cause=body.cause)
        return {"recorded": rec["record_id"]}

    @app.get("/v1/ledger/export")
    def ledger_export(caller: TokenEntry = reader) -> StreamingResponse:
        """The whole ledger as JSON lines, each row as stored (verifiable offline with the node
        key). Recorded before the first byte, so the export lists its own record."""
        if config.export_min_interval_s > 0 and recent_console_record(caller.name, "export", config.export_min_interval_s):
            raise HTTPException(429, "one ledger export every few seconds per token; try again shortly")
        last = console_record(caller, "export")["seq"]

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

        return StreamingResponse(lines(), media_type="application/x-ndjson",
                                 headers={"Content-Disposition": 'attachment; filename="agentxdr-ledger.jsonl"',
                                          "Cache-Control": "no-store"})

    @app.get("/v1/stats")
    def stats(_c: TokenEntry = reader) -> dict[str, Any]:
        return {"mode": plane.engine.mode(),
                "catalog_version": plane.engine.catalog.version,
                "graph": type(plane.graph).__name__,
                "judge": {"enabled": bool(plane.engine.judge and plane.engine.judge.enabled),
                          "model": plane.engine.judge.model if plane.engine.judge else None},
                "alert_threshold": plane.alerter.threshold,
                "counters": {**plane.engine.counters, **plane.alerter.counters},
                "feeds": plane.feeds.stats()}

    @app.get("/v1/catalog")
    def catalog(_c: TokenEntry = reader) -> dict[str, Any]:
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

    @app.get("/console/{asset}", include_in_schema=False)
    def console_asset(asset: str):
        if asset not in CONSOLE_ASSETS:
            return JSONResponse({"error": "not_found"}, status_code=404)
        return FileResponse(console_dir / asset, media_type=CONSOLE_ASSETS[asset], headers=console_headers)

    return app
