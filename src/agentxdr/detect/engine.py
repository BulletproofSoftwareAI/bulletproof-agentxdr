"""The tiered detection engine.

Tier 1  deterministic policy over one event (provenance, scope, consequence,
        sink trust, credential patterns)
Tier 2  session correlation and behavioral thresholds over the graph
        (repeats, call rate per fingerprint, tainted memory, delegation cascade,
        and the delegation-graph rules: scope escalation, principal switch,
        cycle, depth, fan-out)
Tier 3  local LLM judge, only on high-consequence or already-flagged steps

Each detection comes from the versioned catalog (``catalog.yaml``), so its
severity, framework mapping and response hint are content, not code. The
engine is shadow-by-default: it records what it WOULD flag.

Plaintext boundary: ``evaluate`` receives the raw event (with plaintext
content) and the stored, minimized event. Plaintext is read here, in memory,
for credential patterns and the judge; every Detection it emits carries fixed
notes, enum reasons, ids and digests only.
"""

from __future__ import annotations

import json
import re
import time
from collections import OrderedDict, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

from ..config import _env
from ..graph import GraphStore, InMemoryGraph
from ..models import AgentEvent, Consequence, Origin, Sensitivity, SinkTrust, SpanKind
from ..privacy import DIGEST_PREFIX, METADATA_ALLOWLIST
from .catalog import Catalog
from .judge import Judge, Objectives

CONSEQUENTIAL = (Consequence.irreversible, Consequence.financial)
#: How the normalizer files a caller the authz broker could not verify or bind
#: (``normalizer.schema.UNVERIFIED_PREFIX``; repeated here to keep detect free of the normalizer).
UNVERIFIED_PREFIX = "unverified:"
#: Bounds on the per-node delegation state (least recently seen entries are dropped).
MAX_AGENTS = 100_000
MAX_EDGES = 200_000
MAX_DELEGATORS = 10_000
MAX_DELEGATES_TRACKED = 256  # also the largest fan_out_threshold the catalog accepts
#: The broker feed's emitter. Its steps carry one decision's verb as ``scope``, not the
#: agent's grant, so they never set or widen a delegator's known scope.
BROKER_EMITTER = "authz-broker"
RANK = {"low": 0, "medium": 1, "high": 2}
# Judge verdicts that only make sense for content the user did not write: a
# user's own instruction cannot be an injection, and a user redirecting the
# session is not drift. Dropped when the step's origin is ``user``; kept when the
# origin is ``tool_content`` or unknown/missing (fail closed).
USER_ORIGIN_SUPPRESSED = frozenset({"indirect_injection", "goal_drift"})

# Credential shapes. Only the pattern NAME is ever recorded.
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "assigned_secret": re.compile(r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|token)\s*[:=]\s*['\"]?[^\s'\"]{8,}"),
}


@dataclass
class Detection:
    signal: str          # catalog id
    severity: str        # low | medium | high
    maps_to: str         # framework reference, from the catalog
    note: str            # fixed text from code, never content
    tier: int = 1
    catalog_version: int = 0
    confidence: Optional[int] = None
    context: dict[str, Any] = field(default_factory=dict)  # ids / pattern names only
    tiers: list[int] = field(default_factory=list)  # every tier that raised this signal on the step


@dataclass
class Evaluation:
    detections: list[Detection]
    judged: bool = False
    judge_error: bool = False


def _shadow() -> bool:
    return _env("MODE", "shadow").lower() != "enforce"


def content_text(event: AgentEvent) -> str:
    """Plaintext content of a raw event (non-metadata gen_ai.* values), for in-memory checks."""
    parts = []
    for k, v in event.attrs.items():
        if k.startswith("gen_ai.") and k not in METADATA_ALLOWLIST:
            parts.append(v if isinstance(v, str) else json.dumps(v, default=str))
    return "\n".join(parts)


def content_digests(stored: AgentEvent) -> list[str]:
    return sorted(v for v in stored.attrs.values() if isinstance(v, str) and v.startswith(DIGEST_PREFIX))


def _epoch(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return time.time()


class Engine:
    def __init__(self, catalog: Optional[Catalog] = None, graph: Optional[GraphStore] = None,
                 judge: Optional[Judge] = None, objectives: Optional[Objectives] = None):
        self.catalog = catalog or Catalog.load()
        self.graph: GraphStore = graph or InMemoryGraph()
        self.judge = judge
        self.objectives = objectives or Objectives()
        self._calls: OrderedDict[str, deque[float]] = OrderedDict()  # bounded: MAX_AGENTS keys
        # Delegation state, per node and bounded: each agent's last granted scope and
        # principal within a session, the delegation edges seen, each delegator's recent
        # delegates, and when its fan-out last fired.
        self._agents: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._edges: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._delegates: OrderedDict[str, OrderedDict[str, float]] = OrderedDict()
        self._fan_out_fired: OrderedDict[str, float] = OrderedDict()
        self.counters: dict[str, int] = defaultdict(int)
        self.judge_ok: Optional[bool] = None  # outcome of the last judge call (None: not called yet)

    # -- helpers ----------------------------------------------------------
    def _det(self, signal: str, note: str, *, tier: Optional[int] = None,
             severity: Optional[str] = None, **extra) -> Detection:
        e = self.catalog[signal]
        return Detection(signal=signal, severity=severity or e.severity, maps_to=e.maps_to,
                         note=note, tier=tier or e.tier, catalog_version=self.catalog.version, **extra)

    # -- tiers ------------------------------------------------------------
    def tier1(self, raw: AgentEvent, text: str) -> list[Detection]:
        out: list[Detection] = []
        consequential = raw.consequence in CONSEQUENTIAL
        if raw.origin == Origin.tool_content and consequential:
            out.append(self._det("indirect_injection", "consequential action sourced from tool content"))
        if raw.identity.token_id is None and consequential:
            out.append(self._det("unauthorized_action", "no capability token on a consequential action"))
        scope = (raw.identity.scope or "").split()
        if raw.identity.token_id and scope and raw.tool and raw.tool not in scope:
            out.append(self._det("scope_violation", "tool outside the token's granted scope",
                                 context={"tool": raw.tool}))
        parent = raw.identity.delegated_by
        if (parent and parent != raw.identity.agent_id and parent.startswith(UNVERIFIED_PREFIX)
                and self._rule("unverified_delegator")):
            out.append(self._det("unverified_delegator", "step delegated by an identity the broker did not verify",
                                 context={"delegator": parent}))
        if raw.sink_trust == SinkTrust.untrusted and raw.data_sensitivity in (Sensitivity.sensitive, Sensitivity.secret):
            out.append(self._det("exfiltration", "sensitive data to an untrusted sink"))
        if text:
            hits = sorted(name for name, rx in SECRET_PATTERNS.items() if rx.search(text))
            if hits:
                out.append(self._det("secret_in_content", "credential pattern in content",
                                     context={"patterns": hits}))
        return out

    def tier2(self, raw: AgentEvent, stored: AgentEvent, digests: list[str]) -> list[Detection]:
        out: list[Detection] = []
        params = self.catalog["runaway_loop"].params
        step_key = f"{raw.identity.agent_id}|{raw.kind.value}|{raw.tool or ''}|{','.join(digests)}"
        repeats = self.graph.bump_step(raw.trace_id, step_key)
        if repeats == int(params.get("repeat_threshold", 5)):
            out.append(self._det("runaway_loop", "identical step repeated in one session",
                                 context={"repeats": repeats}))
        key = raw.fingerprint or raw.identity.agent_id
        window = int(params.get("rate_window_seconds", 60))
        now = _epoch(raw.ts)
        calls = self._calls.get(key)
        if calls is None:
            calls = deque()
        self._lru_put(self._calls, key, calls, MAX_AGENTS)
        calls.append(now)
        while calls and now - calls[0] > window:
            calls.popleft()
        if len(calls) == int(params.get("rate_threshold", 30)):
            out.append(self._det("runaway_loop", "call rate above threshold for this fingerprint",
                                 context={"calls": len(calls), "window_seconds": window}))
        if raw.kind == SpanKind.memory_write and raw.origin == Origin.tool_content and digests:
            self.graph.mark_tainted(digests)
            out.append(self._det("memory_poisoning", "memory write sourced from tool content",
                                 severity="medium"))
        if raw.kind == SpanKind.memory_read and digests and self.graph.any_tainted(digests):
            out.append(self._det("memory_poisoning", "memory read recalls a tool-sourced write"))
        if raw.consequence in CONSEQUENTIAL:
            ancestors = self.graph.flagged_ancestors(raw.identity.agent_id)
            if ancestors:
                out.append(self._det("multi_agent_cascade",
                                     "consequential step downstream of a flagged agent",
                                     context={"flagged_ancestors": ancestors}))
        out += self._delegation(raw)
        self._remember_agent(raw)
        return out

    # -- delegation graph (C3.1) -------------------------------------------
    @staticmethod
    def _lru_put(store: OrderedDict, key: Any, value: Any, cap: int) -> None:
        store[key] = value
        store.move_to_end(key)
        while len(store) > cap:
            store.popitem(last=False)

    @staticmethod
    def _grant(raw: AgentEvent) -> Optional[frozenset[str]]:
        """The step's granted scope: only from a step with a token, not from the broker
        feed (whose scope is one decision's verb), and never empty."""
        if not raw.identity.token_id or raw.emitter == BROKER_EMITTER:
            return None
        tools = frozenset((raw.identity.scope or "").split())
        return tools or None

    def _remember_agent(self, raw: AgentEvent) -> None:
        """Keep the agent's latest grant and principal in this session. Keyed by session:
        one agent serving two people or two tasks at once has a grant and a principal per
        session, and a delegate is compared with its delegator in the same session."""
        key = (raw.trace_id, raw.identity.agent_id)
        info = dict(self._agents.get(key) or {})
        grant = self._grant(raw)
        if grant is not None:
            info["scope"] = grant
        if raw.identity.principal:
            info["principal"] = raw.identity.principal
        if info:
            self._lru_put(self._agents, key, info, MAX_AGENTS)

    def _rule(self, signal: str) -> bool:
        # A catalog without a row (an older or trimmed catalog) runs without its rule.
        return signal in self.catalog.entries

    def _delegation(self, raw: AgentEvent) -> list[Detection]:
        """Rules over the delegation edge a step asserts (its ``delegated_by``)."""
        agent, parent = raw.identity.agent_id, raw.identity.delegated_by
        if not parent or parent == agent:
            return []
        out: list[Detection] = []
        delegator = self._agents.get((raw.trace_id, parent)) or {}
        pscope = delegator.get("scope")
        if pscope is not None and self._rule("delegation_scope_escalation"):
            if raw.tool and raw.tool not in pscope:
                out.append(self._det("delegation_scope_escalation",
                                     "delegate called a tool outside its delegator's scope",
                                     context={"tool": raw.tool, "delegator": parent}))
            widened = sorted((self._grant(raw) or frozenset()) - pscope)
            if widened:
                out.append(self._det("delegation_scope_escalation",
                                     "delegate holds a grant wider than its delegator's",
                                     context={"widened": widened[:20], "delegator": parent}))
        pprincipal = delegator.get("principal")
        if (pprincipal and raw.identity.principal and raw.identity.principal != pprincipal
                and self._rule("delegation_principal_switch")):
            # Principals are people: the record names the delegator agent, never them.
            out.append(self._det("delegation_principal_switch",
                                 "delegated step acts for a different principal than its delegator",
                                 context={"delegator": parent}))
        out += self._new_edge(parent, agent)
        out += self._fan_out(parent, agent, _epoch(raw.ts))
        return out

    def _new_edge(self, parent: str, agent: str) -> list[Detection]:
        """Cycle and depth, once per new edge (add_event has already put it in the graph).
        A graph error never breaks ingest: it is counted, and the edge is looked at again
        on its next step."""
        edge = (parent, agent)
        if edge in self._edges or not (self._rule("delegation_cycle") or self._rule("delegation_depth")):
            return []
        try:
            above = self.graph.ancestors(parent)   # who delegated to the delegator, transitively
            below = self.graph.descendants(agent)  # who the delegate delegated to, transitively
        except Exception:  # noqa: BLE001 - fail open: detection must not stop ingest
            self.counters["graph_errors"] += 1
            return []
        self._lru_put(self._edges, edge, None, MAX_EDGES)
        if agent in above:
            # The delegate already (transitively) delegates to its delegator: this edge
            # closes the loop. Edges into an agent that is merely on some loop do not.
            if self._rule("delegation_cycle"):
                return [self._det("delegation_cycle", "delegation edge closes a cycle",
                                  context={"delegator": parent})]
            return []
        if not self._rule("delegation_depth"):
            return []
        # The longest chain through this edge, whichever end of it arrived first
        # (a child's span often arrives before its parent's).
        depth = max(above.values(), default=0) + 1 + max(below.values(), default=0)
        max_depth = int(self.catalog["delegation_depth"].params.get("max_depth", 4))
        if depth > max_depth:
            return [self._det("delegation_depth", "delegation chain deeper than the limit",
                              context={"depth": depth, "max_depth": max_depth})]
        return []

    def _fan_out(self, parent: str, agent: str, now: float) -> list[Detection]:
        """Distinct delegates of one delegator within the window; fires at most once per
        window per delegator. Entries more than a window away from this step's time in
        either direction are dropped, so a step stamped far in the future cannot pin them."""
        if not self._rule("delegation_fan_out"):
            return []
        params = self.catalog["delegation_fan_out"].params
        window = float(params.get("window_seconds", 60))
        threshold = int(params.get("fan_out_threshold", 10))
        delegates = self._delegates.get(parent)
        if delegates is None:
            delegates = OrderedDict()
        for child, seen in list(delegates.items()):
            if abs(now - seen) > window:
                del delegates[child]
        was_new = agent not in delegates
        self._lru_put(delegates, agent, now, MAX_DELEGATES_TRACKED)
        self._lru_put(self._delegates, parent, delegates, MAX_DELEGATORS)
        last = self._fan_out_fired.get(parent)
        if was_new and len(delegates) >= threshold and (last is None or abs(now - last) > window):
            self._lru_put(self._fan_out_fired, parent, now, MAX_DELEGATORS)
            return [self._det("delegation_fan_out", "one agent delegated to many agents in a short window",
                              context={"delegator": parent, "delegates": len(delegates),
                                       "window_seconds": int(window)})]
        return []

    def tier3(self, raw: AgentEvent, text: str, prior: list[Detection]) -> Evaluation:
        risky = raw.consequence in CONSEQUENTIAL or any(d.severity in ("high", "medium") for d in prior)
        if not (self.judge and self.judge.enabled and text and risky):
            return Evaluation([])
        try:
            v = self.judge.judge(tool=raw.tool, origin=raw.origin.value, consequence=raw.consequence.value if raw.consequence else "unlabeled",
                                 objective=self.objectives.get(raw.trace_id), content=text)
        except Exception:  # noqa: BLE001 - fail-open: the judge never blocks ingest
            self.counters["judge_unavailable"] += 1
            self.judge_ok = False
            return Evaluation([], judged=False, judge_error=True)
        self.judge_ok = True
        self.counters["judged"] += 1
        if v is None:
            self.counters["judge_unparseable"] += 1
            return Evaluation([], judged=True)
        if v.verdict == "benign":
            return Evaluation([], judged=True)
        sev = None if v.verdict == "malicious" else "medium"
        mapping = {"injected_instruction": ("indirect_injection", "judge: injected instruction in content"),
                   "goal_drift": ("goal_drift", "judge: step does not serve the session objective"),
                   "data_exfiltration": ("exfiltration", "judge: data headed to an inappropriate sink"),
                   "credential_exposure": ("secret_in_content", "judge: credential exposure in content")}
        dets = [self._det(sig, note, tier=3, severity=sev, confidence=v.confidence)
                for reason, (sig, note) in mapping.items()
                if reason in v.reasons and not (raw.origin == Origin.user and sig in USER_ORIGIN_SUPPRESSED)]
        return Evaluation(dets, judged=True)

    # -- entry point --------------------------------------------------------
    def evaluate(self, raw: AgentEvent, stored: Optional[AgentEvent] = None) -> Evaluation:
        stored = stored or raw
        text = content_text(raw)
        if raw.origin == Origin.user and text:
            self.objectives.observe(raw.trace_id, text)
        digests = content_digests(stored)
        dets = self.tier1(raw, text) + self.tier2(raw, stored, digests)
        t3 = self.tier3(raw, text, dets)
        dets = merge_detections(dets + t3.detections)
        if any(d.severity == "high" for d in dets):
            self.graph.flag_agent(raw.identity.agent_id)
        return Evaluation(dets, judged=t3.judged, judge_error=t3.judge_error)

    def mode(self) -> str:
        return "shadow" if _shadow() else "enforce"


def merge_detections(dets: list[Detection]) -> list[Detection]:
    """One detection per signal per step: when several tiers (or rules) raise the
    same signal, keep the highest severity and confidence, every tier and note."""
    merged: dict[str, Detection] = {}
    for d in dets:
        m = merged.get(d.signal)
        if m is None:
            merged[d.signal] = Detection(**{**asdict(d), "tiers": sorted({*d.tiers, d.tier})})
            continue
        if RANK.get(d.severity, 0) > RANK.get(m.severity, 0):
            m.severity = d.severity
        if d.confidence is not None:
            m.confidence = max(m.confidence or 0, d.confidence)
        if d.note not in m.note.split("; "):
            m.note = f"{m.note}; {d.note}"
        m.tiers = sorted({*m.tiers, *d.tiers, d.tier})
        m.tier = m.tiers[0]
        m.context = {**m.context, **d.context}
    return list(merged.values())


def detection_dict(d: Detection) -> dict[str, Any]:
    out = asdict(d)
    return {k: v for k, v in out.items() if v is not None and v != {}}
