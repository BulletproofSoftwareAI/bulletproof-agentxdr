"""The tiered detection engine.

Tier 1  deterministic policy over one event (provenance, scope, consequence,
        sink trust, credential patterns)
Tier 2  session correlation and behavioral thresholds over the graph
        (repeats, call rate per fingerprint, tainted memory, delegation cascade),
        and the delegation rules over per-session state of their own
        (``detect.delegation``: scope escalation, principal switch, cycle,
        depth, fan-out)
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
from itertools import islice
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

from ..config import mode_from_env
from ..graph import GraphStore, InMemoryGraph
from ..models import AgentEvent, Consequence, Origin, Sensitivity, SinkTrust, SpanKind
from ..privacy import DIGEST_PREFIX, METADATA_ALLOWLIST
from .catalog import Catalog
from .delegation import DEPTH_CAP, MAX_STEP_TOOLS, DelegationTracker
from .judge import Judge, Objectives

CONSEQUENTIAL = (Consequence.irreversible, Consequence.financial)
#: How the normalizer files a caller the authz broker could not verify or bind
#: (``normalizer.schema.UNVERIFIED_PREFIX``; repeated here to keep detect free of the normalizer).
UNVERIFIED_PREFIX = "unverified:"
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
    judge: Optional[dict[str, Any]] = None  # set when the judge did not see the step whole and as it was


def _shadow() -> bool:
    return mode_from_env() != "enforce"


def content_text(event: AgentEvent, *, ascii_only: bool = True) -> str:
    """Plaintext content of a raw event (non-metadata gen_ai.* values), for in-memory checks. The judge
    reads it with ``ascii_only`` False: in its own characters, also inside objects."""
    parts = []
    for k, v in event.attrs.items():
        if k.startswith("gen_ai.") and k not in METADATA_ALLOWLIST:
            parts.append(v if isinstance(v, str) else json.dumps(v, default=str, ensure_ascii=ascii_only))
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
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self.counters: dict[str, int] = defaultdict(int)
        # Delegation-graph rules (C3.1): per-session, bounded state of their own.
        self.delegation = DelegationTracker(self.counters)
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
        # The delegation rules first: they read nothing from the graph store, and run
        # (and record the step) even when a graph read below fails.
        grant = self._grant(raw)
        out: list[Detection] = self._delegation(raw, grant)
        self.delegation.observe(raw.trace_id, raw.identity.agent_id, grant, self._principal(raw))
        params = self.catalog["runaway_loop"].params
        step_key = f"{raw.identity.agent_id}|{raw.kind.value}|{raw.tool or ''}|{','.join(digests)}"
        repeats = self.graph.bump_step(raw.trace_id, step_key)
        if repeats == int(params.get("repeat_threshold", 5)):
            out.append(self._det("runaway_loop", "identical step repeated in one session",
                                 context={"repeats": repeats}))
        key = raw.fingerprint or raw.identity.agent_id
        window = int(params.get("rate_window_seconds", 60))
        now = _epoch(raw.ts)
        calls = self._calls[key]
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
        return out

    # -- delegation graph (C3.1) -------------------------------------------
    @staticmethod
    def _grant(raw: AgentEvent) -> Optional[frozenset[str]]:
        """The step's granted scope: only from a step with a token, not from the broker
        feed (whose scope is one decision's verb), and never empty."""
        if not raw.identity.token_id or raw.emitter == BROKER_EMITTER:
            return None
        tools = frozenset((raw.identity.scope or "").split())
        return tools or None

    @staticmethod
    def _principal(raw: AgentEvent) -> Optional[str]:
        return (raw.identity.principal or "").strip() or None

    def _rule(self, signal: str) -> bool:
        # A catalog without a row (an older or trimmed catalog) runs without its rule.
        return signal in self.catalog.entries

    def _delegation(self, raw: AgentEvent, grant: Optional[frozenset[str]] = None) -> list[Detection]:
        """Rules over the delegation edge a step asserts (its ``delegated_by``), within
        the step's session (see ``detect.delegation``)."""
        agent, parent, trace = raw.identity.agent_id, raw.identity.delegated_by, raw.trace_id
        if not parent or parent == agent:
            return []
        out: list[Detection] = []
        found = self.delegation.delegator_grant(trace, parent) if self._rule("delegation_scope_escalation") else None
        if found is not None and found[1] is not None:  # None: a grant too wide to judge against
            granted_by, pscope = found
            via = {"delegator": parent, **({"granted_by": granted_by} if granted_by != parent else {})}
            if raw.tool and raw.tool not in pscope:
                out.append(self._det("delegation_scope_escalation",
                                     "delegate called a tool outside its delegator's scope",
                                     context={"tool": raw.tool, **via}))
            # At most MAX_STEP_TOOLS lookups per step, however long its scope.
            widened = sorted(t for t in islice(grant or (), MAX_STEP_TOOLS) if t not in pscope)
            if widened:
                out.append(self._det("delegation_scope_escalation",
                                     "delegate holds a grant wider than its delegator's",
                                     context={"widened": widened[:20], **via}))
        principal = self._principal(raw)
        found_p = (self.delegation.delegator_principal(trace, parent)
                   if principal and self._rule("delegation_principal_switch") else None)
        if found_p is not None and not self.delegation.same_principal(found_p[1], principal):
            # Principals are people: the record names the delegator agents, never them.
            out.append(self._det("delegation_principal_switch",
                                 "delegated step acts for a different principal than its delegator",
                                 context={"delegator": parent,
                                          **({"principal_of": found_p[0]} if found_p[0] != parent else {})}))
        edge = self.delegation.edge(trace, parent, agent)
        if edge is not None and edge[0] == "cycle" and self._rule("delegation_cycle"):
            out.append(self._det("delegation_cycle", "delegation edge closes a cycle", context={"delegator": parent}))
        elif edge is not None and edge[0] == "chain" and self._rule("delegation_depth"):
            max_depth = int(self.catalog["delegation_depth"].params.get("max_depth", 4))
            if edge[1] > max_depth:
                out.append(self._det("delegation_depth", "delegation chain deeper than the limit",
                                     context={"depth": edge[1], "max_depth": max_depth,
                                              "at_least": edge[1] >= DEPTH_CAP}))
        if self._rule("delegation_fan_out"):
            params = self.catalog["delegation_fan_out"].params
            window = float(params.get("window_seconds", 60))
            count = self.delegation.fan_out(trace, parent, agent, _epoch(raw.ts),
                                            int(params.get("fan_out_threshold", 10)), window)
            if count is not None:
                out.append(self._det("delegation_fan_out", "one agent delegated to many agents in a short window",
                                     context={"delegator": parent, "delegates": count,
                                              "window_seconds": int(window)}))
        return out

    def tier3(self, raw: AgentEvent, prior: list[Detection]) -> Evaluation:
        risky = raw.consequence in CONSEQUENTIAL or any(d.severity in ("high", "medium") for d in prior)
        if not (self.judge and self.judge.enabled and risky):
            return Evaluation([])
        text = content_text(raw, ascii_only=False)
        if not text:  # every decision from the broker's feed is one: counted, not reported
            self.counters["judge_no_text"] += 1
            return Evaluation([])
        j = self.judge.judge(tool=raw.tool, origin=raw.origin.value,
                             consequence=raw.consequence.value if raw.consequence else "unlabeled",
                             objective=self.objectives.get(raw.trace_id), content=text)
        state = "not_judged" if not j.verdicts else "partly_judged" if j.why else "judged"
        contradicted = any(v.verdict == "benign" and v.reasons for v in j.verdicts)  # benign, and it names a reason
        down = j.why in ("unavailable", "time")
        self.judge_ok = not down
        for name, one in (("judged", bool(j.verdicts)), ("judge_unavailable", down), ("judge_unparseable", j.why == "unclear"),
                          ("judge_partly", state == "partly_judged"), ("judge_not_judged", state == "not_judged"),
                          ("judge_cleaned", j.cleaned), ("judge_contradicted", contradicted)):
            self.counters[name] += one
        note = ({"state": state, "cleaned": j.cleaned, "contradicted": contradicted, "unseen_chars": j.unseen, "why": j.why}
                if state != "judged" or j.cleaned or contradicted else None)
        mapping = {"injected_instruction": ("indirect_injection", "judge: injected instruction in content"),
                   "goal_drift": ("goal_drift", "judge: step does not serve the session objective"),
                   "data_exfiltration": ("exfiltration", "judge: data headed to an inappropriate sink"),
                   "credential_exposure": ("secret_in_content", "judge: credential exposure in content")}
        dets = [self._det(sig, text_, tier=3, severity=None if v.verdict == "malicious" else "medium", confidence=v.confidence)
                for v in j.verdicts if v.verdict != "benign" for reason, (sig, text_) in mapping.items()
                if reason in v.reasons and not (raw.origin == Origin.user and sig in USER_ORIGIN_SUPPRESSED)]
        return Evaluation(dets, judged=bool(j.verdicts), judge_error=down, judge=note)

    # -- entry point --------------------------------------------------------
    def evaluate(self, raw: AgentEvent, stored: Optional[AgentEvent] = None) -> Evaluation:
        stored = stored or raw
        text = content_text(raw)
        if raw.origin == Origin.user and text:
            self.objectives.observe(raw.trace_id, content_text(raw, ascii_only=False))
        digests = content_digests(stored)
        dets = self.tier1(raw, text) + self.tier2(raw, stored, digests)
        t3 = self.tier3(raw, dets)
        dets = merge_detections(dets + t3.detections)
        if any(d.severity == "high" for d in dets):
            self.graph.flag_agent(raw.identity.agent_id)
        return Evaluation(dets, judged=t3.judged, judge_error=t3.judge_error, judge=t3.judge)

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
