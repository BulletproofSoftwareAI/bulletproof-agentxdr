"""Map OpenTelemetry GenAI spans and event-router events to AgentEvents.

The OTel GenAI operation name maps to a span kind; the `gen_ai.*` attributes
pass through unchanged on `attrs`. Identity, provenance and consequence are
lifted from the suite's own extension attributes (`bulletproof.*`) when the
emitter sets them, and default conservatively when it does not: a missing
origin is ``unknown`` and a missing consequence stays unset (unlabeled), never
``read_only``. An unknown origin or consequence value is refused, as is a
malformed ``bulletproof.memory_ids`` (the ids a memory step names).
"""

from __future__ import annotations

import json
from typing import Any, Callable

from .._core.ids import new_id
from .._core.wire import RouterEvent
from ..models import AgentEvent, Consequence, Identity, Origin, Sensitivity, SinkTrust, SpanKind

# The broker's binding deny (authz-broker `attribution.BINDING_REASON`) and the
# details under it where the identity was never tied to the class it named
# (`attribution.UNBOUND_DETAILS`; the same strings in every broker release). The
# reason's other details are a bound identity denied only for its version.
BROKER_BINDING_REASON = "identity not bound to agent class"
BROKER_UNBOUND_DETAILS = (
    "agent class is not enrolled in policy",
    "verified identity is not bound to this agent class",
    "agent card attests a different agent class",
)
# A bound identity naming an agent_instance that another identity owns (broker
# releases after 0.3.1). The class claim held; the instance name is not the
# caller's, so the step is filed under unverified:<instance>.
BROKER_INSTANCE_OWNED_DETAIL = "agent_instance is bound to another identity"
UNVERIFIED_PREFIX = "unverified:"
# Bounds on `bulletproof.memory_ids` (the ids a memory step names). 1000 is also the
# most ids one memory rollback takes.
MAX_MEMORY_IDS = 1000
MAX_MEMORY_ID_LEN = 128


def broker_attributable(record: dict[str, Any]) -> bool:
    """True unless the broker recorded that the decision's principal claim did not hold.

    The same rule as authz-broker `attribution.attributable`: the identity proof
    did not verify, or it verified but is not bound to the class it named. A
    ``did:key`` costs nothing to make, so a verified but unbound proof can name
    any agent.
    """
    principal = record.get("principal")
    identity = principal.get("identity") if isinstance(principal, dict) else None
    if isinstance(identity, dict) and identity.get("verified") is False:
        return False
    return not (record.get("reason") == BROKER_BINDING_REASON and record.get("detail") in BROKER_UNBOUND_DETAILS)

# OTel GenAI operation name -> our span kind.
_OTEL_OP_KIND = {
    "chat": SpanKind.llm,
    "text_completion": SpanKind.llm,
    "generate_content": SpanKind.llm,
    "embeddings": SpanKind.retrieval,
    "execute_tool": SpanKind.tool_call,
    "invoke_agent": SpanKind.a2a,
    "create_agent": SpanKind.session,
}


def _identity(attrs: dict[str, Any]) -> Identity:
    return Identity(
        agent_id=str(attrs.get("gen_ai.agent.id") or attrs.get("bulletproof.agent_id") or "unknown"),
        principal=attrs.get("bulletproof.principal"),
        token_id=attrs.get("bulletproof.token_id"),
        scope=attrs.get("bulletproof.scope"),
        delegated_by=attrs.get("bulletproof.delegated_by"),
    )


def _norm(value: Any) -> Any:
    """How every compared value is read: capitals and spaces at the edges do not matter."""
    return value.strip().lower() if isinstance(value, str) else value


def _read(enum, value: Any, name: str, unread: list[str]):
    """The value of a compared field, None for none. One that is not ours is None too, and its field's
    name goes on ``unread``, so that the node reports it."""
    value = _norm(value)
    if value is None or value == "":
        return None
    try:
        return enum(value)
    except ValueError:
        if name not in unread:
            unread.append(name)
        return None


def _label(enum, name: str, attrs: dict[str, Any], unread: list[str], *, plain: bool):
    """The label ``name``, None when the emitter set none: unlabeled is not read-only, because that would
    fail open on exactly the calls nobody classified.

    A router payload (``plain``) may name it with and without `bulletproof.`; of two that contradict each
    other the stricter one counts. An unknown origin or consequence under the documented name raises (the
    caller's error, refused at ingest); any other unknown value is no label."""
    found = []
    for i, key in enumerate([name, f"bulletproof.{name}"] if plain else [f"bulletproof.{name}"]):
        if i == 0 and enum in (Origin, Consequence) and key in attrs and (enum is Origin or attrs[key] is not None):
            found.append(enum(_norm(attrs[key])))
        else:
            found.append(_read(enum, attrs.get(key), name, unread))
    # Each enum lists the stricter values later, except that origin has tool_content before unknown.
    return max((v for v in found if v is not None), default=None,
               key=lambda v: (v == Origin.tool_content, list(enum).index(v)))


def _memory_ids(value: Any) -> list[str] | None:
    """``bulletproof.memory_ids``: the ids of the memories a memory step wrote or read.

    One id as a string, or a list of 1 to MAX_MEMORY_IDS ids; each a printable string
    of at most MAX_MEMORY_ID_LEN characters with no surrounding spaces. Duplicates are
    kept once, in order. Anything else is refused (the caller's error), like an
    unknown origin: a memory rollback retires exactly these ids, so a list that was
    cut or cleaned up here would retire something other than what the step named.
    """
    if value is None:
        return None
    ids = [value] if isinstance(value, str) else value
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_MEMORY_IDS:
        raise ValueError(f"bulletproof.memory_ids: one id or a list of 1 to {MAX_MEMORY_IDS} ids")
    for i in ids:
        if (not isinstance(i, str) or not 1 <= len(i) <= MAX_MEMORY_ID_LEN or not i.isprintable()
                or i != i.strip()):
            raise ValueError(f"bulletproof.memory_ids: each id is a printable string of 1 to "
                             f"{MAX_MEMORY_ID_LEN} characters")
    return list(dict.fromkeys(ids))


def _extensions(attrs: dict[str, Any], labels: dict[str, Any], unread: list[str], *, plain: bool) -> dict[str, Any]:
    """The labels (read from ``labels``) and the suite's other `bulletproof.*` detection fields."""
    model = attrs.get("gen_ai.response.model") or attrs.get("gen_ai.request.model")
    fingerprint = attrs.get("bulletproof.fingerprint")
    if not fingerprint and model:
        fingerprint = f"{attrs.get('gen_ai.agent.id') or attrs.get('bulletproof.agent_id') or 'unknown'}@{model}"
    return {
        "origin": _label(Origin, "origin", labels, unread, plain=plain) or Origin.unknown,
        "consequence": _label(Consequence, "consequence", labels, unread, plain=plain),
        "sink_trust": _label(SinkTrust, "sink_trust", labels, unread, plain=plain),
        "data_sensitivity": _label(Sensitivity, "data_sensitivity", labels, unread, plain=plain),
        "unread": unread,
        "fingerprint": fingerprint,
        "memory_ids": _memory_ids(attrs.get("bulletproof.memory_ids")),
    }


def from_otel_span(span: dict[str, Any], emitter: str = "otel") -> AgentEvent:
    """Map one OTel GenAI span (as a dict of name/attributes/context) to an AgentEvent."""
    attrs: dict[str, Any] = dict(span.get("attributes", {}))
    op = _norm(attrs.get("gen_ai.operation.name")) or ""
    kind = _OTEL_OP_KIND.get(op)
    unread = ["gen_ai.operation.name"] if op and kind is None else []
    ctx = span.get("context", {})
    if not isinstance(ctx, dict):
        raise TypeError("a span's context must be an object")
    return AgentEvent(
        trace_id=str(ctx.get("trace_id") or span.get("trace_id") or new_id("trc")),
        span_id=str(ctx.get("span_id") or span.get("span_id") or new_id("spn")),
        parent_span_id=ctx.get("parent_span_id") or span.get("parent_span_id"),
        ts=str(span.get("start_time") or span.get("timestamp") or ""),
        kind=kind or SpanKind.reason,
        unsaid_tool_call=kind is None and bool(attrs.get("gen_ai.tool.name")),
        identity=_identity(attrs),
        tool=attrs.get("gen_ai.tool.name"),
        attrs={k: v for k, v in attrs.items() if k.startswith("gen_ai.")},
        emitter=emitter,
        **_extensions(attrs, attrs, unread, plain=False),
    )


def from_router_event(event: RouterEvent) -> AgentEvent:
    """Map a `bulletproof-event-router` event (e.g. from the broker feed) to an AgentEvent."""
    # Router payloads use plain keys (`origin`, `tool`); the labels may be spelled `bulletproof.*` too.
    p = {**{f"bulletproof.{k}": v for k, v in event.payload.items()
            if not k.startswith(("bulletproof.", "gen_ai."))}, **event.payload}
    unread: list[str] = []
    kind = _read(SpanKind, p.get("kind") or p.get("span_kind"), "kind", unread)
    tool = p.get("tool") or p.get("verb")
    return AgentEvent(
        trace_id=str(event.correlation_id or p.get("trace_id") or new_id("trc")),
        span_id=str(p.get("span_id") or new_id("spn")),
        parent_span_id=p.get("parent_span_id"),
        ts=event.timestamp,
        kind=kind or SpanKind.reason,
        unsaid_tool_call=kind is None and bool(tool),
        identity=_identity(p),
        tool=tool,
        attrs={k: v for k, v in p.items() if k.startswith("gen_ai.")},
        emitter=event.source,
        **_extensions(p, event.payload, unread, plain=True),
    )


def from_routing_row(row: dict[str, Any]) -> AgentEvent:
    """Map one event-router routing-log row (``GET /events``) to an AgentEvent.

    The routing log keeps the event's category, type, correlation id, time and
    payload, but not its ``source``; the emitter is recorded as event-router,
    the service that logged it (never the agent).
    """
    raw = row.get("payload_json")
    payload = json.loads(raw) if isinstance(raw, str) and raw else {}
    if not isinstance(payload, dict):
        raise ValueError("routing-log payload is not an object")
    event = from_router_event(RouterEvent(category=row["category"], type=row["type"], source="event-router",
                                          timestamp=row["timestamp"], correlation_id=row.get("correlation_id"),
                                          payload=payload))
    # The log holds every sender's events, and `kind` is an ordinary word.
    event.unread = [name for name in event.unread if name != "kind"]
    return event


def is_foreign_row(row: dict[str, Any]) -> bool:
    """For a routing-log row :func:`from_routing_row` refused: True when it is a sound event of another
    sender, which uses one of our field names for something else or carries no object.

    False for a broken row (it does not parse, or holds characters no record can carry) and for a step
    with a wrong value: one that names a step kind or uses the suite's own ``bulletproof.*`` or
    ``gen_ai.*`` keys."""
    try:
        raw = row.get("payload_json")
        payload = json.loads(raw) if isinstance(raw, str) and raw else {}
        json.dumps([row, payload], ensure_ascii=False).encode()
        if not all(isinstance(row[k], str) for k in ("category", "type", "timestamp")):
            return False
    except (ValueError, TypeError, LookupError, RecursionError):
        return False
    if not isinstance(payload, dict):
        return True
    kinds = {k.value for k in SpanKind}
    return not (any(k.startswith(("bulletproof.", "gen_ai.")) for k in payload)
                or any(_norm(payload.get(k)) in kinds for k in ("kind", "span_kind") if isinstance(payload.get(k), str)))


def from_broker_record(record: dict[str, Any],
                       agent_of: Callable[[str], str | None] | None = None) -> AgentEvent | None:
    """Map one authz-broker ledger record (``GET /v1/feed``) to an AgentEvent.

    Only ``decision`` records are agent steps; ``control`` and ``observation``
    records return None. Each decision is a tool call by the agent instance it
    names, so a session is one agent instance's decisions in order. Every
    decision went through the broker's authority check, so it carries a token
    (the decision id) scoped to its own verb. A tainted request is treated as
    coming from tool content; otherwise origin is unknown. An amount makes a
    step financial; otherwise the consequence is the caller's
    ``context.consequence`` label when the broker recorded one, and unlabeled
    (not read-only) when it did not. When the broker ran its AgentXDR hold
    check, the record's ``hold`` carries the sink trust and the data
    sensitivity it sent (mapped by the broker's policy), and those are used.
    ``agent_of`` maps a decision id to the agent instance that made it, so the
    delegating agent of a chained decision can be named (unknown parents are left
    unset).

    The principal is what the caller claimed. When the broker recorded that the
    claim did not hold (see :func:`broker_attributable`), anyone could have named
    any agent, so the step is filed under ``unverified:<claimed instance>``, never
    under the agent it names, and its claimed class and version do not become a
    baseline fingerprint. A bound identity denied only for its version keeps its
    instance, but its version is unattested, so it adds no fingerprint either. A
    bound identity naming another identity's instance is filed under
    ``unverified:<instance>`` too, so it never lands in that instance's session;
    its class claim held, so it keeps its class (and can be contained) but adds
    no fingerprint.
    """
    if record.get("kind") != "decision":
        return None
    principal = record.get("principal") or {}
    if not isinstance(principal, dict):
        raise ValueError("broker record principal is not an object")
    action = record.get("action") or {}
    resource = record.get("resource") or {}
    context = record.get("context") or {}
    chain = record.get("delegation_chain") or []
    instance = str(principal.get("agent_instance") or principal.get("agent_class") or "unknown")
    agent_class = principal.get("agent_class")
    unpinned = False  # True: keep the class, but add no baseline fingerprint
    if not broker_attributable(record):
        if not instance.startswith(UNVERIFIED_PREFIX):
            instance = UNVERIFIED_PREFIX + instance
        agent_class = None
    elif record.get("reason") == BROKER_BINDING_REASON and record.get("detail") == BROKER_INSTANCE_OWNED_DETAIL:
        # The class claim held (the key is bound to it), so the class stays and a
        # bound key probing other agents' names can be contained; the instance
        # was someone else's, and the step adds no fingerprint.
        if not instance.startswith(UNVERIFIED_PREFIX):
            instance = UNVERIFIED_PREFIX + instance
        unpinned = True
    elif record.get("reason") == BROKER_BINDING_REASON:
        agent_class = None
    verb = action.get("verb")
    parent = str(chain[-1]) if chain else None
    # When the broker ran its AgentXDR hold check it records what it sent about
    # the data flow; that is what lets the exfiltration rule see a broker step.
    hold = record.get("hold") if isinstance(record.get("hold"), dict) else {}
    sensitivity = hold.get("data_sensitivity") if "data_sensitivity" in hold else resource.get("classification")
    delegated_by = agent_of(parent) if (parent and agent_of) else None
    unread: list[str] = []
    return AgentEvent(
        trace_id=f"aab:{instance}",
        span_id=str(record["decision_id"]),
        parent_span_id=parent,
        ts=str(record["ts"]),
        kind=SpanKind.tool_call,
        identity=Identity(agent_id=instance, token_id=str(record["decision_id"]), scope=verb,
                          delegated_by=delegated_by, agent_class=agent_class),
        origin=Origin.tool_content if context.get("tainted") else Origin.unknown,
        consequence=(Consequence.financial if context.get("amount") is not None
                     else _read(Consequence, context.get("consequence"), "consequence", unread)),
        tool=verb,
        sink_trust=_read(SinkTrust, hold.get("sink_trust"), "sink_trust", unread),
        # A resource's classification is the policy's own word, so another one is no fault.
        data_sensitivity=_read(Sensitivity, sensitivity, "data_sensitivity", unread if "data_sensitivity" in hold else []),
        fingerprint=f"{agent_class}@{principal.get('agent_version')}" if agent_class and not unpinned else None,
        emitter="authz-broker",
        unread=unread,
    )
