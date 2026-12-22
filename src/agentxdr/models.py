"""The canonical agent-event: AgentXDR's normalized telemetry record.

Distributed-tracing shaped (a task is a trace, a step is a span), anchored on
the OpenTelemetry GenAI conventions, and extended with the four fields
detection needs and plain observability omits: identity & delegation,
provenance, consequence class, and integrity.

Attributes under `attrs` carry the raw `gen_ai.*` keys through unchanged so the
record stays portable to any OTel/OpenInference backend.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class SpanKind(str, Enum):
    session = "session"
    plan = "plan"
    reason = "reason"
    llm = "llm"
    tool_call = "tool_call"
    tool_result = "tool_result"
    memory_read = "memory_read"
    memory_write = "memory_write"
    retrieval = "retrieval"
    a2a = "a2a"


class Origin(str, Enum):
    """Where the instruction behind this step came from. The field that makes
    indirect prompt injection detectable."""

    user = "user"
    tool_content = "tool_content"
    unknown = "unknown"


class Consequence(str, Enum):
    """Drives the fail-open vs fail-closed decision in Respond.

    An event the emitter did not label carries no consequence (``None``). It is
    never assumed to be ``read_only``: in enforce mode an unlabeled tool call is
    held for a verdict, the same as an irreversible one (DEC-07)."""

    read_only = "read_only"
    reversible = "reversible"
    irreversible = "irreversible"
    financial = "financial"


class Identity(BaseModel):
    agent_id: str = Field(description="Non-human identity of the acting agent")
    principal: Optional[str] = Field(default=None, description="Human principal it acts for")
    token_id: Optional[str] = Field(default=None, description="AAB capability/token id")
    scope: Optional[str] = Field(default=None, description="Granted scope on that token (space-separated tools/verbs)")
    delegated_by: Optional[str] = Field(default=None, description="Agent that delegated this work (A2A parent)")
    agent_class: Optional[str] = Field(
        default=None, description="Agent class the broker bound the caller's key to (broker feed only)")


class SinkTrust(str, Enum):
    trusted = "trusted"
    untrusted = "untrusted"


class Sensitivity(str, Enum):
    public = "public"
    internal = "internal"
    sensitive = "sensitive"
    secret = "secret"


class AgentEvent(BaseModel):
    trace_id: str
    span_id: str
    parent_span_id: Optional[str] = None
    ts: str
    kind: SpanKind
    identity: Identity
    origin: Origin = Origin.unknown
    consequence: Optional[Consequence] = Field(
        default=None, description="Consequence class the emitter labeled; None = unlabeled (never read_only by default)")
    tool: Optional[str] = None
    sink_trust: Optional[SinkTrust] = Field(default=None, description="Trust of the destination this step sends data to")
    data_sensitivity: Optional[Sensitivity] = Field(default=None, description="Highest sensitivity of data the step handles")
    fingerprint: Optional[str] = Field(default=None, description="Agent/prompt/model fingerprint that keys behavioral baselines")
    memory_ids: Optional[list[str]] = Field(
        default=None, description="Ids of the memories a memory step wrote or read (bulletproof.memory_ids); ids only")
    attrs: dict[str, Any] = Field(default_factory=dict, description="Raw gen_ai.* attributes")
    emitter: str = Field(description="Who produced this record (never the agent itself)")
    # In memory only, for the hold rule and the node's own report.
    unsaid_tool_call: bool = Field(default=False, exclude=True, description="Names a tool; its kind is missing or unknown")
    unread: list[str] = Field(default_factory=list, exclude=True, description="Fields whose value is none of ours")

    def to_canonical(self) -> dict[str, Any]:
        """A plain dict safe for the canonical encoder (no floats, enums as str)."""
        return self.model_dump(mode="json", exclude_none=True)
