"""Hold: which steps wait for a verdict before they may proceed (DEC-07).

The PRD's response ADR makes the fail stance a property of the consequence
class: irreversible, financial and exfiltration steps are inline and
fail-closed (held until a verdict returns); read-only steps are out-of-band
and fail-open. A tool call the emitter did not label is held too, the same as
an irreversible one: nobody has said it is safe, so treating it as read-only
would fail open on exactly the calls nobody classified.

This module only decides. AgentXDR is the brain, the broker is the hand: the
disposition is returned to the ingesting caller and recorded in the ledger,
and the policy enforcement point is what actually holds the action.

Only an inline ingest can hold: the caller is waiting on the response and can
act on it. A step pulled from a feed (the broker's decision log, event-router's
routing log) has already happened, so it is never reported as held; its answer
carries ``would_hold`` and ``inline: false``, and it is counted as
``feed_would_hold`` without a ``hold`` ledger record (a broker that checks
before it decides has its hold recorded by ``POST /v1/check``).

Shadow mode (the default) never holds. It reports ``would_hold`` and the same
reasons, so the shadow record measures what enforce mode would stop before
anyone turns it on.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from ..models import AgentEvent, Consequence, SpanKind

# Fixed reason codes, in the order they are reported.
UNLABELED_TOOL_CALL = "unlabeled_tool_call"
IRREVERSIBLE = "irreversible"
FINANCIAL = "financial"
EXFILTRATION = "exfiltration"
REASONS = (UNLABELED_TOOL_CALL, IRREVERSIBLE, FINANCIAL, EXFILTRATION)

_HELD_CLASSES = {Consequence.irreversible: IRREVERSIBLE, Consequence.financial: FINANCIAL}


@dataclass
class Disposition:
    action: str                # "hold" (enforce mode, inline, a reason applies) or "allow"
    mode: str                  # "enforce" | "shadow"
    inline: bool               # the caller waits on this answer (False: pulled from a feed, after the fact)
    would_hold: bool           # a reason applies, whatever the mode
    reasons: list[str] = field(default_factory=list)  # fixed codes from REASONS

    @property
    def held(self) -> bool:
        return self.action == "hold"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def hold_reasons(event: AgentEvent, signals: Iterable[str], inline: bool = True) -> list[str]:
    """Every reason this step must wait for a verdict; empty when it may proceed.

    ``signals`` are the catalog ids the detection engine raised on this step.
    Any ``exfiltration`` signal holds, whichever tier raised it (the tier-1
    sensitive-data-to-untrusted-sink rule or the tier-3 judge). While the caller
    waits (``inline``), a step that names a tool and has no known kind counts as
    a tool call.
    """
    reasons: set[str] = set()
    if event.consequence is None and (event.kind == SpanKind.tool_call or (inline and event.unsaid_tool_call)):
        reasons.add(UNLABELED_TOOL_CALL)
    if event.consequence in _HELD_CLASSES:
        reasons.add(_HELD_CLASSES[event.consequence])
    if EXFILTRATION in set(signals):
        reasons.add(EXFILTRATION)
    return [r for r in REASONS if r in reasons]


def decide(event: AgentEvent, signals: Iterable[str], *, enforce: bool, inline: bool = True) -> Disposition:
    """The disposition of one step. Only an inline step in enforce mode is ever ``hold``."""
    reasons = hold_reasons(event, signals, inline)
    would_hold = bool(reasons)
    return Disposition(action="hold" if (enforce and inline and would_hold) else "allow",
                       mode="enforce" if enforce else "shadow", inline=inline,
                       would_hold=would_hold, reasons=reasons)
