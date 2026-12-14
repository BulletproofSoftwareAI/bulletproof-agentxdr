"""Human verdicts on held steps (C2.5, step-up).

AgentXDR decides that a step must wait (DEC-07, :mod:`agentxdr.respond.hold`);
the broker is what makes it wait. When its hold check is wired, a held call
that policy would allow is answered ``escalate``, and a person approves or
rejects that escalation at the broker (``POST /v1/escalations/{id}/approve`` or
``/reject``, the ``approver`` role). The broker writes each verdict as a signed
``control`` record with capability ``aab.escalation.approve`` or
``aab.escalation.reject``, naming the escalation, the held decision and the
person. AgentXDR reads those records from the broker's feed, the same feed it
reads decisions from, and signs each one into its own ledger as a ``verdict``
record, linked to the ``check`` and ``hold`` records it wrote when it held the
step. So the hold and its outcome sit in one ledger, in order, and a hold that
never got a verdict is visible as one with no ``verdict`` record.

No new broker route is needed and AgentXDR never approves anything: the person
decides at the broker, and AgentXDR records what the broker's feed returned. It
keeps the broker record's ``signer`` and ``signature`` on the verdict so it can
be checked against the broker's ledger later, but does not verify them itself
(no broker key is configured here).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

APPROVE_CAP = "aab.escalation.approve"
REJECT_CAP = "aab.escalation.reject"
_VERDICTS = {APPROVE_CAP: "approved", REJECT_CAP: "rejected"}


@dataclass(frozen=True)
class BrokerVerdict:
    """One person's verdict on a broker escalation, as the broker recorded it."""

    verdict: str                 # "approved" | "rejected"
    escalation_id: str
    decision_id: str             # the broker decision that was escalated (AgentXDR's check span_id)
    human_actor: Optional[str]   # the broker token name of the person who decided
    note: str
    broker_record_id: str
    broker_seq: int
    ts: str
    agent_class: Optional[str]
    agent_instance: Optional[str]
    broker_signer: Optional[str] = None
    broker_signature: Optional[str] = None

    def payload(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "escalation_id": self.escalation_id, "decision_id": self.decision_id,
                "human_actor": self.human_actor, "note": self.note, "broker_record_id": self.broker_record_id,
                "broker_seq": self.broker_seq, "broker_ts": self.ts, "agent_class": self.agent_class,
                "agent_instance": self.agent_instance, "broker_signer": self.broker_signer,
                "broker_signature": self.broker_signature}


def from_broker_control(record: dict[str, Any]) -> Optional[BrokerVerdict]:
    """The verdict in one broker feed record, or None when it is not one.

    Raises ValueError for an escalation record missing what a verdict needs, so
    the feed counts it as skipped rather than recording half a verdict.
    """
    if record.get("kind") != "control":
        return None
    cap = (record.get("action") or {}).get("capability")
    if cap not in _VERDICTS:
        return None
    target = record.get("target") or {}
    # Every broker ledger record's own id is its top-level ``decision_id`` (for a
    # control record too); the escalated decision is ``target.decision_id``.
    esc, did, rid, seq = target.get("escalation_id"), target.get("decision_id"), record.get("decision_id"), record.get("seq")
    if not (isinstance(esc, str) and esc and isinstance(did, str) and did and isinstance(rid, str) and rid
            and isinstance(seq, int)):
        raise ValueError("broker escalation record lacks its id, seq, escalation_id or the escalated decision_id")
    principal = record.get("principal") if isinstance(record.get("principal"), dict) else {}
    actor = record.get("human_actor")
    return BrokerVerdict(
        verdict=_VERDICTS[cap], escalation_id=esc[:100], decision_id=did[:100],
        human_actor=str(actor)[:100] if actor is not None else None, note=str(record.get("reason") or "")[:500],
        broker_record_id=rid[:100], broker_seq=seq, ts=str(record.get("ts") or ""),
        agent_class=principal.get("agent_class"), agent_instance=principal.get("agent_instance"),
        broker_signer=_short(record.get("signer"), 200), broker_signature=_short(record.get("signature"), 400))


def _short(value: Any, limit: int) -> Optional[str]:
    return str(value)[:limit] if value is not None else None
