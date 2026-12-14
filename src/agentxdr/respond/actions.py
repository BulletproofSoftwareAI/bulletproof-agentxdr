"""Response actions: thin client over the broker's existing control plane.

Contain-by-identity is the broker's ``POST /v1/freeze``, undone by
``POST /v1/unfreeze``; both take exactly one of ``agent_instance`` or
``agent_class`` and need a broker token with the ``responder`` role (broker
releases after 0.3.1; it may freeze, and lift only its own freezes) or, on
older brokers, the whole ``operator`` role. Brokers after 0.4.0 require step-up
on ``/v1/unfreeze`` from any token that holds ``operator``, which AgentXDR cannot
send: there the contain token must be responder-only, or release is refused
(:func:`broker_refusal` names the cause). AgentXDR
freezes the class: the broker binds keys to classes, while an instance is a
name the agent chooses (see :mod:`agentxdr.respond.playbooks`). AgentXDR
does not re-implement enforcement: it decides, and calls these.

Human step-up (C2.5) needs no call from here: a held step is escalated by the
broker itself (its hold check asks ``POST /v1/check``, and a hold on a call
policy would allow becomes ``escalate``), a person approves or rejects it at
the broker, and AgentXDR records that verdict from the broker's feed (see
:mod:`agentxdr.respond.verdicts`).
"""

from __future__ import annotations

from typing import Any, Optional

import httpx

#: The broker's 403 detail when a call needs a step-up (an operator token lifting a freeze).
BROKER_STEP_UP_REQUIRED = "step-up required"


def broker_refusal(exc: BaseException) -> Optional[str]:
    """A fixed, plain message for a broker 403 on freeze or unfreeze, or None for any other error.

    Never echoes the broker's text: only whether its detail starts with
    ``step-up required`` (a broker after 0.4.0 refusing an operator contain token's
    unfreeze) picks the message. Safe for health, records and HTTP errors.
    """
    if not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code != 403:
        return None
    try:
        detail = exc.response.json().get("detail")
    except Exception:  # noqa: BLE001 - a body that is not JSON is just "refused"
        detail = None
    if isinstance(detail, str) and detail.startswith(BROKER_STEP_UP_REQUIRED):
        return ("broker refused (403 step-up required): the contain token must be a responder-only token; "
                "re-mint it at the broker with role responder")
    return "broker refused (403): the contain token lacks the role for this call"


class Responder:
    """Calls the broker. ``client`` is injectable so tests can point it at a broker app."""

    def __init__(self, broker_url: str, token: Optional[str] = None, enforce: bool = False,
                 client: Optional[httpx.Client] = None, timeout_s: float = 3.0):
        self._url = broker_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._enforce = enforce
        self._client = client or httpx.Client(timeout=timeout_s)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(f"{self._url}{path}", json=body, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    def contain(self, agent_class: str, reason: str) -> dict[str, Any]:
        """Freeze one agent class at the broker (the identity-bound kill switch).

        In shadow mode, returns the intent without calling the broker.
        """
        action = {"action": "freeze", "agent_class": agent_class, "reason": reason}
        if not self._enforce:
            return {"shadow": True, **action}
        return {"shadow": False, **action,
                "broker": self._post("/v1/freeze", {"agent_class": agent_class, "reason": reason[:500]})}

    def release(self, agent_class: str, reason: str) -> dict[str, Any]:
        """Unfreeze one agent class at the broker. A human's call, in any mode."""
        return {"action": "unfreeze", "agent_class": agent_class, "reason": reason,
                "broker": self._post("/v1/unfreeze", {"agent_class": agent_class, "reason": reason[:500]})}
