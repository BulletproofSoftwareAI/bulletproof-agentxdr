"""Response actions: thin client over the broker's existing control plane.

Contain-by-identity is the broker's ``POST /v1/freeze``, undone by
``POST /v1/unfreeze``; both take exactly one of ``agent_instance`` or
``agent_class`` and need a broker token with the ``responder`` role (broker
releases after 0.3.1; it may freeze, and lift only its own freezes) or, on
older brokers, the whole ``operator`` role. AgentXDR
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
