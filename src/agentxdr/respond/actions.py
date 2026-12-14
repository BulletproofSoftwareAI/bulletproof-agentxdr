"""Response actions: thin client over the broker's existing control plane.

Contain-by-identity is the broker's ``POST /v1/freeze``, undone by
``POST /v1/unfreeze``; both take exactly one of ``agent_instance`` or
``agent_class`` and need a token with the broker's ``operator`` role. AgentXDR
does not re-implement enforcement: it decides, and calls these.

Human step-up (``step_up``) is not wired yet (C2.5): the broker opens an
escalation itself when ``/v1/decide`` answers ``escalate``, and offers no route
to open one from outside, so the call below has no broker endpoint to reach.
"""

from __future__ import annotations

from typing import Any, Optional

import httpx


class Responder:
    """Calls the broker. ``client`` is injectable so tests can point it at a broker app."""

    def __init__(self, broker_url: str, token: Optional[str] = None, enforce: bool = False,
                 client: Optional[httpx.Client] = None, timeout_s: float = 5.0):
        self._url = broker_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._enforce = enforce
        self._client = client or httpx.Client(timeout=timeout_s)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(f"{self._url}{path}", json=body, headers=self._headers)
        resp.raise_for_status()
        return resp.json()

    def contain(self, agent_instance: str, reason: str) -> dict[str, Any]:
        """Freeze one agent instance at the broker (the identity-bound kill switch).

        In shadow mode, returns the intent without calling the broker.
        """
        action = {"action": "freeze", "agent_instance": agent_instance, "reason": reason}
        if not self._enforce:
            return {"shadow": True, **action}
        return {"shadow": False, **action,
                "broker": self._post("/v1/freeze", {"agent_instance": agent_instance, "reason": reason[:500]})}

    def release(self, agent_instance: str, reason: str) -> dict[str, Any]:
        """Unfreeze one agent instance at the broker. A human's call, in any mode."""
        return {"action": "unfreeze", "agent_instance": agent_instance, "reason": reason,
                "broker": self._post("/v1/unfreeze", {"agent_instance": agent_instance, "reason": reason[:500]})}

    def step_up(self, principal: str, request: dict[str, Any]) -> dict[str, Any]:
        """Not wired (C2.5): the broker has no route to open an escalation from outside."""
        action = {"action": "escalate", "principal": principal, "request": request}
        if not self._enforce:
            return {"shadow": True, **action}
        return {"shadow": False, **action, "broker": self._post("/v1/escalations",
                                                                 {"principal": principal, "request": request})}
