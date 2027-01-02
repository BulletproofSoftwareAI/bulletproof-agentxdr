"""Respond: graduated, identity-bound response (ADR).

The containment hand is the broker, not new code: Respond is a thin client of
its already-built endpoints. Playbooks alert, and freeze an agent class in
enforce mode with a broker link; step-up is the broker's escalation. Revoke and
quarantine are not built, and memory rollback is not planned.
"""

from .actions import Responder  # noqa: F401
