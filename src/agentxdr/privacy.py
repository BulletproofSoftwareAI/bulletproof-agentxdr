"""Content minimization: prompt and completion text never reaches the ledger.

OTel GenAI spans can carry message content (`gen_ai.input.messages`,
`gen_ai.output.messages`, system instructions, tool-call arguments and
results). AgentXDR keeps the *shape* of an interaction, not its text: every
`gen_ai.*` attribute outside a small metadata allowlist is replaced by a keyed
HMAC-SHA256 digest before the event is normalized into the ledger.

Allowlist, not denylist: an attribute this module does not know about is
digested, so a new content-bearing convention cannot leak by default.

The digest is keyed per node (``<data dir>/privacy.key``, 0600), so equal
content yields an equal digest on one node — repeats and replays stay
detectable — while a digest cannot be reversed by hashing guesses without the
key, and digests from different nodes do not correlate.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
from pathlib import Path
from typing import Any

from ._core.crypto import one_at_a_time, write_private

# Metadata attributes kept verbatim. Everything else under gen_ai.* is digested.
METADATA_ALLOWLIST = frozenset({
    "gen_ai.operation.name",
    "gen_ai.system",
    "gen_ai.provider.name",
    "gen_ai.request.model",
    "gen_ai.response.model",
    "gen_ai.response.id",
    "gen_ai.response.finish_reasons",
    "gen_ai.request.max_tokens",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.agent.id",
    "gen_ai.agent.name",
    "gen_ai.tool.name",
    "gen_ai.tool.type",
    "gen_ai.tool.call.id",
    "gen_ai.conversation.id",
    "gen_ai.output.type",
})

DIGEST_PREFIX = "hmac-sha256:"


def _storable(value: Any) -> Any:
    """A plain value as a signed record can hold it: a decimal number as text (none for infinity
    and NaN), everything else as it is."""
    if isinstance(value, float):
        return repr(value) if math.isfinite(value) else None
    if isinstance(value, list):
        return [_storable(v) for v in value]
    if isinstance(value, dict):
        return {k: _storable(v) for k, v in value.items()}
    return value


class ContentHasher:
    def __init__(self, key: bytes):
        if len(key) < 32:
            raise ValueError("privacy key must be at least 32 bytes")
        self._key = key

    @classmethod
    def load_or_create(cls, path: Path) -> "ContentHasher":
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with one_at_a_time(p.parent):
            if p.exists():
                return cls(bytes.fromhex(p.read_text(encoding="ascii").strip()))
            key = secrets.token_bytes(32)
            write_private(p, (key.hex() + "\n").encode("ascii"))
        return cls(key)

    def digest(self, value: Any) -> str:
        if isinstance(value, (bytes, bytearray)):
            data = bytes(value)
        elif isinstance(value, str):
            data = value.encode("utf-8", "surrogatepass")
        else:
            data = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
        return DIGEST_PREFIX + hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def minimize(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Return `attrs` with every non-allowlisted gen_ai.* value digested."""
        out: dict[str, Any] = {}
        for k, v in attrs.items():
            if k.startswith("gen_ai.") and k not in METADATA_ALLOWLIST:
                out[k] = self.digest(v)
            else:
                out[k] = _storable(v)
        return out
