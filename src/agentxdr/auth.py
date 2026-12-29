"""Caller authentication for the AgentXDR node's API.

Same model as the broker's ``aab.auth``: bearer tokens stored only as SHA-256
hashes in ``AGENTXDR_TOKENS_FILE`` (default ``<data dir>/tokens.yaml``)::

    tokens:
      - name: orchestrator-hooks   # recorded as the ingest caller
        sha256: 9f86d0…            # sha256 hex of the token
        roles: [ingest]
        tenant: finance            # optional; omitted = the default tenant (C3.3)

A token's ``tenant`` decides which business unit's sessions, alerts, cases and
ledger every request it signs reads and writes (:mod:`agentxdr.tenancy`).

Roles
-----
``ingest``    POST /v1/ingest/* (the runtime wrapper / collector feed)
``auditor``   read the feed and records, verify the ledger
``analyst``   everything ``auditor`` can do, plus alert triage (no release, mode, playbooks or tokens)
``operator``  everything ``analyst`` can do, plus release (with step-up)

Fail-closed: with no tokens file, no token authenticates, so every protected
endpoint answers 401. ``agentxdr init node`` writes the file; ``agentxdr token
create`` adds to it. A token is printed once and never stored.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import tempfile
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml

from .tenancy import DEFAULT_TENANT, TenantIdError, check_tenant_id

ROLES = frozenset({"ingest", "auditor", "analyst", "operator"})


class AuthConfigError(ValueError):
    pass


@dataclass(frozen=True)
class TokenEntry:
    name: str
    sha256: bytes
    roles: frozenset[str]
    #: The tenant this token reads and writes; only ever from the tokens file.
    tenant: str = DEFAULT_TENANT


class TokenStore:
    def __init__(self, entries: list[TokenEntry]):
        names = [e.name for e in entries]
        if len(names) != len(set(names)):
            raise AuthConfigError("token names must be unique")
        # One credential, one tenant (C3.3): the same token under entries of two tenants
        # would be resolved by file order, so it is refused. Within one tenant the file
        # loads as before (the last matching entry supplies the roles).
        tenant_of: dict[str, str] = {}
        for e in entries:
            if tenant_of.setdefault(e.sha256, e.tenant) != e.tenant:
                raise AuthConfigError("the same token (sha256) appears under entries of two tenants")
        self.entries = entries

    @classmethod
    def empty(cls) -> "TokenStore":
        return cls([])

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TokenStore":
        try:
            doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except OSError as err:
            raise AuthConfigError(f"tokens file {path} cannot be read: {err.strerror}") from None
        except (yaml.YAMLError, ValueError, RecursionError) as err:  # the place only, never what stands there
            mark = getattr(err, "problem_mark", None)
            where = f" (line {mark.line + 1})" if mark else ""
            raise AuthConfigError(f"tokens file {path} is not valid YAML{where}") from None
        if not isinstance(doc, dict) or not isinstance(doc.get("tokens", []), list):
            raise AuthConfigError("tokens file must contain a 'tokens' list")
        entries = []
        for t in doc.get("tokens", []):
            if not isinstance(t, dict) or set(t) - {"name", "sha256", "roles", "tenant"}:
                raise AuthConfigError("each token is {name, sha256, roles[, tenant]}")
            name, h, roles = t.get("name"), t.get("sha256"), t.get("roles")
            if not isinstance(name, str) or not name or len(name) > 100:
                raise AuthConfigError("token name must be a non-empty string")
            if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                raise AuthConfigError(f"token {name}: sha256 must be 64 lower-case hex characters")
            if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r in ROLES for r in roles):
                raise AuthConfigError(f"token {name}: roles must be a non-empty subset of {sorted(ROLES)}")
            tenant = t.get("tenant", DEFAULT_TENANT)
            try:
                check_tenant_id(tenant)
            except TenantIdError as err:
                raise AuthConfigError(f"token {name}: {err}") from None
            entries.append(TokenEntry(name, bytes.fromhex(h), frozenset(roles), tenant))
        return cls(entries)

    @classmethod
    def load_or_empty(cls, path: str | os.PathLike) -> "TokenStore":
        """The configured store, or an empty one (fail-closed) when the file is absent."""
        try:
            Path(path).stat()
        except (FileNotFoundError, NotADirectoryError):
            return cls.empty()
        except OSError:
            pass  # there or not, it cannot be read: load() refuses it and says why
        return cls.load(path)

    def authenticate(self, token: Optional[str]) -> Optional[TokenEntry]:
        if not token or len(token) > 512:
            return None
        h = hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()
        found = None
        for e in self.entries:  # no early exit: timing does not reveal position
            if hmac.compare_digest(h, e.sha256):
                found = e
        return found


def mint_token() -> tuple[str, str]:
    """(token, sha256 hex) — the token is shown once and never stored."""
    token = "adr_" + secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def _entry_doc(name: str, digest: str, roles, tenant: str) -> dict:
    # The default tenant is left out, so a single-tenant tokens file keeps its old shape.
    doc = {"name": name, "sha256": digest, "roles": sorted(roles)}
    if tenant != DEFAULT_TENANT:
        doc["tenant"] = tenant
    return doc


def add_token(path: str | os.PathLike, name: str, roles: list[str], tenant: str = DEFAULT_TENANT) -> str:
    """Mint a token, append its hash to the tokens file (created 0600), return the token.
    ``tenant`` is the business unit the token reads and writes (default: the default tenant)."""
    p = Path(path)
    if not set(roles) <= ROLES or not roles:
        raise AuthConfigError(f"roles must be a non-empty subset of {sorted(ROLES)}")
    try:
        check_tenant_id(tenant)
    except TenantIdError as err:
        raise AuthConfigError(str(err)) from None
    existing = TokenStore.load_or_empty(p)
    if any(e.name == name for e in existing.entries):
        raise AuthConfigError(f"a token named {name!r} already exists")
    token, digest = mint_token()
    doc = {"tokens": [_entry_doc(e.name, e.sha256.hex(), e.roles, e.tenant) for e in existing.entries]}
    doc["tokens"].append(_entry_doc(name, digest, roles, tenant))
    p.parent.mkdir(parents=True, exist_ok=True)
    # A fresh, exclusive temp file beside the store (created 0600): a stale or planted
    # "<name>.tmp" link can't redirect the write, and the rename stays on the store's folder.
    # realpath: mkstemp would collapse a ".." after a link, leaving the validated folder.
    fd, tmp = tempfile.mkstemp(dir=os.path.realpath(p.parent), prefix=p.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(yaml.safe_dump(doc, sort_keys=False))
        os.replace(tmp, p)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise
    return token


#: A step-up reason, after stripping, is this many characters (inclusive).
STEP_UP_REASON_MIN = 8
STEP_UP_REASON_MAX = 500
STEP_UP_REQUIRED = "step-up required"
STEP_UP_REFUSED = "step-up refused"


class StepUpError(Exception):
    """A destructive request without a valid step-up. ``str()`` starts with
    ``step-up required`` (none sent) or ``step-up refused`` (wrong token, bad reason)."""


def check_step_up(caller: TokenEntry, step_up: object) -> str:
    """Check a destructive request's ``step_up`` and return its stripped reason.

    The shared contract with the authz broker: the body carries
    ``"step_up": {"token": "<the caller's own token, re-entered>", "reason": "<typed reason>"}``.
    The re-entered token must hash to the SAME token entry the Authorization bearer
    authenticated as (compared by stored hash, in constant time): another valid token
    is refused. The reason, stripped, is 8 to 500 characters. The token is only hashed
    here; it is never stored, logged or returned. Raises :class:`StepUpError`.
    """
    if step_up is None:
        raise StepUpError(f"{STEP_UP_REQUIRED}: re-enter your token and a reason (step_up.token, step_up.reason)")
    if not isinstance(step_up, dict) or set(step_up) != {"token", "reason"}:
        raise StepUpError(f"{STEP_UP_REFUSED}: step_up is {{token, reason}}")
    token, reason = step_up["token"], step_up["reason"]
    if not isinstance(token, str) or not isinstance(reason, str):
        raise StepUpError(f"{STEP_UP_REFUSED}: step_up.token and step_up.reason are strings")
    ok = bool(token) and len(token) <= 512
    digest = hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest() if ok else b"\0" * 32
    # Always compared, so a malformed token takes the same path as a wrong one.
    same = hmac.compare_digest(digest, caller.sha256)
    if not (ok and same):
        raise StepUpError(f"{STEP_UP_REFUSED}: the re-entered token is not the one this request is signed in with")
    reason = reason.strip()
    if not STEP_UP_REASON_MIN <= len(reason) <= STEP_UP_REASON_MAX:
        raise StepUpError(f"{STEP_UP_REFUSED}: the reason must be {STEP_UP_REASON_MIN} to "
                          f"{STEP_UP_REASON_MAX} characters")
    return reason
