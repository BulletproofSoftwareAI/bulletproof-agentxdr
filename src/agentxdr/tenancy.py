"""Tenants (business units) on one AgentXDR node (C3.3).

A tenant is named by the API token a caller signs in with (``tenant:`` on its
``tokens.yaml`` entry); a token without one belongs to the ``default`` tenant,
so a node whose tokens name no tenant behaves exactly as a single-tenant node.

Each tenant has its own ledger, privacy key, correlation graph, detection state,
alerts, triage and cases. The node key that signs every ledger is shared, and so
are the node-wide links (the broker and event-router feeds, containment and the
memory rollback), which stay with the default tenant. The tenant is only ever
taken from the authenticated token, never from anything the caller sends.

Storage: the default tenant keeps the data folder's own ``ledger.db`` and
``privacy.key`` (unchanged from single-tenant); tenant ``t`` keeps them in
``<data dir>/tenants/t/``. A shared Memgraph keeps each tenant's nodes under its
own label prefix (:func:`graph_label_prefix`).
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Optional

DEFAULT_TENANT = "default"

#: Lower-case letters, digits and single inner hyphens, 1 to 32 characters. The id is a
#: folder name and (hyphens mapped to underscores) part of a Memgraph label, so nothing
#: else is allowed: no dots, slashes, underscores or upper case.
TENANT_ID_RE = re.compile(r"[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,31}")


class TenantIdError(ValueError):
    pass


def check_tenant_id(value: object) -> str:
    """``value`` if it is a valid tenant id, else :class:`TenantIdError`."""
    if not isinstance(value, str) or not TENANT_ID_RE.fullmatch(value):
        raise TenantIdError("a tenant id is 1 to 32 lower-case letters, digits and inner hyphens "
                            "(e.g. finance or bu-emea)")
    return value


def graph_label_prefix(tenant: str) -> str:
    """The Memgraph label prefix for a tenant: ``AgentDR`` for the default tenant (the
    labels a single-tenant node has always written), ``AgentDRT_<id>_`` for another, with
    the id's hyphens as underscores. Ids hold no underscores, so the mapping is one to
    one and no tenant's labels can equal another's."""
    check_tenant_id(tenant)
    return "AgentDR" if tenant == DEFAULT_TENANT else f"AgentDRT_{tenant.replace('-', '_')}_"


def tenant_name(tenant: str) -> str:
    return "the default tenant" if tenant == DEFAULT_TENANT else f"business unit {tenant}"


#: The first record of a business unit's ledger, and only that: whose ledger it is.
LEDGER_OWNER = "ledger_owner"


def check_ledger_owner(rows: Iterable[Any], tenant: Optional[str], path: Any) -> Optional[str]:
    """Whose ledger this is, by its signed records: one node key signs every tenant's, so an
    intact chain does not show it. A business unit's begins with ``ledger_owner``; an ``alert``
    names a business unit, and only a business unit. ``rows`` is the ledger, in order (or, for
    the default tenant, at least its records of those two kinds). ``ValueError`` when they name
    two tenants, or another than ``tenant``; None when nothing shows it."""
    shown: Optional[str] = None
    begins = False
    for r in rows:
        if r["kind"] not in (LEDGER_OWNER, "alert"):
            continue
        who = json.loads(r["body"])["payload"].get("tenant", DEFAULT_TENANT)
        what = f"{path}: record {r['seq']} is {'the owner record' if r['kind'] == LEDGER_OWNER else 'an alert'} of {tenant_name(who)}"
        if r["kind"] == LEDGER_OWNER and r["seq"] != 1:
            raise ValueError(f"{what}; only the first record of a ledger may be an owner record")
        if who != (tenant or shown or who):
            raise ValueError(f"{what}, not of {tenant_name(tenant or shown or who)}; do not use this ledger here "
                             f"(see docs/OPERATIONS.md)")
        begins = begins or r["kind"] == LEDGER_OWNER
        shown = who
    if tenant not in (None, DEFAULT_TENANT) and not begins:
        raise ValueError(f"{path} does not begin with an owner record, so it is not shown to be {tenant_name(tenant)}'s: it is "
                         f"empty, another tenant's, or written by a build from main from before this record. Move it out of the "
                         f"folder and keep it; the node then starts a new ledger (see docs/OPERATIONS.md)")
    return shown
