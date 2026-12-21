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

import re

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
