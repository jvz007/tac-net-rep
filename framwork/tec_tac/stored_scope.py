"""Scope check on a stored record (Core 1.18.65, capability ``core.stored_scope`` 1.0.0).

A module that keeps its own rows (a schedule, a report, a job) often needs to ask, later and without a browser request in hand, whether the
person in front of it may still touch the client, site or endpoint that row names. This is the one place that answers it, so no module
reproduces Tactical's role rules.

The ids are the ones the module read from its own stored row, never a value from a request body. Core loads the real client, site and
endpoint from Tactical's tables and works out the client of a site or endpoint from the database, so a stored client id that disagrees
with the stored site's real client is refused.

Every refusal fails closed. A missing record, a record outside the caller's scope, a malformed id, no id at all, an ambiguous endpoint id
and any lookup error raise the same ``ResourceNotFound`` with the same sentence, so the answer never says whether a record exists. A
caller that is not signed in, or a service context that is not global, raises ``ResourcePermissionDenied`` as the other
``core.resources`` helpers do.

It reads Tactical through ``resources_adapter`` only and keeps no state. See docs/stored-scope.md.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from . import resources
from . import resources_adapter as adapter
from .capabilities import register_capability

logger = logging.getLogger("tec_tac.stored_scope")

CAPABILITY_ID = "core.stored_scope"
CAPABILITY_VERSION = "1.0.0"
REQUIRES_FRAMEWORK = ">=1.18.65"
OPERATIONS = ("require_stored_scope", "stored_scope_allowed", "require_row_in_scope")
NOT_FOUND_MESSAGE = "That record was not found."
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_MAX_ID = 2**63


@dataclass(frozen=True)
class StoredScope:
    """The real records a stored row named, as Tactical holds them. ``agent_id`` is the canonical Tactical agent id."""

    client_id: int | None = None
    site_id: int | None = None
    agent_id: str | None = None


class _Refused(Exception):
    """Internal: turned into the one public refusal."""


def _refusal() -> resources.ResourceNotFound:
    return resources.ResourceNotFound(NOT_FOUND_MESSAGE)


def _clean_number(value: Any) -> int | None:
    """None stays None (not named). A real int or ASCII digits of at least 1 become an int; anything else is refused."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise _Refused
    if isinstance(value, str):
        if not (value.isascii() and value.isdigit()):
            raise _Refused
        value = int(value)
    if not isinstance(value, int) or value < 1 or value >= _MAX_ID:
        raise _Refused
    return value


def _clean_agent(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _AGENT_ID_RE.fullmatch(value):
        raise _Refused
    return value


def _resolve(context, client_id: Any, site_id: Any, agent_id: Any) -> StoredScope:
    # PermissionDenied for a caller that is not signed in or a service context that is not global.
    subject = resources._scope_subject(context)
    try:
        if subject is not None and bool(getattr(subject, "is_installer_user", False)):
            raise _Refused
        client = _clean_number(client_id)
        site = _clean_number(site_id)
        agent = _clean_agent(agent_id)
        if client is None and site is None and agent is None:
            raise _Refused

        real_client = client
        if site is not None:
            site_client = adapter.site_client_ids(site_ids=[site]).get(site)
            if site_client is None or (client is not None and client != site_client):
                raise _Refused
            real_client = site_client
        real_agent = None
        if agent is not None:
            location = adapter.agent_location(identifier=agent)
            if location is None:
                raise _Refused
            if (site is not None and location["site_id"] != site) or (client is not None and location["client_id"] != client):
                raise _Refused
            real_agent = str(location["agent_id"])
            site = int(location["site_id"]) if site is None else site
            real_client = int(location["client_id"])
        if site is None and agent is None and client not in adapter.existing_client_ids([client]):
            raise _Refused

        unrestricted = subject is None or resources.scope_unrestricted(context)
        if not unrestricted:
            if real_agent is not None:
                if real_agent not in adapter.agent_target_identifiers_in_scope(user=subject, identifiers=[real_agent]):
                    raise _Refused
            if site is not None:
                if site not in adapter.site_target_ids_in_scope(user=subject, site_ids=[site]):
                    raise _Refused
            if site is None and real_agent is None and not resources.has_whole_client_access(real_client, context=context):
                raise _Refused  # a client-only record needs the whole client; a site-only role never holds it
        return StoredScope(client_id=real_client, site_id=site, agent_id=real_agent)
    except _Refused:
        raise _refusal() from None
    except Exception:
        # A lookup error is a refusal too, with the same sentence. No id and no message is logged.
        logger.warning("core.stored_scope could not decide a scope question and refused it")
        raise _refusal() from None


def require_stored_scope(*, context, client_id: Any = None, site_id: Any = None, agent_id: Any = None) -> StoredScope:
    """Return the real records the stored ids name when ``context`` may use them, else raise ``ResourceNotFound``.

    ``client_id``, ``site_id`` and ``agent_id`` come from the module's own stored row. There is deliberately no request parameter.
    Name the narrowest record the row is about: a site (or endpoint) needs that site, or the whole client that owns it; a client-only
    record needs the whole client. An unrestricted caller (superuser, role superuser, trusted global service context) passes only when
    every named record exists.
    """
    return _resolve(context, client_id, site_id, agent_id)


def stored_scope_allowed(*, context, client_id: Any = None, site_id: Any = None, agent_id: Any = None) -> bool:
    """True when ``require_stored_scope`` would pass. Never raises for a refusal; a caller that is not signed in reads as False too."""
    try:
        _resolve(context, client_id, site_id, agent_id)
    except (resources.ResourceNotFound, resources.ResourcePermissionDenied):
        return False
    return True


def _attribute(row: Any, name: str) -> Any:
    if isinstance(row, dict):
        return row.get(name)
    return getattr(row, name, None)


def require_row_in_scope(row: Any, *, context, client_id_attr: str | None = "client_id", site_id_attr: str | None = "site_id",
                         agent_id_attr: str | None = "agent_id") -> StoredScope:
    """``require_stored_scope`` for a module-owned row (an object or a dict). The three attribute names say where the ids live; pass
    None for one the row does not have. A missing or empty attribute counts as not named."""

    def read(name: str | None) -> Any:
        if not name:
            return None
        value = _attribute(row, name)
        return None if value in (None, "") else value

    return _resolve(context, read(client_id_attr), read(site_id_attr), read(agent_id_attr))


class StoredScopeProvider:
    """Capability provider object; the operations are the module-level functions."""

    require_stored_scope = staticmethod(require_stored_scope)
    stored_scope_allowed = staticmethod(stored_scope_allowed)
    require_row_in_scope = staticmethod(require_row_in_scope)


def stored_scope_contract_metadata() -> dict:
    return {
        "id": CAPABILITY_ID,
        "version": CAPABILITY_VERSION,
        "namespace": "tec_tac.stored_scope",
        "operations": list(OPERATIONS),
        "python": "require_stored_scope(*, context, client_id=None, site_id=None, agent_id=None) -> StoredScope",
        "refusal": "ResourceNotFound with one sentence for a missing record and for a record out of scope; ResourcePermissionDenied for a caller that is not signed in",
        "requires_framework": REQUIRES_FRAMEWORK,
        "notes": "The ids are the module's own stored values, never a request body. Core derives the client of a site or endpoint from Tactical. Every refusal fails closed.",
    }


def register_core_stored_scope_capability():
    return register_capability(
        id=CAPABILITY_ID,
        module_id="core",
        version=CAPABILITY_VERSION,
        provider=StoredScopeProvider(),
        description="Checks that a person may still use the client, site or endpoint a module's stored row names.",
        operations=OPERATIONS,
        metadata=stored_scope_contract_metadata(),
    )
