"""People directory for modules (Core 1.18.67, capability ``core.user_directory`` 1.0.1 since 1.18.68).

A module that needs to show or pick a person (a name in a list, an owner of a row) used to read Django's user model itself. This is
the one read path instead, so no module touches the user table, and no field Core does not name can leak.

Three read-only operations, each with an explicit ``ResourceAccessContext`` and the module's own declared ``permission``:
``search_people``, ``get_person`` and ``get_people``. A row holds ``id``, ``username``, ``first_name``, ``last_name``, ``display_name``,
``role_id``, ``role_name`` and ``active`` and nothing else. Never a password, an email, two-factor data, a token, a sign-in address or
a Tactical preference.

Core decides, whoever calls and whatever the module says:

* The caller is an enabled module named in CALLERS, verified from the call stack (AD-26, AD-31). A module cannot add itself and the
  refusal does not say who is on the list.
* Authority has two paths only. A signed-in, active, non-installer person who holds ``permission``, which must be a permission the
  caller's own manifest registers (it starts with ``<caller id>.``); Core's permissions and another module's are refused. Since 1.18.68
  that person also needs Tactical's ``can_list_accounts`` (an effective superuser passes both; an installer user, a user with no role
  and any lookup failure do not). Or the
  module's own audited global service context (``resources.trusted_service_context(global_access=True)``), whose actor is the caller.
  Core wrote the audit row when that context was made; a read writes no row (module standard 1a).
* The people listed are the active interactive people: not installer or agent accounts, not blocked from the dashboard (the same set as
  Core's notice recipients).
* People are not client-scoped in Core today. A row is visible to every holder of the permission whatever client or site the person
  works for. The module checks client and site scope itself for what it does with a row.
* The people read is one database query, with the role name in it. The person path adds a few small authority reads before it (the role,
  the module permission, the Tactical flag); the service path adds none. The list reads one row more than the page size, so ``has_more``
  needs no COUNT.

Any error while reading the registry or the database refuses the call and returns no rows. See docs/user-directory.md.
"""
from __future__ import annotations

import logging
from typing import Any

from . import rbac, resources
from .caller_identity import calling_module_for_core_provider
from .capabilities import register_capability

logger = logging.getLogger("tec_tac.user_directory")

CAPABILITY_ID = "core.user_directory"
CAPABILITY_VERSION = "1.0.1"
REQUIRES_FRAMEWORK = ">=1.18.67"
OPERATIONS = ("search_people", "get_person", "get_people")
CALLERS = ("hadedaremote",)  # Core decides this list (AD-26 condition 5); a module cannot add itself
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 100
MAX_PAGE = 10000
MAX_SEARCH = 100
MAX_IDS = 100
MAX_DISPLAY_NAME = 200
ROW_FIELDS = ("id", "username", "first_name", "last_name", "display_name", "role_id", "role_name", "active")
ERROR_CODES = ("invalid_input", "person_not_found", "caller_not_allowed", "directory_permission_required", "directory_unavailable")
_VALUE_FIELDS = ("id", "username", "first_name", "last_name", "role_id", "role__name")
_NOT_FOUND = "That person was not found."


class UserDirectoryError(Exception):
    """A refusal from core.user_directory. ``code`` is stable; the message is one plain sentence and never holds a person's data."""

    code = "user_directory_error"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class InvalidInput(UserDirectoryError):
    code = "invalid_input"


class PersonNotFound(UserDirectoryError):
    code = "person_not_found"


class CallerNotAllowed(UserDirectoryError):
    code = "caller_not_allowed"


class DirectoryPermissionDenied(UserDirectoryError):
    code = "directory_permission_required"


class DirectoryUnavailable(UserDirectoryError):
    code = "directory_unavailable"


def _verified_caller() -> str:
    """The id of the enabled module on CALLERS that called this provider, or CallerNotAllowed. Fails closed."""
    identity = calling_module_for_core_provider(provider_file=__file__)
    module_id = getattr(identity, "module_id", None)
    if not module_id or module_id not in CALLERS:
        raise CallerNotAllowed("This caller may not use the user directory.")
    return module_id


def _denied() -> DirectoryPermissionDenied:
    return DirectoryPermissionDenied("The user directory needs a signed-in person who holds the module's own permission and may list accounts.")


def _authorize(context: Any, permission: Any, caller: str) -> None:
    """Pass only on the two allowed paths. Any error, including a registry or database fault, refuses."""
    try:
        if not isinstance(context, resources.ResourceAccessContext):
            raise _denied()
        if context.is_service:
            if context.trusted_global and context.service_actor == caller:
                return
            raise _denied()
        user = context.user
        if user is None or not bool(getattr(user, "is_authenticated", False)):
            raise _denied()
        if not bool(getattr(user, "is_active", True)) or bool(getattr(user, "is_installer_user", False)):
            raise _denied()
        if not isinstance(permission, str) or not permission.startswith(caller + "."):
            raise _denied()
        if permission not in rbac.registered_permissions():
            raise _denied()
        if not rbac.has_extension_permission(user, permission):
            raise _denied()
        if not rbac.has_tactical_permission(user, "can_list_accounts"):  # 1.18.68: the person path also needs Tactical's account-list flag
            raise _denied()
    except UserDirectoryError:
        raise
    except Exception:
        logger.warning("core.user_directory could not decide an authority question and refused it")
        raise _denied() from None


def _people():
    from django.contrib.auth import get_user_model

    return get_user_model().objects.filter(is_active=True, is_installer_user=False, agent__isnull=True, block_dashboard_login=False)


def _row(values: dict) -> dict:
    username = str(values.get("username") or "")
    first = str(values.get("first_name") or "")
    last = str(values.get("last_name") or "")
    return {
        "id": values["id"],
        "username": username,
        "first_name": first,
        "last_name": last,
        "display_name": (f"{first} {last}".strip() or username)[:MAX_DISPLAY_NAME],
        "role_id": values.get("role_id"),
        "role_name": values.get("role__name"),
        "active": True,
    }


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value >= 2**63:
        raise InvalidInput(f"{label} must be a whole number of at least 1.")
    return value


def _unreadable() -> DirectoryUnavailable:
    logger.warning("core.user_directory could not read the people table and refused the call")
    return DirectoryUnavailable("The user directory could not be read.")


def search_people(*, context, permission: str | None = None, search: str = "", page: int = 1, page_size: int = DEFAULT_PAGE_SIZE) -> dict:
    """One page of active people, ordered by username then id: ``{data, page, page_size, has_more}``. ``search`` matches the username,
    first name and last name, ignoring case. ``page_size`` is clamped to 1..100."""
    caller = _verified_caller()
    _authorize(context, permission, caller)
    if search is None:
        search = ""
    if not isinstance(search, str):
        raise InvalidInput("Search must be text.")
    search = search.strip()
    if len(search) > MAX_SEARCH or any(ord(ch) < 32 or ord(ch) == 127 for ch in search):
        raise InvalidInput(f"Search must be plain text of up to {MAX_SEARCH} characters.")
    page = _positive_int(page, "Page")
    if page > MAX_PAGE:
        raise InvalidInput("Page is too high.")
    if isinstance(page_size, bool) or not isinstance(page_size, int):
        raise InvalidInput("Page size must be a whole number.")
    size = max(1, min(MAX_PAGE_SIZE, page_size))
    try:
        queryset = _people()
        if search:
            from django.db.models import Q

            queryset = queryset.filter(Q(username__icontains=search) | Q(first_name__icontains=search) | Q(last_name__icontains=search))
        offset = (page - 1) * size
        rows = [_row(values) for values in queryset.order_by("username", "id").values(*_VALUE_FIELDS)[offset: offset + size + 1]]
    except Exception:
        raise _unreadable() from None
    return {"data": rows[:size], "page": page, "page_size": size, "has_more": len(rows) > size}


def get_person(person_id: Any, *, context, permission: str | None = None) -> dict:
    """One person row, or ``PersonNotFound`` for a missing, inactive, installer, agent or blocked person."""
    caller = _verified_caller()
    _authorize(context, permission, caller)
    pk = _positive_int(person_id, "Person id")
    try:
        rows = [_row(values) for values in _people().filter(pk=pk).values(*_VALUE_FIELDS)[:1]]
    except Exception:
        raise _unreadable() from None
    if not rows:
        raise PersonNotFound(_NOT_FOUND)
    return rows[0]


def get_people(person_ids: Any, *, context, permission: str | None = None) -> list[dict]:
    """The active people among at most 100 ids, ordered by id. An id that is not an active person is left out, and the answer never says why."""
    caller = _verified_caller()
    _authorize(context, permission, caller)
    if isinstance(person_ids, (str, bytes, dict)) or not hasattr(person_ids, "__iter__"):
        raise InvalidInput("Person ids must be a list of whole numbers.")
    ids = sorted({_positive_int(value, "Person id") for value in person_ids})
    if len(ids) > MAX_IDS:
        raise InvalidInput(f"Ask for at most {MAX_IDS} people at a time.")
    if not ids:
        return []
    try:
        return [_row(values) for values in _people().filter(pk__in=ids).order_by("id").values(*_VALUE_FIELDS)]
    except Exception:
        raise _unreadable() from None


class UserDirectoryProvider:
    """Capability provider object; the operations are the module-level functions."""

    search_people = staticmethod(search_people)
    get_person = staticmethod(get_person)
    get_people = staticmethod(get_people)


def user_directory_contract_metadata() -> dict:
    return {
        "id": CAPABILITY_ID,
        "version": CAPABILITY_VERSION,
        "namespace": "tec_tac.user_directory",
        "operations": list(OPERATIONS),
        "python": "search_people(*, context, permission=None, search='', page=1, page_size=100) -> {data, page, page_size, has_more}",
        "callers": list(CALLERS),
        "limits": {"page_size": MAX_PAGE_SIZE, "search_characters": MAX_SEARCH, "ids_per_call": MAX_IDS, "display_name": MAX_DISPLAY_NAME},
        "errors": list(ERROR_CODES),
        "row_fields": list(ROW_FIELDS),
        "requires_framework": REQUIRES_FRAMEWORK,
        "notes": "Read-only. Core reads the people in one query for the people read (the person path adds a few small authority reads before it). The person path needs the caller module's own registered permission and Tactical's can_list_accounts (effective superusers pass); the audited global service context needs neither. People are not client-scoped in Core today; the module checks client and site scope itself.",
    }


def register_core_user_directory_capability():
    return register_capability(
        id=CAPABILITY_ID,
        module_id="core",
        version=CAPABILITY_VERSION,
        provider=UserDirectoryProvider(),
        description="Read-only directory of active people (name, role) for an allow-listed module.",
        operations=OPERATIONS,
        metadata=user_directory_contract_metadata(),
    )
