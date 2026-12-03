"""Core-owned Tec-Tac audit write contract.

Modules call this service instead of importing Tactical ``logs.models.AuditLog``.
Core resolves the authenticated actor and module provenance, validates a compact
public event vocabulary, and writes compatible rows into Tactical's existing
audit table so retention, export and reporting remain unified.
"""
from __future__ import annotations

import json
import logging
import re
import sys
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger("tec_tac.audit")

STANDARD_ACTIONS = frozenset({
    "add", "modify", "delete", "run", "approve", "deny", "enable", "disable",
    "install", "uninstall", "view", "export", "import", "sync", "test",
    "acknowledge", "resolve", "console_change_requested",
})
_CUSTOM_ACTION_RE = re.compile(r"^custom:[a-z0-9][a-z0-9_-]{0,63}$")
_OBJECT_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,99}$")
# 1.17.20: the failed row Core writes when Tactical refuses a change (tec_tac.tactical_operations). Only Core writes it.
CORE_ONLY_FAILED_ACTION = "custom:operation-failed"


class AuditContractError(ValueError):
    """Invalid public audit event or module/actor context."""


class AuditWriteError(RuntimeError):
    """Tactical AuditLog persistence failed in strict mode."""


class AuditActor:
    """Core-owned non-human audit provenance for trusted backend work."""

    __slots__ = ("kind", "module_id", "identity", "service", "device_id")

    def __init__(self, *, kind: str, module_id: str, identity: str, service: str | None = None, device_id: str | None = None):
        self.kind = kind
        self.module_id = module_id
        self.identity = identity
        self.service = service
        self.device_id = device_id


def _actor_part(value: Any, label: str, *, maximum: int = 128) -> str:
    value = str(value or "").strip()
    if not value:
        raise AuditContractError(f"{label} is required.")
    if len(value.encode("utf-8")) > maximum:
        raise AuditContractError(f"{label} exceeds {maximum} bytes.")
    if any(ord(ch) < 32 for ch in value):
        raise AuditContractError(f"{label} contains control characters.")
    return value


def service_audit_actor(*, module_id: str, service: str, identity: str | None = None) -> AuditActor:
    """Create service/system provenance for scheduled or background module work."""
    module = _resolve_module(module_id)
    service_name = _actor_part(service, "service")
    actor_identity = _actor_part(identity or f"{module['id']}.{service_name}", "identity", maximum=255)
    return AuditActor(kind="service", module_id=module["id"], service=service_name, identity=actor_identity)


def device_audit_actor(*, module_id: str, device_id: str, identity: str | None = None, service: str | None = None) -> AuditActor:
    """Create device/probe provenance for agent or probe result callbacks."""
    module = _resolve_module(module_id)
    did = _actor_part(device_id, "device_id", maximum=255)
    service_name = _actor_part(service, "service") if service not in (None, "") else None
    actor_identity = _actor_part(identity or did, "identity", maximum=255)
    return AuditActor(kind="device", module_id=module["id"], service=service_name, identity=actor_identity, device_id=did)


# 1.17.20: debug_info.actor_authority on a row accepted for a person who holds none of the module's own permissions.
ACTOR_AUTHORITY_DECLARED_OWNER = "declared-operation-owner"
# 1.17.30 (AD-34 condition 2): the same field on a deny row a server module wrote for a person with none of its permissions.
ACTOR_AUTHORITY_SERVER_MODULE_DENY = "server-module-deny"


def _declared_owner_row_allowed(actor, module: dict, action: Any) -> bool:
    """May a signed-in person with no grant of ``module`` still have this backend row written? (1.17.20)

    Yes only when Core finds the module is the declaring owner of the action: it registered at least one Tactical operation
    (``tactical_operations.list_operations``), so it is enabled, not legacy and not Core. Then:

    * ``deny`` is accepted (the module refused or saw Tactical refuse something it owns);
    * any other action is accepted only when it is the audit action of one of the module's operations that needs no module
      permission, and the person holds every Tactical flag of that operation (``rbac.tactical_permission_flags``, which
      refuses an installer user, a user with no role and any lookup failure). The row rests on the check Core would make anyway.

    An installer user, an unauthenticated actor, Core itself, a legacy module, a module with no operation, an action no operation
    declares and an operation that needs a module permission are all refused. Never raises: any error is a refusal.
    """
    try:
        if not getattr(actor, "is_authenticated", False) or getattr(actor, "is_installer_user", False):
            return False
        if module.get("id") == "core" or module.get("legacy"):
            return False
        try:
            wanted = _normalize_action(action)
        except AuditContractError:
            return False  # the writer raises its own error for an invalid action
        from .tactical_operations import list_operations

        operations = list_operations(module["id"])
        if not operations:
            return False
        if wanted == "deny":
            return True
        for operation in operations:
            declared = operation.get("audit") or {}
            if str(declared.get("action") or "") != wanted or operation.get("module_permission"):
                continue
            flags = list(operation.get("permissions") or ())
            if not flags:
                continue  # nothing to rest the row on
            from .rbac import tactical_permission_flags

            granted = tactical_permission_flags(actor, flags)
            if all(granted.get(flag) is True for flag in flags):
                return True
        return False
    except Exception:
        logger.exception("Unable to decide whether module %s owns audit action %s", module.get("id"), action)
        return False


_DENY_ROW_CATEGORIES = frozenset({"server", "core"})  # 1.17.95 (AD-34, Johan 29 October 2026): a core module may write a deny row too


def _module_deny_allowed(actor, module: dict, action: Any) -> bool:
    """May a server or core module write a deny row for a signed-in person who holds none of its permissions? (1.17.30, AD-34 condition 2; core since 1.17.95)

    Yes only when all of these hold: the actor is an authenticated person (not an installer user), the module is a signed, enabled,
    non-legacy module whose manifest category is ``server`` or ``core`` (module ``core`` itself, premium, test and empty are refused), the action is exactly ``deny``, and the verified caller (read from the call
    stack, never from an argument) is that same module. A missing or different caller, a Core, library or generated frame, and any other
    action or category are refused. Never raises: any error is a refusal.
    """
    try:
        if not getattr(actor, "is_authenticated", False) or getattr(actor, "is_installer_user", False):
            return False
        if module.get("id") == "core" or module.get("legacy") or module.get("category") not in _DENY_ROW_CATEGORIES:
            return False
        try:
            if _normalize_action(action) != "deny":
                return False
        except AuditContractError:
            return False
        # Imported here, not at module level: standalone loaders (spec_from_file_location) have no parent package, and a failed import is a refusal.
        from .caller_identity import calling_module_for_core_provider
        identity = calling_module_for_core_provider(provider_file=__file__)
        return identity is not None and identity.module_id == module["id"]
    except Exception:
        logger.exception("Unable to decide whether module %s may write a deny row", module.get("id"))
        return False


_server_module_deny_allowed = _module_deny_allowed  # the 1.17.30 name, kept for the existing test

# 1.17.95 (AD-54 eighth amendment, AD-31, AD-34): debug_info.actor_authority on a run or deny row written for a person (or verified-run owner)
# through a module that allows the verified calling module (for example WAPM through endpoint-comms). Set only in _actor_provenance.
ACTOR_AUTHORITY_VERIFIED_MODULE_CALLER = "verified-module-caller"
_VERIFIED_CALLER_ACTIONS = frozenset({"run", "deny"})


def _is_real_request(request) -> bool:
    """A Django HttpRequest, or a DRF Request that wraps one (the proof tec_tac.tactical_operations uses). A stand-in object is no proof."""
    try:
        from django.http import HttpRequest
    except ImportError:
        return False
    if isinstance(request, HttpRequest):
        return True
    try:
        from rest_framework.request import Request as DRFRequest
    except ImportError:
        return False
    return isinstance(request, DRFRequest) and isinstance(getattr(request, "_request", None), HttpRequest)


def _same_person(actor, user) -> bool:
    actor_pk, user_pk = getattr(actor, "pk", None), getattr(user, "pk", None)
    actor_name, user_name = str(getattr(actor, "username", "") or ""), str(getattr(user, "username", "") or "")
    return user is not None and actor_pk is not None and actor_pk == user_pk and bool(actor_name) and actor_name == user_name


def _verified_caller_actor_allowed(actor, module: dict, action: Any, request=None, verified_run=None) -> str | None:
    """The verified calling module's id when it may have this run or deny row written for ``actor``, else ``None`` (1.17.95).

    All of these must hold, and any error or doubt is a refusal (never raises): the actor is an authenticated person who is not an installer
    user; the provider module is an enabled, non-legacy extension and not Core; the action is exactly ``run`` or ``deny``; the provider
    registered a capability that opts in (``allowed_callers`` plus ``audit_person_for_allowed_callers: true``); Core itself finds from the
    call stack that the module that called the provider is installed, enabled, not legacy and on that list; and the person is proved either
    (a) by a real request with a session whose user is the actor, or (b) with no request, by a ``VerifiedSchedulerRun`` Core returned for a run
    of that calling module that is still running and whose owner is the actor.
    """
    try:
        if isinstance(actor, AuditActor) or not getattr(actor, "is_authenticated", False) or getattr(actor, "is_installer_user", False):
            return None
        if module.get("id") == "core" or module.get("legacy"):
            return None
        try:
            if _normalize_action(action) not in _VERIFIED_CALLER_ACTIONS:
                return None
        except AuditContractError:
            return None
        # Imported here, not at module level: standalone loaders (spec_from_file_location) have no parent package, and a failed import is a refusal.
        from . import capabilities
        allowed = capabilities.provider_audit_callers(module["id"])
        if not allowed:
            return None
        from .caller_identity import core_provider_second_caller
        caller = core_provider_second_caller(provider_file=__file__, through_module_id=module["id"])
        if caller is None or caller.kind != "module" or caller.module_id == module["id"] or caller.module_id not in allowed:
            return None
        if verified_run is None:
            if not _is_real_request(request) or getattr(request, "tec_tac_session", None) is None:
                return None
            if not _same_person(actor, getattr(request, "user", None)):
                return None
            return caller.module_id
        if request is not None:
            return None  # a run has no browser request: refuse the mix
        from . import scheduler_run_context
        if not scheduler_run_context.is_core_verified_run(verified_run) or verified_run.module_id != caller.module_id:
            return None
        owner = str(getattr(verified_run, "owner_username", "") or "")
        if not owner or owner != str(getattr(actor, "username", "") or "") or not scheduler_run_context.verified_run_still_running(verified_run):
            return None
        return caller.module_id
    except Exception:
        logger.exception("Unable to decide whether a verified module caller may write a row for module %s", module.get("id"))
        return None


def _actor_provenance(
    actor, module: dict, authority=None, action: Any = None, declared_owner_ok: bool = True, request=None, verified_run=None,
) -> tuple[str, dict[str, Any]]:
    if isinstance(actor, AuditActor):
        if actor.module_id != module["id"]:
            raise AuditContractError("non-human audit actor module_id must match the audit event module_id.")
        prefix = "service" if actor.kind == "service" else "device"
        username = f"{prefix}:{actor.identity}"[:255]
        details = {
            "actor_kind": actor.kind,
            "actor_identity": actor.identity,
            "actor_module_id": actor.module_id,
            "actor_service": actor.service,
            "actor_device_id": actor.device_id,
        }
        return username, {k: v for k, v in details.items() if v is not None}

    if not getattr(actor, "is_authenticated", False):
        raise AuditContractError("actor must be an authenticated Tactical user or a Core-owned audit actor.")
    # A person acting only under a Tactical permission is not a Tec-Tac module user (1.17.7). Core's executor has
    # already checked Tactical's permission and scope, so it passes its own internal authority.
    declared_owner = False
    server_deny = False
    verified_via = None
    if authority is not _TACTICAL_OPERATION_AUTHORITY and not _actor_can_use_module(actor, module):
        # 1.17.20: a person with none of the module's permissions, for an action the module declared through a Tactical operation.
        if declared_owner_ok and _declared_owner_row_allowed(actor, module, action):
            declared_owner = True
        elif authority is None and declared_owner_ok and _module_deny_allowed(actor, module, action):
            server_deny = True
        else:
            via = _verified_caller_actor_allowed(actor, module, action, request, verified_run) if authority is None and declared_owner_ok else None
            if via is None:
                raise AuditContractError(f"actor is not permitted to use Tec-Tac module {module['id']!r}.")
            verified_via = via
    username = str(getattr(actor, "username", "") or "").strip()
    if not username:
        raise AuditContractError("authenticated actor does not expose a username.")
    details = {"actor_kind": "human", "actor_identity": username}
    if declared_owner:
        details["actor_authority"] = ACTOR_AUTHORITY_DECLARED_OWNER  # set here only: a caller cannot supply it
    elif server_deny:
        details["actor_authority"] = ACTOR_AUTHORITY_SERVER_MODULE_DENY  # set here only: a caller cannot supply it
    elif verified_via is not None:
        details["actor_authority"] = ACTOR_AUTHORITY_VERIFIED_MODULE_CALLER  # set here only: a caller cannot supply either key
        details["actor_via_module_id"] = verified_via
    return username, details


def _framework_version() -> str:
    try:
        return (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except Exception:
        return "unknown"


def _resolve_module(module_id: str):
    module_id = str(module_id or "").strip()
    if not module_id:
        raise AuditContractError("module_id is required.")
    if module_id == "core":
        return {"id": "core", "version": _framework_version(), "permissions": (), "legacy": False}

    from .registry import get_plugins
    from .module_state import is_enabled, load_state

    matches = [p for p in get_plugins() if p.plugin_id == module_id and p.plugin_type in {"extension", "legacy"}]
    if len(matches) != 1:
        raise AuditContractError(f"Unknown or ambiguous Tec-Tac module_id: {module_id}")
    plugin = matches[0]
    if plugin.plugin_type == "extension" and not is_enabled(module_id, load_state()):
        raise AuditContractError(f"Tec-Tac module {module_id!r} is disabled.")
    permissions = tuple(sorted({code for _, values in plugin.permission_groups for code in values}))
    return {
        "id": plugin.plugin_id,
        "version": str(plugin.version or "0.0.0"),
        "permissions": permissions,
        "legacy": bool(plugin.legacy),
        "category": str(getattr(plugin, "category", "") or ""),
        "audit_events": tuple(getattr(plugin, "audit_events", ()) or ()),
    }


def _actor_can_use_module(actor, module: dict) -> bool:
    if not getattr(actor, "is_authenticated", False):
        return False
    if bool(getattr(actor, "is_superuser", False)):
        return True
    try:
        role = actor.get_and_set_role_cache()
    except Exception:
        role = getattr(actor, "role", None)
    if role is not None and bool(getattr(role, "is_superuser", False)):
        return True
    permissions = tuple(module.get("permissions") or ())
    if not permissions or module.get("id") == "core":
        return True
    try:
        from .rbac import effective_permissions
        granted = effective_permissions(actor)
    except Exception:
        logger.exception("Unable to resolve Tec-Tac audit module permissions for module=%s", module.get("id"))
        return False
    return bool(set(permissions) & set(granted))


def can_record(actor, module_id: str) -> bool:
    """Return whether actor may use the browser-facing audit writer for module."""
    try:
        module = _resolve_module(module_id)
    except AuditContractError:
        return False
    return _actor_can_use_module(actor, module)


def can_record_from_browser(actor, module_id: str) -> bool:
    """Return whether an authenticated actor may write browser audit for a module.

    Browser provenance is intentionally stricter than the backend ``record``
    contract.  Core provenance and modules without an explicit permission surface
    are never available to browser callers because Core cannot prove that module
    code, rather than an arbitrary authenticated user, originated the event.
    Permission-bearing modules additionally require one of their effective grants
    through ``_actor_can_use_module``.
    """
    try:
        module = _resolve_module(module_id)
    except AuditContractError:
        return False
    if module.get("id") == "core" or not tuple(module.get("permissions") or ()):
        return False
    return _actor_can_use_module(actor, module)


# Object types whose events Core scope-checks through core.resources (and whose refusals get a deny row).
SCOPE_CHECKED_OBJECT_TYPES = ("client", "site", "agent")
BROWSER_EVENT_OBJECT_TYPES = SCOPE_CHECKED_OBJECT_TYPES  # alias kept for 1.16.0 importers
BROWSER_PROVENANCE_MARKER = "module-declared-event"
# operation_context keys only Core sets. Payloads can never supply operation_context, so a module cannot forge them.
CORE_CONTEXT_KEYS = ("browser_provenance", "core_refusal", "server_provenance")
# 1.17.7: provenance of a row Core wrote itself around a Tactical call it ran server-side (tec_tac.tactical_operations).
SERVER_PROVENANCE_TACTICAL_OPERATION = "tactical-operation"
# 1.17.31 (C4): provenance of the rows Core writes for a relayed Tactical terminal socket (tec_tac.tactical_websocket). Core-only.
SERVER_PROVENANCE_TACTICAL_WEBSOCKET = "tactical-websocket"
# 1.17.90: provenance of the rows Core writes for the endpoint agent socket (tec_tac.endpoint_transport). Core-only.
SERVER_PROVENANCE_ENDPOINT_TRANSPORT = "endpoint-transport"
# 1.18.46: provenance of the rows Core writes for the Network Probe socket (tec_tac.probe_transport). Core-only.
SERVER_PROVENANCE_PROBE_TRANSPORT = "probe-transport"
# 1.18.37: provenance of the rows Core writes for an agent file download (tec_tac.agent_downloads). Core-only.
SERVER_PROVENANCE_AGENT_DOWNLOADS = "agent-downloads"
# 1.18.52: provenance of the rows Core writes for the Engineer Console certificates (tec_tac.console_certificates). Core-only.
SERVER_PROVENANCE_CONSOLE_CERTIFICATES = "console-certificates"
# 1.18.56: provenance of the rows Core writes for the Engineer Console sessions (tec_tac.console_sessions). Core-only.
SERVER_PROVENANCE_CONSOLE_SESSIONS = "console-sessions"
# Core-internal authority. Passed only by Core's own executor to _record_row, never through the public record().
_TACTICAL_OPERATION_AUTHORITY = object()


def declared_browser_event(actor, module_id: str, action: Any, object_type: Any) -> bool:
    """Return whether a permissionless module declared this browser audit event.

    This is the second browser path, used only when ``can_record_from_browser``
    said no. It accepts an event only when the module resolves, is installed and
    enabled, is not legacy, has no permission groups (permissioned modules keep
    their grant path) and lists this exact ``object_type`` and ``action`` in its
    manifest ``audit_events``. Core still cannot prove the module's code sent the
    event, so the caller must also pass the resource scope check for client, site
    and agent objects (``SCOPE_CHECKED_OBJECT_TYPES``). Any other declared object
    type has no scope check; the row is recorded under the signed-in user with the marker.
    """
    if not getattr(actor, "is_authenticated", False):
        return False
    try:
        module = _resolve_module(module_id)
    except AuditContractError:
        return False
    if module.get("id") == "core" or module.get("legacy") or tuple(module.get("permissions") or ()):
        return False
    wanted_action = str(action or "").strip().lower()
    wanted_type = str(object_type or "").strip().lower()
    if not _OBJECT_TYPE_RE.fullmatch(wanted_type):
        return False
    for declared_type, declared_actions in tuple(module.get("audit_events") or ()):
        if declared_type == wanted_type and wanted_action in declared_actions:
            return _actor_can_use_module(actor, module)
    return False


def _normalize_action(value: Any) -> str:
    action = str(value or "").strip().lower()
    if action in STANDARD_ACTIONS or _CUSTOM_ACTION_RE.fullmatch(action):
        return action
    raise AuditContractError(
        "action must use the standard Tec-Tac audit vocabulary or controlled custom:<slug> fallback."
    )


def _normalize_object_type(value: Any) -> str:
    object_type = str(value or "").strip().lower()
    if not _OBJECT_TYPE_RE.fullmatch(object_type):
        raise AuditContractError("object_type must be a lowercase slug up to 100 characters.")
    return object_type


def _correlation_id(request=None, explicit: Any = None) -> str:
    value = str(explicit or "").strip()
    if value:
        return value[:255]
    if request is not None:
        for attr in ("tec_tac_request_id", "correlation_id", "request_id"):
            value = str(getattr(request, attr, "") or "").strip()
            if value:
                return value[:255]
    # Never trust browser-supplied X-Request-ID/X-Correlation-ID as audit
    # provenance. Core has no middleware entry of its own, so the first row of a request mints the id and keeps it on
    # the request (1.17.16): every later row of the same request shares it.
    minted = str(uuid.uuid4())
    if request is not None:
        _remember_request_id(request, minted)
    return minted


def _remember_request_id(request, value: str) -> None:
    """Keep the id Core minted on the underlying Django request, so a DRF wrapper and the request it wraps agree.
    Never raises: a request that refuses the attribute simply gets a fresh id next time."""
    try:
        setattr(getattr(request, "_request", request), "tec_tac_request_id", value)
    except Exception:
        pass


def request_correlation_id(request) -> str:
    """The correlation id every Core audit row of this request carries (1.17.16). Public: a module backend reads it to
    stamp its own parent row, then passes it as ``correlation_id`` to ``audit.record``. Minted and kept on the request the
    first time it is asked for. Set by Core only; a browser header never becomes one. Without a request it is a new id."""
    return _correlation_id(request)


def _max_value_bytes() -> int:
    try:
        from django.conf import settings
        return int(getattr(settings, "AUDIT_MAX_VALUE_BYTES", 512 * 2**10))
    except Exception:
        return 512 * 2**10


def _tactical_json_bytes(value: Any) -> bytes:
    """Encode the way Tactical's AuditLog.save measures debug_info.

    Tactical uses json.dumps with the default ensure_ascii=True, so non-ASCII text
    counts as escaped characters. Measuring any other way undercounts and lets a row
    pass here that Tactical then replaces whole.
    """
    return json.dumps(value, default=str).encode("utf-8")


def _safe_metadata(metadata: Any) -> Any:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise AuditContractError("metadata must be an object when provided.")
    max_bytes = _max_value_bytes()
    # Reserve headroom for Core provenance so oversized module metadata does not
    # cause Tactical to replace the entire debug_info object.
    budget = max(1024, max_bytes - 8192)
    try:
        encoded = _tactical_json_bytes(metadata)
    except Exception:
        return {"error": "could not process audit metadata"}
    if len(encoded) > budget:
        return {
            "error": "value too large to store in audit log. Check documentation for configuring AUDIT_MAX_VALUE_BYTES",
            "original_bytes": len(encoded),
        }
    return metadata


def _keep_browser_provenance(marker: dict, original: Any) -> None:
    """Carry Core's own operation_context keys onto a 'value too large' marker."""
    if not isinstance(marker, dict) or not isinstance(original, dict):
        return
    provenance = original.get("browser_provenance")
    if isinstance(provenance, str) and len(provenance) <= 100:
        marker["browser_provenance"] = provenance
    if original.get("core_refusal") is True:
        marker["core_refusal"] = True
    server = original.get("server_provenance")
    if isinstance(server, str) and len(server) <= 100:
        marker["server_provenance"] = server
        operation = original.get("operation")
        if isinstance(operation, str) and len(operation) <= 100:
            marker["operation"] = operation
        status = original.get("tactical_status")
        if isinstance(status, int) and not isinstance(status, bool):
            marker["tactical_status"] = status


def _debug_info_bytes(debug_info: dict) -> int:
    try:
        return len(_tactical_json_bytes(debug_info))
    except (TypeError, ValueError, OverflowError):
        return 0


def _fit_debug_info(debug_info: dict) -> dict:
    """Keep the whole debug_info inside AUDIT_MAX_VALUE_BYTES.

    Tactical replaces the entire debug_info when it is over the limit, which would
    wipe Core provenance. Replace module metadata and operation_context with a
    'value too large' marker, the larger of the two first, and stop as soon as the
    row fits. Only keys that are present are touched. A replaced operation_context
    keeps Core's own keys (browser_provenance, core_refusal, server_provenance with its operation and tactical_status). Core keys (source,
    module_id, module_version, correlation_id, actor_*) always stay.
    """
    max_bytes = _max_value_bytes()
    if _debug_info_bytes(debug_info) <= max_bytes:
        return debug_info
    fitted = dict(debug_info)
    present = [key for key in ("metadata", "operation_context") if key in fitted]
    sizes = {key: _debug_info_bytes({key: fitted[key]}) for key in present}
    for key in sorted(present, key=lambda item: -sizes[item]):
        marker = {
            "error": "value too large to store in audit log. Check documentation for configuring AUDIT_MAX_VALUE_BYTES",
            "original_bytes": sizes[key],
        }
        if key == "operation_context":
            _keep_browser_provenance(marker, fitted[key])
        fitted[key] = marker
        if _debug_info_bytes(fitted) <= max_bytes:
            break
    return fitted


def _bounded_value(value: Any, label: str, *, maximum: int | None = None) -> Any:
    if value is None:
        return None
    try:
        from django.conf import settings
        limit = int(maximum or getattr(settings, "AUDIT_MAX_VALUE_BYTES", 512 * 2**10))
    except Exception:
        limit = int(maximum or 512 * 2**10)
    try:
        encoded = _tactical_json_bytes(value)
    except Exception as exc:
        raise AuditContractError(f"{label} could not be serialized.") from exc
    if len(encoded) > limit:
        raise AuditContractError(f"{label} exceeds the audit size limit ({limit} bytes).")
    return value


def _auditlog_model():
    # The Tactical import lives only inside Core. Extensions must never import it.
    from logs.models import AuditLog
    return AuditLog


# 1.18.39: the Tactical agent id shape (a private copy of endpoint_transport.AGENT_ID_PATTERN, so this file does not import it).
_AGENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_AGENT_HOSTNAME_MAX = 255


def _agent_model():
    # The Tactical import lives only inside Core. Extensions must never import it.
    from agents.models import Agent
    return Agent


def _checked_agent_id(agent_id: Any) -> str | None:
    """None stays None. Anything else must be a Tactical agent id string, or it is a contract error (1.18.39)."""
    if agent_id is None:
        return None
    if not isinstance(agent_id, str) or not _AGENT_ID_PATTERN.fullmatch(agent_id):
        raise AuditContractError("agent_id must be a Tactical agent id (letters, digits, dot, dash, underscore; 1 to 80 characters).")
    return agent_id


def _agent_hostname(agent_id: str) -> str | None:
    """The hostname of one device, from one indexed query (Agent.agent_id is unique). Fail soft: an unknown device or a database fault
    gives None, so the audit row is still written with the agent id alone and a strict write never fails because of this lookup."""
    try:
        hostname = _agent_model().objects.filter(agent_id=agent_id).values_list("hostname", flat=True).first()
    except Exception:
        logger.warning("Tec-Tac audit could not look up the device name for an audit row.", exc_info=True)
        return None
    if not isinstance(hostname, str) or not hostname:
        return None
    return hostname[:_AGENT_HOSTNAME_MAX]


def record(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    operation_context: dict | None = None,
    request=None,
    correlation_id: Any = None,
    strict: bool = False,
    verified_run=None,
    agent_id: str | None = None,
) -> dict[str, Any]:
    """Persist one Tec-Tac event through Tactical's native AuditLog.

    Validation errors are contract errors and are always raised. Persistence
    failures are non-fatal by default: they are logged at ERROR and returned as
    ``recorded=False``. Pass ``strict=True`` only when a Core-owned workflow has
    explicitly decided audit persistence is transaction-critical.

    ``operation_context.core_refusal``, ``browser_provenance`` and ``server_provenance``
    are Core-owned: only Core's own rows set them, so a caller that supplies any of
    them gets a contract error (``browser_provenance`` and ``server_provenance``
    since 1.17.6 and 1.17.7). The action ``custom:operation-failed`` is Core-only too (1.17.20): Core writes it when
    Tactical refuses a change, so a module cannot forge it. ``custom:outcome-unknown`` stays open to a module that
    writes its own outcome row.

    verified_run (1.17.95, optional): the VerifiedSchedulerRun Core returned to the calling module, for a run or deny row of a verified
    module caller whose actor is the run owner (see _verified_caller_actor_allowed and docs/module-audit.md). Ignored in every other case.

    agent_id (1.18.39, optional, additive): the Tactical agent id of the device the row is about. It must match ^[A-Za-z0-9._-]{1,80}$ or
    AuditContractError is raised. Core looks up the hostname with one indexed query and sets Tactical's AuditLog.agent and AuditLog.agent_id,
    which is what the Audit page uses to show Agent, Client and Site and to filter by the viewer's agent scope. The lookup is fail soft: an
    unknown device keeps agent_id with no hostname, and a lookup fault never fails a write, strict or not. Without agent_id nothing changes
    and no lookup runs. object_id keeps its own meaning.
    """
    agent_id = _checked_agent_id(agent_id)
    if isinstance(operation_context, dict):
        for key in CORE_CONTEXT_KEYS:
            if key in operation_context:
                raise AuditContractError(f"operation_context.{key} is Core-owned and may not be supplied.")
    _refuse_core_only_action(action)
    return _record_row(
        actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id,
        message=message, before=before, after=after, metadata=metadata, operation_context=operation_context,
        request=request, correlation_id=correlation_id, strict=strict, verified_run=verified_run, agent_id=agent_id,
    )


def _refuse_core_only_action(action: Any) -> None:
    """Refuse the action only Core writes (1.17.20). Compared after the same normalisation the writer uses."""
    try:
        normalized = _normalize_action(action)
    except AuditContractError:
        return  # the writer raises its own error for an invalid action
    if normalized == CORE_ONLY_FAILED_ACTION:
        raise AuditContractError(f"audit action {CORE_ONLY_FAILED_ACTION} is written by Core only.")


def record_core_refusal(
    *,
    actor,
    module_id: str,
    object_type: str,
    object_id: Any,
    message: str,
    metadata: dict,
    request=None,
) -> dict[str, Any]:
    """Write Core's own 'deny' row for a refused browser event.

    Used only by the browser audit view. The row carries the browser_provenance
    marker and operation_context.core_refusal = true, so it can be told apart from
    a 'deny' event a module declared and posted itself. Never strict: a failed
    deny write must not turn the refusal into a 500.
    """
    return _record_row(
        actor=actor, module_id=module_id, action="deny", object_type=object_type, object_id=object_id,
        message=message, metadata=metadata, request=request, strict=False,
        operation_context={"browser_provenance": BROWSER_PROVENANCE_MARKER, "core_refusal": True}, declared_owner_ok=False,
    )


def record_browser_declared(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    request=None,
) -> dict[str, Any]:
    """Write the row of a browser-declared event (Core 1.16.0 path), marked browser_provenance.

    Used only by the browser audit view. The public ``record()`` refuses ``browser_provenance`` since 1.17.6, so the
    view calls this Core-internal writer. Never strict.
    """
    _refuse_core_only_action(action)
    return _record_row(
        actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id,
        message=message, before=before, after=after, metadata=metadata, request=request, strict=False,
        operation_context={"browser_provenance": BROWSER_PROVENANCE_MARKER}, declared_owner_ok=False,
    )


def _record_tactical_operation(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    operation: str,
    tactical_status: int | None = None,
    refusal: bool = False,
    request=None,
    correlation_id: Any = None,
) -> dict[str, Any]:
    """Write the row of a Tactical call Core ran server-side (1.17.7). Private since 1.17.8; only Core's executor calls it. Never strict.

    The actor is the signed-in user and the module is the one that declared the operation. Core passes its internal
    authority, so a person acting only under a Tactical permission is not blocked by the module-permission check.
    The row carries operation_context.server_provenance, operation and tactical_status. ``refusal`` adds
    core_refusal = true, for Core's own deny rows.
    """
    context = {
        "server_provenance": SERVER_PROVENANCE_TACTICAL_OPERATION,
        "operation": str(operation)[:100],
        "tactical_status": tactical_status,
    }
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id,
        message=message, before=before, after=after, metadata=metadata, request=request, strict=False,
        operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY, correlation_id=correlation_id,
    )


def _record_tactical_websocket(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    websocket: str,
    refusal: bool = False,
    strict: bool = False,
    request=None,
    correlation_id: Any = None,
) -> dict[str, Any]:
    """Write a row for a Tactical terminal socket Core relays (1.17.31, C4). Private since 1.17.31: only Core's websocket code calls it.

    The actor is the signed-in user and the module is the owner of the route (the owner of the ticket's kind). Core passes its internal
    authority, so a person who acts under a Tactical permission only is not blocked by the module-permission check, as for a Tactical
    operation. The row carries operation_context.server_provenance = tactical-websocket and websocket (the kind). ``refusal`` adds
    core_refusal = true, for Core's own deny rows. ``strict`` raises AuditWriteError when the row cannot be written, so a start
    never happens without its row. The callers pass only the fields listed in docs/tactical-websocket.md: never typed input,
    output, a ticket or a token.
    """
    context = {
        "server_provenance": SERVER_PROVENANCE_TACTICAL_WEBSOCKET,
        "websocket": str(websocket)[:100],
    }
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id,
        message=message, after=after, metadata=metadata, request=request, strict=strict,
        operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY, correlation_id=correlation_id,
    )


def _record_agent_download(
    *,
    action: str,
    agent_id: str | None = None,
    message: Any = None,
    metadata: dict | None = None,
    strict: bool = False,
    actor: str = "service",
    refusal: bool = False,
) -> dict[str, Any]:
    """Write a row for an agent file download Core grants or serves (1.18.37). Private: only tec_tac.agent_downloads calls it.

    The module is core and the object is the agent. ``actor`` device (needs a valid agent id) records the device as the actor, else the
    agent-downloads service does. ``strict`` raises AuditWriteError when the row cannot be written: a grant and a served download need
    their row first. The row carries operation_context.server_provenance = agent-downloads, plus core_refusal for a refusal. Callers pass
    only the fields listed in docs/agent-downloads.md: never the link token, the link, an Authorization header or a full path.
    """
    if agent_id and actor == "device":
        row_actor = device_audit_actor(module_id="core", device_id=agent_id, service="agent-downloads")
    else:
        row_actor = service_audit_actor(module_id="core", service="agent-downloads")
    context = {"server_provenance": SERVER_PROVENANCE_AGENT_DOWNLOADS}
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=row_actor, module_id="core", action=action, object_type="agent", object_id=agent_id,
        message=message, metadata=metadata, strict=strict, operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY,
        agent_id=agent_id,
    )


def _record_agent_installer(
    *,
    action: str,
    message: Any = None,
    metadata: dict | None = None,
    strict: bool = True,
) -> dict[str, Any]:
    """Write a row for the public Endpoint Agent installer a module publishes or withdraws (1.18.39, AD-74). Private: only
    tec_tac.agent_downloads calls it.

    The module is core, the object type is agent-installer and the actor is the agent-downloads service. ``strict`` (the default) raises
    AuditWriteError when the row cannot be written: a publish or an unpublish needs its row in the same transaction. The row carries
    operation_context.server_provenance = agent-downloads. Callers pass only the fields listed in docs/agent-downloads.md: the file name,
    never a full path, a link or a token. An anonymous download of the installer writes no row.
    """
    return _record_row(
        actor=service_audit_actor(module_id="core", service="agent-downloads"), module_id="core", action=action,
        object_type="agent-installer", object_id=None, message=message, metadata=metadata, strict=strict,
        operation_context={"server_provenance": SERVER_PROVENANCE_AGENT_DOWNLOADS}, authority=_TACTICAL_OPERATION_AUTHORITY,
    )


def _record_endpoint_transport(
    *,
    action: str,
    agent_id: str | None = None,
    message: Any = None,
    metadata: dict | None = None,
    refusal: bool = False,
) -> dict[str, Any]:
    """Write a row for the endpoint agent socket Core runs (1.17.90). Private: only tec_tac.endpoint_transport calls it. Never strict.

    The module is core. The actor is the agent (device provenance, identity = the Tactical agent id) when the caller passes a valid agent
    id, else the endpoint-transport service. The row carries operation_context.server_provenance = endpoint-transport. ``refusal`` adds
    core_refusal = true. Callers pass only the fields listed in docs/endpoint-transport.md: never a token, an Authorization header or a
    frame payload.
    """
    if agent_id:
        actor = device_audit_actor(module_id="core", device_id=agent_id, service="endpoint-transport")
    else:
        actor = service_audit_actor(module_id="core", service="endpoint-transport")
    context = {"server_provenance": SERVER_PROVENANCE_ENDPOINT_TRANSPORT}
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=actor, module_id="core", action=action, object_type="agent", object_id=agent_id,
        message=message, metadata=metadata, strict=False, operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY,
    )


def _record_probe_transport(
    *,
    action: str,
    probe_id: str | None = None,
    message: Any = None,
    metadata: dict | None = None,
    refusal: bool = False,
) -> dict[str, Any]:
    """Write a row for the Network Probe socket Core runs (1.18.46). Private: only tec_tac.probe_transport calls it. Never strict.

    The module is core and the actor is the probe-transport service. The object is the probe (object_type probe, object_id the probe id when
    it is a valid one). The client and site the owner reported are in the metadata. The row carries operation_context.server_provenance =
    probe-transport. ``refusal`` adds core_refusal = true. Callers pass only the fields listed in docs/probe-transport.md: never a key, an
    Authorization header or a frame payload.
    """
    context = {"server_provenance": SERVER_PROVENANCE_PROBE_TRANSPORT}
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=service_audit_actor(module_id="core", service="probe-transport"), module_id="core", action=action, object_type="probe",
        object_id=probe_id, message=message, metadata=metadata, strict=False, operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY,
    )


def _record_console_certificates(
    *,
    actor,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    metadata: dict | None = None,
    strict: bool = False,
    refusal: bool = False,
) -> dict[str, Any]:
    """Write a row for the Engineer Console certificates (1.18.52). Private: only Core's own console_certificates files call it.

    The module is core. ``object_type`` is console_certificate or console_ca. ``actor`` is the signed-in person for an action they took, or
    the console-certificates service actor for the enrol route (the engineer's id and username then go in the metadata). ``strict`` raises
    AuditWriteError when the row cannot be written: the caller makes the change in the same transaction, so no row means no change. The row
    carries operation_context.server_provenance = console-certificates; ``refusal`` adds core_refusal = true. Callers pass only the fields
    listed in docs/console-certificates.md: a serial, a key fingerprint, a label, a date, ids, a reason, counts and the address. Never a
    code, a ticket, a key, a signature, a proof or a header value, and never the CA private key.
    """
    context = {"server_provenance": SERVER_PROVENANCE_CONSOLE_CERTIFICATES}
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=actor, module_id="core", action=action, object_type=object_type, object_id=object_id, message=message, metadata=metadata,
        strict=strict, operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY,
    )


def _record_console_sessions(
    *,
    actor,
    action: str,
    object_type: str = "console_session",
    object_id: Any = None,
    message: Any = None,
    metadata: dict | None = None,
    strict: bool = False,
    refusal: bool = False,
) -> dict[str, Any]:
    """Write a row for the Engineer Console sessions (1.18.56). Private: only Core's own console_sessions files call it.

    The module is core. ``object_type`` is console_session. ``actor`` is the signed-in engineer for a sign-in or a sign-out they made, or the
    console-sessions service actor where no person is known (a refused sign-in whose code did not match, a session that ended by itself).
    ``strict`` raises AuditWriteError when the row cannot be written: the sign-in makes its change in the same transaction, so no row means no
    session. The row carries operation_context.server_provenance = console-sessions; ``refusal`` adds core_refusal = true. Callers pass only the
    fields listed in docs/console-sessions.md: a serial, a PC label, ids, a reason, a date, counts and the address. Never a code, a verifier, a
    challenge, a token, a ticket, a certificate, a proof, a signature or a header value.
    """
    context = {"server_provenance": SERVER_PROVENANCE_CONSOLE_SESSIONS}
    if refusal:
        context["core_refusal"] = True
    return _record_row(
        actor=actor, module_id="core", action=action, object_type=object_type, object_id=object_id, message=message, metadata=metadata,
        strict=strict, operation_context=context, authority=_TACTICAL_OPERATION_AUTHORITY,
    )


def _record_row(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    operation_context: dict | None = None,
    request=None,
    correlation_id: Any = None,
    strict: bool = False,
    authority=None,
    declared_owner_ok: bool = True,
    verified_run=None,
    agent_id: str | None = None,
) -> dict[str, Any]:
    agent_id = _checked_agent_id(agent_id)
    module = _resolve_module(module_id)
    username, actor_info = _actor_provenance(actor, module, authority, action, declared_owner_ok, request, verified_run)
    normalized_action = _normalize_action(action)
    normalized_object_type = _normalize_object_type(object_type)
    oid = None if object_id is None else str(object_id)[:255]
    if message is not None and len(str(message).encode("utf-8")) > 4096:
        raise AuditContractError("message exceeds the audit size limit (4096 bytes).")
    before = _bounded_value(before, "before")
    after = _bounded_value(after, "after")
    if operation_context is None:
        operation_context = {}
    if not isinstance(operation_context, dict):
        raise AuditContractError("operation_context must be an object when provided.")
    op_context = _safe_metadata(operation_context)
    if op_context is not operation_context:
        _keep_browser_provenance(op_context, operation_context)
    op_correlation = op_context.get("correlation_id") if isinstance(op_context, dict) else None
    cid = _correlation_id(request, correlation_id or op_correlation)

    debug_info = {
        "source": "tec-tac",
        "module_id": module["id"],
        "module_version": module["version"],
        "object_id": oid,
        "correlation_id": cid,
        "metadata": _safe_metadata(metadata),
        "operation_context": op_context,
        **actor_info,
    }
    # Keep null provenance keys out of Tactical output without losing stable fields.
    debug_info = {key: value for key, value in debug_info.items() if value is not None}
    debug_info = _fit_debug_info(debug_info)

    # 1.18.39: the agent columns only when the caller names a device; no lookup and no extra key otherwise.
    agent_columns = {} if agent_id is None else {"agent": _agent_hostname(agent_id), "agent_id": agent_id}
    try:
        row = _auditlog_model().objects.create(
            username=username,
            action=normalized_action,
            object_type=normalized_object_type,
            before_value=before,
            after_value=after,
            message=None if message is None else str(message),
            debug_info=debug_info,
            **agent_columns,
        )
        return {
            "recorded": True,
            "id": getattr(row, "pk", getattr(row, "id", None)),
            "username": username,
            "action": normalized_action,
            "object_type": normalized_object_type,
            "module_id": module["id"],
            "module_version": module["version"],
            "correlation_id": cid,
        }
    except Exception as exc:
        logger.exception(
            "Tec-Tac audit write failed module=%s action=%s object_type=%s actor=%s",
            module["id"], normalized_action, normalized_object_type, username,
        )
        if strict:
            raise AuditWriteError("Tec-Tac audit write failed.") from exc
        return {
            "recorded": False,
            "error": "audit_write_failed",
            "error_type": exc.__class__.__name__,
            "module_id": module["id"],
        }


OUTCOMES = ("success", "refused", "failed")
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SECRET_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key)")
_REDACTED = "<redacted>"
_REDACT_DEPTH = 8
ACTOR_NOT_ALLOWED = "actor_not_allowed"


def _checked_reason_code(value: Any, outcome: str) -> str | None:
    """1.18.65: a refused or failed row needs a reason code of the form ``^[a-z][a-z0-9_-]{0,63}$``; a success row takes none."""
    if outcome == "success":
        if value is not None:
            raise AuditContractError("reason_code belongs to a refused or failed outcome only.")
        return None
    if not isinstance(value, str) or not _REASON_CODE_RE.fullmatch(value):
        raise AuditContractError("reason_code must match ^[a-z][a-z0-9_-]{0,63}$.")
    return value


def _redact_outcome_value(value: Any, depth: int = 0) -> Any:
    """1.18.65: the message and metadata of an outcome row never carry a secret. Text goes through the job-log scrubber (headers, bearer
    tokens, key=value pairs, URL credentials, private keys); a value under a key that names a secret is replaced whole. Pattern based, so
    a module still passes no secret on purpose."""
    if depth > _REDACT_DEPTH:
        return _REDACTED
    if isinstance(value, str):
        try:
            from .module_job_logs import scrub_text

            return scrub_text(value)
        except Exception:
            return _REDACTED  # fail closed: a scrubber that cannot run leaves no raw text
    if isinstance(value, dict):
        return {
            str(key): (_REDACTED if _SECRET_KEY_RE.search(str(key)) and item is not None else _redact_outcome_value(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_outcome_value(item, depth + 1) for item in value]
    return value


def _outcome_arguments(outcome: Any, action: Any, object_type: Any, reason_code: Any, message: Any, metadata: Any) -> tuple[str, str, str, str | None, Any, dict]:
    """Validate everything a module controls before anything is written. Returns (outcome, declared action, object type, reason code,
    clean message, clean metadata). Raises AuditContractError."""
    if outcome not in OUTCOMES:
        raise AuditContractError("outcome must be success, refused or failed.")
    declared = _normalize_action(action)
    _refuse_core_only_action(declared)
    object_type = _normalize_object_type(object_type)
    code = _checked_reason_code(reason_code, outcome)
    if metadata is not None and not isinstance(metadata, dict):
        raise AuditContractError("metadata must be an object when provided.")
    clean_metadata = _redact_outcome_value(dict(metadata or {}))
    if outcome != "success":
        # Core's own keys last, so a module cannot override them.
        clean_metadata["reason_code"] = code
        if outcome == "failed":
            clean_metadata["result"] = "failed"
        clean_metadata["declared_action"] = declared
    clean_message = None if message is None else _redact_outcome_value(str(message))
    return outcome, declared, object_type, code, clean_message, clean_metadata


def _write_outcome(*, outcome: str, declared: str, object_type: str, clean_message, clean_metadata: dict, actor, module_id: str,
                   object_id: Any, before: Any, after: Any, request, correlation_id: Any, strict: bool, agent_id: Any, verified_run) -> dict[str, Any]:
    """Write one already validated outcome row. A person the module's rules do not allow gives recorded False, error actor_not_allowed."""
    # success and failed: the declared action (a failed row is told apart by metadata.result "failed"; the Core-only custom:operation-failed
    # is never written from here, 1.18.65-1); refused: deny (the existing deny-row rules decide).
    written = "deny" if outcome == "refused" else declared
    module = _resolve_module(module_id)
    try:
        _actor_provenance(actor, module, None, written, True, request, verified_run)
    except AuditContractError:
        logger.warning("Tec-Tac audit outcome refused for module %s: the actor may not have a row written for it.", module["id"])
        return {"recorded": False, "error": ACTOR_NOT_ALLOWED, "module_id": module["id"], "outcome": outcome}
    result = _record_row(
        actor=actor, module_id=module_id, action=written, object_type=object_type, object_id=object_id, message=clean_message,
        before=before, after=after, metadata=clean_metadata, request=request, correlation_id=correlation_id, strict=strict,
        verified_run=verified_run, agent_id=agent_id,
    )
    return {**result, "outcome": outcome}


def record_outcome(
    *,
    actor,
    module_id: str,
    outcome: str,
    action: str,
    object_type: str,
    object_id: Any = None,
    reason_code: str | None = None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    request=None,
    correlation_id: Any = None,
    strict: bool = False,
    agent_id: str | None = None,
    verified_run=None,
) -> dict[str, Any]:
    """Write the row of one finished operation: it worked, it was refused, or it failed (1.18.65, capability core.audit_outcome 1.0.0).

    ``action`` is the action the module declares for the operation (add, modify, ...); the module never passes a Core-only action.

    * ``success`` writes ``action`` as the row's action. ``reason_code`` is not allowed.
    * ``refused`` writes the action ``deny`` with ``metadata.reason_code`` and ``metadata.declared_action``. The existing deny-row rules
      decide who may have it written (a server or core module for a person with none of its permissions, with the module's own code as
      the verified caller).
    * ``failed`` writes the declared ``action`` with ``metadata.result`` ``failed``, ``metadata.reason_code`` and ``metadata.declared_action``.
      The actor authority is checked against ``action``. The Core-only ``custom:operation-failed`` is never written from here, and a module
      cannot pass it to ``record()``.

    ``reason_code`` (required for refused and failed) must match ``^[a-z][a-z0-9_-]{0,63}$`` or AuditContractError is raised. Message and
    metadata pass the existing size limits and a secret scrubber first. Invalid input is a contract error and is always raised. When the
    actor may not have the row written (a premium module, a person the rules refuse) nothing is written and the answer is
    ``{"recorded": False, "error": "actor_not_allowed"}``: never an exception into a 403 or 500 path. Persistence errors follow
    ``record()``: logged and ``recorded`` False, raised as AuditWriteError only with ``strict=True``. The answer also carries ``outcome``.
    """
    outcome, declared, object_type, _code, clean_message, clean_metadata = _outcome_arguments(outcome, action, object_type, reason_code, message, metadata)
    agent_id = _checked_agent_id(agent_id)
    before = _bounded_value(before, "before")
    after = _bounded_value(after, "after")
    return _write_outcome(
        outcome=outcome, declared=declared, object_type=object_type, clean_message=clean_message, clean_metadata=clean_metadata, actor=actor,
        module_id=module_id, object_id=object_id, before=before, after=after, request=request, correlation_id=correlation_id, strict=strict,
        agent_id=agent_id, verified_run=verified_run,
    )


class AuditedChange:
    """What ``audited_change`` hands to the ``with`` block, and what it holds afterwards.

    ``after``, ``metadata`` and ``message`` start with the values the module passed and may be changed inside the block; the success row
    is written from them when the block ends. ``outcome`` is ``success`` or ``failed`` once the block has ended, ``row`` is the answer of
    the write, and ``durable`` is False when the caller itself runs inside an outer transaction (``connection.in_atomic_block``) that may
    still roll back, so a failed row written here can be lost with that outer transaction.
    """

    def __init__(self, *, durable: bool, after: Any, metadata: dict | None, message: Any):
        self.durable = durable
        self.after = after
        self.metadata = metadata
        self.message = message
        self.outcome: str | None = None
        self.row: dict[str, Any] | None = None

    @property
    def recorded(self) -> bool:
        return bool(self.row and self.row.get("recorded"))


class _AuditedChangeBlock:
    """The context manager behind ``audited_change``. A class, not a generator: the verified-caller check walks the call stack, and a
    ``contextlib`` frame between audit.py and the module would read as a library caller and refuse a legitimate row."""

    def __init__(self, *, actor, module_id, action, object_type, object_id, request, message, before, after, metadata, correlation_id,
                 strict, agent_id, verified_run, failure_reason_code):
        # Validated before the change runs, so a wrong argument never leaves a change half done.
        _outcome_arguments("success", action, object_type, None, message, metadata)
        _outcome_arguments("failed", action, object_type, failure_reason_code, message, metadata)
        self._agent_id = _checked_agent_id(agent_id)
        self._before = _bounded_value(before, "before")
        self._after = after
        self._args = dict(actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id,
                          request=request, correlation_id=correlation_id, verified_run=verified_run)
        self._metadata, self._message, self._strict = metadata, message, strict
        self._failure_reason_code = failure_reason_code
        self._atomic = None
        self.change: AuditedChange | None = None

    def _write(self, outcome: str, *, reason_code: str | None, strict: bool) -> dict[str, Any]:
        change = self.change
        message = change.message if outcome == "success" else self._message
        metadata = change.metadata if outcome == "success" else self._metadata
        args = self._args
        _, declared, object_type, _code, clean_message, clean_metadata = _outcome_arguments(
            outcome, args["action"], args["object_type"], reason_code, message, metadata)
        return _write_outcome(
            outcome=outcome, declared=declared, object_type=object_type, clean_message=clean_message, clean_metadata=clean_metadata,
            actor=args["actor"], module_id=args["module_id"], object_id=args["object_id"], before=self._before,
            after=_bounded_value(change.after, "after") if outcome == "success" else self._after, request=args["request"],
            correlation_id=args["correlation_id"], strict=strict, agent_id=self._agent_id, verified_run=args["verified_run"],
        )

    def __enter__(self) -> AuditedChange:
        from django.db import connection, transaction

        self.change = AuditedChange(durable=not bool(connection.in_atomic_block), after=self._after, metadata=self._metadata, message=self._message)
        self._atomic = transaction.atomic()  # a savepoint when the caller is already inside a transaction
        self._atomic.__enter__()
        return self.change

    def __exit__(self, exc_type, exc, tb):
        atomic, self._atomic = self._atomic, None
        if exc_type is None:
            try:
                # The success row is part of the change: it commits or rolls back with it.
                self.change.row = self._write("success", reason_code=None, strict=self._strict)
                self.change.outcome = "success"
            except BaseException:
                atomic.__exit__(*sys.exc_info())
                self._write_failed()
                raise
            try:
                atomic.__exit__(None, None, None)
            except BaseException:
                # The commit itself failed: the change and its success row are gone.
                self.change.outcome = "failed"
                self._write_failed()
                raise
            return False
        # The change raised: roll it back first, then write the failed row outside the rolled-back block so it survives.
        atomic.__exit__(exc_type, exc, tb)
        if isinstance(exc, Exception):
            self._write_failed()
        return False  # the exception goes on unchanged

    def _write_failed(self) -> None:
        self.change.outcome = "failed"
        try:
            # Never strict here: the change's own exception is the one the caller must see, and the change is already undone.
            self.change.row = self._write("failed", reason_code=self._failure_reason_code, strict=False)
        except Exception:
            logger.exception("Tec-Tac audit failed row could not be written for module %s", self._args["module_id"])
            self.change.row = {"recorded": False, "error": "audit_write_failed", "outcome": "failed"}


def audited_change(
    *,
    actor,
    module_id: str,
    action: str,
    object_type: str,
    object_id: Any,
    request=None,
    message: Any = None,
    before: Any = None,
    after: Any = None,
    metadata: dict | None = None,
    correlation_id: Any = None,
    strict: bool = False,
    agent_id: str | None = None,
    verified_run=None,
    failure_reason_code: str = "operation_failed",
) -> _AuditedChangeBlock:
    """Run a module's change in its own transaction and audit it (1.18.65, capability core.audit_outcome 1.0.0)::

        with audit.audited_change(actor=user, module_id="mymodule", action="modify", object_type="widget", object_id=widget.pk) as change:
            widget.save()
            change.after = {"name": widget.name}

    The rule, in one line: a refusal or failure row survives the rollback of the change it describes; a success row never outlives its change.

    * The block runs inside ``transaction.atomic()`` (a savepoint when the caller is already in a transaction).
    * Normal exit: the success row is written inside that block, so it commits or rolls back with the change.
    * An exception: the change is rolled back, then a failed row (the declared action, metadata.result failed) is written after the block is left (so it is not rolled back
      with it) and the exception is raised again unchanged. ``failure_reason_code`` is its reason code.
    * ``change.durable`` is False when the caller is itself inside an outer transaction that may still roll back: the failed row can then be
      lost with it, and the module knows.
    * Persistence errors follow ``record()``: logged and ``change.row["recorded"]`` False; ``strict=True`` raises AuditWriteError from the
      success row (which rolls the change back). The failed row is never strict, so the change's own exception is the one the caller sees.
    * An actor the module's rules do not allow writes nothing and gets ``recorded`` False, error ``actor_not_allowed``.
    """
    return _AuditedChangeBlock(
        actor=actor, module_id=module_id, action=action, object_type=object_type, object_id=object_id, request=request, message=message,
        before=before, after=after, metadata=metadata, correlation_id=correlation_id, strict=strict, agent_id=agent_id,
        verified_run=verified_run, failure_reason_code=failure_reason_code,
    )


class AuditOutcomeProvider:
    """Backend public contract ``core.audit_outcome`` (1.18.65): the two outcome helpers. Lives in audit.py so the verified-caller frame
    walk, which skips this file's frames, still finds the module that called it."""

    def record_outcome(self, *, actor, module_id: str, **event):
        return record_outcome(actor=actor, module_id=module_id, **event)

    def audited_change(self, *, actor, module_id: str, **event):
        return audited_change(actor=actor, module_id=module_id, **event)


_OUTCOME_PROVIDER = AuditOutcomeProvider()
AUDIT_OUTCOME_CAPABILITY_ID = "core.audit_outcome"
AUDIT_OUTCOME_VERSION = "1.0.0"
AUDIT_OUTCOME_OPERATIONS = ("record_outcome", "audited_change")


def register_core_audit_outcome_capability():
    from .capabilities import register_capability

    return register_capability(
        id=AUDIT_OUTCOME_CAPABILITY_ID,
        module_id="core",
        version=AUDIT_OUTCOME_VERSION,
        provider=_OUTCOME_PROVIDER,
        description="Audit rows for a success, a refusal and a failure, and a change block whose failure row survives its rollback.",
        operations=AUDIT_OUTCOME_OPERATIONS,
        metadata={
            "id": AUDIT_OUTCOME_CAPABILITY_ID,
            "version": AUDIT_OUTCOME_VERSION,
            "namespace": "tec_tac.audit",
            "operations": list(AUDIT_OUTCOME_OPERATIONS),
            "requires_framework": ">=1.18.65",
            "rule": "A refusal or failure row survives the rollback of the change it describes; a success row never outlives its change.",
            "notes": "No new table. Existing audit.record and every existing row shape are unchanged.",
        },
    )


class AuditProvider:
    """Backend public contract exposed to server-side Tec-Tac modules."""

    def record(self, *, actor, module_id: str, **event):
        return record(actor=actor, module_id=module_id, **event)

    def service_actor(self, *, module_id: str, service: str, identity: str | None = None):
        return service_audit_actor(module_id=module_id, service=service, identity=identity)

    def device_actor(self, *, module_id: str, device_id: str, identity: str | None = None, service: str | None = None):
        return device_audit_actor(module_id=module_id, device_id=device_id, identity=identity, service=service)


_PROVIDER = AuditProvider()


def get_audit_provider() -> AuditProvider:
    return _PROVIDER
