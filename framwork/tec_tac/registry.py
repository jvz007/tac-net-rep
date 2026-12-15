"""Tec-Tac plugin registry.

First-class plugin types use a shared extension ID:

* extensions/<extension-id>/
* reportsets/<extension-id>/

Each plugin directory contains a ``tec_tac.json`` manifest. The directory name
is the stable extension ID. A reportset is optional; when present it must use the same ID.

Extensions may declare role-based permission groups in their manifest. Reportsets
do not own permissions.
"""

from __future__ import annotations

import json
import os
import re
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent
TEC_TAC_ROOT = FRAMEWORK_ROOT.parent
EXTENSIONS_ROOT = TEC_TAC_ROOT / "extensions"
REPORTSETS_ROOT = TEC_TAC_ROOT / "reportsets"
MANIFEST_NAME = "tec_tac.json"
SUPPORTED_TYPES = frozenset({"extension", "reportset"})
SUPPORTED_KEYS = frozenset({
    "id", "type", "version", "python_paths", "django_apps", "permission_groups",
    "dependencies", "optional_dependencies", "requires", "licensing", "migration",
    "publisher_permissions", "name", "category", "audit_events", "replaces", "capabilities",
    # 1.17.16: ``routes`` {prefix, urlconf} lets Core serve a module's urls at /api/tfd/<prefix>/; ``description`` is a short plain text.
    "routes", "description",
    # 1.17.17: ``server_maintenance_actions`` lets a signed module register its own Core server-maintenance actions on install.
    "server_maintenance_actions",
    # 1.18.70 (AD-90): ``uninstall_action`` names one of the module's own server-maintenance actions that Core runs once when the module is uninstalled.
    "uninstall_action",
    # 1.17.61: ``system_actions`` lists the ids of the system actions (core.system_actions) the module registers, so the signed manifest shows
    # an administrator that the module can run unattended Tactical work. Extensions only, at most 20.
    "system_actions",
    # 1.17.80: ``scheduler_person_actions`` lists the module's own Scheduler action ids that run as the person who confirmed the schedule
    # (every run re-checks that person). Extensions only, at most 20.
    "scheduler_person_actions",
    # 1.17.116: ``sandbox_runners`` lets a signed module register up to 4 programs that core.sandbox may run as an unprivileged,
    # resource-limited process (docs/sandbox-capability.md). Extensions only.
    "sandbox_runners",
})
# Object types core.resources can scope-check for the browser audit writer. Any other
# lowercase slug may be declared since 1.17.0, but carries no scope check (see docs/module-audit.md).
SCOPE_CHECKED_OBJECT_TYPES = ("client", "site", "agent")
AUDIT_EVENT_OBJECT_TYPES = SCOPE_CHECKED_OBJECT_TYPES  # alias kept for importers of the 1.16.0 name
AUDIT_EVENT_MAX_ENTRIES = 20
AUDIT_EVENT_MAX_ACTIONS = 20
CAPABILITY_MAX_ENTRIES = 200
_CAPABILITY_ID_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$")
ROUTE_PREFIX_MAX = 64
DESCRIPTION_MAX = 500
_ROUTE_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_URLCONF_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_CAPABILITY_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")

# 1.17.17: manifest key ``server_maintenance_actions`` (see docs/server-maintenance-capability.md, 'Registering from a module manifest').
SYSTEM_ACTIONS_MAX = 20
_SYSTEM_ACTION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SERVER_MAINTENANCE_ACTIONS_MAX = 32
SERVER_MAINTENANCE_EXECUTABLE_PREFIX = "server_maintenance/actions/"
SERVER_MAINTENANCE_REGISTER_PERMISSION = "server_maintenance.register"
_SM_ACTION_KEYS = frozenset({
    "id", "description", "permission", "executable", "argv", "parameters", "timeout_seconds", "success_exit_codes", "revision", "protected",
    "signals", "waits_for_person", "secret_inputs",
})
# 1.17.112: the fixed signal names an action may list, and the longest wait an action that waits for a person may declare
SERVER_MAINTENANCE_SIGNAL_NAMES = ("continue", "abort")
SERVER_MAINTENANCE_SIGNALS_MAX = 2
SERVER_MAINTENANCE_WAITS_MAX_SECONDS = 4 * 60 * 60
# 1.17.113: secret_inputs lists the owner's own secrets (core.secrets names) a root program may read from a tmpfs folder while its job runs
SERVER_MAINTENANCE_SECRET_INPUTS_MAX = 8
SERVER_MAINTENANCE_SECRET_INPUTS_MIN_FRAMEWORK = (1, 17, 113)
_SM_SECRET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SM_ACTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
# 1.17.116: manifest key ``sandbox_runners`` (see docs/sandbox-capability.md). The root helper scripts/sandbox-helper.py applies the same rules again.
SANDBOX_RUNNERS_MAX = 4
SANDBOX_REGISTER_PERMISSION = "sandbox.register"
SANDBOX_MIN_FRAMEWORK = (1, 17, 116)
SANDBOX_EXECUTABLE_PREFIX = "sandbox/runners/"
_SANDBOX_RUNNER_KEYS = frozenset({
    "id", "description", "executable", "argv", "parameters", "environment", "runtime_roots", "credential_files", "credential_return",
    "limits", "revision", "allowed_hosts",
})
# 1.18.24 (AD-65 Patch B): ``allowed_hosts`` is back. Exact lower-case DNS names the run's egress proxy may open a tunnel to, on port 443 only.
# scripts/sandbox-helper.py applies the same rules again (parse_runners); a test keeps the two in step.
SANDBOX_ALLOWED_HOSTS_MAX = 16
SANDBOX_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
SANDBOX_HOST_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".lan")
# name -> (default, Core ceiling). A Core patch raises a ceiling, never a module.
SANDBOX_LIMITS = {
    "memory_mb": (1024, 2048), "cpu_percent": (100, 200), "tasks": (256, 512), "run_seconds": (240, 600), "stdout_kib": (512, 1024),
    "stderr_kib": (64, 64), "scratch_mb": (64, 256), "input_kib": (64, 256), "queue_seconds": (10, 30),
}
SANDBOX_RESERVED_ENV = frozenset({
    "HOME", "TMPDIR", "SSL_CERT_FILE", "SANDBOX_WORK", "SANDBOX_OUT",
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "NO_PROXY", "no_proxy",  # 1.18.24: Core alone sets the proxy
})
SANDBOX_CREDENTIAL_FILES_MAX = 2
SANDBOX_RUNTIME_ROOTS_MAX = 8
SANDBOX_ENV_MAX = 32
_SANDBOX_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SANDBOX_SECRET_ENV_RE = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|APIKEY|API_KEY|PRIVATE)", re.IGNORECASE)
_SM_PARAMETER_TYPES = frozenset({"string", "integer", "boolean", "enum"})
_SM_MAX_TIMEOUT_SECONDS = 7 * 24 * 60 * 60

class RegistryError(RuntimeError):
    """Raised when Tec-Tac plugin metadata is invalid."""

@dataclass(frozen=True)
class PluginSpec:
    plugin_id: str
    plugin_type: str
    root: Path
    version: str = "0.0.0"
    python_paths: tuple[Path, ...] = ()
    django_apps: tuple[str, ...] = ()
    permission_groups: tuple[tuple[str, tuple[str, ...]], ...] = ()
    publisher_permissions: tuple[str, ...] = ()
    name: str = ""
    category: str = ""
    legacy: bool = False
    audit_events: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # AD-20 (1.17.9): the one core module this module replaces, and the public contracts it declares (id, X.Y.Z).
    # ``capabilities_declared`` tells an absent key from an empty one, so a core module cannot hide a contract.
    replaces: str = ""
    capabilities: tuple[tuple[str, str], ...] = ()
    capabilities_declared: bool = False
    # 1.17.16: the optional ``routes`` key (both empty when absent) and ``description`` (empty when absent).
    route_prefix: str = ""
    route_urlconf: str = ""
    description: str = ""
    # 1.17.17: the validated ``server_maintenance_actions`` entries (plain dicts, see ``_server_maintenance_actions``). Left out of
    # equality and hashing so a spec stays comparable and hashable.
    server_maintenance_actions: tuple = field(default=(), compare=False, repr=False)
    # 1.18.70 (AD-90): the validated ``uninstall_action`` id (empty when the key is absent). Left out of equality like the field above.
    uninstall_action: str = field(default="", compare=False, repr=False)
    # 1.17.61: the validated ``system_actions`` ids (empty when the key is absent). Left out of equality like the field above.
    system_actions: tuple = field(default=(), compare=False, repr=False)
    # 1.17.80: the validated ``scheduler_person_actions`` ids (empty when the key is absent). Left out of equality like the field above.
    scheduler_person_actions: tuple = field(default=(), compare=False, repr=False)
    # 1.17.116: the validated ``sandbox_runners`` entries (plain dicts, empty when the key is absent). Left out of equality like the fields above.
    sandbox_runners: tuple = field(default=(), compare=False, repr=False)
    # 1.17.71: the declared ``dependencies`` and ``optional_dependencies`` as sorted (module id, version constraint) pairs. Read leniently (never
    # raises; module_manager_v2 refuses a malformed manifest at install). Left out of equality like the fields above.
    dependencies: tuple = field(default=(), compare=False, repr=False)
    optional_dependencies: tuple = field(default=(), compare=False, repr=False)
    # 1.17.72: True when either key was present but unusable (not an object) or had an entry that was skipped (blank or non-text id). The pairs
    # above then may be short, so module_dependants answers ``complete`` False. Left out of equality like the fields above.
    dependencies_incomplete: bool = field(default=False, compare=False, repr=False)

    def capability_map(self) -> dict[str, str]:
        return dict(self.capabilities)

    def permission_group_map(self) -> dict[str, tuple[str, ...]]:
        return dict(self.permission_groups)

def _safe_name(value: str, label: str) -> str:
    value = value.strip()
    if not value:
        raise RegistryError(f"{label} must not be blank.")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-_ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    if any(ch not in allowed for ch in value):
        raise RegistryError(f"Invalid {label.lower()}: {value!r}")
    return value

def _safe_plugin_id(value: str) -> str:
    return _safe_name(value, "Plugin ID")

def _string_list(payload: dict, key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    value = payload.get(key, list(default))
    if not isinstance(value, list):
        raise RegistryError(f"Manifest key {key!r} must be a JSON array.")
    result = tuple(str(item).strip() for item in value)
    if any(not item for item in result):
        raise RegistryError(f"Manifest key {key!r} contains a blank entry.")
    return result

def _permission_groups(payload: dict, plugin_type: str, plugin_id: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    raw = payload.get("permission_groups", {})
    if not isinstance(raw, dict):
        raise RegistryError("Manifest key 'permission_groups' must be a JSON object.")
    if plugin_type != "extension" and raw:
        raise RegistryError(f"Reportset {plugin_id!r} may not declare permission_groups; permissions belong to the extension.")
    groups = []
    for group_name, permissions in raw.items():
        name = _safe_name(str(group_name), "Permission group")
        if not isinstance(permissions, list) or not permissions:
            raise RegistryError(f"Permission group {name!r} must contain a non-empty JSON array.")
        values = tuple(str(item).strip() for item in permissions)
        if any(not item for item in values):
            raise RegistryError(f"Permission group {name!r} contains a blank permission.")
        if len(set(values)) != len(values):
            raise RegistryError(f"Permission group {name!r} contains duplicate permissions.")
        for codename in values:
            if len(codename) > 150:
                raise RegistryError(f"Permission codename exceeds 150 characters: {codename!r}")
            if not codename.startswith(plugin_id + "."):
                raise RegistryError(f"Permission {codename!r} must begin with the extension ID prefix {plugin_id + '.'!r}.")
        groups.append((name, values))
    return tuple(groups)



def _audit_events(payload: dict, plugin_type: str, plugin_id: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Parse the optional ``audit_events`` key: browser audit events a permissionless module declares."""
    if "audit_events" not in payload:
        return ()
    raw = payload["audit_events"]
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare audit_events; audit events belong to the extension.")
    if not isinstance(raw, list):
        raise RegistryError("Manifest key 'audit_events' must be a JSON array.")
    if len(raw) > AUDIT_EVENT_MAX_ENTRIES:
        raise RegistryError(f"Manifest audit_events may not contain more than {AUDIT_EVENT_MAX_ENTRIES} entries.")
    from .audit import _CUSTOM_ACTION_RE, _OBJECT_TYPE_RE, STANDARD_ACTIONS
    entries = []
    seen_types = set()
    for entry in raw:
        if not isinstance(entry, dict):
            raise RegistryError("Manifest audit_events entries must be JSON objects.")
        unknown = sorted(set(entry) - {"object_type", "actions"})
        if unknown:
            raise RegistryError(f"Manifest audit_events entry contains unsupported keys {unknown!r}.")
        object_type = entry.get("object_type")
        if not isinstance(object_type, str) or not _OBJECT_TYPE_RE.fullmatch(object_type):
            raise RegistryError("Manifest audit_events object_type must be a lowercase slug up to 100 characters.")
        if object_type in seen_types:
            raise RegistryError(f"Manifest audit_events declares object_type {object_type!r} more than once.")
        seen_types.add(object_type)
        actions = entry.get("actions")
        if not isinstance(actions, list) or not actions:
            raise RegistryError(f"Manifest audit_events actions for {object_type!r} must be a non-empty JSON array.")
        if len(actions) > AUDIT_EVENT_MAX_ACTIONS:
            raise RegistryError(f"Manifest audit_events actions for {object_type!r} may not exceed {AUDIT_EVENT_MAX_ACTIONS}.")
        for action in actions:
            if not isinstance(action, str) or not (action in STANDARD_ACTIONS or _CUSTOM_ACTION_RE.fullmatch(action)):
                raise RegistryError(
                    f"Manifest audit_events action {action!r} must be a standard Tec-Tac audit action or custom:<slug>."
                )
        if len(set(actions)) != len(actions):
            raise RegistryError(f"Manifest audit_events actions for {object_type!r} contain duplicates.")
        entries.append((object_type, tuple(actions)))
    return tuple(entries)


def _publisher_permissions(payload: dict, plugin_type: str, plugin_id: str) -> tuple[str, ...]:
    raw = payload.get("publisher_permissions") or []
    if not isinstance(raw, list) or any(not isinstance(value, str) or not value.strip() for value in raw):
        raise RegistryError("Manifest publisher_permissions must be an array of non-empty strings.")
    if plugin_type != "extension" and raw:
        raise RegistryError(f"Reportset {plugin_id!r} may not declare publisher_permissions.")
    values = tuple(value.strip() for value in raw)
    if len(set(values)) != len(values):
        raise RegistryError("Manifest publisher_permissions contains duplicates.")
    allowed = {"module.install", "server_maintenance.register", SANDBOX_REGISTER_PERMISSION}
    unknown = sorted(set(values) - allowed)
    if unknown:
        raise RegistryError(f"Manifest publisher_permissions contains unsupported permission(s): {unknown!r}.")
    return values


def _sm_parameters(schema, label: str) -> dict:
    """The typed parameter schema of one server-maintenance action: the rules the root helper applies again (validate_manifest)."""
    if not isinstance(schema, dict) or len(schema) > 64:
        raise RegistryError(f"{label} parameters must be an object with at most 64 entries.")
    for name, spec in schema.items():
        if not isinstance(name, str) or not _SM_ACTION_ID_RE.fullmatch(name):
            raise RegistryError(f"{label} parameter name {name!r} is invalid.")
        if not isinstance(spec, dict):
            raise RegistryError(f"{label} parameter {name!r} schema must be an object.")
        ptype = spec.get("type", "string")
        if ptype not in _SM_PARAMETER_TYPES:
            raise RegistryError(f"{label} parameter {name!r} has an unsupported type (string, integer, boolean or enum).")
        if ptype == "enum" and (not isinstance(spec.get("choices"), list) or not spec["choices"]):
            raise RegistryError(f"{label} enum parameter {name!r} requires choices.")
        if "pattern" in spec:
            try:
                re.compile(str(spec["pattern"]))
            except re.error as exc:
                raise RegistryError(f"{label} parameter {name!r} has an invalid pattern.") from exc
    return schema


_SANDBOX_PERCENT_TEXT = "may not contain '%' (systemd would read it as a specifier; refused until the dev02 canary shows how it is treated)"


def _sandbox_no_percent(schema: dict, label: str) -> dict:
    """1.17.120: a sandbox runner's string default and enum choices never hold '%' (the root helper refuses it again). Applies to
    ``sandbox_runners`` only: server_maintenance_actions share ``_sm_parameters`` and keep allowing '%'."""
    for name, spec in schema.items():
        if spec.get("type", "string") == "string" and isinstance(spec.get("default"), str) and "%" in spec["default"]:
            raise RegistryError(f"{label} parameter {name!r} default {_SANDBOX_PERCENT_TEXT}.")
        if spec.get("type") == "enum" and any(isinstance(choice, str) and "%" in choice for choice in spec["choices"]):
            raise RegistryError(f"{label} enum parameter {name!r} choices {_SANDBOX_PERCENT_TEXT}.")
    return schema


SANDBOX_PATTERN_TEXT = "pattern is not supported; use enum choices or max_length"
SANDBOX_MAX_LENGTH_LIMIT = 65536
SANDBOX_INT_LIMIT = 2 ** 31


def _sandbox_parameter_limits(schema, label: str):
    """1.18.26 (AD-65 Patch C): a sandbox runner parameter's ``max_length``, ``minimum`` and ``maximum`` are real whole numbers (a bool or a
    string is refused with a plain message, never an uncaught TypeError), ``max_length`` is 1 to 65536, and ``pattern`` is not a field at all
    (the root helper refuses it again). Applies to ``sandbox_runners`` only: server_maintenance_actions keep their own rules. A value that is
    not an object is left to ``_sm_parameters``, which gives its own message."""
    if not isinstance(schema, dict):
        return schema
    for name, spec in schema.items():
        if not isinstance(spec, dict):
            continue
        where = f"{label} parameter {name!r}"
        if "pattern" in spec:
            raise RegistryError(f"{where}: {SANDBOX_PATTERN_TEXT}.")
        for key in ("max_length", "minimum", "maximum"):
            if key not in spec:
                continue
            value = spec[key]
            if isinstance(value, bool) or not isinstance(value, int):
                raise RegistryError(f"{where} {key} must be a whole number.")
            if key == "max_length" and not 1 <= value <= SANDBOX_MAX_LENGTH_LIMIT:
                raise RegistryError(f"{where} max_length must be 1 to {SANDBOX_MAX_LENGTH_LIMIT}.")
            if key != "max_length" and abs(value) > SANDBOX_INT_LIMIT:
                raise RegistryError(f"{where} {key} is out of range.")
        if "minimum" in spec and "maximum" in spec and spec["minimum"] > spec["maximum"]:
            raise RegistryError(f"{where} minimum may not be above maximum.")
    return schema


def _server_maintenance_actions(payload: dict, plugin_type: str, plugin_id: str, plugin_dir: Path,
                                permission_groups, publisher_permissions) -> tuple[dict, ...]:
    """Parse the optional ``server_maintenance_actions`` key (1.17.17): the Core server-maintenance actions a signed module registers.

    Each entry is ``{id, description, permission, executable, argv, parameters, timeout_seconds, success_exit_codes, revision}``
    (and ``protected``: true, which keeps an action out of automatic registration). Extensions only, at most 32 entries. Rules:
    ``id`` starts with ``<module_id>.`` and is unique; ``permission`` is required and is one the same module declares in
    ``permission_groups``; ``executable`` is a path below the module's ``server_maintenance/actions/`` folder (relative, no ``..``,
    no symlink, an existing file); ``argv`` and ``parameters`` follow the root helper's typed rules (no shell text: argv entries are
    literal strings or ``{"param": name}``); the module must also declare publisher_permissions ``server_maintenance.register``,
    the AD-10 gate. The root helper checks the same rules again from the root-owned installed manifest. Returns plain dicts, or ``()``
    when the key is absent."""
    if "server_maintenance_actions" not in payload:
        return ()
    raw = payload["server_maintenance_actions"]
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare server_maintenance_actions; they belong to the extension.")
    if not isinstance(raw, list):
        raise RegistryError("Manifest key 'server_maintenance_actions' must be a JSON array.")
    if len(raw) > SERVER_MAINTENANCE_ACTIONS_MAX:
        raise RegistryError(f"Manifest server_maintenance_actions may not contain more than {SERVER_MAINTENANCE_ACTIONS_MAX} entries.")
    if not raw:
        return ()
    if SERVER_MAINTENANCE_REGISTER_PERMISSION not in publisher_permissions:
        raise RegistryError(
            f"Module {plugin_id!r} declares server_maintenance_actions and must also declare publisher_permissions "
            f"{SERVER_MAINTENANCE_REGISTER_PERMISSION!r}: the publisher that signs it must hold that permission (AD-10)."
        )
    declared_permissions = {code for _, codes in permission_groups for code in codes}
    entries, seen = [], set()
    for index, entry in enumerate(raw):
        label = f"Manifest server_maintenance_actions entry {index + 1}"
        if not isinstance(entry, dict):
            raise RegistryError(f"{label} must be a JSON object.")
        unknown = sorted(set(entry) - _SM_ACTION_KEYS)
        if unknown:
            raise RegistryError(f"{label} contains unsupported keys {unknown!r}.")
        action_id = entry.get("id")
        if not isinstance(action_id, str) or not _SM_ACTION_ID_RE.fullmatch(action_id):
            raise RegistryError(f"{label} id must be letters, digits, '.', '_' or '-' (1 to 128 characters).")
        if not action_id.startswith(plugin_id + ".") or action_id == plugin_id + ".":
            raise RegistryError(f"Server-maintenance action id {action_id!r} must begin with the module ID prefix {plugin_id + '.'!r}.")
        if action_id in seen:
            raise RegistryError(f"Manifest server_maintenance_actions declares {action_id!r} more than once.")
        seen.add(action_id)
        label = f"Server-maintenance action {action_id!r}"
        permission = entry.get("permission")
        if not isinstance(permission, str) or permission not in declared_permissions:
            raise RegistryError(f"{label} needs a permission that this module declares in permission_groups.")
        executable = entry.get("executable")
        if not isinstance(executable, str) or not executable or "\x00" in executable or "\\" in executable or executable.startswith("/"):
            raise RegistryError(f"{label} executable must be a relative path inside the module folder.")
        parts = executable.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise RegistryError(f"{label} executable may not contain empty, '.' or '..' path parts.")
        if not executable.startswith(SERVER_MAINTENANCE_EXECUTABLE_PREFIX) or len(parts) < 3:
            raise RegistryError(f"{label} executable must be a file below {SERVER_MAINTENANCE_EXECUTABLE_PREFIX!r} in the module folder.")
        current = plugin_dir
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise RegistryError(f"{label} executable may not use a symlink.")
        if not current.is_file():
            raise RegistryError(f"{label} executable {executable!r} does not exist in the module folder.")
        schema = _sm_parameters(entry.get("parameters", {}), label)
        argv = entry.get("argv", [])
        if not isinstance(argv, list) or len(argv) > 64:
            raise RegistryError(f"{label} argv must be an array with at most 64 entries.")
        for item in argv:
            if isinstance(item, str):
                if "\x00" in item or len(item) > 4096:
                    raise RegistryError(f"{label} has an invalid literal argv entry.")
            elif not (isinstance(item, dict) and set(item) == {"param"} and isinstance(item["param"], str) and item["param"] in schema):
                raise RegistryError(f"{label} argv entries must be literal strings or {{'param': '<declared parameter>'}}; no shell text.")
        timeout = entry.get("timeout_seconds", 3600)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1 or timeout > _SM_MAX_TIMEOUT_SECONDS:
            raise RegistryError(f"{label} timeout_seconds must be a whole number from 1 to {_SM_MAX_TIMEOUT_SECONDS}.")
        codes = entry.get("success_exit_codes", [0])
        if not isinstance(codes, list) or not codes or any(isinstance(code, bool) or not isinstance(code, int) for code in codes):
            raise RegistryError(f"{label} success_exit_codes must be a non-empty array of whole numbers.")
        description = entry.get("description", "")
        if not isinstance(description, str) or len(description) > DESCRIPTION_MAX or any(ord(ch) < 32 or ord(ch) == 127 for ch in description):
            raise RegistryError(f"{label} description must be plain text of up to {DESCRIPTION_MAX} characters.")
        revision = entry.get("revision", "1")
        if isinstance(revision, bool) or not isinstance(revision, (str, int)) or not str(revision).strip() or len(str(revision)) > 64:
            raise RegistryError(f"{label} revision must be a short text or whole number.")
        protected = entry.get("protected", False)
        if not isinstance(protected, bool):
            raise RegistryError(f"{label} protected must be true or false.")
        signals = entry.get("signals", [])
        if (not isinstance(signals, list) or len(signals) > SERVER_MAINTENANCE_SIGNALS_MAX or len(set(map(str, signals))) != len(signals)
                or any(not isinstance(name, str) or name not in SERVER_MAINTENANCE_SIGNAL_NAMES for name in signals)):
            raise RegistryError(f"{label} signals must be a list of at most {SERVER_MAINTENANCE_SIGNALS_MAX} different names from {list(SERVER_MAINTENANCE_SIGNAL_NAMES)!r}.")
        waits = entry.get("waits_for_person", False)
        if not isinstance(waits, bool):
            raise RegistryError(f"{label} waits_for_person must be true or false.")
        if waits and timeout > SERVER_MAINTENANCE_WAITS_MAX_SECONDS:
            raise RegistryError(f"{label} waits_for_person needs timeout_seconds of at most {SERVER_MAINTENANCE_WAITS_MAX_SECONDS}.")
        secret_inputs = _sm_secret_inputs(entry.get("secret_inputs", []), label)
        if secret_inputs and _requires_framework_floor(payload) < SERVER_MAINTENANCE_SECRET_INPUTS_MIN_FRAMEWORK:
            raise RegistryError(f"{label} secret_inputs needs requires.framework '>=1.17.113' or higher; raise the requirement.")
        entries.append({
            "id": action_id, "description": description.strip(), "permission": permission, "executable": executable, "argv": list(argv),
            "parameters": dict(schema), "timeout_seconds": timeout, "success_exit_codes": list(codes), "revision": str(revision).strip(),
            "protected": protected, "signals": list(signals), "waits_for_person": waits,
            "secret_inputs": secret_inputs,
        })
    return tuple(entries)


def _uninstall_action(payload: dict, plugin_type: str, plugin_id: str, server_actions: tuple, publisher_permissions) -> str:
    """Parse the optional ``uninstall_action`` key (1.18.70, AD-90): one of the module's own ``server_maintenance_actions`` that Core
    runs once, with no parameters, when the module is uninstalled. Extensions only. The value is one string ``<module_id>.<action>``
    (not a list), it must name an action the same manifest declares, the module must also declare publisher_permissions
    ``server_maintenance.register``, and the action must need nothing from a person: no required parameter without a default and no
    ``waits_for_person``, and no ``secret_inputs`` (1.18.71). Returns the action id, or ``""`` when the key is absent."""
    if "uninstall_action" not in payload:
        return ""
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare uninstall_action; it belongs to the extension.")
    value = payload["uninstall_action"]
    if not isinstance(value, str) or not value.strip():
        raise RegistryError("Manifest key 'uninstall_action' must be one action id as a string, not a list or another type.")
    value = value.strip()
    if not value.startswith(plugin_id + ".") or value == plugin_id + ".":
        raise RegistryError(f"Manifest uninstall_action {value!r} must name an action of this module (it begins with {plugin_id + '.'!r}).")
    if SERVER_MAINTENANCE_REGISTER_PERMISSION not in publisher_permissions:
        raise RegistryError(
            f"Module {plugin_id!r} declares uninstall_action and must also declare publisher_permissions "
            f"{SERVER_MAINTENANCE_REGISTER_PERMISSION!r}: the publisher that signs it must hold that permission (AD-10)."
        )
    entry = next((item for item in server_actions if item.get("id") == value), None)
    if entry is None:
        raise RegistryError(f"Manifest uninstall_action {value!r} is not one of the module's own server_maintenance_actions.")
    if entry.get("waits_for_person"):
        raise RegistryError(f"Uninstall action {value!r} may not set waits_for_person: an uninstall cannot wait for a person.")
    if entry.get("secret_inputs"):
        # 1.18.71: the root remove job dispatches the action, and a root dispatch cannot hand secrets over.
        raise RegistryError(f"Uninstall action {value!r} may not list secret_inputs: a root dispatch cannot hand secrets over.")
    for name, spec in (entry.get("parameters") or {}).items():
        if isinstance(spec, dict) and spec.get("required") and "default" not in spec:
            raise RegistryError(f"Uninstall action {value!r} runs with no parameters, so parameter {name!r} needs a default or may not be required.")
    return value


def _sandbox_relative_file(value, label: str, plugin_dir: Path, *, prefix: str = "", min_parts: int = 1) -> str:
    """A relative file path inside the module folder: no ``..``, no backslash, no symlink along the way, an existing file."""
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value or value.startswith("/") or len(value) > 512:
        raise RegistryError(f"{label} must be a relative path inside the module folder.")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise RegistryError(f"{label} may not contain empty, '.' or '..' path parts.")
    if prefix and (not value.startswith(prefix) or len(parts) < min_parts):
        raise RegistryError(f"{label} must be a file below {prefix!r} in the module folder.")
    current = plugin_dir
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise RegistryError(f"{label} may not use a symlink.")
    if not current.is_file():
        raise RegistryError(f"{label} {value!r} does not exist in the module folder.")
    return value


SANDBOX_RUNTIME_BASE = "/opt/tec-tac/runtimes"  # 1.17.117: a runtime path sits strictly below SANDBOX_RUNTIME_BASE/<module id>/


_SANDBOX_RUNTIME_PART_RE = re.compile(r"[A-Za-z0-9._-]+")  # 1.17.119: same set as scripts/sandbox-helper.py


def _sandbox_runtime_path(value, label: str, plugin_id: str) -> str:
    if (not isinstance(value, str) or not value.startswith("/") or "\x00" in value or "\\" in value or len(value) > 512
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise RegistryError(f"{label} path must be an absolute path without control characters.")
    parts = value.split("/")[1:]
    if len(parts) < 2 or any(part in ("", ".", "..") for part in parts):
        raise RegistryError(f"{label} path must be absolute and normalised, with at least two parts and no '..'.")
    if not all(_SANDBOX_RUNTIME_PART_RE.fullmatch(part) for part in parts):
        raise RegistryError(f"{label} path parts may only hold letters, digits, '.', '_' and '-'.")
    own = SANDBOX_RUNTIME_BASE.split("/")[1:] + [plugin_id]
    if parts[:len(own)] != own or len(parts) <= len(own):
        raise RegistryError(f"{label} path must sit below {SANDBOX_RUNTIME_BASE}/{plugin_id}/ (at least one folder deeper).")
    return value


def _sandbox_limits(raw, label: str) -> dict:
    if not isinstance(raw, dict):
        raise RegistryError(f"{label} limits must be an object.")
    unknown = sorted(set(raw) - set(SANDBOX_LIMITS))
    if unknown:
        raise RegistryError(f"{label} limits contains unsupported keys {unknown!r}.")
    limits = {}
    for name, (default, ceiling) in SANDBOX_LIMITS.items():
        value = raw.get(name, default)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise RegistryError(f"{label} limit {name} must be a whole number of at least 1.")
        if value > ceiling:
            raise RegistryError(f"{label} limit {name} is above the Core ceiling of {ceiling}.")
        limits[name] = value
    return limits


def _sandbox_allowed_hosts(value, label: str) -> list[str]:
    """1.18.24: validate ``allowed_hosts`` of one runner: an optional list of at most 16 exact lower-case DNS names (letters, digits and '-' in
    labels of 1 to 63 characters, at least two labels, at most 253 characters in all). No wildcard, no port syntax (the port is always 443),
    no IP literal in any spelling (the last label of a name is never all digits or a 0x number), nothing ending in .local, .internal,
    .localhost or .lan, no duplicates."""
    if not isinstance(value, list):
        raise RegistryError(f"{label} allowed_hosts must be a list of host names.")
    if len(value) > SANDBOX_ALLOWED_HOSTS_MAX:
        raise RegistryError(f"{label} allowed_hosts may not contain more than {SANDBOX_ALLOWED_HOSTS_MAX} hosts.")
    found: list[str] = []
    for host in value:
        if not isinstance(host, str) or not host or len(host) > 253:
            raise RegistryError(f"{label} allowed_hosts entries must be host names of 1 to 253 characters.")
        if host != host.lower():
            raise RegistryError(f"{label} allowed_hosts entries must be lower case.")
        if "*" in host or ":" in host or "/" in host or "@" in host or "[" in host or "%" in host:
            raise RegistryError(f"{label} allowed_hosts entry {host!r} must be a plain host name: no wildcard, port, path or address syntax.")
        parts = host.split(".")
        if len(parts) < 2 or any(not SANDBOX_HOST_LABEL_RE.fullmatch(part) for part in parts):
            raise RegistryError(f"{label} allowed_hosts entry {host!r} must be a full DNS name of letters, digits and '-' with at least two labels.")
        last = parts[-1]
        if last.isdigit() or (last.startswith("0x") and all(ch in "0123456789abcdef" for ch in last[2:])):
            raise RegistryError(f"{label} allowed_hosts entry {host!r} looks like an IP address; only names are allowed.")
        if any(host.endswith(suffix) for suffix in SANDBOX_HOST_BLOCKED_SUFFIXES):
            raise RegistryError(f"{label} allowed_hosts entry {host!r} is a local name; only public names are allowed.")
        if host in found:
            raise RegistryError(f"{label} allowed_hosts repeats {host!r}.")
        found.append(host)
    return found


def _sandbox_runners(payload: dict, plugin_type: str, plugin_id: str, plugin_dir: Path, publisher_permissions) -> tuple[dict, ...]:
    """Parse the optional ``sandbox_runners`` key (1.17.116): the programs a signed module lets core.sandbox run unprivileged.

    Each entry is ``{id, description, executable, argv, parameters, environment, runtime_roots, credential_files, credential_return,
    limits, revision}``; any other key is refused. Extensions only, at most 4 entries. The module must also declare publisher_permissions
    ``sandbox.register`` and ``requires.framework`` of ``>=1.17.116`` or higher. ``allowed_hosts`` (1.18.24, AD-65 Patch B) is the optional
    list of exact names the run's egress proxy may reach on port 443; a runner without it has no network at all. The root helper checks the same rules again from the root-owned installed manifest. Returns plain
    dicts, or ``()`` when the key is absent or empty."""
    if "sandbox_runners" not in payload:
        return ()
    raw = payload["sandbox_runners"]
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare sandbox_runners; they belong to the extension.")
    if not isinstance(raw, list):
        raise RegistryError("Manifest key 'sandbox_runners' must be a JSON array.")
    if len(raw) > SANDBOX_RUNNERS_MAX:
        raise RegistryError(f"Manifest sandbox_runners may not contain more than {SANDBOX_RUNNERS_MAX} entries.")
    if not raw:
        return ()
    if SANDBOX_REGISTER_PERMISSION not in publisher_permissions:
        raise RegistryError(
            f"Module {plugin_id!r} declares sandbox_runners and must also declare publisher_permissions "
            f"{SANDBOX_REGISTER_PERMISSION!r}: the publisher that signs it must hold that permission."
        )
    if _requires_framework_floor(payload) < SANDBOX_MIN_FRAMEWORK:
        raise RegistryError("Manifest sandbox_runners needs requires.framework '>=1.17.116' or higher; raise the requirement.")
    entries, seen = [], set()
    for index, entry in enumerate(raw):
        label = f"Manifest sandbox_runners entry {index + 1}"
        if not isinstance(entry, dict):
            raise RegistryError(f"{label} must be a JSON object.")
        unknown = sorted(set(entry) - _SANDBOX_RUNNER_KEYS)
        if unknown:
            raise RegistryError(f"{label} contains unsupported keys {unknown!r}.")
        runner_id = entry.get("id")
        if not isinstance(runner_id, str) or not _SM_ACTION_ID_RE.fullmatch(runner_id):
            raise RegistryError(f"{label} id must be letters, digits, '.', '_' or '-' (1 to 128 characters).")
        if not runner_id.startswith(plugin_id + ".") or runner_id == plugin_id + ".":
            raise RegistryError(f"Sandbox runner id {runner_id!r} must begin with the module ID prefix {plugin_id + '.'!r}.")
        if runner_id in seen:
            raise RegistryError(f"Manifest sandbox_runners declares {runner_id!r} more than once.")
        seen.add(runner_id)
        label = f"Sandbox runner {runner_id!r}"
        description = entry.get("description")
        if (not isinstance(description, str) or not description.strip() or len(description) > 200
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in description)):
            raise RegistryError(f"{label} description must be plain text of 1 to 200 characters.")
        executable = _sandbox_relative_file(entry.get("executable"), f"{label} executable", plugin_dir,
                                            prefix=SANDBOX_EXECUTABLE_PREFIX, min_parts=3)
        if "%" in executable:
            raise RegistryError(f"{label} executable path {_SANDBOX_PERCENT_TEXT}.")
        schema = _sandbox_no_percent(_sm_parameters(_sandbox_parameter_limits(entry.get("parameters", {}), label), label), label)
        argv = entry.get("argv", [])
        if not isinstance(argv, list) or len(argv) > 64:
            raise RegistryError(f"{label} argv must be an array with at most 64 entries.")
        for item in argv:
            if isinstance(item, str):
                if "\x00" in item or len(item) > 4096:
                    raise RegistryError(f"{label} has an invalid literal argv entry.")
                if "%" in item:
                    raise RegistryError(f"{label} literal argv entry {_SANDBOX_PERCENT_TEXT}.")
            elif not (isinstance(item, dict) and set(item) == {"param"} and isinstance(item["param"], str) and item["param"] in schema):
                raise RegistryError(f"{label} argv entries must be literal strings or {{'param': '<declared parameter>'}}; no shell text.")
        environment = entry.get("environment", {})
        if not isinstance(environment, dict) or len(environment) > SANDBOX_ENV_MAX:
            raise RegistryError(f"{label} environment must be an object with at most {SANDBOX_ENV_MAX} entries.")
        for name, value in environment.items():
            if not isinstance(name, str) or not _SANDBOX_ENV_NAME_RE.fullmatch(name):
                raise RegistryError(f"{label} environment name {name!r} is invalid.")
            if name in SANDBOX_RESERVED_ENV:
                raise RegistryError(f"{label} environment name {name!r} is reserved for Core.")
            if name.startswith("LD_") or _SANDBOX_SECRET_ENV_RE.search(name):
                raise RegistryError(f"{label} environment name {name!r} is not allowed (no loader or secret-looking names).")
            if not isinstance(value, str) or len(value) > 1024 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                raise RegistryError(f"{label} environment value for {name!r} must be plain text of up to 1024 characters.")
        roots_raw = entry.get("runtime_roots", [])
        if not isinstance(roots_raw, list) or len(roots_raw) > SANDBOX_RUNTIME_ROOTS_MAX:
            raise RegistryError(f"{label} runtime_roots must be a list of at most {SANDBOX_RUNTIME_ROOTS_MAX} entries.")
        roots, root_paths = [], set()
        for root_entry in roots_raw:
            if not isinstance(root_entry, dict) or set(root_entry) != {"path", "tree_sha256_file"}:
                raise RegistryError(f"{label} runtime_roots entries must be objects with path and tree_sha256_file.")
            path = _sandbox_runtime_path(root_entry["path"], label + " runtime_roots", plugin_id)
            if path in root_paths:
                raise RegistryError(f"{label} runtime_roots repeats {path!r}.")
            root_paths.add(path)
            tree_file = _sandbox_relative_file(root_entry["tree_sha256_file"], f"{label} tree_sha256_file", plugin_dir)
            roots.append({"path": path, "tree_sha256_file": tree_file})
        names = entry.get("credential_files", [])
        if not isinstance(names, list) or len(names) > SANDBOX_CREDENTIAL_FILES_MAX or len(set(map(str, names))) != len(names):
            raise RegistryError(f"{label} credential_files must be a list of at most {SANDBOX_CREDENTIAL_FILES_MAX} different names.")
        for name in names:
            if not isinstance(name, str) or not _SM_SECRET_NAME_RE.fullmatch(name):
                raise RegistryError(f"{label} credential_files names must match [a-z0-9][a-z0-9._-]{{0,63}}.")
        credential_return = entry.get("credential_return", False)
        if not isinstance(credential_return, bool):
            raise RegistryError(f"{label} credential_return must be true or false.")
        if credential_return and not names:
            raise RegistryError(f"{label} credential_return needs a declared credential file name.")
        limits = _sandbox_limits(entry.get("limits", {}), label)
        allowed_hosts = _sandbox_allowed_hosts(entry["allowed_hosts"], label) if "allowed_hosts" in entry else []
        revision = entry.get("revision", "1")
        if isinstance(revision, bool) or not isinstance(revision, (str, int)) or not str(revision).strip() or len(str(revision)) > 64:
            raise RegistryError(f"{label} revision must be a short text or whole number.")
        entries.append({
            "id": runner_id, "description": description.strip(), "executable": executable, "argv": list(argv), "parameters": dict(schema),
            "environment": dict(environment), "runtime_roots": roots, "credential_files": list(names),
            "credential_return": credential_return, "limits": limits, "revision": str(revision).strip(),
            "allowed_hosts": allowed_hosts,
        })
    return tuple(entries)


def _sm_secret_inputs(raw, label: str) -> list[dict]:
    """Parse ``secret_inputs`` of a server-maintenance action (1.17.113): at most 8 entries, each ``{name, required}`` (``required``
    defaults to true) or a plain name (required). Names follow core.secrets (``[a-z0-9][a-z0-9._-]{0,63}``) and may not repeat. The owner
    is always the module that owns the action; there is no field to name another module's secret."""
    if not isinstance(raw, list) or len(raw) > SERVER_MAINTENANCE_SECRET_INPUTS_MAX:
        raise RegistryError(f"{label} secret_inputs must be a list of at most {SERVER_MAINTENANCE_SECRET_INPUTS_MAX} entries.")
    rows, seen = [], set()
    for item in raw:
        if isinstance(item, str):
            name, required = item, True
        elif isinstance(item, dict) and set(item) <= {"name", "required"}:
            name, required = item.get("name"), item.get("required", True)
        else:
            raise RegistryError(f"{label} secret_inputs entries must be a name or an object with name and required.")
        if not isinstance(name, str) or not _SM_SECRET_NAME_RE.fullmatch(name):
            raise RegistryError(f"{label} secret_inputs names must match [a-z0-9][a-z0-9._-]{{0,63}}.")
        if not isinstance(required, bool):
            raise RegistryError(f"{label} secret_inputs required must be true or false.")
        if name in seen:
            raise RegistryError(f"{label} secret_inputs repeats {name!r}.")
        seen.add(name)
        rows.append({"name": name, "required": required})
    return rows


_PERSON_ACTIONS_MIN_FRAMEWORK = (1, 17, 80)


def _requires_framework_floor(payload: dict) -> tuple[int, ...]:
    """The lowest framework in ``requires.framework`` (the ``>=X.Y.Z`` part), or () when none is stated (1.17.81)."""
    requires = payload.get("requires")
    spec = requires.get("framework") if isinstance(requires, dict) else None
    match = re.search(r">=\s*(\d+)\.(\d+)\.(\d+)", spec) if isinstance(spec, str) else None
    return tuple(int(part) for part in match.groups()) if match else ()


def framework_requirement_problem(payload: dict, current_version: str | None) -> str | None:
    """Plain reason when ``requires.framework`` is not met by ``current_version``, else None (1.17.113).

    Used by ``module_manager.inspect_archive`` so an install or upgrade names the Core the module needs before any manifest key is
    checked. It never raises: no constraint, no readable running version or a constraint that does not parse returns None and the
    later checks (which fail closed) decide. Not called at start-up discovery."""
    requires = payload.get("requires") if isinstance(payload, dict) else None
    spec = requires.get("framework") if isinstance(requires, dict) else None
    current = str(current_version or "").strip()
    if not isinstance(spec, str) or not spec.strip() or not current:
        return None
    try:
        from .module_state import version_satisfies
        if version_satisfies(current, spec):
            return None
    except Exception:
        return None
    floor = _requires_framework_floor(payload)
    running = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", current)
    if floor and running and tuple(int(part) for part in running.groups()) < floor:
        return f"needs Tec-Tac Core {'.'.join(map(str, floor))} or later; this server runs {current}"
    return f"needs Tec-Tac Core {spec.strip()}; this server runs {current}"


def _scheduler_person_actions(payload: dict, plugin_type: str, plugin_id: str) -> tuple[str, ...]:
    """Parse the optional ``scheduler_person_actions`` key (1.17.80): the same shape as ``system_actions`` (at most 20 distinct ids, each
    ``<plugin id>.<name>``, extensions only). Shape only: Core honours an id only for an action that module registers with the Scheduler."""
    if "scheduler_person_actions" not in payload:
        return ()
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare scheduler_person_actions; they belong to the extension.")
    raw = payload["scheduler_person_actions"]
    if not isinstance(raw, list):
        raise RegistryError("Manifest key 'scheduler_person_actions' must be a JSON list of action ids such as patchmanagement.notice.")
    if len(raw) > SYSTEM_ACTIONS_MAX:
        raise RegistryError(f"Manifest scheduler_person_actions may not contain more than {SYSTEM_ACTIONS_MAX} entries.")
    if raw and _requires_framework_floor(payload) < _PERSON_ACTIONS_MIN_FRAMEWORK:
        raise RegistryError("Manifest scheduler_person_actions needs requires.framework '>=1.17.80' or higher; raise the requirement.")
    prefix = plugin_id + "."
    seen: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.startswith(prefix) or not _SYSTEM_ACTION_NAME_RE.fullmatch(item[len(prefix):]):
            raise RegistryError(f"Manifest scheduler_person_actions entry {item!r} must be '{prefix}<name>' in lowercase letters, digits, - and _.")
        if item in seen:
            raise RegistryError(f"Manifest scheduler_person_actions repeats {item!r}.")
        seen.append(item)
    return tuple(seen)


def _system_actions(payload: dict, plugin_type: str, plugin_id: str) -> tuple[str, ...]:
    """Parse the optional ``system_actions`` key (1.17.61): a list of at most 20 distinct ids, each ``<plugin id>.<name>``. Extensions only.

    Only the shape is checked here. Whether the module may register an action, and whether Core's table has the function, is decided by
    ``tec_tac.system_actions.register_system_action`` at ``AppConfig.ready()``."""
    if "system_actions" not in payload:
        return ()
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare system_actions; they belong to the extension.")
    raw = payload["system_actions"]
    if not isinstance(raw, list):
        raise RegistryError("Manifest key 'system_actions' must be a JSON list of action ids such as patching.scan.")
    if len(raw) > SYSTEM_ACTIONS_MAX:
        raise RegistryError(f"Manifest system_actions may not contain more than {SYSTEM_ACTIONS_MAX} entries.")
    prefix = plugin_id + "."
    seen: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.startswith(prefix) or not _SYSTEM_ACTION_NAME_RE.fullmatch(item[len(prefix):]):
            raise RegistryError(f"Manifest system_actions entry {item!r} must be '{prefix}<name>' in lowercase letters, digits, - and _.")
        if item in seen:
            raise RegistryError(f"Manifest system_actions repeats {item!r}.")
        seen.append(item)
    return tuple(seen)


def _dependency_pairs_checked(payload: dict, key: str) -> tuple[tuple[tuple[str, str], ...], bool]:
    """The pairs of ``_dependency_pairs`` and whether the key was incomplete (1.17.72): present but not an object, or an entry skipped. A missing key
    or ``None`` is complete (nothing declared). Never raises."""
    if key not in payload or payload[key] is None:
        return (), False
    raw = payload[key]
    if not isinstance(raw, dict):
        return (), True
    pairs = {}
    incomplete = False
    for module_id, constraint in raw.items():
        if not isinstance(module_id, str) or not module_id.strip():
            incomplete = True
            continue
        text = constraint.strip() if isinstance(constraint, str) else ""
        pairs[module_id.strip()] = text or "*"
    return tuple(sorted(pairs.items())), incomplete


def _dependency_pairs(payload: dict, key: str) -> tuple[tuple[str, str], ...]:
    """The optional ``dependencies`` or ``optional_dependencies`` object (1.17.71) as sorted ``(module id, constraint)`` pairs. Never raises: a
    missing key or a value that is not an object gives ``()`` for the key, a blank or non-text id skips only that entry (1.17.72; before, it dropped
    every pair of the key), and a non-text constraint reads as ``*``. ``_dependency_pairs_checked`` also says whether anything was skipped.
    module_manager_v2 refuses a malformed manifest at install; the registry must never stop Tactical from starting (rule 1.13)."""
    return _dependency_pairs_checked(payload, key)[0]


def _replacement_keys(payload: dict, plugin_type: str, plugin_id: str, category: str) -> tuple[str, tuple[tuple[str, str], ...], bool]:
    """Parse the optional AD-20 keys ``replaces`` and ``capabilities`` (extensions only).

    ``replaces`` names one core or server module (1.17.11). It is refused on a core or server module and on the module
    itself. Whether the target is installed and is a core or server module is checked where the installed set is known
    (module_replacement.py), not here.
    ``capabilities`` maps a capability id to an X.Y.Z version: the public contracts the module publishes, declared
    statically because a disabled module's code is never loaded.
    """
    has_replaces, has_caps = "replaces" in payload, "capabilities" in payload
    if not (has_replaces or has_caps):
        return "", (), False
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare replaces or capabilities; they belong to the extension.")
    replaces = ""
    if has_replaces:
        raw = payload["replaces"]
        if not isinstance(raw, str) or not raw.strip():
            raise RegistryError("Manifest key 'replaces' must be the ID of one core module.")
        replaces = _safe_plugin_id(raw)
        if replaces == plugin_id:
            raise RegistryError(f"Plugin {plugin_id!r} may not replace itself.")
        if category in ("core", "server"):
            raise RegistryError(f"Module {plugin_id!r} is a {category} module and may not declare replaces; only a module that is neither a core nor a server module can replace one.")
        if category == "test":
            raise RegistryError(f"Module {plugin_id!r} is a test module and may not declare replaces. A replacement is a premium module (AD-21).")
    capabilities: list[tuple[str, str]] = []
    if has_caps:
        raw = payload["capabilities"]
        if not isinstance(raw, dict):
            raise RegistryError("Manifest key 'capabilities' must be a JSON object of capability id to X.Y.Z version.")
        if len(raw) > CAPABILITY_MAX_ENTRIES:
            raise RegistryError(f"Manifest capabilities may not contain more than {CAPABILITY_MAX_ENTRIES} entries.")
        for cap_id, cap_version in raw.items():
            if not isinstance(cap_id, str) or not _CAPABILITY_ID_RE.match(cap_id):
                raise RegistryError(f"Manifest capabilities id {cap_id!r} must be a namespaced id such as patching.windows.")
            if not isinstance(cap_version, str) or not _CAPABILITY_VERSION_RE.match(cap_version):
                raise RegistryError(f"Manifest capabilities version for {cap_id!r} must look like 1.0.0.")
            if category in ("core", "server") and not cap_id.startswith(plugin_id + "."):
                raise RegistryError(f"Capability {cap_id!r} must begin with the {category} module ID prefix {plugin_id + '.'!r}.")
            capabilities.append((cap_id, cap_version))
    return replaces, tuple(sorted(capabilities)), has_caps


def app_packages(django_apps: Iterable[str]) -> tuple[str, ...]:
    """The Python package each ``django_apps`` entry lives in: ``pkg.apps.PkgConfig`` and ``pkg.apps`` give ``pkg``; a plain
    ``pkg`` gives ``pkg``. Used to keep a module's ``routes.urlconf`` inside its own code."""
    packages = []
    for entry in django_apps:
        parts = str(entry).split(".")
        if len(parts) > 1 and parts[-1][:1].isupper():
            parts = parts[:-1]
        if len(parts) > 1 and parts[-1] == "apps":
            parts = parts[:-1]
        if parts and all(parts):
            packages.append(".".join(parts))
    return tuple(packages)


def _route_keys(payload: dict, plugin_type: str, plugin_id: str, django_apps: Iterable[str] = ()) -> tuple[str, str]:
    """Parse the optional ``routes`` key (1.17.16): ``{"prefix": "windows-patching", "urlconf": "tec_tac_patching.urls"}``.

    Core serves the urlconf at /api/tfd/<prefix>/. ``prefix`` is one lowercase slug (letters a-z, digits, ``_`` and ``-``) and
    defaults to the module id. ``urlconf`` is required and must sit inside one of the module's own ``django_apps`` packages,
    never tacticalrmm, tec_tac or another module. Extensions only. Returns ``(prefix, urlconf)``, or ``("", "")`` when the key
    is absent. Whether two modules ask for the same prefix is judged where the loaded set is known (route_mounting.py)."""
    if "routes" not in payload:
        return "", ""
    raw = payload["routes"]
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare routes; routes belong to the extension.")
    if not isinstance(raw, dict):
        raise RegistryError("Manifest key 'routes' must be a JSON object with 'prefix' and 'urlconf'.")
    unknown = sorted(set(raw) - {"prefix", "urlconf"})
    if unknown:
        raise RegistryError(f"Manifest routes contains unsupported keys {unknown!r}.")
    urlconf = raw.get("urlconf")
    if not isinstance(urlconf, str) or not _URLCONF_RE.fullmatch(urlconf):
        raise RegistryError("Manifest routes.urlconf must be a dotted Python module path such as tec_tac_patching.urls.")
    prefix = raw.get("prefix")
    if prefix is None:
        # The module id is the default prefix, as the modules that add their own routes use it today.
        prefix = plugin_id
    elif not isinstance(prefix, str) or not _ROUTE_PREFIX_RE.fullmatch(prefix):
        raise RegistryError(
            "Manifest routes.prefix must be one lowercase slug of up to 64 characters (a-z, 0-9, '_' and '-'), with no slash."
        )
    first = urlconf.split(".")[0]
    if first in ("tacticalrmm", "tec_tac") or urlconf.startswith("tec_tac."):
        raise RegistryError("Manifest routes.urlconf may not point into tacticalrmm or tec_tac.")
    packages = app_packages(django_apps)
    if not packages:
        raise RegistryError("Manifest routes needs django_apps: the urlconf must sit inside one of the module's own Django apps.")
    if not any(urlconf == package or urlconf.startswith(package + ".") for package in packages):
        raise RegistryError(
            f"Manifest routes.urlconf {urlconf!r} must sit inside one of the module's own django_apps packages ({', '.join(packages)})."
        )
    return prefix, urlconf


def _description(payload: dict, plugin_id: str) -> str:
    """Parse the optional ``description`` key (1.17.16): a plain string of 1 to 500 characters with no control characters."""
    if "description" not in payload:
        return ""
    raw = payload["description"]
    if not isinstance(raw, str) or not raw.strip():
        raise RegistryError(f"Plugin {plugin_id!r} description must be a non-empty string.")
    text = raw.strip()
    if len(text) > DESCRIPTION_MAX:
        raise RegistryError(f"Plugin {plugin_id!r} description may not be longer than {DESCRIPTION_MAX} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise RegistryError(f"Plugin {plugin_id!r} description may not contain control characters.")
    return text


def _identity_migration(payload: dict, plugin_type: str, plugin_id: str) -> dict:
    raw = payload.get("migration")
    if raw in (None, {}):
        return {}
    if plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare migration metadata; identity migration belongs to the extension.")
    if not isinstance(raw, dict):
        raise RegistryError("Manifest key 'migration' must be a JSON object.")
    allowed = {"previous_module_ids", "permissions", "scheduler_actions", "ui_routes", "dashboard_widgets"}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise RegistryError(f"Manifest migration contains unsupported keys {unknown!r}.")
    previous = raw.get("previous_module_ids") or []
    if not isinstance(previous, list) or not previous:
        raise RegistryError("Manifest migration.previous_module_ids must be a non-empty JSON array.")
    values = tuple(_safe_plugin_id(str(item)) for item in previous)
    if len(set(values)) != len(values):
        raise RegistryError("Manifest migration.previous_module_ids contains duplicates.")
    if plugin_id in values:
        raise RegistryError("Manifest migration.previous_module_ids may not contain the current module ID.")
    for key in ("permissions", "scheduler_actions", "ui_routes", "dashboard_widgets"):
        mapping = raw.get(key) or {}
        if not isinstance(mapping, dict):
            raise RegistryError(f"Manifest migration.{key} must be a JSON object.")
        for old, new in mapping.items():
            if not isinstance(old, str) or not old.strip() or not isinstance(new, str) or not new.strip():
                raise RegistryError(f"Manifest migration.{key} must map non-empty strings to non-empty strings.")
    return raw

def _load_manifest(plugin_type: str, plugin_dir: Path) -> PluginSpec | None:
    if plugin_type not in SUPPORTED_TYPES:
        raise RegistryError(f"Unsupported plugin type: {plugin_type!r}")
    manifest_path = plugin_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        return None
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RegistryError(f"Unable to read {manifest_path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise RegistryError(f"Plugin manifest must contain a JSON object: {manifest_path}")
    unknown = sorted(set(payload) - SUPPORTED_KEYS)
    if unknown:
        raise RegistryError(f"Plugin manifest contains unsupported keys {unknown!r}: {manifest_path}")
    plugin_id = _safe_plugin_id(str(payload.get("id", plugin_dir.name)))
    if plugin_id != plugin_dir.name:
        raise RegistryError(f"Plugin manifest ID {plugin_id!r} must match directory name {plugin_dir.name!r}: {manifest_path}")
    declared_type = str(payload.get("type", plugin_type)).strip()
    if declared_type != plugin_type:
        raise RegistryError(f"Plugin {plugin_id!r} declares type {declared_type!r}; expected {plugin_type!r}.")
    _identity_migration(payload, plugin_type, plugin_id)
    version = str(payload.get("version", "0.0.0")).strip()
    if not version:
        raise RegistryError(f"Plugin {plugin_id!r} version must not be blank.")
    raw_name = payload.get("name", plugin_id)
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise RegistryError(f"Plugin {plugin_id!r} name must be a non-empty string.")
    name = raw_name.strip()
    raw_category = payload.get("category", "")
    if not isinstance(raw_category, str):
        raise RegistryError(f"Plugin {plugin_id!r} category must be a string.")
    category = raw_category.strip().lower()
    if category and plugin_type != "extension":
        raise RegistryError(f"Reportset {plugin_id!r} may not declare category metadata.")
    if category not in {"", "core", "server", "premium", "test"}:
        raise RegistryError(f"Plugin {plugin_id!r} category must be 'core', 'server', 'premium' or 'test' when provided.")
    raw_python_paths = _string_list(payload, "python_paths", (".",))
    python_paths = []
    plugin_root = plugin_dir.resolve()
    for item in raw_python_paths:
        path = (plugin_dir / item).resolve()
        try:
            path.relative_to(plugin_root)
        except ValueError as exc:
            raise RegistryError(f"Plugin {plugin_id!r} python path escapes its plugin root: {item!r}") from exc
        if not path.exists():
            raise RegistryError(f"Plugin {plugin_id!r} python path does not exist: {path}")
        python_paths.append(path)
    django_apps = _string_list(payload, "django_apps")
    permission_groups = _permission_groups(payload, plugin_type, plugin_id)
    publisher_permissions = _publisher_permissions(payload, plugin_type, plugin_id)
    audit_events = _audit_events(payload, plugin_type, plugin_id)
    replaces, capabilities, capabilities_declared = _replacement_keys(payload, plugin_type, plugin_id, category)
    route_prefix, route_urlconf = _route_keys(payload, plugin_type, plugin_id, django_apps)
    description = _description(payload, plugin_id)
    server_maintenance_actions = _server_maintenance_actions(payload, plugin_type, plugin_id, plugin_dir, permission_groups, publisher_permissions)
    uninstall_action = _uninstall_action(payload, plugin_type, plugin_id, server_maintenance_actions, publisher_permissions)
    system_actions = _system_actions(payload, plugin_type, plugin_id)
    scheduler_person_actions = _scheduler_person_actions(payload, plugin_type, plugin_id)
    sandbox_runners = _sandbox_runners(payload, plugin_type, plugin_id, plugin_dir, publisher_permissions)
    _deps, _opt = _dependency_pairs_checked(payload, "dependencies"), _dependency_pairs_checked(payload, "optional_dependencies")
    return PluginSpec(plugin_id=plugin_id, plugin_type=plugin_type, root=plugin_root, version=version, python_paths=tuple(python_paths), django_apps=django_apps, permission_groups=permission_groups, publisher_permissions=publisher_permissions, name=name, category=category, audit_events=audit_events, replaces=replaces, capabilities=capabilities, capabilities_declared=capabilities_declared, route_prefix=route_prefix, route_urlconf=route_urlconf, description=description, server_maintenance_actions=server_maintenance_actions, uninstall_action=uninstall_action, system_actions=system_actions, scheduler_person_actions=scheduler_person_actions, sandbox_runners=sandbox_runners, dependencies=_deps[0], optional_dependencies=_opt[0], dependencies_incomplete=_deps[1] or _opt[1])

def _discover_root(plugin_type: str, root: Path) -> list[PluginSpec]:
    if not root.exists():
        return []
    if not root.is_dir():
        raise RegistryError(f"Tec-Tac {plugin_type} root is not a directory: {root}")
    plugins = []
    seen_ids = set()
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if not child.is_dir() or child.name.startswith("."):
            continue
        spec = _load_manifest(plugin_type, child)
        if spec is None:
            continue
        if spec.plugin_id in seen_ids:
            raise RegistryError(f"Duplicate {plugin_type} ID discovered: {spec.plugin_id!r}.")
        seen_ids.add(spec.plugin_id)
        plugins.append(spec)
    return plugins

def _validate_pairs(extensions: Iterable[PluginSpec], reportsets: Iterable[PluginSpec]) -> None:
    """Validate optional reportset ownership.

    Every reportset must belong to an installed extension, but an extension does
    not need a reportset. This keeps reporting optional for operational modules
    such as Notifications while still rejecting orphan reportset code.
    """
    extension_ids = {plugin.plugin_id for plugin in extensions}
    reportset_ids = {plugin.plugin_id for plugin in reportsets}
    orphan_reportsets = sorted(reportset_ids - extension_ids)
    if orphan_reportsets:
        raise RegistryError("Reportset(s) without matching extension: " + ", ".join(orphan_reportsets))

def _discover_uncached(extensions_root: Path, reportsets_root: Path) -> tuple[PluginSpec, ...]:
    extensions = _discover_root("extension", extensions_root)
    reportsets = _discover_root("reportset", reportsets_root)
    _validate_pairs(extensions, reportsets)
    return tuple([*extensions, *reportsets])


# 1.17.96: process-level plugin cache. Reading and checking every manifest took about 70 ms and ran 122 times in one Django start-up on
# dev02. The cache keeps the validated PluginSpec tuple and checks a cheap fingerprint of both roots on every call (no time-based expiry):
# the root and module folders (name, mtime, inode), each tec_tac.json (mode, mtime, ctime, size, inode) and the extra paths a manifest
# depends on (python_paths other than the module root, server_maintenance_actions executables). The root helper changes files in another
# process, so the fingerprint is the cross-process guard; invalidate_plugin_cache() only clears this process at once. Fail closed: an error
# while reading or fingerprinting is never stored, and a file changed within _RACY_WINDOW_NS of the read is not trusted until it is older
# (a same-size rewrite inside one timestamp tick).
_CACHE_LOCK = threading.RLock()
_RACY_WINDOW_NS = 2_000_000_000
_DISCOVERY_CACHE: tuple | None = None  # (fingerprint, extra_paths, extra_signature, discovered)
_VALIDATED_CACHE: tuple | None = None  # (discovered tuple, validated tuple), keyed by the identity of the discovered tuple
_INDEX_CACHE: tuple | None = None  # (validated tuple, {plugin_id: [specs]}), keyed by identity


def invalidate_plugin_cache() -> None:
    """Forget the cached plugins in this process. Core calls it after a module install, upgrade, enable, disable, removal or hotfix."""
    global _DISCOVERY_CACHE, _VALIDATED_CACHE, _INDEX_CACHE
    with _CACHE_LOCK:
        _DISCOVERY_CACHE = _VALIDATED_CACHE = _INDEX_CACHE = None


def _file_sig(path: str, mtimes: list) -> tuple | None:
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    mtimes.append(st.st_mtime_ns)
    return (st.st_mode, st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)


def _root_fingerprint(root: Path, mtimes: list) -> tuple:
    try:
        st = os.stat(root)
    except (FileNotFoundError, NotADirectoryError):
        return (str(root), "absent")
    if not stat.S_ISDIR(st.st_mode):
        return (str(root), "not-a-directory", st.st_mtime_ns)  # the uncached read raises; this is never stored
    mtimes.append(st.st_mtime_ns)
    entries = []
    with os.scandir(root) as scan:
        for entry in scan:
            if entry.name.startswith(".") or not entry.is_dir():
                continue
            child = entry.stat()
            mtimes.append(child.st_mtime_ns)
            entries.append((entry.name, child.st_mtime_ns, child.st_ino, _file_sig(os.path.join(entry.path, MANIFEST_NAME), mtimes)))
    entries.sort()
    return (str(root), "dir", st.st_mtime_ns, st.st_ino, tuple(entries))


def _fingerprint(extensions_root: Path, reportsets_root: Path, mtimes: list) -> tuple:
    return (_root_fingerprint(extensions_root, mtimes), _root_fingerprint(reportsets_root, mtimes))


def _extra_paths(plugins: Iterable[PluginSpec]) -> tuple[str, ...]:
    """Paths outside the manifest file that ``_load_manifest`` checked for existence."""
    paths: list[str] = []
    for spec in plugins:
        paths.extend(str(path) for path in spec.python_paths if path != spec.root)
        for entry in spec.server_maintenance_actions:
            current = spec.root
            for part in str(entry.get("executable", "")).split("/"):
                current = current / part
                paths.append(str(current))
        # 1.17.116: runner executables and tree-hash files, so a swap on disk invalidates the cache like a manifest change
        for entry in spec.sandbox_runners:
            names = [str(entry.get("executable", ""))] + [str(root.get("tree_sha256_file", "")) for root in entry.get("runtime_roots", ())]
            for name in names:
                current = spec.root
                for part in name.split("/"):
                    current = current / part
                    paths.append(str(current))
    return tuple(paths)


def _extra_signature(paths: Iterable[str], mtimes: list) -> tuple:
    return tuple((path, _file_sig(path, mtimes)) for path in paths)


def _cached_discovery() -> tuple[PluginSpec, ...]:
    global _DISCOVERY_CACHE
    extensions_root, reportsets_root = EXTENSIONS_ROOT, REPORTSETS_ROOT
    with _CACHE_LOCK:
        try:
            mtimes: list = []
            before = _fingerprint(extensions_root, reportsets_root, mtimes)
            cache = _DISCOVERY_CACHE
            if cache is not None and cache[0] == before and _extra_signature(cache[1], []) == cache[2]:
                return cache[3]
        except OSError:
            _DISCOVERY_CACHE = None
            return _discover_uncached(extensions_root, reportsets_root)
        _DISCOVERY_CACHE = None
        discovered = _discover_uncached(extensions_root, reportsets_root)  # any RegistryError or OSError leaves nothing stored
        try:
            extra_mtimes: list = []
            extra_paths = _extra_paths(discovered)
            extra_signature = _extra_signature(extra_paths, extra_mtimes)
            if _fingerprint(extensions_root, reportsets_root, []) != before:
                return discovered  # something changed while reading: do not store
            newest = max([*mtimes, *extra_mtimes], default=0)
            if newest >= time.time_ns() - _RACY_WINDOW_NS:
                return discovered  # modified too recently to tell a later same-tick rewrite apart: read again next time
        except OSError:
            return discovered
        _DISCOVERY_CACHE = (before, extra_paths, extra_signature, discovered)
        return discovered


def discover_plugins(extensions_root: Path | None = None, reportsets_root: Path | None = None) -> tuple[PluginSpec, ...]:
    if extensions_root is not None or reportsets_root is not None:
        # Explicit roots (module_manager staging) are never cached.
        return _discover_uncached(extensions_root or EXTENSIONS_ROOT, reportsets_root or REPORTSETS_ROOT)
    return _cached_discovery()


def _validate_plugins(discovered: Iterable[PluginSpec]) -> tuple[PluginSpec, ...]:
    plugins = [*discovered]
    seen_apps = {}
    seen_identity = set()
    seen_permissions = {}
    for plugin in plugins:
        identity = (plugin.plugin_type, plugin.plugin_id)
        if identity in seen_identity:
            raise RegistryError(f"Duplicate plugin registration: {identity!r}")
        seen_identity.add(identity)
        for app in plugin.django_apps:
            previous = seen_apps.get(app)
            if previous:
                raise RegistryError(f"Django app {app!r} is registered by both {previous!r} and {plugin.plugin_id!r}.")
            seen_apps[app] = plugin.plugin_id
        if plugin.plugin_type == "extension":
            for _, permissions in plugin.permission_groups:
                for codename in permissions:
                    previous = seen_permissions.get(codename)
                    if previous and previous != plugin.plugin_id:
                        raise RegistryError(f"Permission {codename!r} is declared by both {previous!r} and {plugin.plugin_id!r}.")
                    seen_permissions[codename] = plugin.plugin_id
    return tuple(plugins)

def get_plugins() -> tuple[PluginSpec, ...]:
    global _VALIDATED_CACHE
    discovered = discover_plugins()
    with _CACHE_LOCK:
        cached = _VALIDATED_CACHE
    if cached is not None and cached[0] is discovered:
        return cached[1]
    validated = _validate_plugins(discovered)  # a failure is raised every call and never stored
    with _CACHE_LOCK:
        _VALIDATED_CACHE = (discovered, validated)
    return validated

def get_plugin(plugin_id: str, plugin_type: str | None = None) -> PluginSpec:
    global _INDEX_CACHE
    plugins = get_plugins()
    with _CACHE_LOCK:
        cached = _INDEX_CACHE
    if cached is None or cached[0] is not plugins:
        index: dict = {}
        for plugin in plugins:
            index.setdefault(plugin.plugin_id, []).append(plugin)
        cached = (plugins, index)
        with _CACHE_LOCK:
            _INDEX_CACHE = cached
    matches = [plugin for plugin in cached[1].get(plugin_id, ()) if plugin_type is None or plugin.plugin_type == plugin_type]
    if not matches:
        qualifier = f" type={plugin_type!r}" if plugin_type else ""
        raise RegistryError(f"Plugin {plugin_id!r}{qualifier} was not found.")
    if len(matches) > 1:
        raise RegistryError(f"Plugin ID {plugin_id!r} matches multiple plugin types; specify a type.")
    return matches[0]

def iter_python_paths(plugins: Iterable[PluginSpec]) -> Iterable[Path]:
    for plugin in plugins:
        yield from plugin.python_paths
