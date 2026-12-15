"""Durable Core privileged server-maintenance orchestration.

``core.server_maintenance`` is generic Core infrastructure for registered,
validated privileged actions.  Callers never submit a shell command.  Instead
they select an administrator-installed action manifest and typed parameters.
A root-owned helper re-validates the request and runs it in a detached systemd
unit so Tactical Django, Celery, NATS and nginx restarts do not own job lifetime.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .safe_files import atomic_json
from .capabilities import build_operation_context, register_capability
from .config import load_layout

CAPABILITY_ID = "core.server_maintenance"
CAPABILITY_VERSION = "1.3.0"
DEFAULT_STATE_ROOT = Path("/var/lib/tec-tac/server-maintenance")
DEFAULT_REGISTRY_ROOT = Path("/etc/tec-tac/server-maintenance/actions.d")
DEFAULT_ACTION_ROOT = Path("/usr/local/lib/tec-tac/server-maintenance/actions")
HELPER = Path("/usr/local/sbin/tec-tac-server-maintenance")
TERMINAL_STATES = frozenset({"succeeded", "failed", "cancelled", "dispatch_failed"})
ACTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_OUTPUT_BYTES = 65536
# 1.3.0 (Core 1.17.113): secret_inputs of an action. At most 8 names, 16 KiB per value (core.secrets), 64 KiB in all on the helper's stdin.
# ON since 1.17.114 (AD-62, Johan, 10 November 2026). Kept as the fail-closed kill switch: False refuses with secret_inputs_disabled and reads nothing.
SECRET_INPUTS_ENABLED = True
SECRET_INPUTS_MAX = 8
SECRET_VALUE_MAX_BYTES = 16 * 1024
SECRET_TOTAL_MAX_BYTES = 64 * 1024
SECRET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
# 1.2.0 (Core 1.17.112): the fixed names a job may be signalled with. An action lists the ones it accepts in its manifest (``signals``).
SIGNAL_NAMES = ("continue", "abort")
# 1.17.17: an action manifest may carry a Tec-Tac permission code and the module that owns the action (both optional)
PERMISSION_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,149}$")
OWNER_MODULE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
MODULE_REMOVED_REASON = "module removed"  # what the root helper writes on a hand registration whose module was uninstalled (1.17.62, R-23)

logger = logging.getLogger("tec_tac.server_maintenance")


class ServerMaintenanceError(RuntimeError):
    """Base exception for ``core.server_maintenance``."""

    def __init__(self, message: str, *, job_id: str | None = None, classification: str | None = None):
        super().__init__(message)
        self.job_id = job_id
        self.classification = classification


class ServerMaintenanceValidationError(ServerMaintenanceError):
    pass


class ServerMaintenanceNotFound(ServerMaintenanceError):
    pass


class ServerMaintenancePermissionDenied(ServerMaintenanceError):
    """1.17.17: the caller does not hold the Tec-Tac permission the action declares (classification ``permission_denied``).
    ``permission`` is the code to ask an administrator for."""

    def __init__(self, message: str, *, job_id: str | None = None, permission: str | None = None):
        super().__init__(message, job_id=job_id, classification="permission_denied")
        self.permission = permission


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _layout() -> dict[str, str]:
    return load_layout()


def _state_root() -> Path:
    return Path(_layout().get("TEC_TAC_SERVER_MAINTENANCE_ROOT") or DEFAULT_STATE_ROOT)


def _registry_root() -> Path:
    return Path(_layout().get("TEC_TAC_SERVER_MAINTENANCE_REGISTRY_ROOT") or DEFAULT_REGISTRY_ROOT)


def _jobs_root() -> Path:
    return _state_root() / "jobs"


def _cancel_root() -> Path:
    return _state_root() / "cancel-requests"


def _signal_root() -> Path:
    return _state_root() / "signal-requests"


def _logs_root() -> Path:
    return _state_root() / "logs"


def _validate_context(context: dict | None) -> dict:
    raw = dict(context or {})
    normalized = build_operation_context(
        source_module=str(raw.get("source_module") or "").strip(),
        source_action=str(raw.get("source_action") or "").strip(),
        source_run_id=raw.get("source_run_id"),
        requested_by=raw.get("requested_by"),
        **{k: v for k, v in raw.items() if k not in {"source_module", "source_action", "source_run_id", "requested_by"}},
    )
    if not normalized["source_module"]:
        raise ServerMaintenanceValidationError("operation context source_module is required.", classification="validation_failed")
    if not normalized["source_action"]:
        raise ServerMaintenanceValidationError("operation context source_action is required.", classification="validation_failed")
    if not normalized["requested_by"]:
        raise ServerMaintenanceValidationError("operation context requested_by is required; use 'system' for non-human automation.", classification="validation_failed")
    try:
        return json.loads(json.dumps(normalized, default=str))
    except (TypeError, ValueError) as exc:
        raise ServerMaintenanceValidationError("operation context must be JSON-serializable.", classification="validation_failed") from exc


def _safe_job_id(job_id: str) -> str:
    try:
        return str(uuid.UUID(str(job_id)))
    except (ValueError, TypeError) as exc:
        raise ServerMaintenanceValidationError("Invalid server-maintenance job id.", classification="validation_failed") from exc


def _read_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ServerMaintenanceNotFound(f"{label} was not found.", classification="not_found") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ServerMaintenanceError(f"{label} is unreadable: {exc}", classification="state_unreadable") from exc
    if not isinstance(value, dict):
        raise ServerMaintenanceError(f"{label} has an invalid structure.", classification="state_unreadable")
    return value


def _read_action(action_id: str) -> dict:
    action_id = str(action_id or "").strip()
    if not ACTION_ID_RE.fullmatch(action_id):
        raise ServerMaintenanceValidationError("Invalid registered server-maintenance action id.", classification="validation_failed")
    path = _registry_root() / f"{action_id}.json"
    action = _read_json(path, f"Registered server-maintenance action {action_id!r}")
    if str(action.get("id") or "") != action_id:
        raise ServerMaintenanceError(f"Registered action file {path.name} contains the wrong id.", classification="action_invalid")
    if action.get("enabled", True) is not True:
        # 1.17.62 (R-23): the root helper disables an administrator's hand registration when its module is uninstalled and says why
        removed = action.get("disabled_reason") == MODULE_REMOVED_REASON
        raise ServerMaintenanceValidationError(
            f"Registered action {action_id!r} is disabled" + (": its module was removed. An administrator has to register it again." if removed else "."),
            classification="action_disabled",
        )
    return action


def _action_permission(action: dict) -> str | None:
    """The Tec-Tac permission an action declares (1.17.17), or None. A value that is not a permission code fails closed."""
    value = action.get("permission")
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not PERMISSION_CODE_RE.fullmatch(value):
        raise ServerMaintenanceError(
            f"Registered action {str(action.get('id') or '')!r} declares an invalid permission.", classification="action_invalid"
        )
    return value


def _action_signals(action: dict) -> list[str]:
    """The signal names an action's manifest lists (1.2.0). Anything that is not a list of fixed names means none (fail closed)."""
    value = action.get("signals")
    if not isinstance(value, list) or any(not isinstance(n, str) or n not in SIGNAL_NAMES for n in value) or len(set(value)) != len(value):
        return []
    return list(value)


def _parse_secret_inputs(value) -> list[dict]:
    """The ``[{name, required}]`` of an action's ``secret_inputs``, by the same rules as the root helper's ``normalize_secret_inputs``
    (1.17.114): None means none; a plain name string means required; an object has ``name`` and optionally ``required`` and no other key;
    ``required`` must be boolean; names match ``SECRET_NAME_RE`` with no repeats; at most 8 entries. Raises ValueError for anything else."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > SECRET_INPUTS_MAX:
        raise ValueError(f"secret_inputs must be a list of at most {SECRET_INPUTS_MAX} entries")
    rows, seen = [], set()
    for item in value:
        if isinstance(item, str):
            name, required = item, True
        elif isinstance(item, dict) and set(item) <= {"name", "required"}:
            name, required = item.get("name"), item.get("required", True)
        else:
            raise ValueError("secret_inputs entries must be a name or an object with name and required")
        if not isinstance(name, str) or not SECRET_NAME_RE.fullmatch(name) or not isinstance(required, bool) or name in seen:
            raise ValueError("secret_inputs has an invalid, repeated or mistyped entry")
        seen.add(name)
        rows.append({"name": name, "required": required})
    return rows


def _action_secret_inputs(action: dict) -> list[dict]:
    """The ``[{name, required}]`` an action's registry file lists (1.3.0), for display. Never raises: a value that cannot be parsed shows as
    none here, and ``_resolve_secret_inputs`` refuses to start such an action."""
    try:
        return _parse_secret_inputs(action.get("secret_inputs"))
    except ValueError:
        return []


class _SecretHandOver:
    """The secrets resolved for one start: ``names`` (safe to show). The bytes live only in the closures below, never in an attribute.
    repr and str never show a value."""

    __slots__ = ("names", "scrub", "stdin_text")

    def __init__(self, names: list[str], values: dict[str, bytes]):
        held = dict(values)

        def stdin_text() -> str:
            return json.dumps({name: base64.b64encode(value).decode("ascii") for name, value in held.items()}, sort_keys=True)

        def scrub(text: str) -> str:
            """Remove every value (and its base64 form) from a piece of text, for an error message that must not carry one."""
            for value in sorted(held.values(), key=len, reverse=True):
                if value:
                    text = text.replace(value.decode("utf-8", "replace"), "***").replace(base64.b64encode(value).decode("ascii"), "***")
            return text

        self.names = names
        self.stdin_text = stdin_text
        self.scrub = scrub

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a secret hand-over cannot be pickled")


def _resolve_secret_inputs(action_id: str) -> _SecretHandOver | None:
    """Read the owner's own secrets an action lists (1.3.0). None when the action lists none.

    Takes only an action id and reads the ROOT registry itself, so a caller cannot supply its own action rows. Its immediate caller must
    be ``ServerMaintenanceProvider.start`` in this file (code-object identity); any other caller is refused. Runs before any job file
    exists. A required name that is not configured is ``secret_not_configured``, one that cannot be read is ``secret_unreadable``.
    Messages name the secret, never a value. The only caller of ``secret_store._read_for_server_maintenance``.

    The feature is ON since 1.17.114 (AD-62). ``SECRET_INPUTS_ENABLED`` stays as the kill switch: when False, an action that lists secret
    inputs refuses to start with ``secret_inputs_disabled`` and nothing is read. A ``secret_inputs`` value the root helper would refuse
    is ``action_invalid`` and nothing is read or created."""
    caller = sys._getframe(1).f_code
    if caller is not ServerMaintenanceProvider.start.__code__:
        raise ServerMaintenanceValidationError("Secret inputs can be resolved only by start().", classification="secret_not_allowed")
    action = _read_action(str(action_id))
    try:
        rows = _parse_secret_inputs(action.get("secret_inputs"))
    except ValueError:
        # 1.17.114: a registry value the helper's rules refuse is refused here too, before anything is read or created (fail closed)
        raise ServerMaintenanceError(
            f"Registered action {str(action.get('id') or '')!r} has a secret_inputs value that cannot be read.", classification="action_invalid"
        ) from None
    if not rows:
        return None
    action_id = str(action.get("id") or "")
    if not SECRET_INPUTS_ENABLED:
        raise ServerMaintenanceValidationError(
            f"Action {action_id!r} lists secret inputs, which Core does not hand over yet (disabled until the decision is signed).", classification="secret_inputs_disabled"
        )
    if action.get("registered_by") != "module-manifest" or _action_owner(action) is None:
        raise ServerMaintenanceValidationError(
            f"Action {action_id!r} lists secret inputs but is not registered by a signed module manifest, so Core hands over none.", classification="secret_not_configured"
        )
    from . import secret_store

    values: dict[str, bytes] = {}
    total = 0
    for row in rows:
        try:
            secret = secret_store._read_for_server_maintenance(action_id, row["name"])
        except secret_store.SecretStoreError as exc:
            kind = "secret_unreadable" if exc.code in {"secret_unreadable", "master_key_unavailable"} else "secret_not_allowed"
            raise ServerMaintenanceValidationError(f"Secret {row['name']!r} of action {action_id!r} could not be read ({exc.code}).", classification=kind) from None
        if secret is None:
            if row["required"]:
                raise ServerMaintenanceValidationError(f"Secret {row['name']!r} of action {action_id!r} is not configured.", classification="secret_not_configured")
            continue
        data = secret.reveal_for_core()
        total += len(data)
        if len(data) > SECRET_VALUE_MAX_BYTES or total > SECRET_TOTAL_MAX_BYTES:
            raise ServerMaintenanceValidationError(f"Secret {row['name']!r} of action {action_id!r} is too large to hand over.", classification="secret_unreadable")
        values[row["name"]] = data
    return _SecretHandOver(sorted(values), values)


def _action_owner(action: dict) -> str | None:
    value = action.get("owner_module")
    return value if isinstance(value, str) and OWNER_MODULE_RE.fullmatch(value) else None


def holds_action_permission(user, permission: str | None) -> bool:
    """May this user use an action that declares ``permission`` (1.17.17)? No permission means yes. Otherwise the user must hold
    the Tec-Tac permission: a superuser passes (AD-10), no user, a failed lookup and an unknown code do not."""
    if not permission:
        return True
    if user is None:
        return False
    try:
        from .rbac import has_extension_permission

        return bool(has_extension_permission(user, permission))
    except Exception:
        logger.warning("Server-maintenance permission %s could not be checked and is treated as not held", permission)
        return False


def _record_permission_denied(*, user, action_id: str, permission: str, owner_module: str | None, operation: str, context: dict, job_id: str | None = None) -> None:
    """Best-effort Core audit row for a refused start or cancel. It never carries the parameters."""
    try:
        from . import audit

        actor = user if getattr(user, "is_authenticated", False) else audit.service_audit_actor(module_id="core", service="server-maintenance", identity=operation)
        metadata = {"permission": permission, "owner_module": owner_module, "operation": operation, "reason": "permission_not_held"}
        if job_id:
            metadata["job_id"] = job_id
        audit.record(
            actor=actor, module_id="core", action="deny", object_type="server_maintenance_action", object_id=action_id,
            message=f"Server-maintenance {operation} of {action_id} was refused: the caller does not hold {permission}.",
            metadata=metadata, operation_context=context,
        )
    except Exception:
        logger.exception("Tec-Tac audit row for a refused server-maintenance %s could not be written", operation)


def _require_action_permission(*, user, action_id: str, permission: str | None, owner_module: str | None, operation: str, context: dict, job_id: str | None = None) -> None:
    if not permission or holds_action_permission(user, permission):
        return
    _record_permission_denied(user=user, action_id=action_id, permission=permission, owner_module=owner_module, operation=operation, context=context, job_id=job_id)
    raise ServerMaintenancePermissionDenied(
        f"Server-maintenance action {action_id!r} needs the Tec-Tac permission {permission!r}. Ask an administrator to grant it.",
        job_id=job_id, permission=permission,
    )


def _registry_permission(action_id: str) -> str | None:
    """The permission an action declares in the registry now, for a job file written before 1.17.17. Unreadable means None."""
    try:
        return _action_permission(_read_json(_registry_root() / f"{action_id}.json", "action") if ACTION_ID_RE.fullmatch(str(action_id or "")) else {})
    except ServerMaintenanceError:
        return None


def _job_permission(job: dict) -> str | None:
    """The permission a job's action needs: the one recorded when it started, else the registry's now (jobs of 1.17.16 and earlier)."""
    if "action_permission" in job:
        value = job.get("action_permission")
        return value if isinstance(value, str) and value else None
    return _registry_permission(str(job.get("action") or ""))


def _normalize_parameters(action: dict, parameters: dict | None) -> tuple[dict, dict]:
    # 1.17.17: None (the default of start) means no parameters. Before, it was refused as "parameters must be an object".
    raw = dict(parameters) if isinstance(parameters, dict) else ({} if parameters is None else None)
    if raw is None:
        raise ServerMaintenanceValidationError("parameters must be an object.", classification="validation_failed")
    schema = action.get("parameters") or {}
    if not isinstance(schema, dict):
        raise ServerMaintenanceError("Registered action parameters schema is invalid.", classification="action_invalid")
    unknown = sorted(set(raw) - set(schema))
    if unknown:
        raise ServerMaintenanceValidationError("Unknown action parameter(s): " + ", ".join(unknown), classification="validation_failed")

    normalized: dict[str, Any] = {}
    public: dict[str, Any] = {}
    for name, spec in schema.items():
        if not isinstance(spec, dict):
            raise ServerMaintenanceError(f"Registered action parameter {name!r} schema is invalid.", classification="action_invalid")
        required = bool(spec.get("required", False))
        has_value = name in raw
        if not has_value and "default" in spec:
            value = spec.get("default")
            has_value = True
        elif has_value:
            value = raw[name]
        elif required:
            raise ServerMaintenanceValidationError(f"Required action parameter {name!r} is missing.", classification="validation_failed")
        else:
            continue

        ptype = str(spec.get("type") or "string")
        if ptype == "string":
            if not isinstance(value, str):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} must be a string.", classification="validation_failed")
            max_length = int(spec.get("max_length", 4096))
            if len(value) > max(1, min(max_length, 65536)):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} is too long.", classification="validation_failed")
            pattern = spec.get("pattern")
            if pattern and not re.fullmatch(str(pattern), value):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} does not match its registered pattern.", classification="validation_failed")
        elif ptype == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} must be an integer.", classification="validation_failed")
            if "minimum" in spec and value < int(spec["minimum"]):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} is below its minimum.", classification="validation_failed")
            if "maximum" in spec and value > int(spec["maximum"]):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} is above its maximum.", classification="validation_failed")
        elif ptype == "boolean":
            if not isinstance(value, bool):
                raise ServerMaintenanceValidationError(f"Parameter {name!r} must be true or false.", classification="validation_failed")
        elif ptype == "enum":
            choices = spec.get("choices") or []
            if not isinstance(choices, list) or value not in choices:
                raise ServerMaintenanceValidationError(f"Parameter {name!r} must be one of its registered choices.", classification="validation_failed")
        else:
            raise ServerMaintenanceError(f"Registered action parameter {name!r} has unsupported type {ptype!r}.", classification="action_invalid")
        normalized[name] = value
        public[name] = "<redacted>" if bool(spec.get("sensitive", False)) else value
    return normalized, public


def _atomic_job(path: Path, payload: dict) -> None:
    atomic_json(path, payload, mode=0o640, default=str)


def _read_job(job_id: str) -> dict:
    job_id = _safe_job_id(job_id)
    return _read_json(_jobs_root() / f"{job_id}.json", f"Server-maintenance job {job_id}")


def _sensitive_values(job: dict) -> list[str]:
    private = dict(job.get("parameters") or {})
    public = dict(job.get("public_parameters") or {})
    values = []
    for name, shown in public.items():
        if shown == "<redacted>" and name in private:
            value = str(private[name])
            if value:
                values.append(value)
    return sorted(set(values), key=len, reverse=True)


def _read_output(path: Path, *, max_bytes: int = MAX_OUTPUT_BYTES, redact_values: list[str] | None = None) -> dict:
    if not path.is_file() or path.is_symlink():
        return {"text": "", "bytes": 0, "truncated": False}
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > max_bytes:
                handle.seek(-max_bytes, os.SEEK_END)
            raw = handle.read(max_bytes)
    except OSError:
        return {"text": "", "bytes": 0, "truncated": False}
    text = raw.decode("utf-8", errors="replace").replace("\x00", "")
    for value in redact_values or []:
        text = text.replace(value, "<redacted>")
    return {"text": text, "bytes": int(size), "truncated": size > max_bytes}


def _public_job(job: dict, *, include_output: bool = True) -> dict:
    result = {
        "id": str(job.get("id") or ""),
        "action": str(job.get("action") or ""),
        "status": str(job.get("status") or "unknown"),
        "stage": str(job.get("stage") or ""),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "cancel_requested_at": job.get("cancel_requested_at"),
        "cancel_context": dict(job.get("cancel_context") or {}) if isinstance(job.get("cancel_context"), dict) else None,
        "context": dict(job.get("context") or {}),
        "parameters": dict(job.get("public_parameters") or {}),
        "lock": dict(job.get("lock") or {}),
        "exit_result": dict(job.get("exit_result") or {}) if isinstance(job.get("exit_result"), dict) else None,
        "failure": dict(job.get("failure") or {}) if isinstance(job.get("failure"), dict) else None,
        # 1.17.17 (additive): the Tec-Tac permission the job's action needed when it started, null when it needed none
        "permission": job.get("action_permission") if isinstance(job.get("action_permission"), str) and job.get("action_permission") else None,
        # 1.2.0 (additive): the signals the job's action accepts, the ones received so far (name and time), and whether the action waits for
        # a person (its program, not Core, then holds the global lock)
        "accepts_signals": [name for name in (job.get("action_signals") or []) if name in SIGNAL_NAMES] if isinstance(job.get("action_signals"), list) else [],
        "signals": [
            {"name": str(row.get("name")), "sent_at": row.get("sent_at")}
            for row in (job.get("signals") or []) if isinstance(row, dict) and row.get("name") in SIGNAL_NAMES
        ] if isinstance(job.get("signals"), list) else [],
        "waits_for_person": job.get("action_waits_for_person") is True,
        # 1.3.0 (additive): the NAMES of the secrets handed to the program (never a value); empty for an action with none
        "secret_inputs": [n for n in (job.get("secret_inputs") or []) if isinstance(n, str) and SECRET_NAME_RE.fullmatch(n)] if isinstance(job.get("secret_inputs"), list) else [],
    }
    if include_output:
        jid = result["id"]
        secrets = _sensitive_values(job)
        result["stdout"] = _read_output(_logs_root() / f"{jid}.stdout.log", redact_values=secrets)
        result["stderr"] = _read_output(_logs_root() / f"{jid}.stderr.log", redact_values=secrets)
        result["logs"] = _read_output(_logs_root() / f"{jid}.log", redact_values=secrets)
    return result


def _dispatch(command: str, job_id: str, handover: "_SecretHandOver | None" = None) -> None:
    if not HELPER.is_file():
        raise ServerMaintenanceError(f"Core server-maintenance helper is not installed at {HELPER}.", job_id=job_id, classification="dispatch_failed")
    # 1.3.0: secrets travel on stdin only, never argv or env. 1.17.114: without a hand-over the helper gets no stdin at all (DEVNULL),
    # so it can never read or block on the worker's inherited stdin.
    options = {"input": handover.stdin_text()} if handover is not None else {"stdin": subprocess.DEVNULL}
    try:
        subprocess.run(
            ["sudo", "-n", str(HELPER), command, job_id],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            **options,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        detail = str(getattr(exc, "stderr", "") or exc).strip()
        if handover is not None:
            detail = handover.scrub(detail)
        raise ServerMaintenanceError(f"Unable to dispatch privileged server-maintenance operation: {detail}", job_id=job_id, classification="dispatch_failed") from exc


LOG_PARTS = {
    "all": (("log", ".log"), ("stdout", ".stdout.log"), ("stderr", ".stderr.log")),
    "log": ((None, ".log"),),
    "stdout": ((None, ".stdout.log"),),
    "stderr": ((None, ".stderr.log"),),
}


def read_job_log(job_id, user, part: str = "all"):
    """The scrubbed, capped text of the log, stdout and stderr of one job (1.17.67), for ``GET /api/tfd/system/maintenance/jobs/<id>/log/``.

    Not an operation of the ``core.server_maintenance`` capability: nothing a module calls changes. A job of an action that needs a Tec-Tac
    permission is hidden from a caller who does not hold it: the answer is the same ``ServerMaintenanceNotFound`` as for an unknown job. The
    job's own sensitive parameter values are removed before the scrub. Raises ``module_job_logs.JobLogError`` (400 bad id or part, 404
    ``no_log``) and ``ServerMaintenanceNotFound``."""
    from . import module_job_logs

    safe_id = module_job_logs.parse_job_id(str(job_id))
    suffixes = LOG_PARTS.get(str(part or "all").strip().lower())
    if suffixes is None:
        raise module_job_logs.JobLogError(400, "part must be all, log, stdout or stderr.", "invalid_part")
    hidden = ServerMaintenanceNotFound(f"Server-maintenance job {safe_id} was not found.", classification="not_found")
    try:
        job = _read_job(safe_id)
    except ServerMaintenanceNotFound as exc:
        raise hidden from exc
    except ServerMaintenanceError as exc:
        raise ServerMaintenanceNotFound(f"Server-maintenance job {safe_id} was not found.", classification="not_found") from exc
    if not holds_action_permission(user, _job_permission(job)):
        raise hidden  # denied means hidden (AD-12)
    return module_job_logs.read_log_for(
        safe_id, _logs_root(), suffixes, job, _sensitive_values(job), kind="server-maintenance", action=str(job.get("action") or ""), module="")


def _audit_secret_handover(*, job_id: str, action_def: dict, owner_module: str | None, names: list[str], user, context: dict) -> None:
    """One strict Core audit row for a start that hands secrets over, written BEFORE the job file and the dispatch (1.3.0). A
    hand-over that cannot be audited is not made. Names only, never a value."""
    from . import audit

    actor = user if getattr(user, "is_authenticated", False) else audit.service_audit_actor(module_id="core", service="server-maintenance", identity="secret-handover")
    try:
        audit.record(
            actor=actor, module_id="core", action="run", object_type="server_maintenance_job", object_id=job_id,
            message=f"Secrets were handed to server-maintenance action {action_def.get('id')} for job {job_id}.",
            metadata={"job_id": job_id, "action": str(action_def.get("id") or ""), "owner_module": owner_module, "secret_names": list(names)},
            operation_context=context, strict=True,
        )
    except Exception as exc:
        raise ServerMaintenanceError(
            "The secrets were not handed over because the hand-over could not be audited.", job_id=job_id, classification="audit_failed"
        ) from exc


def _validate_start(action, parameters, context, user, *, check_permission: bool):
    """The shared validation of a start (1.18.71): returns ``(action_def, owner_module, operation_context, normalized, public_parameters,
    job_id)``; it writes no job file, resolves no secret and dispatches nothing. The secret hand-over is NOT done here: the code-object
    guard of ``_resolve_secret_inputs`` accepts only ``ServerMaintenanceProvider.start`` as its caller (1.18.71 rebuild). ``check_permission`` False (only ``start_uninstall_action``, after its own
    re-checks) skips the action's own permission and the owner-enabled check. It is a module-level private function on purpose: the
    capability handle (``ServerMaintenanceProvider``) has no callable that can skip either check."""
    action_def = _read_action(action)
    permission = _action_permission(action_def)
    owner_module = _action_owner(action_def)
    operation_context = None
    if permission and check_permission:
        operation_context = _validate_context(context)
        _require_action_permission(user=user, action_id=str(action_def["id"]), permission=permission, owner_module=owner_module, operation="start", context=operation_context)
        if owner_module:
            from . import module_state

            try:
                owner_enabled = bool(module_state.is_enabled(owner_module))
            except Exception:
                owner_enabled = False
            if not owner_enabled:
                raise ServerMaintenanceValidationError(
                    f"Module {owner_module!r}, which owns action {str(action_def['id'])!r}, is not enabled.", classification="action_disabled"
                )
    normalized, public_parameters = _normalize_parameters(action_def, parameters)
    if operation_context is None:
        operation_context = _validate_context(context)
    return action_def, owner_module, operation_context, normalized, public_parameters, str(uuid.uuid4())


def _build_payload(action_def, owner_module, operation_context, normalized, public_parameters, job_id, handover):
    """The queued job payload (1.18.71). Names of handed-over secrets only, never a value."""
    permission = _action_permission(action_def)
    return {
        "schema": 1,
        "id": job_id,
        "action": str(action_def["id"]),
        "action_revision": str(action_def.get("revision") or "1"),
        "action_permission": permission,
        "action_signals": _action_signals(action_def),
        "action_waits_for_person": action_def.get("waits_for_person") is True,
        "secret_inputs": list(handover.names) if handover is not None else [],  # names only, never a value
        "owner_module": owner_module,
        "status": "queued",
        "stage": "queued",
        "created_at": _utcnow(),
        "started_at": None,
        "finished_at": None,
        "cancel_requested_at": None,
        "context": operation_context,
        "parameters": normalized,
        "public_parameters": public_parameters,
        "lock": {"scope": "global", "state": "pending", "acquired_at": None},
        "signals": [],
        "exit_result": None,
        "failure": None,
    }


class ServerMaintenanceProvider:
    """Public provider contract for ``core.server_maintenance`` 1.x."""

    def start(self, *, action: str, parameters: dict | None = None, context: dict, user=None) -> dict:
        """Start a registered action. Since 1.17.17 (1.1.0) an action whose manifest declares ``permission`` needs a ``user`` who
        holds it (a superuser passes). No user, a failed lookup or a missing grant raises ``ServerMaintenancePermissionDenied``,
        writes a best-effort Core audit row (never the parameters) and creates no job. A permissioned action whose
        ``owner_module`` is not enabled is refused (``action_disabled``). An action with no permission, and a caller that passes
        no user, behave as in 1.0.0."""
        action_def, owner_module, operation_context, normalized, public_parameters, job_id = _validate_start(
            action, parameters, context, user, check_permission=True)
        handover = _resolve_secret_inputs(str(action_def["id"]))  # 1.3.0: before any job file; a missing required secret creates no job
        if handover is not None:
            _audit_secret_handover(job_id=job_id, action_def=action_def, owner_module=owner_module, names=handover.names, user=user, context=operation_context)
        payload = _build_payload(action_def, owner_module, operation_context, normalized, public_parameters, job_id, handover)
        _atomic_job(_jobs_root() / f"{job_id}.json", payload)
        try:
            if handover is None:
                _dispatch("--dispatch", job_id)
            else:
                _dispatch("--dispatch", job_id, handover)
        except Exception as exc:
            # The root helper may already have persisted a more specific
            # validation/action failure. Preserve that durable classification
            # instead of flattening every helper rejection into dispatch_failed.
            try:
                current = _read_job(job_id)
            except ServerMaintenanceError:
                current = payload
            failure = current.get("failure") if isinstance(current.get("failure"), dict) else None
            if current.get("status") in TERMINAL_STATES and failure:
                raise ServerMaintenanceError(
                    str(failure.get("message") or exc),
                    job_id=job_id,
                    classification=str(failure.get("classification") or "dispatch_failed"),
                ) from exc
            payload["status"] = "dispatch_failed"
            payload["stage"] = "dispatch"
            payload["finished_at"] = _utcnow()
            payload["failure"] = {
                "classification": getattr(exc, "classification", None) or "dispatch_failed",
                "message": str(exc),
                "error_type": exc.__class__.__name__,
            }
            _atomic_job(_jobs_root() / f"{job_id}.json", payload)
            raise
        return self.get_job(job_id=job_id, context=operation_context)

    def get_job(self, *, job_id: str, context: dict) -> dict:
        _validate_context(context)
        return _public_job(_read_job(job_id), include_output=True)

    def cancel(self, *, job_id: str, context: dict, user=None) -> dict:
        """Cancel a job. Since 1.17.17 a job whose action needs a permission can be cancelled only by a ``user`` who holds it."""
        operation_context = _validate_context(context)
        safe_id = _safe_job_id(job_id)
        job = _read_job(safe_id)
        _require_action_permission(
            user=user, action_id=str(job.get("action") or ""), permission=_job_permission(job),
            owner_module=job.get("owner_module") if isinstance(job.get("owner_module"), str) else None,
            operation="cancel", context=operation_context, job_id=safe_id,
        )
        if str(job.get("status")) in TERMINAL_STATES:
            return _public_job(job, include_output=True)
        cancel_path = _cancel_root() / f"{safe_id}.json"
        _atomic_job(cancel_path, {"job_id": safe_id, "requested_at": _utcnow(), "context": operation_context})
        try:
            _dispatch("--cancel", safe_id)
        except Exception:
            cancel_path.unlink(missing_ok=True)
            raise
        return self.get_job(job_id=safe_id, context=operation_context)

    def send_signal(self, *, job_id: str, name: str, context: dict, user=None) -> dict:
        """Send a fixed-name signal (``continue`` or ``abort``) to a running job (1.2.0, Core 1.17.112).

        The caller needs the action's permission, checked as ``cancel`` checks it (a refusal writes the usual ``deny`` audit row). The
        job must be ``running`` (``job_not_running``) and its action must list the name in its manifest (``signal_not_accepted``). Core
        writes a request file and the root helper (``--signal``) delivers it, taking the accepted names from the root registry, not from
        the job file. One signal per name per job: a second send is a no-op. The action program polls the folder named by
        ``TEC_TAC_SERVER_MAINTENANCE_SIGNAL_DIR``. Core never reads the signal, and ``abort`` does not stop the job by itself: cancel does."""
        operation_context = _validate_context(context)
        safe_id = _safe_job_id(job_id)
        if not isinstance(name, str) or name not in SIGNAL_NAMES:
            raise ServerMaintenanceValidationError("Signal name must be one of: " + ", ".join(SIGNAL_NAMES) + ".", job_id=safe_id, classification="validation_failed")
        job = _read_job(safe_id)
        permission = _job_permission(job)
        owner_module = job.get("owner_module") if isinstance(job.get("owner_module"), str) else None
        _require_action_permission(
            user=user, action_id=str(job.get("action") or ""), permission=permission, owner_module=owner_module,
            operation="signal", context=operation_context, job_id=safe_id,
        )
        if str(job.get("status")) != "running":
            raise ServerMaintenanceValidationError(f"Server-maintenance job {safe_id} is not running.", job_id=safe_id, classification="job_not_running")
        accepted = job.get("action_signals")
        if not isinstance(accepted, list) or name not in accepted:
            raise ServerMaintenanceValidationError(f"The action of job {safe_id} does not accept the signal {name!r}.", job_id=safe_id, classification="signal_not_accepted")
        request_path = _signal_root() / f"{safe_id}.{name}.json"
        _atomic_job(request_path, {"job_id": safe_id, "name": name, "requested_at": _utcnow(), "context": operation_context})
        try:
            _dispatch("--signal", safe_id)
        except Exception:
            request_path.unlink(missing_ok=True)
            raise
        try:
            from . import audit

            actor = user if getattr(user, "is_authenticated", False) else audit.service_audit_actor(module_id="core", service="server-maintenance", identity="signal")
            audit.record(
                actor=actor, module_id="core", action="run", object_type="server_maintenance_job", object_id=safe_id,
                message=f"Signal {name} was sent to server-maintenance job {safe_id}.",
                metadata={"job_id": safe_id, "action": str(job.get("action") or ""), "name": name, "owner_module": owner_module},
                operation_context=operation_context,
            )
        except Exception:
            logger.exception("Tec-Tac audit row for a server-maintenance signal could not be written")
        return self.get_job(job_id=safe_id, context=operation_context)

    def list_jobs(
        self,
        *,
        status: str | None = None,
        action: str | None = None,
        limit: int = 100,
        include_output: bool = False,
        context: dict | None = None,
    ) -> list[dict]:
        _validate_context(context)
        limit = max(1, min(int(limit), 500))
        status_filter = str(status or "").strip() or None
        action_filter = str(action or "").strip() or None
        rows = []
        root = _jobs_root()
        if root.is_dir():
            for path in root.glob("*.json"):
                try:
                    job = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(job, dict):
                    continue
                if status_filter and str(job.get("status")) != status_filter:
                    continue
                if action_filter and str(job.get("action")) != action_filter:
                    continue
                rows.append(job)
        rows.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
        return [_public_job(row, include_output=bool(include_output)) for row in rows[:limit]]

    def list_actions(self, *, context: dict) -> list[dict]:
        _validate_context(context)
        rows = []
        root = _registry_root()
        if not root.is_dir():
            return rows
        for path in sorted(root.glob("*.json")):
            try:
                action = _read_json(path, f"Registered server-maintenance action {path.name}")
            except ServerMaintenanceError:
                continue
            action_id = str(action.get("id") or "")
            if not ACTION_ID_RE.fullmatch(action_id):
                continue
            parameters = action.get("parameters") if isinstance(action.get("parameters"), dict) else {}
            rows.append({
                "id": action_id,
                "description": str(action.get("description") or ""),
                "revision": str(action.get("revision") or "1"),
                "enabled": action.get("enabled", True) is True,
                # 1.17.62 (additive): "module removed" when the root helper disabled the registration because its module was uninstalled, else null
                "disabled_reason": MODULE_REMOVED_REASON if action.get("disabled_reason") == MODULE_REMOVED_REASON else None,
                "timeout_seconds": int(action.get("timeout_seconds") or 3600),
                # 1.17.17 (additive): the Tec-Tac permission the action needs, and the module that owns it. Null when none.
                "permission": action.get("permission") if isinstance(action.get("permission"), str) and action.get("permission") else None,
                "owner_module": _action_owner(action),
                # 1.2.0 (additive): the signals the action accepts, and whether it waits for a person (its program takes the global lock)
                "signals": _action_signals(action),
                "waits_for_person": action.get("waits_for_person") is True,
                # 1.3.0 (additive): the secrets Core hands the program, names and required flags only
                "secret_inputs": _action_secret_inputs(action),
                "parameters": {
                    name: {k: v for k, v in spec.items() if k != "default" or not bool(spec.get("sensitive", False))}
                    for name, spec in parameters.items() if isinstance(spec, dict)
                },
            })
        return rows

    def health(self) -> dict:
        return {
            "healthy": HELPER.is_file(),
            "helper_installed": HELPER.is_file(),
            "state_root": str(_state_root()),
            "registered_actions": sum(1 for path in _registry_root().glob("*.json")) if _registry_root().is_dir() else 0,
            "global_lock": str(_state_root() / "server-maintenance.lock"),  # held by Core for a whole job, except one of an action that waits_for_person (its program takes it)
            "execution_model": "systemd-detached-root-helper",
        }


_PROVIDER = ServerMaintenanceProvider()


def start_uninstall_action(*, plugin_id: str, action_id: str, actor) -> dict:
    """Create the job of a module's ``uninstall_action``, with no parameters, for the person who uninstalls it (1.18.70, AD-90).

    1.18.71: the job is created (status queued) but NOT dispatched. The root remove job dispatches it once it holds the lifecycle lock and
    its checks have passed, so the action runs at most once and never when the uninstall cannot go on. An action that lists
    ``secret_inputs`` is refused (a root dispatch cannot hand secrets over).

    Core-internal: it is not an operation of the public provider, so the ``core.server_maintenance`` contract does not change. It
    shares ``start``'s code but does not ask for the action's own permission, so it re-checks what stands in its place: the actor
    holds the module-manager permission (the gate of the remove route), the action is the one in the module's installed manifest
    (``uninstall_action``) and the registered action is owned by that module. It does not require the module to be enabled: the
    action is the module's own signed one and a disabled module's guard must still come off. Raises ``ServerMaintenanceError`` (or a
    subclass) when it refuses or cannot start; the caller turns that into a warning and still queues the uninstall."""
    from . import rbac
    from .registry import get_plugins

    if actor is None or not rbac.can_manage_privileged_operations(actor):
        raise ServerMaintenancePermissionDenied("The module-manager permission is needed to run an uninstall action.", permission=rbac.CORE_PRIVILEGED_PERMISSION)
    spec = next((item for item in get_plugins() if item.plugin_type == "extension" and item.plugin_id == plugin_id), None)
    declared = str(getattr(spec, "uninstall_action", "") or "")
    if not declared or declared != str(action_id):
        raise ServerMaintenanceValidationError(f"Module {plugin_id!r} does not declare {action_id!r} as its uninstall action.", classification="validation_failed")
    action_def = _read_action(declared)
    if _action_owner(action_def) != plugin_id:
        raise ServerMaintenanceValidationError(f"Action {declared!r} is not registered by module {plugin_id!r}.", classification="validation_failed")
    name = str(getattr(actor, "username", "") or "").strip() or "system"
    context = {"source_module": "core", "source_action": "module.uninstall", "requested_by": name}
    if action_def.get("secret_inputs"):
        raise ServerMaintenanceValidationError(
            f"Action {declared!r} lists secret inputs, and a root dispatch cannot hand secrets over, so it was not started.", classification="validation_failed"
        )
    parts = _validate_start(declared, None, context, actor, check_permission=False)
    payload = _build_payload(*parts, None)  # no secret inputs here (refused above)
    # 1.18.71: the job is created, not dispatched. The root remove job dispatches it after it holds the lifecycle lock.
    _atomic_job(_jobs_root() / f"{payload['id']}.json", payload)
    return _public_job(payload, include_output=False)


def discard_unstarted_job(job_id) -> bool:
    """Delete a server-maintenance job file that was created but never dispatched (1.18.71; Core-internal, not a provider operation).
    Only a job still ``queued`` with no claimed copy is removed. Never raises. True when a file was removed."""
    try:
        safe_id = _safe_job_id(str(job_id))
        path = _jobs_root() / f"{safe_id}.json"
        job = _read_job(safe_id)
        if str(job.get("status")) != "queued" or (_state_root() / "running" / safe_id).exists():
            return False
        path.unlink()
        return True
    except (ServerMaintenanceError, OSError, ValueError):
        return False


def register_core_server_maintenance_capability():
    return register_capability(
        id=CAPABILITY_ID,
        module_id="core",
        version=CAPABILITY_VERSION,
        provider=_PROVIDER,
        description="Durable registered privileged server-maintenance job orchestration.",
        health=_PROVIDER.health,
        operations=("start", "get_job", "cancel", "list_jobs", "list_actions", "send_signal"),
        metadata={
            "durable": True,
            "global_lock": True,
            "execution": "registered-actions-only",
            "arbitrary_shell": False,
            "terminal_states": sorted(TERMINAL_STATES),
            # 1.1.0: an action manifest may carry permission and owner_module; start and cancel take user=
            "action_manifest_keys_added_in_1_1_0": ["permission", "owner_module"],
            "per_action_permission": True,
            # 1.2.0: a fixed-name signal to a running job, and actions that wait for a person
            "action_manifest_keys_added_in_1_2_0": ["signals", "waits_for_person"],
            "signal_names": list(SIGNAL_NAMES),
            "waits_for_person_actions": True,
            # 1.3.0: secrets handed to a module's own action without a job, argv, environment or log value
            "action_manifest_keys_added_in_1_3_0": ["secret_inputs"],
            "secret_input_limits": {"names_per_action": SECRET_INPUTS_MAX, "value_bytes": SECRET_VALUE_MAX_BYTES, "total_bytes": SECRET_TOTAL_MAX_BYTES},
            "secret_inputs_env": "TEC_TAC_SERVER_MAINTENANCE_SECRET_DIR",
            "secret_inputs_enabled": SECRET_INPUTS_ENABLED,  # true since 1.17.114 (AD-62); False is the kill switch: start() then refuses such an action (secret_inputs_disabled)
            "requires_framework_added_in_1_3_0": ">=1.17.113",
        },
    )


def get_server_maintenance_provider() -> ServerMaintenanceProvider:
    return _PROVIDER
