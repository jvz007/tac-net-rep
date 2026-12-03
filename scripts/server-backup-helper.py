#!/usr/bin/python3
"""Root-owned Tec-Tac Tactical/Tec-Tac server backup worker.

Only opaque UUID jobs created by ``tec_tac.server_backup`` are accepted. The
worker contains a fixed operation allow-list and builds all subprocess argument
vectors itself; no module/browser supplied command or executable is executed.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import ftplib
import gzip
import grp
import hashlib
import io
import json
import os
import pwd
import platform
import secrets
import re
import shutil
import signal
import shlex
import socket
import ssl
import queue
import threading
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

JOB_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
LEGACY_ARCHIVE_RE = re.compile(r"^rmm-backup-[A-Za-z0-9_.-]+\.tar$")
BUNDLE_RE = re.compile(r"^tec-tac-backup-[A-Za-z0-9_.-]+\.tgz$")
ARCHIVE_RE = BUNDLE_RE
ALLOWED_ACTIONS = {"create_backup", "list_backups", "restore_backup", "apply_retention", "validate_destination", "validate_restore", "store_secret", "delete_secret", "list_registered_destinations", "list_registered_backups", "validate_registered_restore", "restore_registered_backup", "get_status"}
OVERRIDEABLE_RESTORE_CHECKS = {"target.os"}
TACTICAL_RESTORE_OS_GATE = """if [[ "$osname" == "debian" ]]; then
  if [[ "$relno" -ne 11 && "$relno" -ne 12 ]]; then
    not_supported
    exit 1
  fi
elif [[ "$osname" == "ubuntu" ]]; then
  if [[ "$fullrelno" != "22.04" ]]; then
    not_supported
    exit 1
  fi
else
  not_supported
  exit 1
fi
"""
# 1.17.110: Tactical 1.6.1 ships restore.sh v68, which accepts only Debian 13 and Ubuntu 26.04 and writes its OS gate in a
# different form. Core picks the profile that matches the restore.sh installed on this server; any other version is refused.
TACTICAL_RESTORE_OS_GATE_V68 = """if [[ "$osname" == "debian" ]]; then
  [[ "$relno" -eq 13 ]] || {
    not_supported
    exit 1
  }
elif [[ "$osname" == "ubuntu" ]]; then
  [[ "$fullrelno" == "26.04" ]] || {
    not_supported
    exit 1
  }
else
  not_supported
  exit 1
fi
"""
TACTICAL_RESTORE_PROFILES = {
    "67": {"tactical": "1.5.2", "os_gate": TACTICAL_RESTORE_OS_GATE, "debian": ("11", "12"), "ubuntu": ("22.04",)},
    "68": {"tactical": "1.6.1", "os_gate": TACTICAL_RESTORE_OS_GATE_V68, "debian": ("13",), "ubuntu": ("26.04",)},
}
# 1.17.110: backup.sh v34 (Tactical 1.5.2) builds its work folder with mktemp -t, so it honours TMPDIR and lands in Core's
# job staging folder. v35 (Tactical 1.6.1) always uses mktemp -d -p /var/tmp. Core accepts exactly that folder for the job,
# checked without following links, and removes it afterwards. Any other backup.sh version is refused.
TACTICAL_BACKUP_WORKSPACE_MODES = {"34": "staging", "35": "var-tmp"}
TACTICAL_VAR_TMP = Path("/var/tmp")
TACTICAL_WORKSPACE_NAME_RE = re.compile(r"^tacticalrmm-[A-Za-z0-9]{21}$")
BACKUP_CLASSES = {"daily", "weekly", "monthly", "manual"}
DEST_TYPES = {"local", "sftp", "ftp", "scp", "webdav", "s3"}
SAFE_DEST_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,255}$")
SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SAFE_SCP_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]*$|^[A-Za-z0-9._/-]+$")
SAFE_RECOVERY_KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
RECOVERY_SIGNATURE_MEMBER = "recovery-signature.json"
RECOVERY_SIGNATURE_DOMAIN = b"TEC-TAC-RECOVERY-BUNDLE-V1\0"
RECOVERY_AUDIT_FILE = Path("/var/log/tec-tac/recovery-audit.jsonl")
ACCOUNT_SECURITY_AUDIT_FILE = Path("/var/log/tec-tac/account-security-policy-audit.jsonl")
TRUST_LEVELS = ("unsigned", "signed_development", "signed_production", "secure_signed")
TRUST_LEVEL_RANK = {name: idx for idx, name in enumerate(TRUST_LEVELS)}
DEFAULT_CONFIG = Path("/opt/tec-tac/etc/tec-tac.conf")
CONFIG_POINTER = Path("/etc/tec-tac/config-path")
DEFAULT_LOCAL_RECOVERY_ROOT = Path("/rmmbackups")


def _installed_config_path(pointer=CONFIG_POINTER, default=DEFAULT_CONFIG):
    """Resolve the installer-selected config path from a fixed root-owned pointer."""
    try:
        st = pointer.lstat()
    except FileNotFoundError:
        return default
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Tec-Tac config-path pointer is not a regular file: {pointer}")
    if st.st_uid != 0 or (st.st_mode & 0o022):
        raise RuntimeError(f"Tec-Tac config-path pointer must be root-owned and not group/world writable: {pointer}")
    raw = pointer.read_text(encoding="utf-8").strip()
    path = Path(raw)
    if not raw or "\n" in raw or "\r" in raw or not path.is_absolute():
        raise RuntimeError(f"Tec-Tac config-path pointer is invalid: {pointer}")
    return path


CONFIG = _installed_config_path()
DEFAULT_STATE_ROOT = Path("/var/lib/tec-tac/server-backup")
SELF = Path("/usr/local/sbin/tec-tac-server-backup")
MAX_LOG_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_BACKUP_BYTES = 1024 * 1024 * 1024 * 1024  # 1 TiB, override in config.


CREATE_BACKUP_PROGRESS_TOTAL = 8
CREATE_BACKUP_STAGE_LABELS = {
    "prepare": "Preparing backup",
    "tactical.backup": "Creating Tactical native backup",
    "tactical.collect.nginx": "Collecting nginx configuration",
    "tactical.collect.systemd": "Collecting systemd services",
    "tactical.collect.confd": "Collecting Tactical conf.d configuration",
    "tactical.collect.letsencrypt": "Collecting Let's Encrypt certificates",
    "tactical.collect.opt_tactical": "Collecting Tactical reporting assets",
    "tactical.validate": "Validating Tactical native backup",
    "tec_tac.backup": "Creating Tec-Tac recovery component",
    "bundle.create": "Creating recovery bundle",
    "bundle.validate": "Validating recovery bundle",
    "destination.upload": "Uploading recovery bundle",
    "destination.verify": "Verifying destination copy",
    "complete": "Complete",
}


class OperationFailed(RuntimeError):
    def __init__(self, message, *, result=None):
        super().__init__(message)
        self.result = result or {}


class LimitedLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("a", encoding="utf-8", errors="replace")
        self._written = path.stat().st_size if path.exists() else 0
        self._truncated = False

    def write(self, value):
        text = str(value)
        data = text.encode("utf-8", errors="replace")
        remaining = max(0, MAX_LOG_BYTES - self._written)
        if remaining:
            chunk = data[:remaining]
            self._fh.write(chunk.decode("utf-8", errors="replace"))
            self._written += len(chunk)
        if len(data) > remaining and not self._truncated:
            self._fh.write("\n[TEC-TAC-BACKUP] log output truncated by Core\n")
            self._truncated = True
        self._fh.flush()

    def flush(self):
        self._fh.flush()

    def close(self):
        self._fh.close()


def now():
    return datetime.now(timezone.utc).isoformat()


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _root_owned_layout(config_path=CONFIG):
    """Load privileged backup layout only from the fixed root-owned config.

    Caller environment must never choose the helper config or privileged roots.
    The config is optional for bootstrap/tests; when present it must be a regular
    root-owned file that is not group/world writable or a symlink.
    """
    values = {}
    try:
        st = config_path.lstat()
    except FileNotFoundError:
        return values
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Tec-Tac config is not a regular file: {config_path}")
    if st.st_uid != 0 or (st.st_mode & 0o022):
        raise RuntimeError(f"Tec-Tac config must be root-owned and not group/world writable: {config_path}")
    for raw in config_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def _absolute_config_path(values, key, default):
    path = Path(str(values.get(key) or default))
    if not path.is_absolute():
        raise RuntimeError(f"{key} must be an absolute path in the root-owned Tec-Tac config")
    return str(path)


_ROOT_LAYOUT_ERROR = None
try:
    _ROOT_LAYOUT = _root_owned_layout()
except (OSError, UnicodeError, RuntimeError, ValueError) as exc:
    # Importing the helper must remain safe so diagnostics/release validation can
    # load it even when the on-disk config is damaged. Privileged operations
    # still fail closed when load_config() is called.
    _ROOT_LAYOUT = {}
    _ROOT_LAYOUT_ERROR = exc


def load_config():
    if _ROOT_LAYOUT_ERROR is not None:
        raise RuntimeError(f"Tec-Tac config is invalid: {_ROOT_LAYOUT_ERROR}") from _ROOT_LAYOUT_ERROR
    values = dict(_ROOT_LAYOUT)
    values.setdefault("TEC_TAC_ROOT", "/opt/tec-tac")
    values.setdefault("TEC_TAC_FRAMEWORK_SOURCE", "/opt/tec-tac-src/framework")
    values.setdefault("TEC_TAC_UI_SOURCE", "/opt/tec-tac-src/ui")
    values.setdefault("TEC_TAC_STATE_ROOT", "/var/lib/tec-tac")
    values.setdefault("TEC_TAC_SERVER_BACKUP_ROOT", "/var/lib/tec-tac/server-backup")
    values.setdefault("TEC_TAC_UI_DEPLOY_ROOT", "/var/lib/tec-tac/ui/tec-tac")
    values.setdefault("TEC_TAC_RECOVERY_SIGNING_KEY", "/etc/tec-tac/recovery-signing/private.pem")
    values.setdefault("TEC_TAC_RECOVERY_TRUST_ROOT", "/etc/tec-tac/recovery-trust")
    values.setdefault("TACTICAL_ROOT", "/rmm")
    values.setdefault("TACTICAL_BACKEND_ROOT", "/rmm/api/tacticalrmm")
    values.setdefault("TACTICAL_PYTHON", "/rmm/api/env/bin/python")
    values.setdefault("TACTICAL_USER", "tactical")
    values.setdefault("TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS", "/rmmbackups,/mnt,/media,/srv,/backup,/backups")
    for key in (
        "TEC_TAC_ROOT", "TEC_TAC_FRAMEWORK_SOURCE", "TEC_TAC_UI_SOURCE",
        "TEC_TAC_STATE_ROOT", "TEC_TAC_SERVER_BACKUP_ROOT", "TEC_TAC_UI_DEPLOY_ROOT",
        "TEC_TAC_RECOVERY_SIGNING_KEY", "TEC_TAC_RECOVERY_TRUST_ROOT",
        "TACTICAL_ROOT", "TACTICAL_BACKEND_ROOT", "TACTICAL_PYTHON",
    ):
        values[key] = _absolute_config_path(values, key, values[key])
    return values


def roots(config=None):
    cfg = config or load_config()
    state = Path(cfg.get("TEC_TAC_SERVER_BACKUP_ROOT") or DEFAULT_STATE_ROOT)
    return {
        "state": state,
        "jobs": state / "jobs",
        "logs": state / "logs",
        "staging": state / "staging",
        "secrets": state / "secrets",
        "destinations": state / "destinations",
        "pre_restore": state / "pre-restore",
        "overrides": state / "restore-overrides",
        "lock": state / "server-backup.lock",
    }


def atomic_json(path: Path, payload: dict, mode=0o640, *, uid=None, gid=None):
    """Atomically write JSON using an unguessable, already-open temp inode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        data = (json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.fchmod(fd, mode)
        if uid is not None or gid is not None:
            os.fchown(fd, -1 if uid is None else int(uid), -1 if gid is None else int(gid))
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp.unlink(missing_ok=True)


def _read_json_nofollow(path: Path, *, max_bytes=2 * 1024 * 1024, label="job file"):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise SystemExit(f"{label} is unsafe or unreadable") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"{label} is not a regular file")
        if info.st_size > max_bytes:
            raise SystemExit(f"{label} is unexpectedly large")
        chunks=[]
        remaining=max_bytes + 1
        while remaining > 0:
            block=os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block); remaining -= len(block)
        data=b"".join(chunks)
        if len(data) > max_bytes:
            raise SystemExit(f"{label} is unexpectedly large")
        try:
            value=json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SystemExit(f"{label} is invalid") from exc
        if not isinstance(value, dict):
            raise SystemExit(f"{label} is invalid")
        return value
    finally:
        os.close(fd)


def tactical_identity(config):
    info = pwd.getpwnam(config.get("TACTICAL_USER", "tactical"))
    return info.pw_uid, info.pw_gid, info.pw_name, info.pw_dir


def job_path(job_id, config=None):
    if not JOB_RE.fullmatch(str(job_id)):
        raise SystemExit("invalid job id")
    return roots(config)["jobs"] / f"{job_id}.json"


def load_job(job_id, config=None):
    path = job_path(job_id, config)
    try:
        job = _read_json_nofollow(path, label="server-backup job")
    except SystemExit as exc:
        if not path.exists():
            raise SystemExit("job not found") from exc
        raise
    if job.get("id") != str(job_id) or job.get("action") not in ALLOWED_ACTIONS:
        raise SystemExit("invalid server-backup job")
    if not isinstance(job.get("request"), dict) or not isinstance(job.get("context"), dict):
        raise SystemExit("invalid server-backup job schema")
    if job.get("action") == "validate_destination":
        request = job["request"]
        if set(request) != {"destination"} or not isinstance(request.get("destination"), dict):
            raise SystemExit("invalid validate_destination request schema")
    if job.get("action") == "validate_restore":
        request = job["request"]
        if set(request) == {"backup_ref", "destination", "restore_mode"}:
            request["overrides"] = []
        if set(request) != {"backup_ref", "destination", "restore_mode", "overrides"}:
            raise SystemExit("invalid validate_restore request schema")
        if request.get("destination") is not None and not isinstance(request.get("destination"), dict):
            raise SystemExit("invalid validate_restore destination schema")
        if str(request.get("restore_mode") or "").strip().lower() not in {"full", "tactical", "tec_tac"}:
            raise SystemExit("invalid validate_restore mode")
        overrides = request.get("overrides")
        if not isinstance(overrides, list) or any(not isinstance(item, str) for item in overrides):
            raise SystemExit("invalid validate_restore overrides schema")

    if job.get("action") == "restore_backup":
        request = job["request"]
        if set(request) == {"backup_ref", "destination", "restore_mode"}:
            request["overrides"] = {}
        allowed = {"backup_ref", "destination", "restore_mode", "overrides"}
        if set(request) != allowed:
            raise SystemExit("invalid restore_backup request schema")
        if request.get("destination") is not None and not isinstance(request.get("destination"), dict):
            raise SystemExit("invalid restore_backup destination schema")
        if str(request.get("restore_mode") or "").strip().lower() not in {"full", "tactical", "tec_tac"}:
            raise SystemExit("invalid restore_backup mode")
        overrides = request.get("overrides")
        if not isinstance(overrides, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in overrides.items()):
            raise SystemExit("invalid restore_backup overrides schema")
    if job.get("action") == "get_status":
        request = job["request"]
        if set(request) != {"destinations"} or not isinstance(request.get("destinations"), list):
            raise SystemExit("invalid get_status request schema")
        if any(not isinstance(item, dict) for item in request["destinations"]):
            raise SystemExit("invalid get_status destination schema")
    if job.get("action") == "list_registered_destinations":
        if request not in ({}, None):
            raise SystemExit("invalid list_registered_destinations request schema")
    if job.get("action") == "list_registered_backups":
        if not isinstance(request, dict) or set(request) != {"destination_ids"}:
            raise SystemExit("invalid list_registered_backups request schema")
        ids = request.get("destination_ids")
        if not isinstance(ids, list) or not ids or any(not isinstance(item, str) or not SAFE_DEST_ID_RE.fullmatch(item) for item in ids):
            raise SystemExit("invalid registered destination ids")
    if job.get("action") in {"validate_registered_restore", "restore_registered_backup"}:
        required = {"backup_ref", "destination_id", "restore_mode", "overrides"}
        if not isinstance(request, dict) or set(request) != required:
            raise SystemExit(f"invalid {job.get('action')} request schema")
        if not SAFE_DEST_ID_RE.fullmatch(str(request.get("destination_id") or "")):
            raise SystemExit("invalid registered restore destination id")
        if str(request.get("restore_mode") or "").strip().lower() not in {"full", "tactical", "tec_tac"}:
            raise SystemExit("invalid registered restore mode")
        if job.get("action") == "validate_registered_restore":
            if not isinstance(request.get("overrides"), list) or any(not isinstance(item, str) for item in request.get("overrides")):
                raise SystemExit("invalid registered restore validation overrides")
        elif not isinstance(request.get("overrides"), dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in request.get("overrides").items()):
            raise SystemExit("invalid registered restore overrides")
    return path, job


def set_job_stage(config, job_id, stage, *, label=None, current=None, total=None):
    """Persist a safe observable job stage for read-only status consumers."""
    path, job = load_job(job_id, config)
    job["stage"] = str(stage)
    job["stage_label"] = str(label or CREATE_BACKUP_STAGE_LABELS.get(str(stage)) or str(stage).replace(".", " ").replace("-", " ").title())
    if current is not None or total is not None:
        prior = job.get("progress") if isinstance(job.get("progress"), dict) else {}
        job["progress"] = {
            "current": int(current if current is not None else prior.get("current") or 0),
            "total": int(total if total is not None else prior.get("total") or 0),
        }
    atomic_json(path, job)
    return job


def validate_job_file(path: Path, config):
    st = path.stat()
    tactical_uid, _, _, _ = tactical_identity(config)
    if st.st_uid not in {0, tactical_uid}:
        raise SystemExit("server-backup job is not owned by root or Tactical service user")
    if stat.S_IMODE(st.st_mode) & 0o022:
        raise SystemExit("server-backup job must not be group/world writable")


def ensure_runtime_dirs(config):
    rs = roots(config)
    _, gid, _, _ = tactical_identity(config)
    for key in ("state", "jobs", "logs", "staging", "pre_restore", "overrides"):
        path = rs[key]
        path.mkdir(parents=True, exist_ok=True)
        os.chown(path, 0, gid)
        os.chmod(path, 0o2750 if key not in {"jobs"} else 0o2770)
    for key in ("secrets", "destinations"):
        rs[key].mkdir(parents=True, exist_ok=True)
        os.chown(rs[key], 0, 0)
        os.chmod(rs[key], 0o700)
    return rs


def validate_secret(secret):
    if not isinstance(secret, dict) or not secret:
        raise RuntimeError("secret must be a non-empty object")
    out = {}
    total = 0
    for key, value in secret.items():
        name = str(key or "").strip()
        if not name or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise RuntimeError("secret contains an invalid field name")
        if value is None:
            text = ""
        elif isinstance(value, (str, int, float, bool)):
            text = str(value)
        else:
            raise RuntimeError("secret values must be scalar strings/numbers/booleans")
        total += len(name.encode()) + len(text.encode())
        if len(text) > 32768 or total > 65536:
            raise RuntimeError("secret exceeds the Core size limit")
        out[name] = text
    return out


def claim_job(job_id, config):
    rs = ensure_runtime_dirs(config)
    path, job = load_job(job_id, config)
    validate_job_file(path, config)
    if job.get("status") != "queued":
        raise SystemExit("job is not queued")
    if job.get("action") == "validate_destination":
        try:
            validate_destination(job["request"]["destination"], config)
        except Exception as exc:
            raise SystemExit(f"invalid validate_destination request: {exc}") from exc

    if job.get("action") == "validate_restore":
        request = job["request"]
        try:
            parse_backup_ref(request.get("backup_ref"))
            if request.get("destination") is not None:
                validate_destination(request["destination"], config)
        except Exception as exc:
            raise SystemExit(f"invalid validate_restore request: {exc}") from exc

    # Secret creation is the only operation whose request contains credential
    # material. Move it immediately into a root-only transient file and redact
    # the durable job before the detached worker is launched.
    if job.get("action") == "store_secret":
        secret = validate_secret(job["request"].get("secret"))
        destination = job["request"].get("destination")
        binding = None
        if destination is not None:
            binding = destination_credential_binding(destination, config)
        transient = rs["staging"] / f"secret-{job_id}.json"
        atomic_json(transient, secret, mode=0o600, uid=0, gid=0)
        job["request"] = {"secret_transient": str(transient), "binding": binding, "redacted": True}

    _, gid, _, _ = tactical_identity(config)
    job["status"] = "dispatched"
    job["stage"] = "dispatched"
    atomic_json(path, job, mode=0o640, uid=0, gid=gid)
    return path, job


def dispatch(job_id):
    config = load_config()
    claim_job(job_id, config)
    unit = f"tec-tac-server-backup-{job_id}"
    command = [
        "systemd-run", "--quiet", "--collect", f"--unit={unit}",
        "--property=Type=exec", "--property=Nice=10",
        str(SELF), "--run", str(job_id),
    ]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        path, job = load_job(job_id, config)
        transient = Path(str(job.get("request", {}).get("secret_transient") or ""))
        if transient:
            try:
                transient.resolve().relative_to(roots(config)["staging"].resolve())
                transient.unlink(missing_ok=True)
            except Exception:
                pass
        job["request"] = {"redacted": True} if job.get("action") == "store_secret" else job.get("request")
        job.update(status="failed", stage="dispatch", finished_at=now(), error=(result.stderr or "unable to launch server-backup worker").strip(), error_type="DispatchError")
        atomic_json(path, job)
        raise SystemExit(job["error"])


def acquire_lock(config, *, blocking=False):
    rs = roots(config)
    rs["lock"].parent.mkdir(parents=True, exist_ok=True)
    handle = rs["lock"].open("a+")
    flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
    try:
        fcntl.flock(handle.fileno(), flags)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("another Core server backup/restore mutation is already running") from exc
    return handle


LIFECYCLE_LOCK_PATH = Path("/var/lib/tec-tac/lifecycle.lock")
_LIFECYCLE_LOCK_HANDLE = None


def acquire_lifecycle_lock():
    """Hold the Tec-Tac lifecycle lock for the rest of this process (1.18.4).

    A restore that installs Tec-Tac components must not overlap a System Update, a module job or the UI sync publish, because
    they rename the same folders. Non-blocking: busy refuses the restore before anything is changed. The handle stays open
    until the process exits. The --install-restored child runs under this lock and must never take it again.
    """
    global _LIFECYCLE_LOCK_HANDLE
    try:
        LIFECYCLE_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        handle = LIFECYCLE_LOCK_PATH.open("a+")
    except OSError as exc:
        reason = " ".join(str(exc).split()) or exc.__class__.__name__
        raise RuntimeError(f"the Tec-Tac lifecycle lock could not be opened ({reason}); the restore was not started") from exc
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("another Tec-Tac lifecycle operation is already running; the restore was not started") from exc
    except OSError as exc:
        handle.close()
        reason = " ".join(str(exc).split()) or exc.__class__.__name__
        raise RuntimeError(f"the Tec-Tac lifecycle lock could not be taken ({reason}); the restore was not started") from exc
    _LIFECYCLE_LOCK_HANDLE = handle


def sha256_file(path: Path):
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def ensure_regular(path: Path, *, max_bytes=None):
    if not path.is_file() or path.is_symlink():
        raise RuntimeError(f"expected a regular file: {path}")
    if max_bytes is not None and path.stat().st_size > max_bytes:
        raise RuntimeError(f"file exceeds configured maximum size: {path.name}")


def max_backup_bytes(config):
    try:
        return max(1024 * 1024, int(config.get("TEC_TAC_SERVER_BACKUP_MAX_BYTES", DEFAULT_MAX_BACKUP_BYTES)))
    except (TypeError, ValueError):
        return DEFAULT_MAX_BACKUP_BYTES


def run_logged(args, log: LimitedLog, *, env=None, cwd=None, timeout=None, user=None):
    argv = [str(x) for x in args]
    if user:
        argv = ["runuser", "-u", str(user), "--", *argv]
    log.write("[TEC-TAC-BACKUP] exec: " + " ".join(_redact_arg(x) for x in argv) + "\n")
    # Read output on a dedicated thread so a child that produces no newline (or
    # no output at all) cannot block timeout enforcement in readline(). Start a
    # new process group so a timeout kills descendants such as rclone/ssh too.
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=env, cwd=cwd, start_new_session=True,
    )
    started = time.monotonic()
    output = queue.Queue()
    sentinel = object()

    def _reader():
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                output.put(line)
        finally:
            output.put(sentinel)

    reader = threading.Thread(target=_reader, name="tec-tac-backup-output", daemon=True)
    reader.start()
    stream_done = False
    while True:
        if timeout and time.monotonic() - started > timeout:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise RuntimeError(f"command exceeded {timeout} seconds")
        try:
            item = output.get(timeout=0.20)
            if item is sentinel:
                stream_done = True
            else:
                log.write(item)
        except queue.Empty:
            pass
        if proc.poll() is not None and stream_done:
            break
    reader.join(timeout=1)
    if proc.returncode:
        raise RuntimeError(f"command failed with status {proc.returncode}: {Path(argv[0]).name}")
    return proc.returncode


def _redact_arg(value):
    text = str(value)
    lowered = text.lower()
    if any(token in lowered for token in ("password=", "pass=", "secret_access_key=", "access_key_id=")):
        return "<redacted>"
    return text


def normalize_remote_path(value):
    raw = str(value or "").strip().replace("\\", "/")
    if "\x00" in raw:
        raise RuntimeError("remote path contains NUL")
    p = PurePosixPath(raw or ".")
    if ".." in p.parts:
        raise RuntimeError("remote path may not contain '..'")
    # rclone accepts both absolute and relative remote paths. Preserve leading /
    # but collapse duplicate separators and '.' segments.
    normalized = "/".join(part for part in p.parts if part not in {"/", "."})
    if raw.startswith("/"):
        normalized = "/" + normalized
    return normalized or "."


_CONTROL_CHAR_RE = re.compile("[\u0000-\u001f\u007f\u0085\u2028\u2029]")
WEBDAV_VENDORS = ("fastmail", "nextcloud", "owncloud", "sharepoint", "sharepoint-ntlm", "rclone", "other")


def safe_config_value(value, label):
    text = str(value or "").strip()
    if _CONTROL_CHAR_RE.search(text):
        raise RuntimeError(f"{label} contains unsupported control characters")
    return text


def rclone_config_line(key, value):
    """The only way a line reaches rclone.conf: no field can add a line or an option."""
    text = str(value if value is not None else "")
    if _CONTROL_CHAR_RE.search(text):
        raise RuntimeError(f"rclone {key} contains unsupported control characters")
    return f"{key} = {text.strip()}"


def webdav_vendor(value):
    vendor = str(value or "").strip().lower() or "other"
    if vendor not in WEBDAV_VENDORS:
        raise RuntimeError("webdav vendor must be one of: " + ", ".join(WEBDAV_VENDORS))
    return vendor


def allowed_local_path(config, path: Path):
    resolved = path.resolve(strict=False)
    raw_roots = str(config.get("TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS") or "/rmmbackups,/mnt,/media,/srv,/backup,/backups")
    roots = [Path(item.strip()).resolve(strict=False) for item in raw_roots.split(",") if item.strip()]
    for root in roots:
        if resolved == root:
            return resolved
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            pass
    raise RuntimeError("local backup destination is outside the configured Core allow-list")


def validate_destination(raw, config=None):
    if not isinstance(raw, dict):
        raise RuntimeError("destination must be an object")
    item = dict(raw)
    item["id"] = str(item.get("id") if item.get("id") is not None else "").strip()
    item["type"] = str(item.get("type") or "").strip().lower()
    if not item["id"] or not SAFE_DEST_ID_RE.fullmatch(item["id"]):
        raise RuntimeError("destination id is invalid")
    if item["type"] not in DEST_TYPES:
        raise RuntimeError("destination type is unsupported")
    if item["type"] == "local":
        path = Path(str(item.get("path") or "")).expanduser()
        if not path.is_absolute() or str(path) == "/":
            raise RuntimeError("local destination path must be an absolute non-root path")
        item["path"] = str(allowed_local_path(config or load_config(), path))
    else:
        item["remote_path"] = normalize_remote_path(item.get("remote_path"))
        if item["type"] in {"sftp", "ftp", "scp"}:
            host = safe_config_value(item.get("host"), "host")
            username = safe_config_value(item.get("username"), "username")
            if not host or not username or not SAFE_HOST_RE.fullmatch(host) or not SAFE_USER_RE.fullmatch(username):
                raise RuntimeError(f"{item['type']} destination requires host and username")
            item["host"] = host
            item["username"] = username
            try:
                item["port"] = int(item.get("port") or ({"ftp": 21}.get(item["type"], 22)))
            except (TypeError, ValueError) as exc:
                raise RuntimeError("destination port must be an integer") from exc
            if not 1 <= item["port"] <= 65535:
                raise RuntimeError("destination port is out of range")
        if item["type"] == "ftp":
            allow_insecure = item.get("allow_insecure_transport") is True
            if item.get("tls_mode") in (None, ""):
                raise RuntimeError("ftp tls_mode is required; choose explicit/starttls/tls or none explicitly")
            tls_mode = str(item.get("tls_mode")).strip().lower()
            if tls_mode not in {"none", "tls", "explicit", "starttls"}:
                raise RuntimeError("ftp tls_mode must be none or explicit/starttls/tls")
            if tls_mode == "none" and not allow_insecure:
                raise RuntimeError("plaintext FTP is disabled; set allow_insecure_transport=true explicitly to permit it")
            item["tls_mode"] = tls_mode
            item["allow_insecure_transport"] = allow_insecure
        if item["type"] in {"sftp", "scp"}:
            host_key_policy = str(item.get("host_key_policy") or "strict").strip().lower()
            if host_key_policy not in {"strict", "insecure", "none", "off"}:
                raise RuntimeError("SSH host_key_policy must be strict or insecure")
            item["host_key_policy"] = host_key_policy
            if item.get("host_key_fingerprint") or item.get("fingerprint"):
                fingerprint = safe_config_value(item.get("host_key_fingerprint") or item.get("fingerprint"), "SSH host key fingerprint")
                item["host_key_fingerprint"] = fingerprint
        if item["type"] == "webdav":
            item["url"] = safe_config_value(item.get("url"), "webdav url")
            if not item["url"] or not re.match(r"^https?://", item["url"], re.I):
                raise RuntimeError("webdav destination requires an http(s) url")
            allow_insecure = item.get("allow_insecure_transport") is True
            if item["url"].lower().startswith("http://") and not allow_insecure:
                raise RuntimeError("plaintext WebDAV is disabled; use https:// or set allow_insecure_transport=true explicitly")
            item["allow_insecure_transport"] = allow_insecure
            if item.get("username"):
                item["username"] = safe_config_value(item.get("username"), "webdav username")
            item["vendor"] = webdav_vendor(item.get("vendor"))
        if item["type"] == "s3":
            item["provider"] = safe_config_value(item.get("provider") or "Other", "s3 provider")
            item["bucket"] = safe_config_value(item.get("bucket"), "s3 bucket")
            item["prefix"] = normalize_remote_path(item.get("prefix") or item.get("remote_path"))
            if not item["bucket"]:
                raise RuntimeError("s3 destination requires bucket")
            if item.get("endpoint"):
                item["endpoint"] = safe_config_value(item.get("endpoint"), "s3 endpoint")
            if item.get("region"):
                item["region"] = safe_config_value(item.get("region"), "s3 region")
        ref = str(item.get("secret_ref") or "").strip()
        if ref:
            try:
                uuid.UUID(ref)
            except ValueError as exc:
                raise RuntimeError("destination secret_ref must be an opaque UUID") from exc
            item["secret_ref"] = ref
        if item["type"] == "scp" and not SAFE_SCP_PATH_RE.fullmatch(str(item["remote_path"])):
            raise RuntimeError("SCP remote_path may contain only letters, numbers, dot, underscore, dash and slash")
    return item



def _registered_destination_path(config, destination_id: str) -> Path:
    dest_id = str(destination_id or "").strip()
    if not SAFE_DEST_ID_RE.fullmatch(dest_id):
        raise RuntimeError("registered destination id is invalid")
    return roots(config)["destinations"] / f"{dest_id}.json"


def register_destination(config, destination: dict) -> None:
    """Persist a root-owned destination only after successful round-trip validation."""
    item = validate_destination(destination, config)
    path = _registered_destination_path(config, item["id"])
    atomic_json(path, item, mode=0o600, uid=0, gid=0)


def load_registered_destination(config, destination_id: str) -> dict:
    path = _registered_destination_path(config, destination_id)
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("backup destination is not registered; validate it before trusting a recovery signer")
    st = path.stat()
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
        raise RuntimeError("registered backup destination permissions are unsafe")
    try:
        item = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("registered backup destination is unreadable") from exc
    item = validate_destination(item, config)
    if item["id"] != str(destination_id):
        raise RuntimeError("registered backup destination id mismatch")
    return item



def destination_credential_binding(destination, config=None):
    """Return the immutable endpoint identity a credential is allowed to reach."""
    item = validate_destination(destination, config or load_config())
    dtype = item["type"]
    if dtype == "local":
        return {"type": "local", "path": item["path"]}
    if dtype in {"sftp", "scp", "ftp"}:
        return {"type": dtype, "host": item["host"].lower(), "port": int(item["port"]), "username": item["username"]}
    if dtype == "webdav":
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(item["url"])
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
        path = parts.path.rstrip("/") or "/"
        return {"type": dtype, "scheme": parts.scheme.lower(), "host": host, "port": port, "path": path}
    if dtype == "s3":
        return {"type": dtype, "provider": str(item.get("provider") or "Other"), "endpoint": str(item.get("endpoint") or "").strip().lower(), "region": str(item.get("region") or "").strip(), "bucket": item["bucket"]}
    raise RuntimeError("unsupported destination type for credential binding")

def secret_path(config, secret_ref):
    try:
        uuid.UUID(str(secret_ref))
    except ValueError as exc:
        raise RuntimeError("invalid secret reference") from exc
    path = roots(config)["secrets"] / f"{secret_ref}.json"
    if not path.is_file() or path.is_symlink():
        raise RuntimeError("backup destination secret was not found")
    st = path.stat()
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
        raise RuntimeError("backup destination secret permissions are unsafe")
    return path


def load_secret(config, destination):
    ref = str(destination.get("secret_ref") or "").strip()
    if not ref:
        return {}
    path = secret_path(config, ref)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("backup destination secret is unreadable") from exc
    if not isinstance(value, dict) or value.get("version") != 1 or not isinstance(value.get("secret"), dict):
        raise RuntimeError("backup credential is legacy/unbound; re-save it for this destination before use")
    expected = destination_credential_binding(destination, config)
    if value.get("binding") != expected:
        raise RuntimeError("backup credential is bound to a different destination endpoint")
    return validate_secret(value["secret"])


def rclone_obscure(value):
    result = subprocess.run(["rclone", "obscure", "-"], input=str(value), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError("rclone could not prepare an encrypted-at-rest temporary password field")
    return result.stdout.strip()


def ssh_known_hosts(destination, temp: Path, log: LimitedLog):
    policy = str(destination.get("host_key_policy") or "strict").strip().lower()
    fingerprint = str(destination.get("host_key_fingerprint") or destination.get("fingerprint") or "").strip()
    if policy in {"insecure", "none", "off"}:
        return None
    host = destination["host"]
    port = destination["port"]
    result = subprocess.run(["ssh-keyscan", "-p", str(port), "--", host], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("unable to obtain SSH host key for strict verification")
    known = temp / "known_hosts"
    known.write_text(result.stdout, encoding="utf-8")
    os.chmod(known, 0o600)
    if fingerprint:
        fp = subprocess.run(["ssh-keygen", "-lf", str(known), "-E", "sha256"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if fp.returncode or fingerprint not in fp.stdout:
            raise RuntimeError("SSH host key fingerprint does not match configured fingerprint")
    log.write(f"[TEC-TAC-BACKUP] strict SSH host key verified for {host}:{port}\n")
    return known


def make_rclone_config(config, destination, temp: Path, log: LimitedLog):
    if not shutil.which("rclone"):
        raise RuntimeError("rclone is required for this remote destination type but is not installed")
    dtype = destination["type"]
    secret = load_secret(config, destination)
    line = rclone_config_line
    lines = ["[tectac]", line("type", dtype)]
    if dtype == "sftp":
        lines += [line("host", destination["host"]), line("user", destination["username"]), line("port", destination["port"])]
        if secret.get("password"):
            password = safe_config_value(secret["password"], "password")
            lines.append(line("pass", rclone_obscure(password)))
        private_key = secret.get("private_key")
        if private_key:
            key = temp / "id_key"
            key.write_text(private_key, encoding="utf-8")
            os.chmod(key, 0o600)
            lines.append(line("key_file", key))
        known = ssh_known_hosts(destination, temp, log)
        if known:
            lines.append(line("known_hosts_file", known))
    elif dtype == "webdav":
        lines += [line("url", destination.get("url")), line("vendor", webdav_vendor(destination.get("vendor")))]
        if destination.get("username"):
            lines.append(line("user", destination.get("username")))
        if secret.get("password"):
            password = safe_config_value(secret["password"], "password")
            lines.append(line("pass", rclone_obscure(password)))
    elif dtype == "s3":
        provider = safe_config_value(destination.get("provider") or "Other", "s3 provider")
        lines += [line("provider", provider), line("env_auth", "false")]
        access = secret.get("access_key") or secret.get("access_key_id")
        secret_key = secret.get("secret_key") or secret.get("secret_access_key")
        if access:
            lines.append(line("access_key_id", safe_config_value(access, "s3 access key")))
        if secret_key:
            lines.append(line("secret_access_key", safe_config_value(secret_key, "s3 secret key")))
        if destination.get("endpoint"):
            lines.append(line("endpoint", safe_config_value(destination.get("endpoint"), "s3 endpoint")))
        if destination.get("region"):
            lines.append(line("region", safe_config_value(destination.get("region"), "s3 region")))
    else:
        raise RuntimeError(f"rclone adapter not supported for {dtype}")
    cfg = temp / "rclone.conf"
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(cfg, 0o600)
    return cfg


def remote_base(destination):
    path = destination.get("remote_path", ".")
    if destination["type"] == "s3":
        bucket = str(destination.get("bucket") or "").strip()
        prefix = normalize_remote_path(destination.get("prefix") or path)
        suffix = "" if prefix in {".", ""} else "/" + prefix.strip("/")
        return f"tectac:{bucket}{suffix}"
    normalized = normalize_remote_path(path)
    # Preserve the configured absolute/relative distinction. rclone interprets
    # remote:/path as absolute and remote:path as relative.
    if normalized in {".", ""}:
        return "tectac:"
    return f"tectac:{normalized}"


def join_remote(base, name):
    return base.rstrip("/") + "/" + name


def ftp_tls_context():
    """Return a certificate- and hostname-verifying context for FTPS."""
    return ssl.create_default_context()


def ftp_connect(config, destination, *, timeout=60, progress=None):
    """Connect and log in. ``progress`` (optional dict) records the step in
    ``progress["step"]`` (connect, tls, login, prot_p) for validation reports."""
    destination = validate_destination(destination, config)
    secret = load_secret(config, destination)
    password = str(secret.get("password") or "")
    tls_mode = str(destination.get("tls_mode") or "").lower()
    if not tls_mode:
        raise RuntimeError("ftp tls_mode is required before connecting")
    if tls_mode in {"explicit", "starttls", "tls"}:
        ftp = ftplib.FTP_TLS(timeout=timeout, context=ftp_tls_context())
    else:
        ftp = ftplib.FTP(timeout=timeout)
    try:
        if progress is not None: progress["step"] = "connect"
        ftp.connect(destination["host"], destination["port"], timeout=timeout)
        if progress is not None and isinstance(ftp, ftplib.FTP_TLS):
            # login() would call auth() itself; doing it here only names the step.
            progress["step"] = "tls"
            ftp.auth()
        if progress is not None: progress["step"] = "login"
        ftp.login(destination["username"], password)
        if isinstance(ftp, ftplib.FTP_TLS):
            if progress is not None: progress["step"] = "prot_p"
            ftp.prot_p()
        ftp.set_pasv(True)
        return ftp
    except Exception:
        try: ftp.close()
        except Exception: pass
        raise


def ftp_prepare_path(ftp, remote_path, *, create=False):
    normalized = normalize_remote_path(remote_path)
    if normalized.startswith("/"):
        ftp.cwd("/")
    parts = [p for p in normalized.strip("/").split("/") if p and p != "."]
    for part in parts:
        try:
            ftp.cwd(part)
        except ftplib.error_perm:
            if not create:
                raise
            try:
                ftp.mkd(part)
            except ftplib.error_perm:
                # A racing creator may have made it; cwd remains authoritative.
                pass
            ftp.cwd(part)


def ftp_path_exists(ftp, name):
    try:
        ftp.size(name)
        return True
    except ftplib.error_perm as exc:
        if str(exc).startswith("550"):
            return False
        raise RuntimeError(f"Unable to determine whether FTP recovery object {name!r} exists") from exc
    except Exception as exc:
        raise RuntimeError(f"Unable to determine whether FTP recovery object {name!r} exists") from exc


def ftp_store(config, destination, archive, metadata, log):
    ftp=ftp_connect(config,destination,timeout=120)
    partial_name=archive.name+".partial"; final_sidecar=archive.name+".tectac.json"; partial_sidecar=final_sidecar+".partial"
    final_hash=archive.name+".sha256"; partial_hash=final_hash+".partial"
    try:
        ftp_prepare_path(ftp,destination["remote_path"],create=True)
        if any(ftp_path_exists(ftp,n) for n in (archive.name,final_sidecar,final_hash)):
            raise RuntimeError("FTP recovery archive names are immutable; final archive, sidecar or hash already exists")
        with archive.open("rb") as fh: ftp.storbinary(f"STOR {partial_name}",fh,blocksize=1024*1024)
        side_bytes=(json.dumps(metadata,indent=2,sort_keys=True)+"\n").encode(); ftp.storbinary(f"STOR {partial_sidecar}",io.BytesIO(side_bytes))
        ftp.storbinary(f"STOR {partial_hash}",io.BytesIO(archive_hash_text(archive.name,metadata["sha256"]).encode()))
        digest=hashlib.sha256(); size=0
        def consume(block):
            nonlocal size; digest.update(block); size+=len(block)
        ftp.retrbinary(f"RETR {partial_name}",consume,blocksize=1024*1024)
        if size!=int(metadata["size_bytes"]) or digest.hexdigest()!=str(metadata["sha256"]).lower(): raise RuntimeError("FTP backup SHA-256 verification failed")
        ftp.rename(partial_sidecar,final_sidecar); ftp.rename(partial_hash,final_hash)
        try: ftp.rename(partial_name,archive.name)
        except Exception:
            for n in (final_sidecar,final_hash):
                try: ftp.delete(n)
                except Exception: pass
            raise
        return {"id":destination["id"],"type":"ftp","name":destination_name(destination),"ok":True,"location":f"ftp://{destination['host']}:{destination['port']}/{destination['remote_path'].strip('/')}/{archive.name}","size_verified":True,"hash_verified":True,"hash_file":final_hash}
    except Exception:
        for n in (partial_name,partial_sidecar,partial_hash):
            try: ftp.delete(n)
            except Exception: pass
        raise
    finally:
        try: ftp.quit()
        except Exception:
            try: ftp.close()
            except Exception: pass

def ftp_read_json(ftp, name):
    chunks=[]
    try:
        ftp.retrbinary(f"RETR {name}", chunks.append)
        value=json.loads(b"".join(chunks).decode("utf-8"))
        return (value if isinstance(value, dict) else None), "ok" if isinstance(value, dict) else "unreadable"
    except ftplib.error_perm as exc:
        return (None, "missing") if str(exc).startswith("550") else (None, "unreadable")
    except Exception:
        return None, "unreadable"

def ftp_list(config, destination, log):
    ftp = ftp_connect(config, destination, timeout=120)
    try:
        try:
            ftp_prepare_path(ftp, destination["remote_path"], create=False)
        except ftplib.error_perm:
            raise RuntimeError("FTP configured path is inaccessible")
        entries=[]
        try:
            for name, facts in ftp.mlsd():
                entries.append((name, facts or {}))
        except Exception:
            for name in ftp.nlst():
                entries.append((Path(name).name, {}))
        rows=[]
        for name, facts in entries:
            if not (BUNDLE_RE.fullmatch(name) or LEGACY_ARCHIVE_RE.fullmatch(name)):
                continue
            try: size=int(facts.get("size") or ftp.size(name) or 0)
            except Exception: size=0
            modified=None
            raw_modify=str(facts.get("modify") or "")
            if re.fullmatch(r"\d{14}(?:\.\d+)?", raw_modify):
                try: modified=datetime.strptime(raw_modify[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).isoformat()
                except Exception: modified=None
            metadata, sidecar_status=ftp_read_json(ftp, name + ".tectac.json")
            location=f"ftp://{destination['host']}:{destination['port']}/{destination['remote_path'].strip('/')}/{name}"
            rows.append(backup_item(destination,name,location,size,modified or (metadata or {}).get("created_at"),metadata,sidecar_status=sidecar_status))
        return rows
    finally:
        try: ftp.quit()
        except Exception:
            try: ftp.close()
            except Exception: pass


def ftp_download(config, destination, name, target, log):
    ftp=ftp_connect(config,destination,timeout=120)
    try:
        ftp_prepare_path(ftp,destination["remote_path"],create=False)
        with target.open("wb") as fh:
            ftp.retrbinary(f"RETR {name}",fh.write,blocksize=1024*1024)
        metadata, _status = ftp_read_json(ftp,name+".tectac.json")
        return metadata
    finally:
        try: ftp.quit()
        except Exception:
            try: ftp.close()
            except Exception: pass


def ftp_delete(config, destination, name, log):
    ftp=ftp_connect(config,destination,timeout=120)
    try:
        ftp_prepare_path(ftp,destination["remote_path"],create=False)
        ftp.delete(name)
        try: ftp.delete(name+".tectac.json")
        except ftplib.error_perm: pass
        try: ftp.delete(name+".sha256")
        except ftplib.error_perm: pass
    finally:
        try: ftp.quit()
        except Exception:
            try: ftp.close()
            except Exception: pass



def backup_identity(config) -> dict:
    installation_id = str(config.get("TEC_TAC_INSTALLATION_ID") or "").strip()
    if not SAFE_RECOVERY_KEY_ID_RE.fullmatch(installation_id):
        raise RuntimeError("TEC_TAC_INSTALLATION_ID is missing or invalid")
    return {"installation_id": installation_id, "server_name": socket.gethostname()}

def archive_hash_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")

def archive_hash_text(name: str, digest: str) -> str:
    value = str(digest or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise RuntimeError("backup SHA-256 value is invalid")
    return f"{value}  {name}\n"

def parse_archive_hash_text(text: str, archive_name: str) -> str:
    raw = str(text or "").strip()
    match = re.fullmatch(r"([0-9A-Fa-f]{64})(?:\s+[ *]?(.+))?", raw)
    if not match:
        raise RuntimeError("backup SHA-256 companion is malformed")
    named = str(match.group(2) or "").strip()
    if named and PurePosixPath(named).name != archive_name:
        raise RuntimeError("backup SHA-256 companion names a different archive")
    return match.group(1).lower()

def metadata_for_archive(path, backup_class, config, *, components=None, recovery_modes=None):
    identity = backup_identity(config)
    core_version = detect_version(Path(config["TEC_TAC_ROOT"]))  # 1.17.98: the root-owned runtime, never the Tactical-owned checkout
    return {
        "format_version": 2,
        "artifact_type": "tec-tac-recovery-bundle",
        "backup_class": backup_class,
        "created_at": now(),
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "server_id": identity["installation_id"],
        "installation_id": identity["installation_id"],
        "server_name": identity["server_name"],
        "core_version": core_version,
        "components": dict(components or {}),
        "recovery_modes": list(recovery_modes or []),
    }

def sidecar_path(path: Path):
    return path.with_name(path.name + ".tectac.json")


def write_sidecar(path: Path, metadata):
    atomic_json(sidecar_path(path), metadata, mode=0o600)


@contextlib.contextmanager
def _private_umask():
    """1.18.7: every file made inside this block starts private (0600, folders 0700)."""
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def _private_copy(source: Path, target: Path):
    """Copy a file so the new inode is created 0600 and keeps the source mtime.

    shutil.copy2 would copy the source mode (0644 for a Tactical archive) onto
    the new file. O_EXCL and O_NOFOLLOW stop a planted link at the target.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with open(source, "rb") as src, os.fdopen(fd, "wb", closefd=False) as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
            dst.flush()
            os.fsync(dst.fileno())
        st = os.stat(source)
        os.utime(fd, ns=(st.st_atime_ns, st.st_mtime_ns))  # by fd: a swapped link cannot redirect it
    finally:
        os.close(fd)


def _private_write_text(target: Path, text: str):
    """Write a new 0600 file through an fd. O_EXCL and O_NOFOLLOW refuse a planted link;
    the mode is set on the fd, never by path, because the folder may be Tactical-writable."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(text.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        os.close(fd)


def _make_private(path: Path):
    """Set a regular file to 0600 and read the mode back. False when it did not stick."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        os.fchmod(fd, 0o600)
        return stat.S_IMODE(os.fstat(fd).st_mode) == 0o600
    finally:
        os.close(fd)


_BACKUP_FILE_SUFFIXES = (".tectac.json", ".sha256")


def _is_core_backup_name(name: str):
    """True for a recovery bundle or Tactical archive name, or its sidecar, hash or .partial file."""
    name = name.removesuffix(".partial")
    for suffix in _BACKUP_FILE_SUFFIXES:
        if name.endswith(suffix):
            name = name.removesuffix(suffix)
            break
    return bool(BUNDLE_RE.fullmatch(name) or LEGACY_ARCHIVE_RE.fullmatch(name))


def _repair_file_mode(path: Path):
    """Set one regular file to 0600 without following links. Returns 'set', 'private' or None."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if stat.S_IMODE(st.st_mode) == 0o600:
            return "private"
        os.fchmod(fd, 0o600)
        return "set"
    except OSError:
        return None
    finally:
        os.close(fd)


def _scan_backup_folder(folder: Path, counts):
    """Tighten every Core-named backup file directly inside folder. Returns True when it held any."""
    found = False
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name)
    except OSError:
        return False
    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        if not _is_core_backup_name(entry.name):
            continue
        found = True
        outcome = _repair_file_mode(Path(entry.path))
        if outcome == "set":
            counts["set"] += 1
        elif outcome == "private":
            counts["private"] += 1
    return found


def repair_backup_permissions(config, log=None, destinations=None):
    """1.18.7: make every recovery file private and the default backup folder 0700 tactical:tactical.

    /rmmbackups is 0700 for the Tactical user, not 0750 root:tactical, because
    Tactical's own backup.sh writes and rotates rmm-backup-*.tar there as that
    user. Root reads everything. Folders Core does not own (/backup, /mnt, an
    operator's NAS mount) keep their mode; only the Core-named files in them are
    tightened, and one NOTICE is logged when such a folder is world-readable.
    Safe to run again: a second run changes nothing.
    """
    def say(text):
        if log is not None:
            log.write(f"[TEC-TAC-BACKUP] {text}\n")

    counts = {"set": 0, "private": 0}
    default = Path(DEFAULT_LOCAL_RECOVERY_ROOT)
    uid, gid, user, _home = tactical_identity(config)
    folders = []
    folder_state = "not present"
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(default, flags)
    except OSError:
        fd = -1
    if fd >= 0:
        try:
            try:
                os.fchown(fd, uid, gid)
            except OSError:
                pass
            os.fchmod(fd, 0o700)
            folder_state = f"{stat.S_IMODE(os.fstat(fd).st_mode):04o} {user}"
        except OSError as exc:
            folder_state = f"mode not changed ({exc})"
        finally:
            os.close(fd)
        folders.append(default)
        for sub in ("daily", "weekly", "monthly"):
            folders.append(default / sub)

    owned = {default}
    foreign = []
    raw_roots = str(config.get("TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS") or "/rmmbackups,/mnt,/media,/srv,/backup,/backups")
    for item in raw_roots.split(","):
        item = item.strip()
        if not item or Path(item) == default:
            continue
        root = Path(item)
        if root.is_dir() and not root.is_symlink():
            foreign.append(root)
            if root.name in ("backup", "backups"):
                try:
                    foreign.extend(sorted(c for c in root.iterdir() if c.is_dir() and not c.is_symlink()))
                except OSError:
                    pass
    for item in destinations or []:
        if isinstance(item, dict) and item.get("type") == "local" and item.get("path"):
            path = Path(str(item["path"]))
            if path not in owned and path not in foreign and path.is_dir() and not path.is_symlink():
                foreign.append(path)

    for folder in folders:
        if folder.is_dir() and not folder.is_symlink():
            _scan_backup_folder(folder, counts)
    seen = set()
    for folder in foreign:
        key = str(folder)
        if key in seen:
            continue
        seen.add(key)
        if _scan_backup_folder(folder, counts):
            try:
                if stat.S_IMODE(folder.stat().st_mode) & 0o005:
                    say(f"NOTICE {folder} is readable or listable by every user; Core tightened its backup files but does not own the folder")
            except OSError:
                pass
    say(f"backup permissions: {default} {folder_state}, {counts['set']} file(s) set to 0600, {counts['private']} already private")
    return {"folder": str(default), "set": counts["set"], "already_private": counts["private"]}


def destination_name(destination):
    return str(destination.get("name") or f"{destination['type']}:{destination['id']}")


def store_local(destination, archive: Path, metadata, log=None):
    with _private_umask():
        return _store_local(destination, archive, metadata, log)


def _store_local(destination, archive: Path, metadata, log=None):
    root = Path(destination["path"]); root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink(): raise RuntimeError("local destination root may not be a symlink")
    target = root / archive.name; target_sidecar = sidecar_path(target); target_hash = archive_hash_path(target)
    archive_tmp = target.with_name(target.name + ".partial")
    sidecar_tmp = target_sidecar.with_name(target_sidecar.name + ".partial")
    hash_tmp = target_hash.with_name(target_hash.name + ".partial")
    if archive.resolve() == target.resolve(): raise RuntimeError("local recovery publication source may not already be the final archive")
    if any(os.path.lexists(x) for x in (target,target_sidecar,target_hash)):
        raise RuntimeError("local recovery archive names are immutable; final archive, sidecar or hash already exists")
    published=[]
    try:
        _private_copy(archive,archive_tmp)
        atomic_json(sidecar_tmp,metadata,mode=0o600)
        _private_write_text(hash_tmp,archive_hash_text(archive.name, metadata["sha256"]))
        if archive_tmp.stat().st_size != metadata["size_bytes"] or sha256_file(archive_tmp) != metadata["sha256"]:
            raise RuntimeError("local backup copy verification failed")
        os.replace(sidecar_tmp,target_sidecar); published.append(target_sidecar)
        os.replace(hash_tmp,target_hash); published.append(target_hash)
        try: os.replace(archive_tmp,target)
        except Exception:
            for item in reversed(published): item.unlink(missing_ok=True)
            raise
    except Exception:
        for item in (archive_tmp,sidecar_tmp,hash_tmp): item.unlink(missing_ok=True)
        if not os.path.lexists(target):
            for item in published: item.unlink(missing_ok=True)
        raise
    # 1.18.7: set the published files private and read the mode back. A
    # filesystem that keeps no Unix modes (some CIFS/vfat mounts) warns once.
    private = True
    for item in (target,target_sidecar,target_hash):
        try: private = _make_private(item) and private
        except OSError: private = False
    if not private and log is not None:
        log.write(f"[TEC-TAC-BACKUP] WARNING {root} does not keep Unix file modes; recovery files there cannot be made private (mode_private=false)\n")
    return {"id":destination["id"],"type":"local","name":destination_name(destination),"ok":True,"location":str(target),"size_verified":True,"hash_verified":True,"hash_file":str(target_hash),"mode_private":private}

def rclone_path_exists(remote, cfg):
    result = subprocess.run(
        ["rclone", "lsjson", "--stat", remote, "--config", str(cfg)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120,
    )
    if result.returncode == 0:
        return True
    detail = (result.stderr or result.stdout or "").lower()
    missing_markers = ("not found", "directory not found", "object not found", "doesn't exist", "does not exist")
    if any(marker in detail for marker in missing_markers):
        return False
    raise RuntimeError(f"Unable to determine whether rclone recovery object exists: {remote}")


def store_rclone(config, destination, archive, metadata, log):
    with tempfile.TemporaryDirectory(prefix="tectac-rclone-") as td:
        temp=Path(td); cfg=make_rclone_config(config,destination,temp,log); base=remote_base(destination)
        archive_remote=join_remote(base,archive.name); partial_remote=archive_remote+".partial"
        sidecar_remote=archive_remote+".tectac.json"; partial_sidecar=sidecar_remote+".partial"
        hash_remote=archive_remote+".sha256"; partial_hash=hash_remote+".partial"
        sidecar=temp/(archive.name+".tectac.json"); sidecar.write_text(json.dumps(metadata,indent=2,sort_keys=True)+"\n")
        hash_file=temp/(archive.name+".sha256"); hash_file.write_text(archive_hash_text(archive.name,metadata["sha256"]),encoding="utf-8")
        published=[]
        try:
            if any(rclone_path_exists(x,cfg) for x in (archive_remote,sidecar_remote,hash_remote)):
                raise RuntimeError("rclone recovery archive names are immutable; final archive, sidecar or hash already exists")
            run_logged(["rclone","copyto",str(archive),partial_remote,"--config",str(cfg)],log,timeout=6*60*60)
            run_logged(["rclone","copyto",str(sidecar),partial_sidecar,"--config",str(cfg)],log,timeout=30*60)
            run_logged(["rclone","copyto",str(hash_file),partial_hash,"--config",str(cfg)],log,timeout=30*60)
            stat_result=subprocess.run(["rclone","lsjson",partial_remote,"--config",str(cfg)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=120)
            rows=json.loads(stat_result.stdout or "[]") if stat_result.returncode==0 else []
            row=rows[0] if isinstance(rows,list) and rows else rows
            if not isinstance(row,dict) or int(row.get("Size",-1))!=int(metadata["size_bytes"]): raise RuntimeError("remote backup size verification failed")
            hr=subprocess.run(["rclone","hash","SHA-256",partial_remote,"--config",str(cfg)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=300)
            hash_supported=hr.returncode==0 and bool(hr.stdout.strip()); hash_ok=False
            if hash_supported:
                hash_ok=hr.stdout.strip().split()[0].lower()==str(metadata["sha256"]).lower()
                if not hash_ok: raise RuntimeError("remote backup SHA-256 verification failed")
            run_logged(["rclone","moveto",partial_sidecar,sidecar_remote,"--config",str(cfg)],log,timeout=300); published.append(sidecar_remote)
            run_logged(["rclone","moveto",partial_hash,hash_remote,"--config",str(cfg)],log,timeout=300); published.append(hash_remote)
            try: run_logged(["rclone","moveto",partial_remote,archive_remote,"--config",str(cfg)],log,timeout=300)
            except Exception:
                if not rclone_path_exists(archive_remote,cfg):
                    for item in published: subprocess.run(["rclone","deletefile",item,"--config",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
                    raise
            return {"id":destination["id"],"type":destination["type"],"name":destination_name(destination),"ok":True,"location":archive_remote,"size_verified":True,"hash_verified":hash_ok,"hash_supported":hash_supported,"hash_file":hash_remote}
        except Exception:
            for item in (partial_remote,partial_sidecar,partial_hash): subprocess.run(["rclone","deletefile",item,"--config",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
            if not rclone_path_exists(archive_remote,cfg):
                for item in published: subprocess.run(["rclone","deletefile",item,"--config",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
            raise

def scp_args(config, destination, temp, log):
    if not shutil.which("scp") or not shutil.which("ssh"):
        raise RuntimeError("scp and ssh are required for SCP backup destinations")
    secret = load_secret(config, destination)
    private_key = secret.get("private_key")
    if not private_key:
        raise RuntimeError("SCP destinations require a private_key in the referenced Core secret")
    key = temp / "id_key"
    key.write_text(private_key, encoding="utf-8")
    os.chmod(key, 0o600)
    base = ["-i", str(key), "-o", "BatchMode=yes"]
    known = ssh_known_hosts(destination, temp, log)
    if known:
        base += ["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}"]
    else:
        base += ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
    ssh = ["-p", str(destination["port"]), *base]
    scp = ["-P", str(destination["port"]), *base]
    return ssh, scp


def store_scp(config, destination, archive, metadata, log):
    with tempfile.TemporaryDirectory(prefix="tectac-scp-",dir=str(roots(config)["staging"])) as td:
        temp=Path(td); ssh_common,scp_common=scp_args(config,destination,temp,log); remote_dir=destination["remote_path"]; host=f"{destination['username']}@{destination['host']}"
        run_logged(["ssh",*ssh_common,host,"mkdir","-p","--",remote_dir],log,timeout=120)
        remote_file=remote_dir.rstrip("/")+"/"+archive.name; partial_file=remote_file+".partial"
        sidecar_file=remote_file+".tectac.json"; partial_sidecar=sidecar_file+".partial"; hash_remote=remote_file+".sha256"; partial_hash=hash_remote+".partial"
        sidecar=temp/(archive.name+".tectac.json"); sidecar.write_text(json.dumps(metadata,indent=2,sort_keys=True)+"\n")
        hash_file=temp/(archive.name+".sha256"); hash_file.write_text(archive_hash_text(archive.name,metadata["sha256"]),encoding="utf-8")
        try:
            absent=" && ".join(f"test ! -e {shlex.quote(x)} && test ! -L {shlex.quote(x)}" for x in (remote_file,sidecar_file,hash_remote))
            try:
                run_logged(["ssh",*ssh_common,host,absent],log,timeout=120)
            except Exception as exc:
                raise RuntimeError("SCP recovery archive names are immutable; final archive, sidecar or hash already exists") from exc
            run_logged(["scp",*scp_common,str(archive),f"{host}:{partial_file}"],log,timeout=6*60*60)
            run_logged(["scp",*scp_common,str(sidecar),f"{host}:{partial_sidecar}"],log,timeout=30*60)
            run_logged(["scp",*scp_common,str(hash_file),f"{host}:{partial_hash}"],log,timeout=30*60)
            verify=temp/archive.name; run_logged(["scp",*scp_common,f"{host}:{partial_file}",str(verify)],log,timeout=6*60*60)
            if verify.stat().st_size!=metadata["size_bytes"] or sha256_file(verify)!=metadata["sha256"]: raise RuntimeError("SCP backup verification failed")
            publish=("test ! -e {f} && test ! -L {f} && test ! -e {s} && test ! -L {s} && test ! -e {h} && test ! -L {h} && "
                     "mv -T -n -- {ps} {s} && test ! -e {ps} && mv -T -n -- {ph} {h} && test ! -e {ph} && "
                     "(mv -T -n -- {p} {f} && test ! -e {p} || {{ rm -f -- {s} {h}; exit 1; }})").format(
                         f=shlex.quote(remote_file),s=shlex.quote(sidecar_file),h=shlex.quote(hash_remote),ps=shlex.quote(partial_sidecar),ph=shlex.quote(partial_hash),p=shlex.quote(partial_file))
            run_logged(["ssh",*ssh_common,host,publish],log,timeout=120)
            return {"id":destination["id"],"type":"scp","name":destination_name(destination),"ok":True,"location":f"scp://{destination['host']}:{destination['port']}{remote_file}","size_verified":True,"hash_verified":True,"hash_file":hash_remote}
        except Exception:
            cleanup="rm -f -- "+" ".join(shlex.quote(x) for x in (partial_file,partial_sidecar,partial_hash))
            subprocess.run(["ssh",*ssh_common,host,cleanup],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
            raise

def destination_results_strongly_verified(results):
    return bool(results) and all(
        isinstance(result, dict)
        and result.get("ok") is True
        and result.get("size_verified") is True
        and result.get("hash_verified") is True
        for result in results
    )


def store_destination(config, destination, archive, metadata, log):
    destination = validate_destination(destination, config)
    if destination["type"] == "local":
        return store_local(destination, archive, metadata, log)
    if destination["type"] == "scp":
        return store_scp(config, destination, archive, metadata, log)
    if destination["type"] == "ftp":
        return ftp_store(config, destination, archive, metadata, log)
    return store_rclone(config, destination, archive, metadata, log)


def _normalize_tar_namespace_path(raw: str, *, base: PurePosixPath | None = None, label: str = "archive path") -> PurePosixPath:
    """Resolve a TAR path inside the archive namespace without touching the host filesystem."""
    text = str(raw or "").replace("\\", "/")
    if not text or "\x00" in text:
        raise RuntimeError(f"unsafe {label}: {raw!r}")
    path = PurePosixPath(text)
    if path.is_absolute():
        raise RuntimeError(f"unsafe {label}: {raw!r}")

    parts = []
    if base is not None:
        parts.extend(part for part in base.parts if part not in ("", "."))
    for part in path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise RuntimeError(f"unsafe {label}: {raw!r}")
            parts.pop()
            continue
        parts.append(part)
    if not parts:
        return PurePosixPath(".")
    return PurePosixPath(*parts)


def safe_tar_members(tf: tarfile.TarFile):
    """Validate TAR members and links strictly within the archive namespace.

    Symlinks and hardlinks are allowed only when both their member path and
    resolved target stay inside the archive extraction namespace.  This is a
    namespace check only: no host filesystem symlink is followed here.
    """
    members = tf.getmembers()
    normalized = {}
    for member in members:
        member_path = _normalize_tar_namespace_path(member.name, label="archive member")
        key = member_path.as_posix()
        if key in normalized:
            raise RuntimeError(f"duplicate archive member path: {member.name}")
        normalized[key] = member
        if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
            raise RuntimeError(f"unsupported archive member type: {member.name}")

    symlink_paths = {
        _normalize_tar_namespace_path(member.name, label="archive member").as_posix()
        for member in members if member.issym()
    }
    for member in members:
        member_path = _normalize_tar_namespace_path(member.name, label="archive member")
        # A later member beneath a symlink can escape the intended filesystem
        # target even when each archive path is individually normalized.
        parent_parts = member_path.parts[:-1]
        for index in range(1, len(parent_parts) + 1):
            if PurePosixPath(*parent_parts[:index]).as_posix() in symlink_paths:
                raise RuntimeError(f"archive member sits beneath a symlink: {member.name}")
        if member.issym():
            _normalize_tar_namespace_path(
                member.linkname,
                base=member_path.parent,
                label=f"symlink target for {member.name}",
            )
        elif member.islnk():
            target = _normalize_tar_namespace_path(
                member.linkname,
                label=f"hardlink target for {member.name}",
            )
            if target.as_posix() not in normalized:
                raise RuntimeError(f"hardlink target is not present in archive: {member.name} -> {member.linkname}")
    return members


def _canonical_payload_roots(paths):
    """Return unique existing roots with recursively-covered children removed.

    Payload inputs are canonicalized with Path.resolve() first.  If an included
    directory already recursively covers another requested path, the child is
    discarded so tarfile cannot emit the same normalized archive member twice.
    Input order is preserved for the remaining independent roots.
    """
    resolved_paths = []
    seen = set()
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            continue
        resolved = path.resolve()
        key = str(resolved)
        if key in seen:
            continue
        seen.add(key)
        resolved_paths.append(resolved)

    roots = []
    for candidate in resolved_paths:
        covered = False
        for ancestor in resolved_paths:
            if ancestor == candidate or not ancestor.is_dir():
                continue
            try:
                candidate.relative_to(ancestor)
            except ValueError:
                continue
            covered = True
            break
        if not covered:
            roots.append(candidate)
    return roots


def _add_tree_nofollow(tf, dirfd, arcname):
    """Add one directory's entries through descriptors (1.17.98): no link is followed and no path is re-resolved.

    Used for trees another account can write (the source checkouts). Links, sockets and pipes are left out; a file is opened
    with O_NOFOLLOW and must be the inode that was listed; a root-owned file with a second hard link is left out, so a link
    planted to a root-only file elsewhere is never read into a backup.
    """
    with os.scandir(dirfd) as entries:
        names = sorted(entry.name for entry in entries)
    for name in names:
        listed = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
        arc = f"{arcname}/{name}"
        if stat.S_ISDIR(listed.st_mode):
            child = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0), dir_fd=dirfd)
            try:
                info = os.fstat(child)
                if (info.st_dev, info.st_ino) != (listed.st_dev, listed.st_ino):
                    raise RuntimeError(f"source checkout changed while the backup was taken: /{arc}")
                member = tarfile.TarInfo(arc)
                member.type = tarfile.DIRTYPE
                member.mode, member.uid, member.gid, member.mtime = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, int(info.st_mtime)
                tf.addfile(member)
                _add_tree_nofollow(tf, child, arc)
            finally:
                os.close(child)
        elif stat.S_ISREG(listed.st_mode):
            if listed.st_uid == 0 and listed.st_nlink > 1:
                continue
            fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dirfd)
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (listed.st_dev, listed.st_ino):
                    raise RuntimeError(f"source checkout changed while the backup was taken: /{arc}")
                member = tarfile.TarInfo(arc)
                member.size = info.st_size
                member.mode, member.uid, member.gid, member.mtime = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, int(info.st_mtime)
                tf.addfile(member, handle)


def make_payload_tar(output: Path, paths, *, exclude_paths=(), nofollow_roots=()):
    """Create a gzip tar preserving original absolute paths beneath payload root.

    Requested roots are canonicalized before archiving. Descendants already
    covered recursively by another included directory are omitted; duplicate
    member validation remains authoritative for the resulting archive.
    1.17.98: roots in ``nofollow_roots`` (trees another account can write) are archived through descriptors without following
    any link (_add_tree_nofollow); every other root keeps the old behaviour and never descends into them.
    """
    excluded = [str(Path(item).resolve()).lstrip("/").rstrip("/") for item in exclude_paths]
    guarded = [Path(item).resolve() for item in nofollow_roots if Path(item).exists()]
    guarded_names = [str(item).lstrip("/").rstrip("/") for item in guarded]

    def _filter(info):
        name = info.name.lstrip("/").rstrip("/")
        if any(name == prefix or name.startswith(prefix + "/") for prefix in excluded + guarded_names):
            return None
        return info

    roots = _canonical_payload_roots([*paths, *guarded])
    with tarfile.open(output, "w:gz") as tf:
        tf.dereference = True
        for resolved in roots:
            arcname = str(resolved).lstrip("/")
            if resolved in guarded:
                continue
            tf.add(resolved, arcname=arcname, recursive=True, filter=_filter)
        for resolved in guarded:
            arcname = str(resolved).lstrip("/")
            if any(name == arcname or arcname.startswith(name + "/") for name in excluded):
                continue
            fd = os.open(str(resolved), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            try:
                info = os.fstat(fd)
                member = tarfile.TarInfo(arcname)
                member.type = tarfile.DIRTYPE
                member.mode, member.uid, member.gid, member.mtime = stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, int(info.st_mtime)
                tf.addfile(member)
                _add_tree_nofollow(tf, fd, arcname)
            finally:
                os.close(fd)


_VERSION_TEXT = re.compile(r"^[0-9A-Za-z.+-]{1,64}$")


def detect_version(path: Path):
    """VERSION of a tree, read without following a link (at most 256 bytes); None unless it is a plain version (1.17.98).

    Several of these trees (the source checkouts, the deployed UI) are writable by other accounts, so a link to a root-only
    file or arbitrary text never reaches a manifest, a log or a job file.
    """
    try:
        fd = os.open(str(Path(path) / "VERSION"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        text = os.read(fd, 256).decode("utf-8", "replace").strip()
    except OSError:
        return None
    finally:
        os.close(fd)
    return text if _VERSION_TEXT.fullmatch(text) else None


def tec_tac_paths(config):
    runtime_root = Path(config["TEC_TAC_ROOT"])
    framework_source = Path(config["TEC_TAC_FRAMEWORK_SOURCE"])
    ui_source = Path(config["TEC_TAC_UI_SOURCE"])
    legacy_ui_source = Path("/opt/tec-tac-ui")
    state_root = Path(config["TEC_TAC_STATE_ROOT"])
    module_state_root = Path(config.get("TEC_TAC_MODULE_STATE_ROOT") or (state_root / "module-manager"))
    etc_root = runtime_root / "etc"
    system_etc_root = Path("/etc/tec-tac")
    nginx = Path("/etc/nginx/snippets/tec-tac.conf")
    return {
        "runtime_root": runtime_root,
        "framework_source": framework_source,
        "ui_source": ui_source,
        "legacy_ui_source": legacy_ui_source,
        "state_root": state_root,
        "module_state_root": module_state_root,
        "module_state": module_state_root / "module-state.json",
        "repository_config": module_state_root / "repositories" / "repositories.json",
        "etc_root": etc_root,
        "system_etc_root": system_etc_root,
        "nginx": nginx,
    }


def create_tec_tac_component(config, output: Path):
    paths = tec_tac_paths(config)
    # /var/lib/tec-tac remains default-deny in recovery payloads. Only the two
    # fixed durable Module Manager state files below are retained. Cache,
    # history, staging, prior backup data and other mutable runtime state stay
    # excluded so old installers/artifacts cannot recursively enter new backups.
    # Scheduler/dashboard/preferences data lives in Tactical's PostgreSQL backup;
    # the deployed UI is rebuilt from ui_source on restore.
    include = [
        paths["runtime_root"], paths["framework_source"], paths["ui_source"], paths["legacy_ui_source"],
        # runtime_root already recursively includes runtime_root/etc. Keep the
        # system-level /etc/tec-tac configuration as a separate root.
        paths["system_etc_root"], paths["nginx"],
        # Durable Core state required to reconstruct module enablement and
        # repository configuration on a replacement server. Caches/history and
        # staging remain excluded. Publisher trust is under /etc/tec-tac and is
        # already covered by system_etc_root.
        paths["module_state"], paths["repository_config"],
    ]
    # Recovery signing identity and recovery trust are machine-local trust
    # anchors. They must never be copied into a restore payload, otherwise an
    # authenticated archive could replace the target's future trust boundary or
    # leak the source server's private signing key.
    make_payload_tar(
        output, include,
        exclude_paths=(
            paths["system_etc_root"] / "recovery-signing",
            paths["system_etc_root"] / "recovery-trust",
            # 1.17.100 (AD-57, design 6.5): the secret store's master key is never in a routine backup. Kept beside the encrypted
            # rows it would give the key to every copy of the backup. Johan keeps one offline copy.
            paths["system_etc_root"] / "secrets",
        ),
        # 1.17.98: the source checkouts belong to the Tactical account, so root never follows a link inside them.
        nofollow_roots=(paths["framework_source"], paths["ui_source"]),
    )
    ensure_regular(output, max_bytes=max_backup_bytes(config))
    return {
        "included": True,
        "archive": "tec-tac/tec-tac-backup.tar.gz",
        "archive_name": "tec-tac-backup.tar.gz",
        "sha256": sha256_file(output),
        "size_bytes": output.stat().st_size,
        # 1.17.98: recorded from the deployed runtime and UI, never from the Tactical-owned checkouts. A restore verifies the
        # restored trees against these versions before any installer runs.
        "framework_version": detect_version(paths["runtime_root"]),
        "ui_version": detect_version(Path(config["TEC_TAC_UI_DEPLOY_ROOT"])),
        "paths": {key: str(value) for key, value in paths.items()},
        "state_policy": {
            "state_root": str(paths["state_root"]),
            "module_state_root": str(paths["module_state_root"]),
            "included": "allow-list",
            "included_paths": [str(paths["module_state"]), str(paths["repository_config"]), str(paths["system_etc_root"] / "trusted-publishers")],
            "reason": "only durable module/repository/publisher state is retained; caches/history/staging are rebuilt",
        },
    }


TACTICAL_VAR_TMP_OWNER_UID = 0


def _tactical_workspace_binding_path(config, job_id):
    if not JOB_RE.fullmatch(str(job_id)):
        raise SystemExit("invalid job id")
    return roots(config)["staging"] / f"tactical-workspace-{job_id}.json"


def _var_tmp_root_problem(root: Path):
    """Return why /var/tmp is unsafe to accept a work folder from, or None (1.17.110)."""
    try:
        st = os.lstat(root)
    except OSError:
        return f"{root} is missing"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return f"{root} is not a real directory"
    if st.st_uid != TACTICAL_VAR_TMP_OWNER_UID:
        return f"{root} is not owned by root"
    if not st.st_mode & stat.S_ISVTX:
        return f"{root} does not have the sticky bit"
    return None


def _var_tmp_workspace_names(root: Path):
    with os.scandir(root) as entries:
        return sorted(entry.name for entry in entries if TACTICAL_WORKSPACE_NAME_RE.fullmatch(entry.name))


def _load_workspace_binding(config, job_id):
    path = _tactical_workspace_binding_path(config, job_id)
    try:
        st = path.lstat()
    except OSError as exc:
        raise SystemExit("Tactical backup workspace binding is missing for this job") from exc
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise SystemExit("Tactical backup workspace binding is unsafe")
    binding = _read_json_nofollow(path, max_bytes=1024 * 1024, label="Tactical backup workspace binding")
    if binding.get("job_id") != str(job_id) or binding.get("mode") not in set(TACTICAL_BACKUP_WORKSPACE_MODES.values()):
        raise SystemExit("Tactical backup workspace binding is invalid")
    if not isinstance(binding.get("preexisting"), list):
        raise SystemExit("Tactical backup workspace binding is invalid")
    return path, binding


def _validate_var_tmp_workspace(binding_path: Path, binding: dict, path: Path, tactical_uid: int):
    """Accept only the job's own backup.sh v35 work folder in /var/tmp, checked without following links (1.17.110)."""
    if not path.is_absolute() or path.parent != TACTICAL_VAR_TMP or not TACTICAL_WORKSPACE_NAME_RE.fullmatch(path.name):
        raise SystemExit("Tactical backup privileged workspace is not a backup.sh work folder in /var/tmp")
    if path.name in set(binding.get("preexisting") or []):
        raise SystemExit("Tactical backup privileged workspace existed before this backup started")
    claimed = binding.get("claimed")
    if claimed and claimed != path.name:
        raise SystemExit("Tactical backup privileged workspace is not the work folder this backup already uses")
    problem = _var_tmp_root_problem(TACTICAL_VAR_TMP)
    if problem:
        raise SystemExit(f"Tactical backup privileged workspace parent is unsafe: {problem}")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SystemExit("invalid Tactical backup privileged workspace") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit("invalid Tactical backup privileged workspace")
    if st.st_uid != tactical_uid:
        raise SystemExit("Tactical backup privileged workspace is not owned by the Tactical service user")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise SystemExit("Tactical backup privileged workspace is not private (mktemp creates it with mode 0700)")
    if not claimed:
        binding["claimed"] = path.name
        atomic_json(binding_path, binding, mode=0o600)
    return path


def _cleanup_var_tmp_workspace(config, job_id, log):
    """Remove the /var/tmp work folder this job claimed; never anything else (1.17.110)."""
    try:
        _, binding = _load_workspace_binding(config, job_id)
    except SystemExit as exc:
        log.write(f"[TEC-TAC-BACKUP] /var/tmp work folder not cleaned: {exc}\n")
        return
    name = binding.get("claimed")
    if not name or not TACTICAL_WORKSPACE_NAME_RE.fullmatch(str(name)):
        new = sorted(set(_var_tmp_workspace_names(TACTICAL_VAR_TMP)) - set(binding.get("preexisting") or []))
        if new:
            log.write(f"[TEC-TAC-BACKUP] {len(new)} unclaimed tacticalrmm-* folder(s) in /var/tmp left in place; they were never bound to this job\n")
        return
    workspace = TACTICAL_VAR_TMP / name
    try:
        st = os.lstat(workspace)
    except FileNotFoundError:
        return
    tactical_uid, _, _, _ = tactical_identity(config)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != tactical_uid:
        log.write("[TEC-TAC-BACKUP] /var/tmp work folder left in place: it is no longer a folder owned by the Tactical service user\n")
        return
    if not shutil.rmtree.avoids_symlink_attacks:
        log.write("[TEC-TAC-BACKUP] /var/tmp work folder left in place: this platform has no link-safe removal\n")
        return
    shutil.rmtree(workspace, ignore_errors=True)
    log.write(f"[TEC-TAC-BACKUP] removed backup.sh work folder {workspace}\n")


def create_tactical_component(config, log, job_id):
    tactical_root = Path(config["TACTICAL_ROOT"])
    script = tactical_root / "backup.sh"
    ensure_regular(script)
    # 1.17.110: refuse an unchecked backup.sh before anything is created.
    script_version = _tactical_script_version(script)
    workspace_mode = TACTICAL_BACKUP_WORKSPACE_MODES.get(script_version or "")
    if workspace_mode is None:
        raise RuntimeError(
            f"Tactical backup.sh v{script_version or 'unknown'} is not a version Core has checked "
            f"({_known_backup_versions_text()}); refusing to run it. Update Tec-Tac Core first."
        )
    backup_root = Path("/rmmbackups")
    backup_root.mkdir(parents=True, exist_ok=True)
    uid, gid, user, home = tactical_identity(config)
    try:
        os.chown(backup_root, uid, gid)
    except PermissionError:
        pass
    try:
        os.chmod(backup_root, 0o700)  # 1.18.7: only the Tactical user (and root) may list or read it
    except OSError:
        pass
    before = {p.name: p.stat().st_mtime_ns for p in backup_root.glob("rmm-backup-*.tar") if p.is_file()}

    # Tactical backup.sh v34/v35 still invokes sudo for a small set of root-owned
    # files but does not fail closed if those sudo calls fail. Core supplies a
    # narrow sudo shim which can request only those fixed collection operations
    # through this helper. The Tactical-generated temporary workspace is bound
    # to this opaque create_backup job and no caller-selected source path or
    # command is ever accepted by the privileged helper.
    # 1.17.110: v34 (Tactical 1.5.2) works under TMPDIR, Core's job staging
    # folder. v35 (Tactical 1.6.1) always works in /var/tmp; the privileged
    # helper then accepts only one new tacticalrmm-* folder there, recorded in a
    # root-only binding file, and Core removes it afterwards. Other versions are
    # refused before the script runs.
    binding = {"job_id": str(job_id), "backup_script_version": script_version, "mode": workspace_mode, "preexisting": [], "claimed": None}
    if workspace_mode == "var-tmp":
        problem = _var_tmp_root_problem(TACTICAL_VAR_TMP)
        if problem:
            raise RuntimeError(f"Tactical backup.sh v{script_version} works in {TACTICAL_VAR_TMP}, but {problem}; refusing to run it")
        binding["preexisting"] = _var_tmp_workspace_names(TACTICAL_VAR_TMP)
    rs = roots(config)
    tmp_parent = rs["staging"] / f"tactical-native-{job_id}"
    shutil.rmtree(tmp_parent, ignore_errors=True)
    tmp_parent.mkdir(parents=True, exist_ok=True)
    os.chown(tmp_parent, uid, gid)
    os.chmod(tmp_parent, 0o700)
    shim_dir = Path("/usr/local/lib/tec-tac-backup")
    sudo_shim = shim_dir / "sudo"
    ensure_regular(sudo_shim)

    mesh_config = Path("/meshcentral/meshcentral-data/config.json")
    if mesh_config.is_file():
        try:
            mesh_text = mesh_config.read_text(encoding="utf-8", errors="replace")
        except OSError:
            mesh_text = ""
        if "postgres" in mesh_text and shutil.which("jq") is None:
            raise RuntimeError("Tactical backup requires jq for MeshCentral PostgreSQL backup; install jq before running Core backup")

    env = os.environ.copy()
    env.update({
        "HOME": home, "USER": user, "LOGNAME": user,
        "GROUP": grp.getgrgid(gid).gr_name,
        "TMPDIR": str(tmp_parent),
        "TEC_TAC_BACKUP_JOB_ID": str(job_id),
        "PATH": str(shim_dir) + os.pathsep + env.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
    })
    binding_path = _tactical_workspace_binding_path(config, job_id)
    atomic_json(binding_path, binding, mode=0o600)
    set_job_stage(config, job_id, "tactical.backup", current=2, total=CREATE_BACKUP_PROGRESS_TOTAL)
    log.write(f"[TEC-TAC-BACKUP] running Tactical backup.sh v{script_version} as {user} with Core narrow privilege bridge (work folder: {workspace_mode})\n")
    try:
        run_logged([str(script)], log, env=env, cwd=str(tactical_root), timeout=6 * 60 * 60, user=user)
    finally:
        try:
            if workspace_mode == "var-tmp":
                _cleanup_var_tmp_workspace(config, job_id, log)
        finally:
            shutil.rmtree(tmp_parent, ignore_errors=True)
            binding_path.unlink(missing_ok=True)

    candidates = []
    for path in backup_root.glob("rmm-backup-*.tar"):
        if not path.is_file() or path.is_symlink():
            continue
        mtime = path.stat().st_mtime_ns
        if path.name not in before or mtime > before.get(path.name, -1):
            candidates.append(path)
    if not candidates:
        raise RuntimeError("Tactical backup completed without a detectable new /rmmbackups/rmm-backup-*.tar archive")
    archive = max(candidates, key=lambda p: p.stat().st_mtime_ns)
    ensure_regular(archive, max_bytes=max_backup_bytes(config))
    try:
        _make_private(archive)  # 1.18.7: stays tactical-owned so backup.sh can rotate it; root still reads it
    except OSError as exc:
        log.write(f"[TEC-TAC-BACKUP] WARNING could not make {archive.name} private: {exc}\n")
    set_job_stage(config, job_id, "tactical.validate", current=3, total=CREATE_BACKUP_PROGRESS_TOTAL)
    try:
        # Mandatory trust boundary: never hash, bundle or upload a native
        # Tactical archive until the exact artifact produced by backup.sh has
        # passed restore-readiness validation.
        validate_tactical_native_archive(archive)
    except Exception:
        archive.unlink(missing_ok=True)
        raise
    digest = sha256_file(archive)
    return archive, {
        "included": True,
        "archive": f"tactical/{archive.name}",
        "archive_name": archive.name,
        "sha256": digest,
        "size_bytes": archive.stat().st_size,
    }


def bundle_recovery_modes(include_tactical, include_tec_tac):
    modes=[]
    if include_tactical and include_tec_tac: modes.append("full")
    if include_tactical: modes.append("tactical")
    if include_tec_tac: modes.append("tec_tac")
    return modes


def _recovery_signing_message(manifest_bytes: bytes, checksums_bytes: bytes) -> bytes:
    return (
        RECOVERY_SIGNATURE_DOMAIN
        + len(manifest_bytes).to_bytes(8, "big") + manifest_bytes
        + len(checksums_bytes).to_bytes(8, "big") + checksums_bytes
    )



def _secure_regular_root_file(path: Path, *, private=False):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"recovery trust file is not a regular file: {path}")
    if info.st_uid != 0:
        raise RuntimeError(f"recovery trust file must be root-owned: {path}")
    forbidden = 0o077 if private else 0o022
    if info.st_mode & forbidden:
        mode = "private" if private else "not group/world writable"
        raise RuntimeError(f"recovery trust file permissions are unsafe ({mode} required): {path}")
    return info




def _inspect_recovery_signature(manifest_bytes: bytes, checksums_bytes: bytes, envelope_bytes: bytes) -> dict:
    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("recovery bundle signature envelope is invalid") from exc
    if not isinstance(envelope, dict) or int(envelope.get("schema") or 0) != 1 or envelope.get("algorithm") != "ed25519":
        raise RuntimeError("recovery bundle signature envelope is unsupported")
    key_id = str(envelope.get("key_id") or "").strip()
    if not SAFE_RECOVERY_KEY_ID_RE.fullmatch(key_id):
        raise RuntimeError("recovery bundle signing key id is invalid")
    if str(envelope.get("manifest_sha256") or "").lower() != hashlib.sha256(manifest_bytes).hexdigest():
        raise RuntimeError("recovery bundle signed manifest hash does not match")
    if str(envelope.get("checksums_sha256") or "").lower() != hashlib.sha256(checksums_bytes).hexdigest():
        raise RuntimeError("recovery bundle signed checksum hash does not match")
    candidate_pem = str(envelope.get("public_key_pem") or "").encode("ascii", errors="strict")
    try:
        candidate_key = serialization.load_pem_public_key(candidate_pem)
    except Exception as exc:
        raise RuntimeError("recovery bundle candidate public key is invalid") from exc
    if not isinstance(candidate_key, Ed25519PublicKey):
        raise RuntimeError("recovery bundle candidate public key must be Ed25519")
    candidate_raw = candidate_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    fingerprint = hashlib.sha256(candidate_raw).hexdigest()
    if str(envelope.get("public_key_sha256") or "").lower() != fingerprint:
        raise RuntimeError("recovery bundle candidate public key fingerprint is invalid")
    try:
        signature = base64.b64decode(str(envelope.get("signature") or ""), validate=True)
        candidate_key.verify(signature, _recovery_signing_message(manifest_bytes, checksums_bytes))
    except (ValueError, InvalidSignature) as exc:
        raise RuntimeError("recovery bundle signature verification failed") from exc
    return {
        "verified": True,
        "trusted": False,
        "key_id": key_id,
        "installation_id": key_id,
        "public_key_sha256": fingerprint,
        "public_key_pem": candidate_pem.decode("ascii"),
    }



def _append_recovery_audit(event: str, *, actor="root", **detail):
    RECOVERY_AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(RECOVERY_AUDIT_FILE.parent, 0, 0)
        os.chmod(RECOVERY_AUDIT_FILE.parent, 0o750)
    except PermissionError:
        pass
    row = {"at": now(), "event": event, "actor": str(actor or "root")[:150], **detail}
    fd = os.open(RECOVERY_AUDIT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        os.fchown(fd, 0, 0); os.fchmod(fd, 0o640)
        os.write(fd, (json.dumps(row, sort_keys=True, default=str) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _resolve_trusted_bash() -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    for raw in ("/bin/bash", "/usr/bin/bash"):
        try:
            fd = os.open(raw, flags)
        except OSError:
            continue
        try:
            info = os.fstat(fd)
            if (
                stat.S_ISREG(info.st_mode)
                and info.st_uid == 0
                and not (info.st_mode & 0o022)
                and (info.st_mode & 0o111)
            ):
                return raw
        finally:
            os.close(fd)
    raise RuntimeError("trusted root-owned executable bash was not found in /bin/bash or /usr/bin/bash")

TRUSTED_BASH = _resolve_trusted_bash()


def _read_trust_floor(path: Path) -> str | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return None
    level = str(payload.get("minimum_level") or "").strip().lower()
    return level if level in TRUST_LEVEL_RANK else None


def _write_trust_floor(path: Path, level: str, *, actor: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": 1, "minimum_level": level, "updated_at": now(), "updated_by": actor[:150]}
    atomic_json(path, payload, mode=0o644, uid=0, gid=0)


def _read_account_security_protection(path: Path) -> bool | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    try:
        if int(payload.get("schema", 0) or 0) != 1:
            return None
    except (TypeError, ValueError):
        return None
    value = payload.get("protect_superuser_accounts", False)
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in {"1", "true", "yes", "on", "enabled"}:
        return True
    if text in {"0", "false", "no", "off", "disabled", ""}:
        return False
    return None


def _append_account_security_restore_audit(*, actor: str, before: bool | None, restored: bool | None, effective: bool):
    ACCOUNT_SECURITY_AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(ACCOUNT_SECURITY_AUDIT_FILE.parent, 0, 0)
        os.chmod(ACCOUNT_SECURITY_AUDIT_FILE.parent, 0o750)
    except PermissionError:
        pass
    row = {
        "schema": 1,
        "event": "account_security_policy_restore_merge",
        "timestamp": now(),
        "sudo_user": "root",
        "sudo_uid": str(os.getuid()),
        "actor_label": str(actor or "restore")[:150],
        "before": {"protect_superuser_accounts": before},
        "restored": {"protect_superuser_accounts": restored},
        "requested": {"protect_superuser_accounts": effective},
    }
    fd = os.open(ACCOUNT_SECURITY_AUDIT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o640)
    try:
        os.fchown(fd, 0, 0); os.fchmod(fd, 0o640)
        os.write(fd, (json.dumps(row, sort_keys=True, default=str) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_account_security_protection(path: Path, enabled: bool, *, actor: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 1,
        "protect_superuser_accounts": bool(enabled),
        "updated_at": now(),
        "updated_by": str(actor or "restore-security-merge")[:150],
    }
    atomic_json(path, payload, mode=0o644, uid=0, gid=0)


def _capture_restore_security_state(config, stage: Path) -> dict:
    snapshot = stage / "current-security-state"
    snapshot.mkdir(parents=True, exist_ok=True)
    trust_src = Path("/etc/tec-tac/trusted-publishers")
    trust_dst = snapshot / "trusted-publishers"
    trust_authoritative = bool(trust_src.is_dir() and not trust_src.is_symlink())
    trust_entries = []
    if trust_authoritative:
        shutil.copytree(trust_src, trust_dst, symlinks=False, dirs_exist_ok=True)
        trust_entries = sorted(entry.name for entry in trust_src.iterdir() if not entry.is_symlink())
    policy_src = Path("/etc/tec-tac/policy/update-trust-policy.json")
    if policy_src.is_file() and not policy_src.is_symlink():
        shutil.copy2(policy_src, snapshot / "update-trust-policy.json")
    account_policy_src = Path("/etc/tec-tac/policy/account-security-policy.json")
    if account_policy_src.is_file() and not account_policy_src.is_symlink():
        shutil.copy2(account_policy_src, snapshot / "account-security-policy.json")
    return {
        "root": str(snapshot),
        "trust_root": str(trust_dst),
        "trust_authoritative": trust_authoritative,
        "trust_entries": trust_entries,
        "policy": str(snapshot / "update-trust-policy.json"),
        "account_policy": str(snapshot / "account-security-policy.json"),
        "installation_id": str(config.get("TEC_TAC_INSTALLATION_ID") or "").strip(),
    }


def _publisher_keys(policy: dict) -> list[dict]:
    """Return publisher keys in the canonical keys[] form.

    Older trust stores used top-level key_id/key_status fields. Normalising that
    representation before a replacement-server merge prevents a restored keys[]
    list from bypassing a current legacy revocation.
    """
    keys = policy.get("keys")
    if isinstance(keys, list):
        return [dict(item) for item in keys if isinstance(item, dict) and str(item.get("key_id") or "").strip()]
    key_id = str(policy.get("key_id") or "").strip()
    if not key_id:
        return []
    return [{
        "key_id": key_id,
        "status": policy.get("key_status", "active"),
        "algorithm": policy.get("algorithm", "Ed25519"),
        "public_key": policy.get("public_key", "public.key"),
    }]


def _publisher_key_filename(record: dict) -> str:
    name = str(record.get("public_key_file") or record.get("public_key") or "public.key").strip()
    if not name or name in {".", ".."} or Path(name).name != name or "/" in name or "\\" in name:
        raise RuntimeError("publisher trust metadata contains an unsafe public-key filename")
    return name


def _same_regular_file_bytes(left: Path, right: Path) -> bool:
    if not left.is_file() or left.is_symlink() or not right.is_file() or right.is_symlink():
        return False
    return left.stat().st_size == right.stat().st_size and sha256_file(left) == sha256_file(right)


def _merge_publisher_json(restored_file: Path, current_file: Path):
    """Merge publisher policy for a replacement-server restore only.

    Current target policy is authoritative for keys it already knows. Restored
    source keys are added only when absent from the current target policy. A
    revoked state always wins. Restored-only keys are dropped when their
    public-key filename collides with a different current key file; this prevents
    one key_id from resolving to another key_id's bytes after current files are
    copied over the restored publisher directory. Callers handling a
    same-installation restore must replace the restored publisher directory
    wholesale with the current one.
    """
    try:
        restored = json.loads(restored_file.read_text(encoding="utf-8")) if restored_file.is_file() else {}
        current = json.loads(current_file.read_text(encoding="utf-8")) if current_file.is_file() else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("publisher trust metadata is unreadable during restore merge") from exc
    if not isinstance(restored, dict) or not isinstance(current, dict):
        raise RuntimeError("publisher trust metadata must be a JSON object")

    restored_keys = {str(item.get("key_id") or "").strip(): item for item in _publisher_keys(restored)}
    current_keys = {str(item.get("key_id") or "").strip(): item for item in _publisher_keys(current)}

    # Replacement-server safety boundary: a restored-only key may refer to a
    # filename that the target already uses for a different key. The caller will
    # copy current files over restored files after this merge. If the two files
    # differ, retaining the restored key record would let its key_id resolve to
    # the target key's bytes. Drop that restored-only key instead of creating an
    # ambiguous trust mapping. Same-byte aliases are safe to retain.
    for key_id in list(restored_keys):
        if key_id in current_keys:
            continue
        record = restored_keys[key_id]
        key_name = _publisher_key_filename(record)
        restored_key_path = restored_file.parent / key_name
        current_key_path = current_file.parent / key_name
        if not current_key_path.exists() and not current_key_path.is_symlink():
            continue
        if _same_regular_file_bytes(restored_key_path, current_key_path):
            continue
        restored_keys.pop(key_id, None)

    merged_keys = []
    order = []
    for item in _publisher_keys(current) + _publisher_keys(restored):
        key_id = str(item.get("key_id") or "").strip()
        if key_id and key_id not in order:
            order.append(key_id)
    for key_id in order:
        if key_id in current_keys:
            record = dict(current_keys[key_id])
            restored_record = restored_keys.get(key_id)
            if restored_record and str(restored_record.get("status") or "").lower() == "revoked":
                record["status"] = "revoked"
        elif key_id in restored_keys:
            record = dict(restored_keys[key_id])
        else:
            continue
        merged_keys.append(record)

    merged = dict(restored)
    merged.update(current)
    # Remove legacy fields after canonicalisation so trusted_publishers always
    # evaluates the merged keys[] policy first and cannot see conflicting state.
    for legacy in ("key_id", "key_status", "algorithm", "public_key"):
        merged.pop(legacy, None)
    if str(restored.get("status") or "").lower() == "revoked" or str(current.get("status") or "").lower() == "revoked":
        merged["status"] = "revoked"
    if merged_keys:
        merged["keys"] = merged_keys
    else:
        merged.pop("keys", None)
    atomic_json(restored_file, merged, mode=0o644, uid=0, gid=0)


def _merge_restore_security_state(snapshot: dict, *, actor: str, log, restored_trust: Path | None = None, restored_policy: Path | None = None, restored_account_policy: Path | None = None, source_installation_id: str | None = None):
    # On the same installation, target deletions remain authoritative so a
    # restore cannot resurrect a publisher an administrator removed after the
    # backup. On a replacement server, the restored trust store is the source
    # installation's durable state and must be retained. In both cases current
    # entries are merged over restored entries and a revoked publisher/key wins.
    current_trust = Path(snapshot.get("trust_root") or "")
    restored_trust = Path(restored_trust or "/etc/tec-tac/trusted-publishers")
    target_installation_id = str(snapshot.get("installation_id") or "").strip()
    source_installation_id = str(source_installation_id or "").strip()
    replacement_server = bool(target_installation_id and source_installation_id and target_installation_id != source_installation_id)
    if snapshot.get("trust_authoritative") and current_trust.is_dir():
        restored_trust.mkdir(parents=True, exist_ok=True)
        current_names = {entry.name for entry in current_trust.iterdir() if not entry.is_symlink()}
        removed = []
        if not replacement_server:
            for entry in list(restored_trust.iterdir()):
                if entry.name in current_names:
                    continue
                removed.append(entry.name)
                if entry.is_dir() and not entry.is_symlink(): shutil.rmtree(entry)
                else: entry.unlink()
        for entry in current_trust.iterdir():
            if entry.is_symlink():
                continue
            target = restored_trust / entry.name
            if not target.exists():
                if entry.is_dir(): shutil.copytree(entry, target, symlinks=False)
                elif entry.is_file(): shutil.copy2(entry, target)
                continue
            if entry.is_dir() and target.is_dir() and not target.is_symlink():
                if not replacement_server:
                    # Same installation: the live target trust directory is the
                    # authority. Replacing the whole directory preserves key
                    # deletion/rotation decisions made after the backup and also
                    # removes restored-only public-key files.
                    shutil.rmtree(target)
                    shutil.copytree(entry, target, symlinks=False)
                else:
                    current_json = entry / "publisher.json"
                    target_json = target / "publisher.json"
                    # Replacement server: merge policy while both restored and
                    # current key files are still intact, so filename collisions
                    # can be compared safely. Only then let current target files
                    # win by name.
                    if current_json.is_file():
                        _merge_publisher_json(target_json, current_json)
                    for child in entry.iterdir():
                        if child.name == "publisher.json" or child.is_symlink():
                            continue
                        dst = target / child.name
                        if dst.exists() or dst.is_symlink():
                            if dst.is_dir() and not dst.is_symlink(): shutil.rmtree(dst)
                            else: dst.unlink()
                        if child.is_dir(): shutil.copytree(child, dst, symlinks=False)
                        elif child.is_file(): shutil.copy2(child, dst)
            else:
                if target.is_dir() and not target.is_symlink(): shutil.rmtree(target)
                else: target.unlink()
                if entry.is_dir(): shutil.copytree(entry, target, symlinks=False)
                elif entry.is_file(): shutil.copy2(entry, target)
        log.write("[TEC-TAC-BACKUP] target publisher trust merged with restored publisher state")
        if replacement_server:
            log.write("; replacement-server restore retained restored-only publishers")
        elif removed:
            log.write(f"; removed restored-only publishers: {', '.join(sorted(removed))}")
        log.write("\n")

    current_policy = Path(snapshot.get("policy") or "")
    restored_policy = Path(restored_policy or "/etc/tec-tac/policy/update-trust-policy.json")
    current_level = _read_trust_floor(current_policy)
    restored_level = _read_trust_floor(restored_policy)
    levels = [v for v in (current_level, restored_level) if v in TRUST_LEVEL_RANK]
    if levels:
        strictest = max(levels, key=lambda v: TRUST_LEVEL_RANK[v])
        if restored_level != strictest:
            _write_trust_floor(restored_policy, strictest, actor=actor or "restore-security-merge")
        log.write(f"[TEC-TAC-BACKUP] restore trust floor preserved at {strictest}\n")

    # D2/M25: account protection uses stricter-wins restore semantics too. An
    # enabled target policy must never be turned off by an older backup. Invalid
    # policy data is treated fail-closed as enabled, matching the runtime guard.
    current_account_policy = Path(snapshot.get("account_policy") or "")
    restored_account_policy = Path(restored_account_policy or "/etc/tec-tac/policy/account-security-policy.json")
    current_protection = _read_account_security_protection(current_account_policy)
    restored_protection = _read_account_security_protection(restored_account_policy)
    if current_protection is not None or restored_protection is not None:
        effective = bool(current_protection is True or restored_protection is True)
        if current_protection is None and current_account_policy.exists():
            effective = True
        if restored_protection is None and restored_account_policy.exists():
            effective = True
        if restored_protection is not effective:
            _append_account_security_restore_audit(actor=actor, before=current_protection, restored=restored_protection, effective=effective)
            _write_account_security_protection(restored_account_policy, effective, actor=actor or "restore-security-merge")
            _append_recovery_audit(
                "account_security_policy_restore_merge",
                actor=actor,
                current_protection=current_protection,
                restored_protection=restored_protection,
                effective_protection=effective,
            )
        log.write(f"[TEC-TAC-BACKUP] account protection preserved at {'on' if effective else 'off'}\n")


def _version_key(value: object):
    text = str(value or "").strip()
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-(\d+))?", text)
    if not m: return None
    return tuple(int(x or 0) for x in m.groups())


def _restore_version_transition(config, manifest: dict) -> dict:
    current = detect_version(Path(config["TEC_TAC_ROOT"]))  # 1.17.98: the root-owned runtime, never the checkout
    restored = str((((manifest.get("components") or {}).get("tec_tac") or {}).get("framework_version") or "").strip()) or None
    ck, rk = _version_key(current), _version_key(restored)
    older = bool(ck and rk and rk < ck)
    return {
        "current_core_version": current,
        "restored_core_version": restored,
        "is_core_downgrade": older,
        "version_verified": False,
        "effective_core_version": None,
        "notice": (f"This restore puts Core back to {restored}. Current Core is {current}." if older else None),
    }


def _verify_restored_core_version(config, component_meta: dict, log) -> str | None:
    expected = str((component_meta or {}).get("framework_version") or "").strip() or None
    if not expected:
        log.write("[TEC-TAC-BACKUP] restored Core bundle has no framework_version; skipping exact version assertion\n")
        return None
    runtime_root = Path(config["TEC_TAC_ROOT"])
    # Verify the deployed runtime produced by install.sh, not the source tree
    # that came from the same archive as the manifest.
    effective = detect_version(runtime_root)
    if effective != expected:
        raise RuntimeError(
            f"post-restore Core version verification failed: backup declares {expected}, installed Core reports {effective or 'unknown'}"
        )
    log.write(f"[TEC-TAC-BACKUP] verified restored Core version: {effective}\n")
    return effective



def create_recovery_bundle(config, temp: Path, *, backup_class, tactical_archive=None, tactical_meta=None, tec_tac_archive=None, tec_tac_meta=None):
    created_at=now(); components={"tactical":tactical_meta or {"included":False},"tec_tac":tec_tac_meta or {"included":False}}
    modes=bundle_recovery_modes(bool(tactical_meta),bool(tec_tac_meta)); identity=backup_identity(config)
    manifest={"format_version":2,"artifact_type":"tec-tac-recovery-bundle","created_at":created_at,"installation_id":identity["installation_id"],"server_name":identity["server_name"],"backup_class":backup_class,"components":components,"recovery_modes":modes}
    manifest_path=temp/"manifest.json"; manifest_path.write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    checksum_lines=[]
    if tactical_archive is not None: checksum_lines.append(f"{tactical_meta['sha256']}  tactical/{tactical_archive.name}")
    if tec_tac_archive is not None: checksum_lines.append(f"{tec_tac_meta['sha256']}  tec-tac/tec-tac-backup.tar.gz")
    checksums=temp/"checksums.sha256"; checksums.write_text("\n".join(checksum_lines)+"\n",encoding="utf-8")
    bundle_name=datetime.now(timezone.utc).strftime("tec-tac-backup-%Y_%m_%d__%H_%M_%S_%f.tgz"); output=temp/bundle_name; partial=output.with_name(output.name+".partial")
    try:
        with _private_umask(), tarfile.open(partial,"w:gz") as tf:
            tf.add(manifest_path,arcname="manifest.json",recursive=False); tf.add(checksums,arcname="checksums.sha256",recursive=False)
            if tactical_archive is not None: tf.add(tactical_archive,arcname=f"tactical/{tactical_archive.name}",recursive=False)
            if tec_tac_archive is not None: tf.add(tec_tac_archive,arcname="tec-tac/tec-tac-backup.tar.gz",recursive=False)
        os.replace(partial,output); ensure_regular(output,max_bytes=max_backup_bytes(config))
        if tactical_archive is not None:
            with tarfile.open(output,"r:gz") as tf:
                fh=tf.extractfile(tf.getmember(f"tactical/{tactical_archive.name}")); digest=hashlib.sha256(); size=0
                if fh is None: raise RuntimeError("recovery bundle Tactical component is unreadable")
                for block in iter(lambda:fh.read(1024*1024),b""): digest.update(block); size+=len(block)
                if digest.hexdigest()!=tactical_meta["sha256"] or size!=tactical_meta["size_bytes"]: raise RuntimeError("Tactical archive changed while creating recovery bundle")
        return output,manifest
    except Exception:
        partial.unlink(missing_ok=True); output.unlink(missing_ok=True); sidecar_path(output).unlink(missing_ok=True); archive_hash_path(output).unlink(missing_ok=True); raise

def operation_create_backup(config, job, log):
    request = job["request"]
    backup_class = str(request.get("backup_class") or "").lower()
    if backup_class not in BACKUP_CLASSES:
        raise RuntimeError("invalid backup_class")
    destinations = request.get("destinations") or []
    if not isinstance(destinations, list):
        raise RuntimeError("destinations must be a list")
    destinations = [validate_destination(item, config) for item in destinations]
    include_tactical=request.get("include_tactical")
    include_tec_tac=request.get("include_tec_tac")
    if not isinstance(include_tactical,bool) or not isinstance(include_tec_tac,bool):
        raise RuntimeError("include_tactical and include_tec_tac must be boolean")
    if not include_tactical and not include_tec_tac:
        raise RuntimeError("at least one recovery component must be included")

    set_job_stage(config, job["id"], "prepare", current=1, total=CREATE_BACKUP_PROGRESS_TOTAL)
    lock = acquire_lock(config)
    tactical_archive = None
    tactical_meta = None
    try:
        try:
            repair_backup_permissions(config, log, destinations)
        except (OSError, RuntimeError, KeyError, ValueError) as exc:  # a repair fault never stops a backup; the next run repairs again
            log.write(f"[TEC-TAC-BACKUP] WARNING backup permission repair failed: {exc}\n")
        with tempfile.TemporaryDirectory(prefix="tectac-recovery-bundle-", dir=str(roots(config)["staging"])) as td:
            temp=Path(td)
            if include_tactical:
                tactical_archive,tactical_meta=create_tactical_component(config,log,job["id"])
            else:
                set_job_stage(config, job["id"], "tactical.validate", current=3, total=CREATE_BACKUP_PROGRESS_TOTAL)
            tec_archive=tec_meta=None
            set_job_stage(config, job["id"], "tec_tac.backup", current=4, total=CREATE_BACKUP_PROGRESS_TOTAL)
            if include_tec_tac:
                tec_archive=temp/"tec-tac-backup.tar.gz"
                tec_meta=create_tec_tac_component(config,tec_archive)
            set_job_stage(config, job["id"], "bundle.create", current=5, total=CREATE_BACKUP_PROGRESS_TOTAL)
            bundle,manifest=create_recovery_bundle(
                config,temp,backup_class=backup_class,
                tactical_archive=tactical_archive,tactical_meta=tactical_meta,
                tec_tac_archive=tec_archive,tec_tac_meta=tec_meta,
            )
            set_job_stage(config, job["id"], "bundle.validate", current=6, total=CREATE_BACKUP_PROGRESS_TOTAL)
            validation_stage=temp/"bundle-validation"
            validation_stage.mkdir(parents=True,exist_ok=True)
            try:
                validation_mode="full" if include_tactical and include_tec_tac else ("tactical" if include_tactical else "tec_tac")
                validate_recovery_bundle(bundle,validation_mode,validation_stage,config=config)
                component_flags={key:{"included":bool(value.get("included"))} for key,value in manifest["components"].items()}
                metadata=metadata_for_archive(bundle,backup_class,config,components=component_flags,recovery_modes=manifest["recovery_modes"])
                write_sidecar(bundle,metadata)
            except Exception:
                bundle.unlink(missing_ok=True)
                sidecar_path(bundle).unlink(missing_ok=True)
                raise
            finally:
                shutil.rmtree(validation_stage,ignore_errors=True)
            results=[]; failed=[]
            fallback_destination = {
                "id": "local-staging", "type": "local", "name": "Local recovery storage",
                "path": str(DEFAULT_LOCAL_RECOVERY_ROOT),
            }

            def retain_local_fallback(reason):
                result = store_local(fallback_destination, bundle, metadata, log)
                final_path = Path(fallback_destination["path"]) / bundle.name
                log.write(f"[TEC-TAC-BACKUP] retained recovery bundle locally after {reason}: {final_path}\n")
                return str(final_path), result

            local_path = None
            if not destinations:
                set_job_stage(config, job["id"], "destination.upload", label="Publishing local recovery bundle", current=7, total=CREATE_BACKUP_PROGRESS_TOTAL)
                local_path, _local_result = retain_local_fallback("no external destination was requested")
                set_job_stage(config, job["id"], "destination.verify", current=8, total=CREATE_BACKUP_PROGRESS_TOTAL)
            for destination in destinations:
                set_job_stage(config, job["id"], "destination.upload", label=f"Uploading recovery bundle to {destination_name(destination)}", current=7, total=CREATE_BACKUP_PROGRESS_TOTAL)
                try:
                    result=store_destination(config,destination,bundle,metadata,log)
                    set_job_stage(config, job["id"], "destination.verify", label=f"Verifying destination copy at {destination_name(destination)}", current=8, total=CREATE_BACKUP_PROGRESS_TOTAL)
                    if not isinstance(result,dict) or result.get("ok") is False:
                        raise RuntimeError(str((result or {}).get("reason") if isinstance(result,dict) else "destination verification failed"))
                except Exception as exc:
                    result={"id":destination.get("id"),"type":destination.get("type"),"name":destination_name(destination),"ok":False,"reason":str(exc)}
                    failed.append(result)
                results.append(result)
            overall={
                "ok":not failed,
                "archive_name":bundle.name,
                "local_path":local_path,
                "size_bytes":metadata["size_bytes"],
                "sha256":metadata["sha256"],
                "backup_class":backup_class,
                "format_version":2,
                "components":manifest["components"],
                "recovery_modes":manifest["recovery_modes"],
                "destinations":results,
            }
            if failed:
                # Preserve a verified fallback copy, but publish it through the
                # same sidecar-first local path rather than exposing private
                # staging as a recovery destination.
                if local_path is None:
                    try:
                        local_path, _fallback_result = retain_local_fallback("destination verification failure")
                        overall["local_path"] = local_path
                        overall["local_staging_removed"] = False
                    except Exception as fallback_exc:
                        overall["local_staging_removed"] = True
                        overall["local_retention_error"] = str(fallback_exc)
                raise OperationFailed("One or more requested backup destinations failed verification.",result=overall)
            strongly_verified = destination_results_strongly_verified(results) if destinations else False
            if destinations and strongly_verified:
                overall["local_path"] = None
                overall["local_staging_removed"] = True
                log.write("[TEC-TAC-BACKUP] private staging bundle will be removed after strongly verified destination upload\n")
            elif destinations and not strongly_verified:
                local_path, _fallback_result = retain_local_fallback("a destination copy lacked strong SHA-256 verification")
                overall["local_path"] = local_path
                overall["local_staging_removed"] = False
                overall["local_staging_retained_reason"] = "one or more destination copies lack strong SHA-256 verification"
            else:
                overall["local_staging_removed"] = False
            return overall
    finally:
        if tactical_archive is not None and tactical_archive.exists():
            tactical_archive.unlink(missing_ok=True)
            log.write("[TEC-TAC-BACKUP] removed native Tactical source archive during create-backup cleanup\n")
        lock.close()


def sidecar_metadata_local(archive):
    sidecar = sidecar_path(archive)
    if not sidecar.exists():
        return None, "missing"
    if not sidecar.is_file() or sidecar.is_symlink():
        return None, "unreadable"
    try:
        value = json.loads(sidecar.read_text(encoding="utf-8"))
        return (value, "ok") if isinstance(value, dict) else (None, "unreadable")
    except Exception:
        return None, "unreadable"


def backup_item(destination, archive_name, location, size, modified, metadata=None, *, sidecar_status="ok"):
    metadata = metadata or {}
    cls = str(metadata.get("backup_class") or "unclassified")
    if cls not in BACKUP_CLASSES:
        cls = "unclassified"
    legacy = bool(LEGACY_ARCHIVE_RE.fullmatch(archive_name))
    if legacy:
        format_version = int(metadata.get("format_version") or 1)
        components = metadata.get("components") if isinstance(metadata.get("components"), dict) else {"tactical": {"included": True}, "tec_tac": {"included": False}}
        modes = metadata.get("recovery_modes") if isinstance(metadata.get("recovery_modes"), list) else ["tactical"]
    else:
        format_version = int(metadata.get("format_version") or 2)
        components = metadata.get("components") if isinstance(metadata.get("components"), dict) else {}
        modes = metadata.get("recovery_modes") if isinstance(metadata.get("recovery_modes"), list) else []
    return {
        "backup_ref": f"destination:{destination['id']}:{archive_name}",
        "archive_name": archive_name,
        "destination_id": destination["id"],
        "destination": destination_name(destination),
        "destination_type": destination["type"],
        "location": location,
        "size_bytes": int(size or 0),
        "modified_at": modified,
        "backup_class": cls,
        "sha256": metadata.get("sha256"),
        "created_at": metadata.get("created_at"),
        "format_version": format_version,
        "legacy": legacy,
        "components": components,
        "recovery_modes": modes,
        "installation_id": metadata.get("installation_id") or metadata.get("server_id"),
        "server_name": metadata.get("server_name"),
        "core_version": metadata.get("core_version") or (((metadata.get("components") or {}).get("tec_tac") or {}).get("framework_version") if isinstance(metadata.get("components"), dict) else None),
        "hash_file": archive_name + ".sha256",
        "sidecar_status": sidecar_status,
    }


def iso_mtime(epoch):
    return datetime.fromtimestamp(float(epoch), timezone.utc).isoformat()


def list_local(destination):
    root = Path(destination["path"])
    if not root.is_dir():
        return []
    rows = []
    for archive in sorted(root.iterdir()):
        if not archive.is_file() or archive.is_symlink():
            continue
        if not (BUNDLE_RE.fullmatch(archive.name) or LEGACY_ARCHIVE_RE.fullmatch(archive.name)):
            continue
        st = archive.stat()
        metadata, sidecar_status = sidecar_metadata_local(archive)
        rows.append(backup_item(destination, archive.name, str(archive), st.st_size, iso_mtime(st.st_mtime), metadata, sidecar_status=sidecar_status))
    return rows


def rclone_cat_json(cfg, remote):
    proc = subprocess.run(["rclone", "cat", remote, "--config", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    if proc.returncode:
        detail = (proc.stderr or "").lower()
        status = "missing" if any(token in detail for token in ("not found", "object not found", "directory not found")) else "unreadable"
        return None, status
    try:
        value = json.loads(proc.stdout)
        return (value, "ok") if isinstance(value, dict) else (None, "unreadable")
    except Exception:
        return None, "unreadable"


def list_rclone(config, destination, log):
    with tempfile.TemporaryDirectory(prefix="tectac-rclone-list-") as td:
        temp = Path(td)
        cfg = make_rclone_config(config, destination, temp, log)
        base = remote_base(destination)
        proc = subprocess.run(["rclone", "lsjson", base, "--files-only", "--config", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
        if proc.returncode:
            raise RuntimeError((proc.stderr or "remote listing failed").strip())
        data = json.loads(proc.stdout or "[]")
        rows = []
        for item in data:
            name = str(item.get("Name") or item.get("Path") or "")
            if not (BUNDLE_RE.fullmatch(name) or LEGACY_ARCHIVE_RE.fullmatch(name)):
                continue
            metadata, sidecar_status = rclone_cat_json(cfg, join_remote(base, name + ".tectac.json"))
            modified = item.get("ModTime") or (metadata or {}).get("created_at")
            rows.append(backup_item(destination, name, join_remote(base, name), item.get("Size", 0), modified, metadata, sidecar_status=sidecar_status))
        return rows


def list_scp(config, destination, log):
    with tempfile.TemporaryDirectory(prefix="tectac-scp-list-") as td:
        temp = Path(td)
        ssh_common, scp_common = scp_args(config, destination, temp, log)
        host = f"{destination['username']}@{destination['host']}"
        remote = destination["remote_path"]
        command = (
            f"find {shlex.quote(remote)} -maxdepth 1 -type f "
            "\\( -name 'rmm-backup-*.tar' -o -name 'tec-tac-backup-*.tgz' \\) "
            "-printf '%f\t%s\t%T@\n'"
        )
        proc = subprocess.run(["ssh", *ssh_common, host, command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180)
        if proc.returncode:
            raise RuntimeError("SCP destination listing failed")
        rows = []
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) != 3 or not (BUNDLE_RE.fullmatch(parts[0]) or LEGACY_ARCHIVE_RE.fullmatch(parts[0])):
                continue
            name, size, mtime = parts
            side_local = temp / (name + ".tectac.json")
            remote_file = remote.rstrip("/") + "/" + name
            exists_cmd = f"test -f {shlex.quote(remote_file + '.tectac.json')}"
            exists_proc = subprocess.run(["ssh", *ssh_common, host, exists_cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            metadata = None
            sidecar_status = "missing" if exists_proc.returncode == 1 else "unreadable" if exists_proc.returncode else "ok"
            if exists_proc.returncode == 0:
                side_proc = subprocess.run(["scp", *scp_common, f"{host}:{remote_file}.tectac.json", str(side_local)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                if side_proc.returncode == 0:
                    try:
                        value = json.loads(side_local.read_text(encoding="utf-8"))
                        if isinstance(value, dict): metadata = value
                        else: sidecar_status = "unreadable"
                    except Exception:
                        sidecar_status = "unreadable"
                else:
                    sidecar_status = "unreadable"
            rows.append(backup_item(destination, name, f"scp://{destination['host']}:{destination['port']}{remote_file}", int(size), iso_mtime(float(mtime)), metadata, sidecar_status=sidecar_status))
        return rows

def list_destination(config, destination, log):
    destination = validate_destination(destination, config)
    if destination["type"] == "local":
        return list_local(destination)
    if destination["type"] == "scp":
        return list_scp(config, destination, log)
    if destination["type"] == "ftp":
        return ftp_list(config, destination, log)
    return list_rclone(config, destination, log)


def _registered_destination_public(item: dict) -> dict:
    public = {"id": str(item.get("id") or ""), "type": str(item.get("type") or "")}
    if item.get("name"):
        public["name"] = str(item.get("name"))[:160]
    if item.get("type") == "local":
        public["location"] = str(item.get("path") or "")[:512]
    elif item.get("type") == "scp":
        public["location"] = f"{item.get('host','')}:{item.get('remote_path','')}"[:512]
    elif item.get("type") == "ftp":
        public["location"] = f"{item.get('host','')}:{item.get('port','')}/{item.get('remote_path','')}"[:512]
    else:
        public["location"] = str(item.get("remote") or item.get("bucket") or "")[:512]
    return public


def operation_list_registered_destinations(config, job, log):
    rows = []
    root = roots(config)["destinations"]
    if root.is_dir():
        for path in sorted(root.glob("*.json")):
            dest_id = path.stem
            try:
                item = load_registered_destination(config, dest_id)
            except Exception as exc:
                log.write(f"[TEC-TAC-BACKUP] registered destination skipped id={dest_id}: {exc}\n")
                continue
            rows.append(_registered_destination_public(item))
    return {"destinations": rows}


def operation_list_registered_backups(config, job, log):
    ids = job["request"].get("destination_ids") or []
    proxy = dict(job)
    proxy["request"] = {"destinations": [load_registered_destination(config, item) for item in ids]}
    return operation_list_backups(config, proxy, log)


def operation_validate_registered_restore(config, job, log):
    request = job["request"]
    destination = load_registered_destination(config, request["destination_id"])
    proxy = dict(job)
    proxy["request"] = {
        "backup_ref": request["backup_ref"],
        "destination": destination,
        "restore_mode": request["restore_mode"],
        "overrides": request.get("overrides") or [],
    }
    return operation_validate_restore(config, proxy, log)


def operation_restore_registered_backup(config, job, log):
    request = job["request"]
    destination = load_registered_destination(config, request["destination_id"])
    proxy = dict(job)
    proxy["request"] = {
        "backup_ref": request["backup_ref"],
        "destination": destination,
        "restore_mode": request["restore_mode"],
        "overrides": request.get("overrides") or {},
    }
    return operation_restore_backup(config, proxy, log)


def operation_list_backups(config, job, log):
    destinations = job["request"].get("destinations") or []
    if not isinstance(destinations, list):
        raise RuntimeError("destinations must be a list")
    rows = []
    errors = []
    for raw in destinations:
        destination = validate_destination(raw, config)
        try:
            rows.extend(list_destination(config, destination, log))
        except Exception as exc:
            errors.append({"id": destination["id"], "type": destination["type"], "reason": str(exc)})
    rows.sort(key=lambda item: str(item.get("modified_at") or ""), reverse=True)
    result = {"ok": not errors, "backups": rows, "destination_errors": errors}
    if errors:
        raise OperationFailed("One or more backup destinations could not be listed.", result=result)
    return result


def parse_backup_ref(value):
    raw = str(value or "")
    parts = raw.split(":", 2)
    if len(parts) != 3 or parts[0] != "destination":
        raise RuntimeError("backup_ref is invalid")
    dest_id, name = parts[1], parts[2]
    if not SAFE_DEST_ID_RE.fullmatch(dest_id) or not (BUNDLE_RE.fullmatch(name) or LEGACY_ARCHIVE_RE.fullmatch(name)):
        raise RuntimeError("backup_ref is invalid")
    return dest_id, name


def download_local(destination, name, target):
    source = Path(destination["path"]) / name
    ensure_regular(source, max_bytes=max_backup_bytes(load_config()))
    _private_copy(Path(source), Path(target))
    meta, _status = sidecar_metadata_local(source)
    return meta


def download_rclone(config, destination, name, target, log):
    with tempfile.TemporaryDirectory(prefix="tectac-rclone-download-") as td:
        temp = Path(td)
        cfg = make_rclone_config(config, destination, temp, log)
        remote = join_remote(remote_base(destination), name)
        run_logged(["rclone", "copyto", remote, str(target), "--config", str(cfg)], log, timeout=6 * 60 * 60)
        metadata, _status = rclone_cat_json(cfg, remote + ".tectac.json")
        return metadata


def download_scp(config, destination, name, target, log):
    with tempfile.TemporaryDirectory(prefix="tectac-scp-download-") as td:
        temp = Path(td)
        ssh_common, scp_common = scp_args(config, destination, temp, log)
        host = f"{destination['username']}@{destination['host']}"
        remote_file = destination["remote_path"].rstrip("/") + "/" + name
        run_logged(["scp", *scp_common, f"{host}:{remote_file}", str(target)], log, timeout=6 * 60 * 60)
        side = temp / (name + ".tectac.json")
        proc = subprocess.run(["scp", *scp_common, f"{host}:{remote_file}.tectac.json", str(side)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        if proc.returncode == 0:
            try:
                return json.loads(side.read_text(encoding="utf-8"))
            except Exception:
                pass
        return None



def read_archive_hash_companion(config, destination, name, log):
    destination=validate_destination(destination,config); companion=name+".sha256"
    if destination["type"]=="local":
        path=Path(destination["path"])/companion
        if not path.exists(): return None,"missing"
        if path.is_symlink() or not path.is_file(): raise RuntimeError("backup SHA-256 companion is unsafe")
        return parse_archive_hash_text(path.read_text(encoding="utf-8"),name),"present"
    if destination["type"]=="ftp":
        ftp=ftp_connect(config,destination,timeout=120)
        try:
            ftp_prepare_path(ftp,destination["remote_path"],create=False); chunks=[]
            try: ftp.retrbinary(f"RETR {companion}",chunks.append)
            except ftplib.error_perm as exc:
                if str(exc).startswith("550"): return None,"missing"
                raise
            return parse_archive_hash_text(b"".join(chunks).decode("utf-8"),name),"present"
        finally:
            try: ftp.quit()
            except Exception: pass
    if destination["type"]=="scp":
        with tempfile.TemporaryDirectory(prefix="tectac-scp-hash-") as td:
            temp=Path(td); ssh_common,scp_common=scp_args(config,destination,temp,log); host=f"{destination['username']}@{destination['host']}"
            remote=destination["remote_path"].rstrip("/")+"/"+companion
            exists=subprocess.run(["ssh",*ssh_common,host,f"test -f {shlex.quote(remote)} && test ! -L {shlex.quote(remote)}"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
            if exists.returncode!=0: return None,"missing"
            local=temp/companion; run_logged(["scp",*scp_common,f"{host}:{remote}",str(local)],log,timeout=120)
            return parse_archive_hash_text(local.read_text(encoding="utf-8"),name),"present"
    # Keep hash-companion dispatch aligned with store/download/delete: every
    # supported remote type other than FTP/SCP is backed by the rclone adapter.
    # This intentionally includes sftp, webdav and s3.
    with tempfile.TemporaryDirectory(prefix="tectac-hash-read-") as td:
        cfg=make_rclone_config(config,destination,Path(td),log); remote=join_remote(remote_base(destination),companion)
        if not rclone_path_exists(remote,cfg): return None,"missing"
        proc=subprocess.run(["rclone","cat",remote,"--config",str(cfg)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=120)
        if proc.returncode: raise RuntimeError("backup SHA-256 companion could not be read")
        return parse_archive_hash_text(proc.stdout,name),"present"

def verify_archive_hash_companion(config,destination,name,downloaded,log):
    expected,status=read_archive_hash_companion(config,destination,name,log)
    if expected is None:
        return {"status":"not_verified","reason":"sha256 companion missing"}
    actual=sha256_file(downloaded).lower()
    if actual!=expected: raise RuntimeError("restore artifact SHA-256 companion mismatch")
    return {"status":"verified","sha256":expected}

def download_destination(config, destination, name, target, log):
    destination = validate_destination(destination, config)
    if destination["type"] == "local":
        return download_local(destination, name, target)
    if destination["type"] == "scp":
        return download_scp(config, destination, name, target, log)
    if destination["type"] == "ftp":
        return ftp_download(config, destination, name, target, log)
    return download_rclone(config, destination, name, target, log)


def _stream_gzip_member(tf, member, label):
    source = tf.extractfile(member)
    if source is None:
        raise RuntimeError(f"{label} is unreadable")
    try:
        with gzip.GzipFile(fileobj=source, mode="rb") as gz:
            for _ in iter(lambda: gz.read(1024 * 1024), b""):
                pass
    except Exception as exc:
        raise RuntimeError(f"{label} gzip stream is corrupt: {exc}") from exc


def _stream_tar_gzip_member(tf, member, label):
    source = tf.extractfile(member)
    if source is None:
        raise RuntimeError(f"{label} is unreadable")
    try:
        with tarfile.open(fileobj=source, mode="r:gz") as nested:
            safe_tar_members(nested)
    except Exception as exc:
        raise RuntimeError(f"{label} tar/gzip stream is corrupt: {exc}") from exc


def validate_tactical_native_archive(archive: Path):
    """Read-only compatibility validation for Tactical backup.sh v34/v35 / restore.sh v67/v68 (Tactical 1.5.2 and 1.6.1; the archive layout is the same)."""
    ensure_regular(archive, max_bytes=max_backup_bytes(load_config()))
    required_exact = {
        "rmm/local_settings.py",
        "meshcentral/mesh.tar.gz",
        "confd/etc-confd.tar.gz",
        "nginx/rmm.conf",
        "nginx/frontend.conf",
        "nginx/meshcentral.conf",
        "systemd/rmm.service",
        "systemd/celery.service",
        "systemd/celerybeat.service",
        "systemd/meshcentral.service",
        "systemd/nats.service",
        "systemd/nats-api.service",
    }
    with tarfile.open(archive, "r") as tf:
        members = safe_tar_members(tf)
        by_name = {m.name.lstrip("./"): m for m in members}
        names = set(by_name)
        missing = sorted(name for name in required_exact if name not in names)
        if missing:
            raise RuntimeError("Tactical backup is missing required members: " + ", ".join(missing))
        # Current upstream backup uses daphne.service; accept uvicorn.service for
        # forward-compatible restored backups where that service has migrated.
        if not ({"systemd/daphne.service", "systemd/uvicorn.service"} & names):
            raise RuntimeError("Tactical backup is missing its daphne/uvicorn systemd unit")
        db_names = [name for name in names if re.fullmatch(r"postgres/db-[^/]+\.psql\.gz", name)]
        if not db_names:
            raise RuntimeError("Tactical backup does not contain its tacticalrmm PostgreSQL dump")
        mesh_db = [name for name in names if re.fullmatch(r"postgres/mesh-db-[^/]+\.psql\.gz", name)]
        mongo_material = any(name == "meshcentral/mongo" or name.startswith("meshcentral/mongo/") for name in names)
        if not mesh_db and not mongo_material:
            raise RuntimeError("Tactical backup does not contain supported MeshCentral database material")
        for name in db_names + mesh_db:
            _stream_gzip_member(tf, by_name[name], name)
        _stream_tar_gzip_member(tf, by_name["meshcentral/mesh.tar.gz"], "meshcentral/mesh.tar.gz")
        _stream_tar_gzip_member(tf, by_name["confd/etc-confd.tar.gz"], "confd/etc-confd.tar.gz")
        # Optional archives are validated when present, but absence follows
        # Tactical restore fallback semantics.
        for name in ("certs/etc-letsencrypt.tar.gz", "opt/opt-tactical.tar.gz"):
            if name in by_name:
                _stream_tar_gzip_member(tf, by_name[name], name)
    return True


TEC_TAC_DURABLE_STATE_RELATIVE_PATHS = frozenset({
    "module-manager/module-state.json",
    "module-manager/repositories/repositories.json",
})
TEC_TAC_CANONICAL_STATE_ROOT = "var/lib/tec-tac"


def _validated_tec_tac_state_roots(meta):
    # The canonical state root is always protected, regardless of recovery
    # manifest contents. A source installation may have used a non-default
    # state root, so the manifest may add that root to the protected set only
    # after structural validation. It can never remove the canonical boundary.
    roots = {TEC_TAC_CANONICAL_STATE_ROOT}
    raw = str(((meta.get("state_policy") or {}).get("state_root")) or "/var/lib/tec-tac").strip()
    if not raw.startswith("/"):
        raise RuntimeError("Tec-Tac component manifest contains an unsafe state root")
    rel = raw.lstrip("/").rstrip("/")
    pp = PurePosixPath(rel)
    if not rel or pp.is_absolute() or ".." in pp.parts:
        raise RuntimeError("Tec-Tac component manifest contains an unsafe state root")
    roots.add(rel)
    return roots


def validate_tec_tac_component(path: Path, component_meta=None, config=None):
    ensure_regular(path, max_bytes=max_backup_bytes(load_config()))
    meta = component_meta or {}
    expected_paths = []
    for value in (meta.get("paths") or {}).values():
        text = str(value or "").strip()
        if text.startswith("/"):
            expected_paths.append(text.lstrip("/"))
    state_roots = _validated_tec_tac_state_roots(meta)
    allowed_state_paths = {
        f"{root}/{relative}"
        for root in state_roots
        for relative in TEC_TAC_DURABLE_STATE_RELATIVE_PATHS
    }
    with tarfile.open(path, "r:gz") as tf:
        members = safe_tar_members(tf)
        if not members:
            raise RuntimeError("Tec-Tac component is empty")
        names = {member.name.lstrip("./") for member in members}
        for name in names:
            if name == "rmm" or name.startswith("rmm/"):
                raise RuntimeError("Tec-Tac recovery component may not contain Tactical /rmm tracked source")
            if config is not None:
                _validate_tec_tac_restore_member(name, config)
            for state_root in state_roots:
                if name == state_root or name.startswith(state_root + "/"):
                    if name not in allowed_state_paths:
                        raise RuntimeError("Tec-Tac recovery component may not contain non-allow-listed /var/lib/tec-tac mutable state")
                    break
        # Paths recorded in the manifest must be structurally safe. Mutable
        # state remains default-deny; only Core's fixed durable state file names
        # above are accepted. state_policy.included_paths is descriptive only
        # and is never used as the validator security allow-list.
        for rel in expected_paths:
            pp = PurePosixPath(rel)
            if pp.is_absolute() or ".." in pp.parts:
                raise RuntimeError("Tec-Tac component manifest contains an unsafe source path")
        classes = {
            "framework": any(name == "opt/tec-tac" or name.startswith("opt/tec-tac/") or name.startswith("opt/tec-tac-src/framework/") for name in names),
            "config": any(name == "etc/tec-tac" or name.startswith("etc/tec-tac/") or name.startswith("opt/tec-tac/etc/") for name in names),
        }
        if not classes["framework"]:
            raise RuntimeError("Tec-Tac component does not contain framework/runtime payload")
        if not classes["config"]:
            raise RuntimeError("Tec-Tac component does not contain configuration payload")
    return True

def parse_checksum_file(text):
    records={}
    for raw in str(text or "").splitlines():
        line=raw.strip()
        if not line: continue
        match=re.fullmatch(r"([0-9a-fA-F]{64})\s{2}([^\s].*)",line)
        if not match:
            raise RuntimeError("recovery bundle checksums.sha256 contains an invalid line")
        rel=match.group(2).strip().replace("\\","/")
        pp=PurePosixPath(rel)
        if pp.is_absolute() or ".." in pp.parts:
            raise RuntimeError("recovery bundle checksum path is unsafe")
        if rel in records:
            raise RuntimeError("recovery bundle checksum file contains duplicate paths")
        records[rel]=match.group(1).lower()
    return records


def extract_verified_bundle_member(tf, member, target, expected_hash, expected_size):
    source=tf.extractfile(member)
    if source is None:
        raise RuntimeError(f"recovery bundle member is unreadable: {member.name}")
    target.parent.mkdir(parents=True,exist_ok=True)
    digest=hashlib.sha256(); size=0
    with target.open("wb") as out:
        for block in iter(lambda:source.read(1024*1024),b""):
            out.write(block); digest.update(block); size+=len(block)
    if size != int(expected_size) or digest.hexdigest().lower() != str(expected_hash).lower():
        target.unlink(missing_ok=True)
        raise RuntimeError(f"recovery bundle component checksum failed: {member.name}")
    return target


def validate_recovery_bundle(bundle: Path, restore_mode: str, stage: Path, *, validate_components=True, config=None, allow_untrusted_signer=False):
    ensure_regular(bundle,max_bytes=max_backup_bytes(load_config()))
    if not BUNDLE_RE.fullmatch(bundle.name): raise RuntimeError("recovery bundle filename is invalid")
    with tarfile.open(bundle,"r:gz") as tf:
        members=safe_tar_members(tf); names=[m.name.lstrip("./") for m in members]
        if len(names)!=len(set(names)): raise RuntimeError("recovery bundle contains duplicate member paths")
        by_name={m.name.lstrip("./"):m for m in members}
        if "manifest.json" not in by_name or "checksums.sha256" not in by_name: raise RuntimeError("recovery bundle requires manifest.json and checksums.sha256")
        mf=tf.extractfile(by_name["manifest.json"]); cf=tf.extractfile(by_name["checksums.sha256"])
        if mf is None or cf is None: raise RuntimeError("recovery bundle metadata is unreadable")
        manifest_bytes=mf.read(); checksums_bytes=cf.read(); legacy_signature=None
        if RECOVERY_SIGNATURE_MEMBER in by_name:
            sf=tf.extractfile(by_name[RECOVERY_SIGNATURE_MEMBER])
            if sf is None: raise RuntimeError("legacy recovery signature is unreadable")
            legacy_signature=_inspect_recovery_signature(manifest_bytes,checksums_bytes,sf.read())
        manifest=json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest,dict) or int(manifest.get("format_version",0))!=2: raise RuntimeError("recovery bundle format is unsupported")
        if manifest.get("artifact_type") not in (None,"tec-tac-recovery-bundle"): raise RuntimeError("recovery bundle artifact type is invalid")
        checksums=parse_checksum_file(checksums_bytes.decode("utf-8")); modes=manifest.get("recovery_modes") or []
        if restore_mode not in modes: raise RuntimeError(f"recovery bundle does not support restore mode {restore_mode}")
        components=manifest.get("components") or {}; required=[]
        if restore_mode in {"full","tactical"}: required.append("tactical")
        if restore_mode in {"full","tec_tac"}: required.append("tec_tac")
        extracted={}
        for key in required:
            meta=components.get(key) or {}
            if not meta.get("included"): raise RuntimeError(f"recovery bundle does not include required component: {key}")
            rel=str(meta.get("archive") or ""); expected="tec-tac/tec-tac-backup.tar.gz" if key=="tec_tac" else rel
            if key=="tactical" and not re.fullmatch(r"tactical/rmm-backup-[A-Za-z0-9_.-]+\.tar",rel): raise RuntimeError("recovery bundle Tactical component path is invalid")
            if key=="tec_tac" and rel!=expected: raise RuntimeError("recovery bundle Tec-Tac component path is invalid")
            if rel not in by_name: raise RuntimeError(f"recovery bundle member is missing: {rel}")
            if str(checksums.get(rel) or "").lower()!=str(meta.get("sha256") or "").lower(): raise RuntimeError(f"recovery bundle checksum manifest mismatch: {rel}")
            target=stage/("tactical.tar" if key=="tactical" else "tec-tac-backup.tar.gz")
            extracted[key]=extract_verified_bundle_member(tf,by_name[rel],target,meta.get("sha256"),meta.get("size_bytes"))
    if validate_components:
        if "tactical" in extracted: validate_tactical_native_archive(extracted["tactical"])
        if "tec_tac" in extracted: validate_tec_tac_component(extracted["tec_tac"],(manifest.get("components") or {}).get("tec_tac") or {},config=config or load_config())
    manifest["legacy_signature"] = ({**{k:legacy_signature.get(k) for k in ("verified","key_id","public_key_sha256")}, "trust_required": False} if legacy_signature else None)
    return manifest,extracted

def _tec_tac_restore_allowed_roots(config):
    state_root = Path(config["TEC_TAC_STATE_ROOT"])
    module_state_root = Path(config.get("TEC_TAC_MODULE_STATE_ROOT") or (state_root / "module-manager"))
    roots = (
        config["TEC_TAC_ROOT"],
        config["TEC_TAC_FRAMEWORK_SOURCE"],
        config["TEC_TAC_UI_SOURCE"],
        "/opt/tec-tac-ui",
        "/etc/tec-tac",
        "/etc/nginx/snippets/tec-tac.conf",
        str(module_state_root / "module-state.json"),
        str(module_state_root / "repositories" / "repositories.json"),
    )
    result=[]
    for raw in roots:
        value=os.path.normpath(str(raw or ""))
        if not value.startswith("/") or value == "/":
            raise RuntimeError(f"unsafe Tec-Tac restore allow-list root: {raw!r}")
        result.append(value.lstrip("/"))
    return tuple(result)


def _validate_tec_tac_restore_member(name, config):
    rel=name.lstrip("./").rstrip("/")
    if not rel:
        return
    # Recovery trust and signing identity are target-local security state. They
    # are intentionally neither backed up nor restorable from a bundle.
    # 1.17.100 (AD-57): the secret store's master key is target-local too. A bundle may not replace it.
    forbidden=("etc/tec-tac/recovery-signing", "etc/tec-tac/recovery-trust", "etc/tec-tac/secrets")
    if any(rel == prefix or rel.startswith(prefix + "/") for prefix in forbidden):
        raise RuntimeError(f"Tec-Tac recovery payload may not replace target recovery trust: {rel}")
    allowed=_tec_tac_restore_allowed_roots(config)
    if not any(rel == prefix or rel.startswith(prefix + "/") for prefix in allowed):
        raise RuntimeError(f"Tec-Tac recovery payload path is not allow-listed: {rel}")


def _data_filter_preserve_numeric_owner(member, destination_path):
    """Apply Python's safe data filter without discarding numeric ownership."""
    filtered = tarfile.data_filter(member, destination_path)
    if filtered is None:
        return None
    # data_filter deliberately clears ownership metadata. Recovery needs the
    # validated payload's numeric uid/gid, so restore only those fields after
    # the safety filter has accepted/normalized the member.
    filtered.uid = member.uid
    filtered.gid = member.gid
    filtered.uname = member.uname
    filtered.gname = member.gname
    return filtered


def safe_extract_payload_tar(path, root=Path("/"), config=None):
    root = Path(root)
    config = config or (load_config() if root.resolve() == Path("/") else None)
    with tarfile.open(path, "r:gz") as tf:
        members = safe_tar_members(tf)
        for member in members:
            target = (root / member.name).resolve()
            target.relative_to(root.resolve())
            name=member.name.lstrip("./")
            if name == "rmm" or name.startswith("rmm/"):
                raise RuntimeError("Tec-Tac payload may not overwrite Tactical tracked source")
            if config is not None:
                _validate_tec_tac_restore_member(name, config)
        tf.extractall(root, members=members, numeric_owner=True, filter=_data_filter_preserve_numeric_owner)


def service_stop_for_restore(log):
    services = ["rmm", "celery", "celerybeat", "daphne", "nats-api", "nats", "meshcentral", "nginx"]
    for service in services:
        subprocess.run(["systemctl", "stop", service], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log.write("[TEC-TAC-BACKUP] stopped Tactical services for destructive restore\n")


RESTORE_SERVICES = ["rmm", "celery", "celerybeat", "daphne", "nats-api", "nats", "meshcentral", "nginx"]
REQUIRED_RESTORE_SERVICES = {"rmm", "celery", "celerybeat", "nginx"}


def capture_restore_service_state():
    """Capture pre-restore runtime activity without changing service state."""
    state = {}
    for service in RESTORE_SERVICES:
        result = subprocess.run(
            ["systemctl", "is-active", "--quiet", service],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        state[service] = bool(result.returncode == 0)
    return state


def service_start_after_restore(log, service_state=None):
    """Restore the pre-operation runtime state and require core services healthy.

    Tactical's restore/install scripts may start optional services as a side effect.
    D3 requires recovery to be operationally seamless, so optional services that
    were inactive before the restore are stopped again before success is reported.
    Required Tactical services must always be active after a successful restore.
    """
    expected = dict(service_state or {})
    failures = []
    for service in RESTORE_SERVICES:
        should_run = expected.get(service, service in REQUIRED_RESTORE_SERVICES)
        action = "start" if should_run else "stop"
        result = subprocess.run(["systemctl", action, service], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode and (service in REQUIRED_RESTORE_SERVICES or should_run):
            failures.append(f"{service}:{action}")
    if failures:
        raise RuntimeError("failed to restore Tactical service runtime state: " + ", ".join(failures))
    log.write("[TEC-TAC-BACKUP] restored Tactical service runtime state after restore/rollback\n")


def _postgres_query(sql):
    proc = subprocess.run(
        ["runuser", "-u", "postgres", "--", "psql", "-d", "postgres", "-Atqc", sql],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120,
    )
    if proc.returncode:
        raise RuntimeError("PostgreSQL pre-restore query failed")
    return proc.stdout.strip()


def _run_to_file(argv, target: Path, *, timeout):
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as output:
        proc = subprocess.Popen(argv, stdout=output, stderr=subprocess.PIPE, start_new_session=True)
        try:
            _stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try: os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
            raise RuntimeError(f"command exceeded {timeout} seconds")
    if proc.returncode:
        target.unlink(missing_ok=True)
        detail = (stderr or b"").decode("utf-8", errors="replace").strip()
        raise RuntimeError("pre-restore database snapshot failed" + (f": {detail[:300]}" if detail else ""))


TACTICAL_RESTORE_HOST_PATHS = (
    "/etc/nginx/nginx.conf",
    "/etc/nginx/sites-available/rmm.conf",
    "/etc/nginx/sites-available/frontend.conf",
    "/etc/nginx/sites-available/meshcentral.conf",
    "/etc/nginx/sites-enabled/rmm.conf",
    "/etc/nginx/sites-enabled/frontend.conf",
    "/etc/nginx/sites-enabled/meshcentral.conf",
    "/etc/letsencrypt",
    "/etc/ssl/tactical",
    "/etc/conf.d",
    "/etc/systemd/system/rmm.service",
    "/etc/systemd/system/celery.service",
    "/etc/systemd/system/celerybeat.service",
    "/etc/systemd/system/daphne.service",
    "/etc/systemd/system/uvicorn.service",
    "/etc/systemd/system/meshcentral.service",
    "/etc/systemd/system/nats.service",
    "/etc/systemd/system/nats-api.service",
    "/meshcentral",
    "/opt/tactical",
    "/var/www/rmm",
    "/etc/hosts",
    "/etc/cloud/cloud.cfg",
    "/usr/local/bin/nats-server",
    "/usr/local/bin/nats-api",
)


TEC_TAC_SYSTEMD_INSTALL_UNIT_NAMES = (
    # Persistent Core-owned units written by install.sh. Keep absent entries in
    # the snapshot inventory too so rollback removes a unit introduced by a
    # failed restore when it did not exist before the transaction.
    "tec-tac-trust-policy-revert.service",
    "tec-tac-trust-policy-revert.timer",
    "tec-tac-scheduler.service",
    "tec-tac-scheduler.timer",
    # 1.17.117: the core.sandbox units written by install.sh (1.17.116). Absent entries are recorded too, so rollback removes what a
    # failed restore introduced. The drop-in file sits inside a directory the unit glob below skips, so it is named here.
    "tec-tac-sandbox.slice",
    "tec-tac-sandbox.slice.d/limits.conf",
    "tec-tac-sandbox-sweep.service",
    "tec-tac-sandbox-sweep.timer",
    # 1.18.24: the egress door templates written by install.sh (core.sandbox Patch B); named here so rollback also records and removes them
    "tec-tac-sandbox-egress@.socket",
    "tec-tac-sandbox-egress@.service",
)


TEC_TAC_PRIVILEGED_INSTALL_PATHS = (
    # Root-owned helper/library targets written by install.sh. Keep this list
    # regression-checked against installer literals so rollback coverage cannot drift.
    "/usr/local/lib/tec-tac",
    "/usr/local/lib/tec-tac-backup",
    "/usr/local/lib/tec-tac-server-maintenance",
    "/usr/local/lib/tec-tac-housekeeping",
    "/usr/local/lib/tec-tac-security",
    "/usr/local/lib/tec-tac-updater",
    "/usr/local/lib/tec-tac-ui-sync",  # 1.17.98: the root-owned UI module sync script the system updater publishes
    "/usr/local/sbin/tec-tac-module-job",
    "/usr/local/sbin/tec-tac-module-v2-job",
    "/usr/local/sbin/tec-tac-module-hotfix",
    "/usr/local/sbin/tec-tac-trust-policy",
    "/usr/local/sbin/tec-tac-system-update",
    "/usr/local/sbin/tec-tac-server-backup",
    "/usr/local/sbin/tec-tac-server-maintenance",
    "/usr/local/sbin/tec-tac-sandbox",  # 1.17.117: the core.sandbox helper link (the script is under /usr/local/lib/tec-tac/sandbox)
    "/usr/local/sbin/tec-tac-housekeeping",
    "/usr/local/sbin/tec-tac-repair",
    "/usr/local/sbin/tec-tac-diagnostics",
    "/etc/sudoers.d/tec-tac-module-manager",
    "/etc/sudoers.d/tec-tac-module-manager-v2",
    "/etc/sudoers.d/tec-tac-module-hotfix",
    "/etc/sudoers.d/tec-tac-system-update",
    "/etc/sudoers.d/tec-tac-server-backup",
    "/etc/sudoers.d/tec-tac-server-maintenance",
    "/etc/sudoers.d/tec-tac-sandbox",  # 1.17.117: the core.sandbox sudo rule
    "/etc/sudoers.d/tec-tac-housekeeping",
)


def _tec_tac_systemd_unit_paths(systemd_root=Path("/etc/systemd/system")):
    """Return the persistent Core-owned systemd unit rollback inventory.

    Include known installer units even when absent so the host snapshot records
    that absence and can remove a unit introduced by a failed restore.  Also
    include any additional existing tec-tac-* unit files/symlinks so newer units
    automatically participate in rollback before this fixed inventory is updated.
    """
    root = Path(systemd_root)
    rows = {str(root / name) for name in TEC_TAC_SYSTEMD_INSTALL_UNIT_NAMES}
    if root.exists():
        for path in root.glob("tec-tac-*"):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                rows.add(str(path))
    return tuple(sorted(rows))


def _tec_tac_restore_host_paths(config, systemd_root=Path("/etc/systemd/system")):
    state_root = Path(config["TEC_TAC_STATE_ROOT"])
    module_state_root = Path(config.get("TEC_TAC_MODULE_STATE_ROOT") or (state_root / "module-manager"))
    tactical_root = Path(config["TACTICAL_ROOT"])
    systemd_root = Path(systemd_root)
    return (
        config["TEC_TAC_ROOT"],
        config["TEC_TAC_FRAMEWORK_SOURCE"],
        config["TEC_TAC_UI_SOURCE"],
        config["TEC_TAC_UI_DEPLOY_ROOT"],
        "/opt/tec-tac-ui",
        "/etc/tec-tac",
        "/etc/nginx/snippets/tec-tac.conf",
        str(tactical_root / "api" / "tacticalrmm" / "tacticalrmm" / "local_settings.py"),
        str(systemd_root / "rmm.service.d"),
        *_tec_tac_systemd_unit_paths(systemd_root),
        str(module_state_root / "module-state.json"),
        str(module_state_root / "repositories" / "repositories.json"),
        *TEC_TAC_PRIVILEGED_INSTALL_PATHS,
    )


def _snapshot_source_bytes(paths):
    """Estimate bytes copied into a host-path rollback snapshot without following links."""
    total = 0
    for path in _canonical_snapshot_targets(paths):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or stat.S_ISREG(info.st_mode):
            total += max(0, int(info.st_size))
            continue
        if not stat.S_ISDIR(info.st_mode):
            continue
        for root, dirs, files in os.walk(path, followlinks=False):
            root_path = Path(root)
            # Do not descend through symlinked directories. os.walk with
            # followlinks=False already avoids traversal; count the link itself.
            for name in dirs + files:
                child = root_path / name
                try:
                    child_info = child.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(child_info.st_mode) or stat.S_ISLNK(child_info.st_mode):
                    total += max(0, int(child_info.st_size))
    return total


def _preflight_host_snapshot_bytes(config, mode):
    targets = []
    if mode in {"full", "tactical"}:
        targets.extend(TACTICAL_RESTORE_HOST_PATHS)
    if mode in {"full", "tec_tac"}:
        targets.extend(_tec_tac_restore_host_paths(config))
    return _snapshot_source_bytes(targets) if targets else 0


def _preflight_database_snapshot_bytes(mode):
    """Estimate PostgreSQL rollback dumps for modes that snapshot Tactical DBs.

    pg_dump -Fc is normally smaller than pg_database_size(), so using the live
    database size is intentionally conservative and prevents the rollback
    snapshot from being omitted from the free-space decision.
    """
    if mode not in {"full", "tactical"}:
        return 0
    total = 0
    for name in ("tacticalrmm", "meshcentral"):
        raw = _postgres_query(
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_database WHERE datname='" + name + "') "
            "THEN pg_database_size('" + name + "') ELSE 0 END"
        )
        try:
            total += max(0, int(str(raw or "0").strip()))
        except ValueError as exc:
            raise RuntimeError(f"unable to estimate pre-restore database snapshot size for {name}") from exc
    return total


def _canonical_snapshot_targets(paths):
    """Return fixed absolute rollback targets with nested duplicates removed."""
    normalized = []
    for raw in paths:
        value = os.path.normpath(str(raw or ""))
        if not value.startswith("/") or value == "/":
            raise RuntimeError(f"unsafe pre-restore snapshot target: {raw!r}")
        path = Path(value)
        if path in normalized:
            continue
        normalized.append(path)
    normalized.sort(key=lambda item: (len(item.parts), str(item)))
    result = []
    for path in normalized:
        covered = False
        for parent in result:
            try:
                path.relative_to(parent)
                covered = True
                break
            except ValueError:
                pass
        if not covered:
            result.append(path)
    return result


def _require_safe_parent_chain(path: Path, *, create_missing=False):
    """Require every parent component to be a real directory, never a symlink."""
    parent = path.parent
    current = Path("/")
    for part in parent.parts[1:]:
        current = current / part
        if os.path.lexists(current):
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(f"unsafe symlink/non-directory in restore target parent: {current}")
        elif create_missing:
            current.mkdir(mode=0o755)
            os.chown(current, 0, 0)
        else:
            # A missing parent means the final path cannot exist either. There
            # is nothing unsafe to traverse during snapshot capture.
            break


def _snapshot_host_paths(snapshot_root: Path, paths):
    """Snapshot fixed live host paths beneath a root-only transaction directory.

    cp -a is used deliberately: rollback needs ownership, modes, timestamps and
    symlink identity, not merely file contents. The parent directory is 0700 so
    preserved unprivileged ownership inside it does not expose snapshot data.
    """
    host_root = snapshot_root / "host-paths"
    host_root.mkdir(parents=True, exist_ok=True)
    os.chown(host_root, 0, 0)
    os.chmod(host_root, 0o700)
    records = []
    for index, path in enumerate(_canonical_snapshot_targets(paths)):
        _require_safe_parent_chain(path, create_missing=False)
        existed = os.path.lexists(path)
        row = {"path": str(path), "existed": bool(existed), "slot": None}
        if existed:
            slot = host_root / f"{index:03d}"
            proc = subprocess.run(
                ["cp", "-a", "--", str(path), str(slot)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                timeout=30 * 60,
            )
            if proc.returncode:
                raise RuntimeError(f"pre-restore host snapshot failed for {path}: {(proc.stderr or '').strip()[:300]}")
            if not os.path.lexists(slot):
                raise RuntimeError(f"pre-restore host snapshot did not create a copy for {path}")
            row["slot"] = str(slot)
        records.append(row)
    return records


def _validate_restored_tec_tac_sudoers(records):
    restored_paths = {str(row.get("path") or "") for row in records}
    restored_sudoers = sorted(path for path in restored_paths if path.startswith("/etc/sudoers.d/tec-tac-"))
    if not restored_sudoers:
        return
    visudo = shutil.which("visudo")
    if not visudo:
        raise RuntimeError("host rollback restored Tec-Tac sudoers rules but visudo is unavailable")
    proc = subprocess.run(
        [visudo, "-c"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60
    )
    if proc.returncode:
        detail = (proc.stderr or proc.stdout or "sudoers validation failed").strip()
        raise RuntimeError(f"restored Tec-Tac sudoers validation failed: {detail[:300]}")


def _restore_host_paths(snapshot, log):
    records = snapshot.get("host_paths") or []
    for row in sorted(records, key=lambda item: len(Path(str(item.get("path") or "/")).parts), reverse=True):
        target = Path(str(row.get("path") or ""))
        if not target.is_absolute() or str(target) == "/":
            raise RuntimeError("pre-restore host snapshot contains an unsafe target")
        _require_safe_parent_chain(target, create_missing=True)
        if os.path.lexists(target):
            info = target.lstat()
            if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                shutil.rmtree(target)
            else:
                target.unlink()
        if row.get("existed"):
            slot = Path(str(row.get("slot") or ""))
            if not os.path.lexists(slot):
                raise RuntimeError(f"pre-restore host snapshot member is missing: {target}")
            target.parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                ["cp", "-a", "--", str(slot), str(target)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                timeout=30 * 60,
            )
            if proc.returncode:
                raise RuntimeError(f"host rollback failed for {target}: {(proc.stderr or '').strip()[:300]}")
    if records:
        _validate_restored_tec_tac_sudoers(records)
        subprocess.run(["systemctl", "daemon-reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log.write(f"[TEC-TAC-BACKUP] restored {len(records)} host path snapshot entries\n")


def create_pre_restore_snapshot(config, job_id, log, *, include_databases=True, include_tactical_host=True, include_tec_tac=False):
    root = roots(config)["pre_restore"] / str(job_id)
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chown(root, 0, 0); os.chmod(root, 0o700)
    try:

        host_targets = []
        if include_tactical_host:
            host_targets.extend(TACTICAL_RESTORE_HOST_PATHS)
        if include_tec_tac:
            host_targets.extend(_tec_tac_restore_host_paths(config))
        host_paths = _snapshot_host_paths(root, host_targets) if host_targets else []

        databases = []
        if include_databases:
            for name in ("tacticalrmm", "meshcentral"):
                exists = _postgres_query("SELECT 1 FROM pg_database WHERE datname='" + name + "'") == "1"
                if not exists:
                    if name == "tacticalrmm":
                        raise RuntimeError("pre-restore snapshot refused: tacticalrmm database is missing")
                    continue
                owner = _postgres_query("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='" + name + "'")
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", owner or ""):
                    raise RuntimeError(f"pre-restore snapshot refused: invalid owner for {name}")
                dump = root / f"{name}.dump"
                _run_to_file(["runuser", "-u", "postgres", "--", "pg_dump", "-Fc", "-d", name], dump, timeout=2 * 60 * 60)
                os.chown(dump, 0, 0); os.chmod(dump, 0o600)
                databases.append({"name": name, "owner": owner, "dump": str(dump), "sha256": sha256_file(dump)})
        snapshot = {
            "root": str(root),
            "created_at": now(),
            "databases": databases,
            "host_paths": host_paths,
            "service_state": capture_restore_service_state(),
        }
        atomic_json(root / "snapshot.json", snapshot, mode=0o600)
        os.chown(root / "snapshot.json", 0, 0)
        log.write(
            f"[TEC-TAC-BACKUP] created root-only pre-restore snapshot databases={len(databases)} host_paths={len(host_paths)}\n"
        )
        return snapshot
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise

def rollback_failed_restore(config, moved_root, snapshot, log, *, restore_tactical_tree=True):
    tactical_root = Path(config["TACTICAL_ROOT"])
    snapshot_root = Path(snapshot["root"])
    result = {
        "rollback_performed": False,
        "rollback_tree_restored": False,
        "rollback_host_paths_restored": False,
        "rollback_databases": [],
        "rollback_error": None,
    }
    try:
        service_stop_for_restore(log)
        # Keep the failed restored tree on the Tactical filesystem.  The
        # pre-restore snapshot root may live on a different mount; moving
        # /rmm into it with os.replace() can fail with EXDEV precisely when
        # rollback is needed.  A sibling quarantine path guarantees that both
        # rollback renames stay on the same filesystem as TACTICAL_ROOT.
        failed_root = tactical_root.with_name(
            tactical_root.name + f".tectac-failed-restore-{stamp()}"
        )
        tree_rollback_error = None
        if restore_tactical_tree:
            try:
                if tactical_root.exists():
                    if failed_root.exists(): shutil.rmtree(failed_root, ignore_errors=True)
                    os.replace(tactical_root, failed_root)
                if moved_root and Path(moved_root).exists():
                    os.replace(Path(moved_root), tactical_root)
                    result["rollback_tree_restored"] = True
                elif not tactical_root.exists():
                    raise RuntimeError("original Tactical tree is unavailable for rollback")
            except BaseException as exc:
                # M4: database rollback is an independent recovery phase.  A
                # missing/unrestorable Tactical tree must not prevent the
                # pre-restore PostgreSQL dumps from being replayed.  Preserve
                # the tree failure and report it after host/database recovery.
                tree_rollback_error = exc
                log.write(
                    "[TEC-TAC-BACKUP] CRITICAL Tactical tree rollback failed; "
                    f"continuing host/database rollback: {exc.__class__.__name__}: {exc}\n"
                )

        _restore_host_paths(snapshot, log)
        result["rollback_host_paths_restored"] = True

        if snapshot.get("databases"):
            subprocess.run(["systemctl", "start", "postgresql"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for row in snapshot.get("databases") or []:
            name = str(row["name"]); owner = str(row["owner"]); dump = Path(row["dump"])
            ensure_regular(dump)
            if sha256_file(dump) != row.get("sha256"):
                raise RuntimeError(f"pre-restore database snapshot hash mismatch: {name}")
            _postgres_query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='" + name + "' AND pid <> pg_backend_pid()")
            subprocess.run(["runuser", "-u", "postgres", "--", "dropdb", "--if-exists", name], check=True, timeout=300)
            subprocess.run(["runuser", "-u", "postgres", "--", "createdb", "-O", owner, name], check=True, timeout=300)
            proc = subprocess.run(["runuser", "-u", "postgres", "--", "pg_restore", "--exit-on-error", "-d", name, str(dump)], timeout=2 * 60 * 60)
            if proc.returncode:
                raise RuntimeError(f"database rollback failed: {name}")
            result["rollback_databases"].append(name)
        if tree_rollback_error is not None:
            raise RuntimeError(
                "Tactical tree rollback failed after host/database rollback: "
                f"{tree_rollback_error.__class__.__name__}: {tree_rollback_error}"
            )
        service_start_after_restore(log, snapshot.get("service_state"))
        verify_tactical_runtime(config, log)
        if restore_tactical_tree and failed_root.exists(): shutil.rmtree(failed_root, ignore_errors=True)
        result["rollback_performed"] = True
        log.write("[TEC-TAC-BACKUP] failed restore rolled back to the original host/Tactical/database state\n")
    except BaseException as exc:
        result["rollback_error"] = f"{exc.__class__.__name__}: {exc}"
        log.write(f"[TEC-TAC-BACKUP] CRITICAL rollback failure: {result['rollback_error']}\n")
        try: service_start_after_restore(log, snapshot.get("service_state"))
        except Exception: pass
    return result


def verify_tactical_runtime(config, log):
    run_logged(["nginx","-t"],log,timeout=60)
    standard_ui=Path("/var/www/rmm/dist/index.html")
    if not standard_ui.is_file():
        raise RuntimeError(f"standard Tactical UI verification failed: {standard_ui} is missing")
    tactical_python=Path(config["TACTICAL_PYTHON"]); manage=Path(config["TACTICAL_BACKEND_ROOT"])/"manage.py"
    if tactical_python.is_file() and manage.is_file():
        run_logged([str(tactical_python),str(manage),"check"],log,cwd=str(manage.parent),timeout=300,user=config["TACTICAL_USER"])
    for service in ("rmm","celery","celerybeat","nginx"):
        if subprocess.run(["systemctl","is-active","--quiet",service]).returncode:
            raise RuntimeError(f"post-restore Tactical service verification failed: {service}")


def _clear_tec_tac_restore_roots(config, log):
    candidates = [
        Path(config["TEC_TAC_ROOT"]),
        Path(config["TEC_TAC_FRAMEWORK_SOURCE"]),
        Path(config["TEC_TAC_UI_SOURCE"]),
        Path("/opt/tec-tac-ui"),
    ]
    tactical_root = Path(config["TACTICAL_ROOT"]).resolve(strict=False)
    unique = []
    for candidate in candidates:
        if not candidate.is_absolute():
            raise RuntimeError(f"unsafe relative Tec-Tac restore root: {candidate}")
        # A privileged restore must never follow a configurable root symlink.
        # Clearing the resolved target would turn a root-owned configuration
        # mistake into arbitrary tree deletion.
        if candidate.is_symlink():
            raise RuntimeError(f"unsafe symlinked Tec-Tac restore root: {candidate}")
        resolved = candidate.resolve(strict=False)
        if (
            resolved == Path("/")
            or resolved == tactical_root
            or resolved in tactical_root.parents
            or tactical_root in resolved.parents
        ):
            raise RuntimeError(f"unsafe Tec-Tac restore root: {candidate}")
        if any(resolved == prior or resolved.is_relative_to(prior) for prior, _ in unique):
            continue
        unique = [(prior, original) for prior, original in unique if not prior.is_relative_to(resolved)]
        unique.append((resolved, candidate))
    for resolved, path in sorted(unique, key=lambda value: len(value[0].parts), reverse=True):
        if path.is_symlink():
            raise RuntimeError(f"Tec-Tac restore root changed to a symlink: {path}")
        if path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
        log.write(f"[TEC-TAC-BACKUP] cleared restore root before extraction: {path}\n")


SYSTEM_UPDATE_HELPER = Path("/usr/local/sbin/tec-tac-system-update")


def _snapshot_restore_installer_helper(dest_dir: Path) -> Path:
    """Copy the installed root system update helper into a root-only folder (1.17.98).

    The link and the file it names must be root-owned and not group/world writable. The copy is what runs, so the restored
    Framework installer, which installs its own helper, cannot change the code that stages and verifies the UI afterwards.
    """
    if SYSTEM_UPDATE_HELPER.exists() and not SYSTEM_UPDATE_HELPER.is_symlink():
        real = SYSTEM_UPDATE_HELPER
    else:
        real = SYSTEM_UPDATE_HELPER.resolve(strict=True)
    for path in (real, real.parent):
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError(f"system update helper {path} must be root-owned and not group/world writable")
    os.chmod(dest_dir, 0o700)
    copy = dest_dir / "system-update-helper.py"
    with real.open("rb") as source, open(copy, "xb") as target:
        shutil.copyfileobj(source, target)
    os.chmod(copy, 0o700)
    return copy


def _run_restored_installer(helper: Path, component: str, log, expected=None):
    # 1.17.98: the version the restored tree must be signed for comes from the backup's manifest, not from the restored checkout.
    args = [sys.executable, "-I", str(helper), "--install-restored", component]
    if expected and _VERSION_TEXT.fullmatch(str(expected)):
        args.append(str(expected))
    run_logged(args, log, timeout=2*60*60)


def run_post_restore_tec_tac(config, component_meta, component_archive, log, *, security_snapshot=None, actor="restore", source_installation_id=None):
    # Destination paths and executable installers are chosen exclusively from
    # the root-owned local config. Manifest paths are descriptive metadata and
    # can never redirect a privileged restore.
    _clear_tec_tac_restore_roots(config, log)
    safe_extract_payload_tar(component_archive, config=config)
    if security_snapshot:
        _merge_restore_security_state(
            security_snapshot, actor=actor, log=log, source_installation_id=source_installation_id
        )
    framework_source=Path(config["TEC_TAC_FRAMEWORK_SOURCE"])
    ui_source=Path(config["TEC_TAC_UI_SOURCE"])
    backend_installer=framework_source/"install.sh"
    if not backend_installer.is_file():
        raise RuntimeError(f"restored Tec-Tac framework installer not found at {backend_installer}")
    # 1.17.98: root never runs an installer straight from a restored source checkout, which belongs to the Tactical account.
    # The system update helper stages each component in a root-only folder, checks it against its signed release manifest
    # with the privileged verifier, and only then runs its installer from that copy. A changed install.sh stops the restore
    # before any installer runs. The helper is copied first: the restored Framework installer replaces the installed one.
    helper_dir=Path(tempfile.mkdtemp(prefix=".tt-restore-installer-"))
    try:
        helper=_snapshot_restore_installer_helper(helper_dir)
        meta=component_meta or {}
        _run_restored_installer(helper,"framework",log,meta.get("framework_version"))
        ui_installer=ui_source/"scripts"/"install.sh"
        if ui_installer.is_file(): _run_restored_installer(helper,"ui",log,meta.get("ui_version"))
    finally:
        shutil.rmtree(helper_dir,ignore_errors=True)
    run_logged(["nginx","-t"],log,timeout=60)
    subprocess.run(["systemctl","reload","nginx"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    tactical_python=Path(config["TACTICAL_PYTHON"]); manage=Path(config["TACTICAL_BACKEND_ROOT"])/"manage.py"
    if tactical_python.is_file() and manage.is_file():
        run_logged([str(tactical_python),str(manage),"check"],log,cwd=str(manage.parent),timeout=300,user=config["TACTICAL_USER"])
        route_probe="from django.urls import reverse; p=reverse('tec-tac-ui-context'); assert p.startswith('/api/tfd/'), p; print(p)"
        run_logged([str(tactical_python),str(manage),"shell","-c",route_probe],log,cwd=str(manage.parent),timeout=300,user=config["TACTICAL_USER"])
    ui_root=Path(config.get("TEC_TAC_UI_DEPLOY_ROOT") or "/var/lib/tec-tac/ui/tec-tac")
    if not (ui_root/"index.html").is_file(): raise RuntimeError(f"post-restore Tec-Tac UI verification failed: {ui_root/'index.html'} is missing")
    verify_tactical_runtime(config,log)
    return _verify_restored_core_version(config, component_meta, log)



VALIDATE_RESTORE_STATUSES = {"passed", "warning", "failed", "not_applicable", "not_run"}


def _vr_section():
    return {"status": "not_run", "checks": []}


def _vr_check(report, section, check_id, label, status, detail=""):
    if status not in VALIDATE_RESTORE_STATUSES:
        status = "failed"
    sec = report["sections"][section]
    sec["checks"].append({
        "id": check_id, "label": label, "status": status, "detail": str(detail or ""),
        "overrideable": bool(check_id in OVERRIDEABLE_RESTORE_CHECKS and section == "target"),
        "overridden": False,
    })
    ranks = {"failed": 5, "warning": 4, "passed": 3, "not_run": 2, "not_applicable": 1}
    current = sec.get("status", "not_run")
    if ranks[status] > ranks.get(current, 0):
        sec["status"] = status
    if status == "failed":
        report["errors"].append(str(detail or label))
    elif status == "warning":
        report["warnings"].append(str(detail or label))


def _vr_new(request, name):
    return {
        "ok": False,
        "artifact_valid": False,
        "target_ready": False,
        "restore_mode": str(request.get("restore_mode") or ""),
        "backup_ref": str(request.get("backup_ref") or ""),
        "archive_name": name,
        "format_version": None,
        "legacy": False,
        "validated_at": now(),
        "staged_bytes": 0,
        "compatibility_baseline": {"tactical_backup_script": "34, 35", "tactical_restore_script": "67, 68"},
        "sections": {key: _vr_section() for key in ("source", "bundle", "tactical", "tec_tac", "target")},
        "warnings": [],
        "errors": [],
    }


def _mutation_active(config):
    try:
        lock = acquire_lock(config)
    except RuntimeError:
        return True
    else:
        lock.close()
        return False


def _os_release():
    values = {}
    path = Path("/etc/os-release")
    if path.is_file():
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in raw:
                continue
            k, v = raw.split("=", 1)
            values[k] = v.strip().strip('"')
    return values


def validate_target_preflight(config, report, mode, staged_bytes, *, mutation_lock_held=False):
    target = report["sections"]["target"]
    target["status"] = "passed"
    if mutation_lock_held:
        _vr_check(report, "target", "target.mutation_lock", "Backup/restore mutation", "passed", "This restore job owns the Core mutation lock.")
    elif _mutation_active(config):
        _vr_check(report, "target", "target.mutation_lock", "Backup/restore mutation", "failed", "another Core server backup/restore mutation is active")
    else:
        _vr_check(report, "target", "target.mutation_lock", "Backup/restore mutation", "passed", "No destructive backup/restore mutation is active.")

    arch = platform.machine().lower()
    if mode in {"full", "tactical"}:
        _vr_check(report, "target", "target.arch", "CPU architecture", "passed" if arch in {"x86_64", "aarch64"} else "failed", arch)
        osr = _os_release(); os_id = str(osr.get("ID") or "").lower(); ver = str(osr.get("VERSION_ID") or "")
        # 1.17.110: the supported systems follow the restore.sh installed here (v67: Debian 11/12, Ubuntu 22.04; v68: Debian 13,
        # Ubuntu 26.04). An unchecked restore.sh fails its own check, which no override can accept.
        restore_version, profile = _installed_tactical_restore_profile(config)
        if profile is None:
            _vr_check(report, "target", "target.restore_script", "Tactical restore script", "failed",
                      f"Tactical restore.sh v{restore_version or 'unknown'} is not a version Core has checked ({_known_restore_versions_text()}). Update Tec-Tac Core first.")
            supported = False
        else:
            _vr_check(report, "target", "target.restore_script", "Tactical restore script", "passed",
                      f"restore.sh v{restore_version} (Tactical {profile['tactical']}) supports Debian {', '.join(profile['debian'])} and Ubuntu {', '.join(profile['ubuntu'])}.")
            supported = (os_id == "debian" and ver.split(".")[0] in profile["debian"]) or (os_id == "ubuntu" and ver in profile["ubuntu"])
        _vr_check(report, "target", "target.os", "Operating system", "passed" if supported else "failed", f"{os_id or 'unknown'} {ver or 'unknown'}")
        mem_kb = 0
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_kb = int(line.split()[1]); break
        except Exception:
            pass
        _vr_check(report, "target", "target.memory", "System memory", "passed" if mem_kb >= 3627528 else "failed", f"{mem_kb} KiB detected; Tactical restore baseline requires at least 3627528 KiB")
    else:
        _vr_check(report, "target", "target.arch", "CPU architecture", "not_applicable", "Tactical restore.sh is not used for Tec-Tac-only recovery.")
        _vr_check(report, "target", "target.os", "Operating system", "not_applicable", "Tactical restore.sh is not used for Tec-Tac-only recovery.")
        _vr_check(report, "target", "target.memory", "System memory", "not_applicable", "Tactical restore.sh minimum is not applied to Tec-Tac-only recovery.")

    rs = roots(config)
    try:
        usage = shutil.disk_usage(rs["staging"])
        # Conservative read-only estimate: staged bundle + extracted selected
        # components + one additional copy/safety margin, plus the host paths
        # that will be copied into the pre-restore rollback snapshot.
        host_snapshot_bytes = _preflight_host_snapshot_bytes(config, mode)
        database_snapshot_bytes = _preflight_database_snapshot_bytes(mode)
        required = max(2 * 1024**3, int(staged_bytes) * 3 + host_snapshot_bytes + database_snapshot_bytes)
        _vr_check(
            report, "target", "target.disk", "Staging free space",
            "passed" if usage.free >= required else "failed",
            f"free={usage.free} required_estimate={required} host_snapshot_estimate={host_snapshot_bytes} database_snapshot_estimate={database_snapshot_bytes}",
        )
    except Exception as exc:
        _vr_check(report, "target", "target.disk", "Staging free space", "failed", str(exc))

    required_tools = ["tar", "gzip"]
    if mode in {"full", "tactical"}:
        required_tools += [TRUSTED_BASH, "runuser", "systemctl", "curl", "wget", "git"]
    if mode in {"full", "tec_tac"}:
        required_tools += ["nginx"]
    missing = sorted(tool for tool in set(required_tools) if shutil.which(tool) is None)
    _vr_check(report, "target", "target.tools", "Required executables", "passed" if not missing else "failed", "all required executables found" if not missing else "missing: " + ", ".join(missing))

    if mode in {"full", "tactical"}:
        hosts = ["github.com", "deb.nodesource.com", "apt.postgresql.org"]
        failed = []
        for host in hosts:
            try:
                socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            except OSError:
                failed.append(host)
        _vr_check(report, "target", "target.dns", "Restore dependency DNS", "passed" if not failed else "failed", "DNS resolution available" if not failed else "unable to resolve: " + ", ".join(failed))
    else:
        _vr_check(report, "target", "target.dns", "Restore dependency DNS", "not_applicable", "Tactical package/bootstrap restore is not used.")

    if mode in {"full", "tactical"}:
        try:
            _, _, user, _ = tactical_identity(config)
            _vr_check(report, "target", "target.user", "Tactical restore user", "passed", user)
        except Exception as exc:
            _vr_check(report, "target", "target.user", "Tactical restore user", "failed", str(exc))
    else:
        tactical_root = Path(config["TACTICAL_ROOT"])
        healthy = (tactical_root / "api" / "tacticalrmm").exists()
        _vr_check(report, "target", "target.tactical_present", "Existing Tactical installation", "passed" if healthy else "failed", str(tactical_root))


def _find_vr_check(report, check_id):
    for section_name, section in (report.get("sections") or {}).items():
        for check in section.get("checks") or []:
            if check.get("id") == check_id:
                return section_name, check
    return None, None


def _recompute_vr_section(report, section_name):
    section = report["sections"][section_name]
    checks = section.get("checks") or []
    if not checks:
        section["status"] = "not_run"
        return
    effective = []
    for check in checks:
        status = check.get("status")
        if status == "failed" and check.get("overridden"):
            status = "warning"
        effective.append(status)
    if "failed" in effective:
        section["status"] = "failed"
    elif "warning" in effective:
        section["status"] = "warning"
    elif "passed" in effective:
        section["status"] = "passed"
    elif "not_run" in effective:
        section["status"] = "not_run"
    else:
        section["status"] = "not_applicable"


def _override_fingerprint(backup_ref, restore_mode, check_id, detail):
    payload = {
        "backup_ref": str(backup_ref or ""),
        "restore_mode": str(restore_mode or ""),
        "check_id": str(check_id or ""),
        "original_detail": str(detail or ""),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _persist_restore_override(config, job, report, check_id, check):
    requested_by = str((job.get("context") or {}).get("requested_by") or "").strip()
    if not requested_by:
        raise RuntimeError("restore override acceptance requires context.requested_by for audit")
    audit_id = str(uuid.uuid4())
    record = {
        "id": audit_id,
        "accepted_by": requested_by,
        "accepted_at": now(),
        "backup_ref": str(report.get("backup_ref") or ""),
        "restore_mode": str(report.get("restore_mode") or ""),
        "check_id": check_id,
        "original_status": "failed",
        "original_detail": str(check.get("detail") or ""),
        "fingerprint": _override_fingerprint(report.get("backup_ref"), report.get("restore_mode"), check_id, check.get("detail")),
        "validation_job_id": str(job.get("id") or ""),
        "source_module": (job.get("context") or {}).get("source_module"),
        "source_action": (job.get("context") or {}).get("source_action"),
        "source_run_id": (job.get("context") or {}).get("source_run_id"),
    }
    target = roots(config)["overrides"] / f"{audit_id}.json"
    atomic_json(target, record, mode=0o640)
    _, gid, _, _ = tactical_identity(config)
    os.chown(target, 0, gid)
    return record


def _accept_validation_overrides(config, job, report, requested):
    accepted = {}
    for check_id in requested:
        if check_id not in OVERRIDEABLE_RESTORE_CHECKS:
            raise RuntimeError(f"restore check is not overrideable: {check_id}")
        section_name, check = _find_vr_check(report, check_id)
        if section_name != "target" or check is None:
            raise RuntimeError(f"restore override check was not produced by validation: {check_id}")
        if check.get("status") != "failed":
            raise RuntimeError(f"restore override may only be accepted for a failed check: {check_id}")
        record = _persist_restore_override(config, job, report, check_id, check)
        check["overridden"] = True
        check["override_audit_id"] = record["id"]
        accepted[check_id] = record["id"]
        detail = str(check.get("detail") or "")
        try:
            report["errors"].remove(detail)
        except ValueError:
            pass
        report["warnings"].append(f"{check_id} failed but was explicitly overridden by {record['accepted_by']} (audit {record['id']})")
        _recompute_vr_section(report, section_name)
    report["accepted_overrides"] = accepted
    return accepted


def _authorize_restore_overrides(config, report, supplied):
    authorized = {}
    for check_id, audit_id in supplied.items():
        if check_id not in OVERRIDEABLE_RESTORE_CHECKS:
            raise RuntimeError(f"restore check is not overrideable: {check_id}")
        try:
            uuid.UUID(str(audit_id))
        except ValueError as exc:
            raise RuntimeError(f"invalid restore override audit id for {check_id}") from exc
        section_name, check = _find_vr_check(report, check_id)
        if section_name != "target" or check is None or check.get("status") != "failed":
            raise RuntimeError(f"restore override does not match a current failed check: {check_id}")
        path = roots(config)["overrides"] / f"{audit_id}.json"
        if not path.is_file():
            raise RuntimeError(f"restore override audit record was not found: {check_id}")
        record = json.loads(path.read_text(encoding="utf-8"))
        expected = _override_fingerprint(report.get("backup_ref"), report.get("restore_mode"), check_id, check.get("detail"))
        if record.get("fingerprint") != expected:
            raise RuntimeError(f"restore override is stale or belongs to a different backup/mode/check: {check_id}")
        if record.get("backup_ref") != report.get("backup_ref") or record.get("restore_mode") != report.get("restore_mode") or record.get("check_id") != check_id:
            raise RuntimeError(f"restore override audit binding mismatch: {check_id}")
        check["overridden"] = True
        check["override_audit_id"] = str(audit_id)
        authorized[check_id] = str(audit_id)
        detail = str(check.get("detail") or "")
        try:
            report["errors"].remove(detail)
        except ValueError:
            pass
        report["warnings"].append(f"{check_id} failed but authorized override audit {audit_id} is being honoured for restore execution")
        _recompute_vr_section(report, section_name)
    report["accepted_overrides"] = authorized
    return authorized


def _target_effectively_ready(report):
    for check in report["sections"]["target"].get("checks") or []:
        if check.get("status") == "failed" and not check.get("overridden"):
            return False
    return True


def operation_validate_restore(config, job, log):
    request = job["request"]
    dest_id, name = parse_backup_ref(request.get("backup_ref"))
    mode = str(request.get("restore_mode") or "").strip().lower()
    destination = request.get("destination")
    report = _vr_new(request, name)
    if destination is None:
        if dest_id not in {"local", "0", "native"}:
            _vr_check(report, "source", "source.destination", "Backup destination", "failed", "destination configuration is required for this backup_ref")
            return report
        destination = {"id": dest_id, "type": "local", "name": "Tactical local backups", "path": "/rmmbackups"}
    try:
        destination = validate_destination(destination, config)
        if destination["id"] != dest_id:
            raise RuntimeError("backup_ref destination id does not match supplied destination")
        _vr_check(report, "source", "source.destination", "Backup destination", "passed", f"{destination['type']}:{destination['id']}")
    except Exception as exc:
        _vr_check(report, "source", "source.destination", "Backup destination", "failed", str(exc))
        return report

    rs = roots(config)
    stage = rs["staging"] / f"validate-restore-{job['id']}"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True, exist_ok=True)
    downloaded = stage / name
    try:
        try:
            metadata = download_destination(config, destination, name, downloaded, log)
            ensure_regular(downloaded, max_bytes=max_backup_bytes(config))
            report["staged_bytes"] = downloaded.stat().st_size
            _vr_check(report, "source", "source.object", "Recovery object", "passed", "Recovery object copied to protected validation staging.")
            if metadata:
                if not isinstance(metadata, dict):
                    raise RuntimeError("backup sidecar metadata is invalid")
                if metadata.get("size_bytes") is not None and int(metadata.get("size_bytes")) != downloaded.stat().st_size:
                    raise RuntimeError("recovery object size does not match sidecar metadata")
                if metadata.get("sha256") and str(metadata["sha256"]).lower() != sha256_file(downloaded).lower():
                    raise RuntimeError("recovery object SHA-256 does not match sidecar metadata")
                _vr_check(report, "source", "source.sidecar", "Sidecar metadata", "passed", "Sidecar structure/size/hash accepted.")
            else:
                _vr_check(report, "source", "source.sidecar", "Sidecar metadata", "warning", "No sidecar metadata was available; artifact integrity will be established from the recovery object itself.")
            archive_verification = verify_archive_hash_companion(config, destination, name, downloaded, log)
            report["archive_verification"] = archive_verification
            if archive_verification.get("status") == "verified":
                _vr_check(report, "source", "source.sha256", "Archive SHA-256 companion", "passed", "Adjacent SHA-256 companion matches the recovery archive.")
            else:
                _vr_check(report, "source", "source.sha256", "Archive SHA-256 companion", "warning", "No SHA-256 companion was found; this older backup remains restorable but is not externally verified.")
        except Exception as exc:
            _vr_check(report, "source", "source.object", "Recovery object", "failed", str(exc))
            return report

        if LEGACY_ARCHIVE_RE.fullmatch(name):
            report["format_version"] = 1; report["legacy"] = True
            if mode != "tactical":
                _vr_check(report, "bundle", "bundle.mode", "Recovery mode", "failed", "legacy Tactical archives support only tactical restore mode")
            else:
                _vr_check(report, "bundle", "bundle.legacy", "Legacy Tactical archive", "passed", "Native Tactical archive selected for Tactical-only validation.")
                try:
                    validate_tactical_native_archive(downloaded)
                    _vr_check(report, "tactical", "tactical.compatibility", "Tactical restore compatibility", "passed", "Validated against backup.sh v34/v35 / restore.sh v67/v68 compatibility baseline.")
                except Exception as exc:
                    _vr_check(report, "tactical", "tactical.compatibility", "Tactical restore compatibility", "failed", str(exc))
            _vr_check(report, "tec_tac", "tec_tac.component", "Tec-Tac component", "not_applicable", "Legacy native Tactical archive has no independent Tec-Tac component.")
        else:
            try:
                manifest, extracted = validate_recovery_bundle(downloaded, mode, stage, validate_components=False, config=config, allow_untrusted_signer=True)
                report["format_version"] = int(manifest.get("format_version") or 0)
                report["legacy"] = False
                _vr_check(report, "bundle", "bundle.structure", "Recovery bundle structure", "passed", "Manifest, checksums and selected component hash/size are valid.")
                report["source_identity"] = {
                    "installation_id": manifest.get("installation_id"),
                    "server_name": manifest.get("server_name"),
                    "created_at": manifest.get("created_at"),
                    "core_version": (((manifest.get("components") or {}).get("tec_tac") or {}).get("framework_version")),
                }
                if manifest.get("legacy_signature"):
                    report["legacy_signature"] = manifest.get("legacy_signature")
                report["version_transition"] = _restore_version_transition(config, manifest)
                if report["version_transition"].get("is_core_downgrade"):
                    report["warnings"].append(report["version_transition"]["notice"])
            except Exception as exc:
                _vr_check(report, "bundle", "bundle.structure", "Recovery bundle structure", "failed", str(exc))
                manifest = {}; extracted = {}

            if "tactical" in extracted:
                try:
                    validate_tactical_native_archive(extracted["tactical"])
                    _vr_check(report, "tactical", "tactical.compatibility", "Tactical restore compatibility", "passed", "Native Tactical component is safe/readable and compatible with backup.sh v34/v35 / restore.sh v67/v68 requirements.")
                except Exception as exc:
                    _vr_check(report, "tactical", "tactical.compatibility", "Tactical restore compatibility", "failed", str(exc))
            else:
                _vr_check(report, "tactical", "tactical.component", "Tactical component", "not_applicable" if mode == "tec_tac" else "not_run", "Tactical component is not selected by this recovery mode.")

            if "tec_tac" in extracted:
                try:
                    validate_tec_tac_component(extracted["tec_tac"], (manifest.get("components") or {}).get("tec_tac") or {}, config=config)
                    _vr_check(report, "tec_tac", "tec_tac.component", "Tec-Tac recovery component", "passed", "Tec-Tac component is safe/readable and contains required payload classes.")
                except Exception as exc:
                    _vr_check(report, "tec_tac", "tec_tac.component", "Tec-Tac recovery component", "failed", str(exc))
            else:
                _vr_check(report, "tec_tac", "tec_tac.component", "Tec-Tac component", "not_applicable" if mode == "tactical" else "not_run", "Tec-Tac component is not selected by this recovery mode.")

        artifact_sections = ["bundle"] + (["tactical"] if mode in {"full", "tactical"} else []) + (["tec_tac"] if mode in {"full", "tec_tac"} else [])
        report["artifact_valid"] = all(report["sections"][name]["status"] not in {"failed", "not_run"} for name in artifact_sections)
        validate_target_preflight(config, report, mode, report["staged_bytes"])
        requested_overrides = request.get("overrides") or []
        if requested_overrides:
            _accept_validation_overrides(config, job, report, requested_overrides)
        else:
            report["accepted_overrides"] = {}
        report["target_ready"] = _target_effectively_ready(report)
        report["ok"] = bool(report["artifact_valid"] and report["target_ready"])
        report["validated_at"] = now()
        log.write(f"[TEC-TAC-BACKUP] non-destructive restore validation completed mode={mode} artifact_valid={report['artifact_valid']} target_ready={report['target_ready']}\n")
        return report
    finally:
        try:
            shutil.rmtree(stage)
        except Exception as exc:
            # The operation never expands cleanup scope beyond its job-owned
            # validation staging directory.
            report["warnings"].append(f"validation staging cleanup failed: {exc}")


def _script_version_from_text(text: str):
    match = re.search(r'^SCRIPT_VERSION=["\']?([0-9]+)["\']?\s*$', text, re.MULTILINE)
    return match.group(1) if match else None


def _tactical_script_version(path: Path):
    """Read SCRIPT_VERSION from a Tactical shell script without following a link (1.17.110)."""
    try:
        st = path.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        text = handle.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
    return _script_version_from_text(text)


def _known_restore_versions_text():
    return " or ".join(f"v{v} (Tactical {p['tactical']})" for v, p in TACTICAL_RESTORE_PROFILES.items())


def _known_backup_versions_text():
    return " or ".join(f"v{v}" for v in TACTICAL_BACKUP_WORKSPACE_MODES)


def _installed_tactical_restore_profile(config):
    """Return (version, profile) for the restore.sh installed on this server; profile is None when Core has not checked it."""
    version = _tactical_script_version(Path(config["TACTICAL_ROOT"]) / "restore.sh")
    return version, TACTICAL_RESTORE_PROFILES.get(version or "")


def _prepare_tactical_restore_script(source: Path, staged: Path, *, os_override_audit_id: str | None, log):
    """Prepare restore.sh before any destructive restore step.

    No override means an exact byte-for-byte copy. An authorized target.os
    override removes only the inspected Tactical v67 or v68 support rejection while
    retaining the real lsb_release-derived identity and codename variables.
    """
    ensure_regular(source)
    raw = source.read_bytes()
    # 1.17.110: Core runs only a restore.sh it has checked (v67 for Tactical 1.5.2, v68 for Tactical 1.6.1), with or without an
    # override. A newer or unknown script is refused before anything destructive happens.
    found = _script_version_from_text(raw.decode("utf-8", errors="replace"))
    if found not in TACTICAL_RESTORE_PROFILES:
        raise RuntimeError(
            f"Tactical restore.sh v{found or 'unknown'} is not a version Core has checked "
            f"({_known_restore_versions_text()}); refusing to restore. Update Tec-Tac Core first."
        )
    if not os_override_audit_id:
        staged.write_bytes(raw)
        os.chmod(staged, 0o755)
        return {"adjusted": False, "baseline": None, "audit_id": None}

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError("Tactical restore.sh is not UTF-8; refusing target.os override patch") from exc

    version = _script_version_from_text(text)
    profile = TACTICAL_RESTORE_PROFILES.get(version or "")
    if profile is None:
        raise RuntimeError(
            f"target.os override is bound to Tactical restore.sh {_known_restore_versions_text()}; "
            f"found {version or 'unknown'}"
        )
    if text.count(profile["os_gate"]) != 1:
        raise RuntimeError(
            f"Tactical restore.sh v{version} OS-support gate did not match the inspected baseline exactly; "
            "refusing to prepare an override-aware restore script"
        )

    replacement = (
        '# TEC-TAC: Tactical OS support rejection bypassed under an authorized target.os override.\n'
        'printf >&2 "${YELLOW}Tec-Tac: continuing under authorized target.os restore override.${NC}\\n"\n'
    )
    patched = text.replace(profile["os_gate"], replacement, 1)
    if patched == text or 'osname=$(lsb_release -si)' not in patched or 'codename=$(lsb_release -sc)' not in patched:
        raise RuntimeError("Unable to prove safe target.os override patch while preserving real OS identity")
    staged.write_text(patched, encoding="utf-8")
    os.chmod(staged, 0o755)
    log.write(
        f"[TEC-TAC-BACKUP] staged Tactical restore.sh v{version} adjusted only for target.os "
        f"under authorized override audit {os_override_audit_id}\n"
    )
    return {"adjusted": True, "baseline": version, "audit_id": str(os_override_audit_id)}


def operation_restore_backup(config, job, log):
    request=job["request"]
    dest_id,name=parse_backup_ref(request.get("backup_ref"))
    destination=request.get("destination")
    mode=str(request.get("restore_mode") or "").strip().lower()
    if mode not in {"full","tactical","tec_tac"}: raise RuntimeError("restore_mode must be full, tactical, or tec_tac")
    if destination is None:
        if dest_id not in {"local","0","native"}: raise RuntimeError("destination configuration is required for this backup_ref")
        destination={"id":dest_id,"type":"local","name":"Tactical local backups","path":"/rmmbackups"}
    destination=validate_destination(destination,config)
    if destination["id"]!=dest_id: raise RuntimeError("backup_ref destination id does not match supplied destination")

    lock=acquire_lock(config)
    rs=roots(config); stage=rs["staging"]/f"restore-{job['id']}"
    shutil.rmtree(stage,ignore_errors=True); stage.mkdir(parents=True,exist_ok=True)
    downloaded=stage/name
    try:
        metadata=download_destination(config,destination,name,downloaded,log)
        ensure_regular(downloaded,max_bytes=max_backup_bytes(config))
        if metadata:
            if int(metadata.get("size_bytes",-1))!=downloaded.stat().st_size: raise RuntimeError("restore artifact size does not match backup metadata")
            if metadata.get("sha256") and str(metadata["sha256"]).lower()!=sha256_file(downloaded).lower(): raise RuntimeError("restore artifact SHA-256 does not match backup metadata")
        archive_verification=verify_archive_hash_companion(config,destination,name,downloaded,log)
        if archive_verification.get("status") == "not_verified":
            _append_recovery_audit("restore_archive_not_verified", actor=(job.get("context") or {}).get("requested_by") or "unknown", backup_ref=request.get("backup_ref"), reason=archive_verification.get("reason"))

        if LEGACY_ARCHIVE_RE.fullmatch(name):
            if mode!="tactical": raise RuntimeError("legacy Tactical archives support only tactical restore mode")
            validate_tactical_native_archive(downloaded)
            manifest={"format_version":1,"legacy":True,"components":{"tactical":{"included":True}},"recovery_modes":["tactical"]}
            extracted={"tactical":downloaded}
        else:
            manifest,extracted=validate_recovery_bundle(downloaded,mode,stage,config=config)
            transition = _restore_version_transition(config, manifest)
            job["version_transition"] = transition
            if transition.get("is_core_downgrade"):
                log.write(f"[TEC-TAC-BACKUP] NOTICE {transition['notice']}\n")
                _append_recovery_audit("core_version_restore", actor=(job.get("context") or {}).get("requested_by") or "unknown", **transition)

        # Destructive restore must enforce the same target-readiness policy as
        # non-destructive validation. A persisted override token can waive only
        # a specifically allow-listed target check; artifact validation above is
        # never overrideable.
        preflight = _vr_new(request, name)
        preflight["artifact_valid"] = True
        preflight["staged_bytes"] = downloaded.stat().st_size
        validate_target_preflight(config, preflight, mode, preflight["staged_bytes"], mutation_lock_held=True)
        supplied_overrides = request.get("overrides") or {}
        if supplied_overrides:
            _authorize_restore_overrides(config, preflight, supplied_overrides)
        else:
            preflight["accepted_overrides"] = {}
        preflight["target_ready"] = _target_effectively_ready(preflight)
        preflight["ok"] = bool(preflight["artifact_valid"] and preflight["target_ready"])
        if not preflight["target_ready"]:
            raise OperationFailed("Restore target preflight failed; resolve or explicitly override eligible checks before destructive restore.", result=preflight)
        job["restore_preflight"] = preflight
        atomic_json(job_path(job["id"],config),job)

        job["stage"]="restore-prepared"; atomic_json(job_path(job["id"],config),job)
        if mode in {"full", "tec_tac"}:
            # 1.18.4: these modes install Tec-Tac components, so exclude System Update, module jobs and the UI sync publish
            # first. Busy refuses here, before any snapshot, service stop or file move.
            acquire_lifecycle_lock()
        security_snapshot = _capture_restore_security_state(config, stage) if mode in {"full", "tec_tac"} else None
        moved_root=None
        snapshot=None
        if mode in {"full","tactical"}:
            tactical_root=Path(config["TACTICAL_ROOT"])
            restore_script_source=tactical_root/"restore.sh"; ensure_regular(restore_script_source)
            restore_script=stage/"restore.sh"
            os_override_audit_id = (preflight.get("accepted_overrides") or {}).get("target.os")
            restore_script_preparation = _prepare_tactical_restore_script(
                restore_script_source, restore_script,
                os_override_audit_id=os_override_audit_id, log=log,
            )
            job["restore_script_preparation"] = restore_script_preparation
            # Snapshot databases and every Core allow-listed host path that the
            # Tactical/full restore may overwrite before the first destructive action.
            snapshot = create_pre_restore_snapshot(
                config, job["id"], log,
                include_databases=True, include_tactical_host=True, include_tec_tac=(mode == "full"),
            )
            job["pre_restore_snapshot"] = {
                "root": snapshot["root"], "created_at": snapshot["created_at"],
                "databases": [r["name"] for r in snapshot["databases"]],
                "host_paths": len(snapshot.get("host_paths") or []),
                "service_state": dict(snapshot.get("service_state") or {}),
            }
            atomic_json(job_path(job["id"],config),job)
            try:
                service_stop_for_restore(log)
                if (tactical_root/"api"/"tacticalrmm").exists():
                    moved_root=Path(str(tactical_root)+f".tectac-pre-restore-{stamp()}")
                    if moved_root.exists(): raise RuntimeError(f"pre-restore Tactical preservation path already exists: {moved_root}")
                    os.replace(tactical_root,moved_root)
                    job["result"]={"ok":False,"backup_ref":request.get("backup_ref"),"archive_name":name,"restore_mode":mode,"pre_restore_tactical_path":str(moved_root),"rollback_performed":False}
                    atomic_json(job_path(job["id"],config),job)
                    log.write(f"[TEC-TAC-BACKUP] preserved existing Tactical tree at {moved_root}\n")
                _,_,user,home=tactical_identity(config)
                env=os.environ.copy(); env.update({"HOME":home,"USER":user,"LOGNAME":user,"GROUP":grp.getgrgid(tactical_identity(config)[1]).gr_name})
                run_logged([str(restore_script),str(extracted["tactical"])],log,env=env,cwd=home,timeout=10*60*60,user=user)
                if mode=="full":
                    effective_core_version = run_post_restore_tec_tac(config,(manifest.get("components") or {}).get("tec_tac") or {},extracted["tec_tac"],log,security_snapshot=security_snapshot,actor=(job.get("context") or {}).get("requested_by") or "restore",source_installation_id=manifest.get("installation_id"))
                    if job.get("version_transition") is not None:
                        job["version_transition"]["effective_core_version"] = effective_core_version
                        job["version_transition"]["version_verified"] = bool(effective_core_version)
                else:
                    service_start_after_restore(log, snapshot.get("service_state"))
                    verify_tactical_runtime(config,log)
                if mode == "full":
                    service_start_after_restore(log, snapshot.get("service_state"))
                    verify_tactical_runtime(config,log)
            except BaseException as exc:
                rollback = rollback_failed_restore(config, moved_root, snapshot, log, restore_tactical_tree=True)
                failure = {
                    "ok": False, "backup_ref": request.get("backup_ref"), "archive_name": name, "restore_mode": mode,
                    "restore_error": f"{exc.__class__.__name__}: {exc}", **rollback,
                }
                raise OperationFailed("Destructive restore failed; Core attempted rollback to the pre-restore state.", result=failure) from exc
            # The restored runtime has passed verification; the old tree and
            # database snapshot are no longer rollback candidates.
            if moved_root and moved_root.exists(): shutil.rmtree(moved_root, ignore_errors=True)
            if snapshot and Path(snapshot["root"]).exists(): shutil.rmtree(Path(snapshot["root"]), ignore_errors=True)
        else:
            # Tec-Tac-only recovery leaves Tactical/database intact, but install.sh
            # still mutates Tec-Tac/nginx state. Snapshot those fixed Core-owned
            # paths so a partial reintegration can be rolled back transactionally.
            snapshot = create_pre_restore_snapshot(
                config, job["id"], log,
                include_databases=False, include_tactical_host=False, include_tec_tac=True,
            )
            job["pre_restore_snapshot"] = {
                "root": snapshot["root"], "created_at": snapshot["created_at"],
                "databases": [], "host_paths": len(snapshot.get("host_paths") or []),
                "service_state": dict(snapshot.get("service_state") or {}),
            }
            atomic_json(job_path(job["id"],config),job)
            try:
                effective_core_version = run_post_restore_tec_tac(config,(manifest.get("components") or {}).get("tec_tac") or {},extracted["tec_tac"],log,security_snapshot=security_snapshot,actor=(job.get("context") or {}).get("requested_by") or "restore",source_installation_id=manifest.get("installation_id"))
                if job.get("version_transition") is not None:
                    job["version_transition"]["effective_core_version"] = effective_core_version
                    job["version_transition"]["version_verified"] = bool(effective_core_version)
                service_start_after_restore(log, snapshot.get("service_state"))
                verify_tactical_runtime(config,log)
            except BaseException as exc:
                rollback = rollback_failed_restore(config, None, snapshot, log, restore_tactical_tree=False)
                failure = {
                    "ok": False, "backup_ref": request.get("backup_ref"), "archive_name": name, "restore_mode": mode,
                    "restore_error": f"{exc.__class__.__name__}: {exc}", **rollback,
                }
                raise OperationFailed("Tec-Tac restore failed; Core attempted rollback to the pre-restore host state.", result=failure) from exc
            if snapshot and Path(snapshot["root"]).exists():
                shutil.rmtree(Path(snapshot["root"]), ignore_errors=True)

        return {
            "ok":True,"backup_ref":request.get("backup_ref"),"archive_name":name,"restore_mode":mode,
            "format_version":int(manifest.get("format_version") or 1),
            "pre_restore_tactical_path":None,
            "rollback_performed":False,
            "accepted_overrides":dict((job.get("restore_preflight") or {}).get("accepted_overrides") or {}),
            "version_transition":job.get("version_transition"),
            "archive_verification":archive_verification,
            "completed_at":now(),
        }
    finally:
        lock.close()






def delete_local(destination, name):
    archive = Path(destination["path"]) / name
    archive.unlink(missing_ok=True)
    sidecar_path(archive).unlink(missing_ok=True)
    archive_hash_path(archive).unlink(missing_ok=True)


def delete_rclone(config, destination, name, log):
    with tempfile.TemporaryDirectory(prefix="tectac-rclone-delete-") as td:
        cfg = make_rclone_config(config, destination, Path(td), log)
        remote = join_remote(remote_base(destination), name)
        run_logged(["rclone", "deletefile", remote, "--config", str(cfg)], log, timeout=300)
        subprocess.run(["rclone", "deletefile", remote + ".tectac.json", "--config", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
        subprocess.run(["rclone", "deletefile", remote + ".sha256", "--config", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)


def delete_scp(config, destination, name, log):
    with tempfile.TemporaryDirectory(prefix="tectac-scp-delete-") as td:
        temp = Path(td); ssh_common, scp_common = scp_args(config, destination, temp, log)
        host = f"{destination['username']}@{destination['host']}"
        remote_file = destination["remote_path"].rstrip("/") + "/" + name
        run_logged(["ssh", *ssh_common, host, "rm", "-f", "--", remote_file, remote_file + ".tectac.json", remote_file + ".sha256"], log, timeout=120)


def delete_destination(config, destination, name, log):
    destination = validate_destination(destination, config)
    if destination["type"] == "local": return delete_local(destination, name)
    if destination["type"] == "scp": return delete_scp(config, destination, name, log)
    if destination["type"] == "ftp": return ftp_delete(config, destination, name, log)
    return delete_rclone(config, destination, name, log)


VALIDATION_CHECKS = ("configuration", "connection", "authentication", "path_access", "write", "read", "integrity", "delete")


def validation_result(destination):
    return {
        "ok": False,
        "destination_id": str(destination.get("id") or ""),
        "type": str(destination.get("type") or ""),
        "validated_at": now(),
        "checks": {name: "not_run" for name in VALIDATION_CHECKS},
    }


# Where a validation stopped. The eight check names above stay as they are;
# these describe the failing step in more detail (additive fields).
VALIDATION_STAGES = (
    "name_resolution", "tcp_connect", "tls_handshake", "certificate", "login",
    "data_connection", "path_access", "write", "read", "delete",
    "configuration", "integrity", "unknown",
)
_CHECK_DIAG_DEFAULTS = {
    "configuration": ("configuration", "configuration_invalid"),
    "connection": ("unknown", "unknown"),
    "authentication": ("login", "login_refused"),
    "path_access": ("path_access", "path_inaccessible"),
    "write": ("write", "write_failed"),
    "read": ("read", "read_failed"),
    "integrity": ("integrity", "integrity_mismatch"),
    "delete": ("delete", "delete_failed"),
}
_DETAIL_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+\-/=]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]+"), r"\1<redacted>"),
    (re.compile(r"(?i)(https?://[^:/\s]+:)([^@/\s]+)(@)"), r"\1<redacted>\3"),
    (re.compile(r"(?i)(password|passwd|pass|secret|token|access[_-]?key(?:_id)?|secret[_-]?access[_-]?key|authorization)\s*[:=]\s*([^\s,;]+)"), r"\1=<redacted>"),
)
DETAIL_LIMIT = 500


def _scrub_detail(value, secret_values=(), limit=DETAIL_LIMIT):
    """Make a library or client message safe to return: no control characters,
    none of the destination's own secret values, the same patterns Core masks,
    and a length cap."""
    text = " ".join(str(value if value is not None else "").replace("\x00", "")[:4096].split())
    if "-----BEGIN " in text or "PRIVATE KEY" in text:
        return "[redacted private key material]"
    for secret in sorted({str(item) for item in (secret_values or ()) if item not in (None, "")}, key=len, reverse=True):
        text = text.replace(secret, "<redacted>")
    for pattern, replacement in _DETAIL_PATTERNS:
        text = pattern.sub(replacement, text)
    return text[:limit]


def _validation_fail(result, stage, reason, *, diag=None, detail=None):
    result["checks"][stage] = "failed"
    result["reason"] = str(reason)
    result["validated_at"] = now()
    default_stage, default_code = _CHECK_DIAG_DEFAULTS.get(stage, ("unknown", "unknown"))
    result["stage"], result["reason_code"] = diag or (default_stage, default_code)
    if detail is not None:
        # Raw for now; operation_validate_destination scrubs it before returning.
        result["detail"] = str(detail)
    raise OperationFailed(str(reason), result=result)


def _destination_secret_values(config, destination):
    try:
        return [str(value) for value in load_secret(config, destination).values() if value not in (None, "")]
    except Exception:
        return []


def _destination_host_port(destination):
    if destination.get("type") == "local":
        return None, None
    host = destination.get("host")
    port = destination.get("port")
    if not host:
        endpoint = destination.get("url") or destination.get("endpoint")
        if endpoint:
            try:
                from urllib.parse import urlsplit
                parts = urlsplit(str(endpoint) if "//" in str(endpoint) else "//" + str(endpoint))
                host = parts.hostname
                port = port or parts.port
            except ValueError:
                host = None
    return (str(host) if host else None), (int(port) if port else None)


def _finalize_validation(result, destination, secret_values):
    """Add stage, protocol, host, port, reason_code and detail to a result."""
    if result.get("ok"):
        result["stage"], result["reason_code"] = "complete", "ok"
    elif not result.get("stage") or not result.get("reason_code"):
        checks = result.get("checks") or {}
        failed = next((n for n in VALIDATION_CHECKS if checks.get(n) == "failed"), None)
        if failed is None:
            failed = next((n for n in VALIDATION_CHECKS if checks.get(n) == "not_run"), "configuration")
        result["stage"], result["reason_code"] = _CHECK_DIAG_DEFAULTS.get(failed, ("unknown", "unknown"))
    result["protocol"] = str(destination.get("type") or result.get("type") or "")
    result["host"], result["port"] = _destination_host_port(destination)
    raw_detail = result.get("detail")
    result["detail"] = _scrub_detail(raw_detail, secret_values) if raw_detail else None
    return result


def _classify_client_text(text):
    """Best-effort stage and reason code from an ssh, scp or rclone message."""
    lowered = str(text or "").lower()
    if "could not resolve hostname" in lowered or "no such host" in lowered or "name or service not known" in lowered:
        return "name_resolution", "name_not_resolved"
    if "host key verification failed" in lowered:
        return "certificate", "host_key_mismatch"
    if "timed out" in lowered or lowered.strip() == "timeout":
        return "tcp_connect", "timeout"
    if "refused" in lowered and "permission denied" not in lowered:
        return "tcp_connect", "refused"
    if "permission denied" in lowered:
        return "login", "login_refused"
    return "unknown", "unknown"


def _classify_ftp_exception(exc, step):
    """Stage and reason code for an exception raised while connecting."""
    if isinstance(exc, socket.gaierror):
        return "name_resolution", "name_not_resolved"
    if isinstance(exc, ssl.SSLCertVerificationError):
        message = str(getattr(exc, "verify_message", "") or exc).lower()
        code = getattr(exc, "verify_code", None)
        if code == 10 or "expired" in message:
            return "certificate", "certificate_expired"
        if code in (62, 64) or "mismatch" in message or "match" in message:
            return "certificate", "certificate_name_mismatch"
        return "certificate", "certificate_untrusted"
    if isinstance(exc, ssl.SSLError):
        return "tls_handshake", "tls_handshake_failed"
    if isinstance(exc, TimeoutError):
        stage = {"connect": "tcp_connect", "tls": "tls_handshake", "login": "login", "prot_p": "tls_handshake"}.get(step, "tcp_connect")
        return stage, "timeout"
    if isinstance(exc, ConnectionRefusedError):
        return "tcp_connect", "refused"
    if isinstance(exc, ftplib.error_perm):
        if step == "connect":
            return "tcp_connect", "banner_mismatch"
        if step in ("tls", "prot_p"):
            return "tls_handshake", "tls_refused"
        return "login", "login_refused"
    if isinstance(exc, (ftplib.error_reply, ftplib.error_proto, EOFError)):
        return ("tcp_connect", "banner_mismatch") if step == "connect" else ("unknown", "unknown")
    if isinstance(exc, RuntimeError):
        return "configuration", "configuration_invalid"
    if isinstance(exc, OSError):
        return "tcp_connect", "connect_failed"
    return "unknown", "unknown"


def _classify_ftp_transfer_exception(exc, default_stage, default_code):
    """Stage for a failure during STOR or RETR: the data connection is the usual cause."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return _classify_ftp_exception(exc, "tls")
    if isinstance(exc, ssl.SSLError):
        return "tls_handshake", "tls_handshake_failed"
    if isinstance(exc, ftplib.error_perm):
        return default_stage, default_code
    if isinstance(exc, (OSError, ftplib.error_temp)):
        return "data_connection", "passive_port_unreachable"
    return default_stage, default_code


def _capture_command(args, *, timeout=120):
    try:
        proc = subprocess.run(
            [str(x) for x in args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return 124, "", "timeout"
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _client_failure_diag(result, check_stage, stderr):
    stage, code = _classify_client_text(stderr)
    if stage == "unknown" and check_stage == "authentication":
        stage, code = "login", "login_refused"
    result["stage"], result["reason_code"] = stage, code
    result["detail"] = str(stderr or "")


def _connection_failure_stage(stderr):
    text = str(stderr or "").lower()
    auth_words = (
        "authentication", "login failed", "login incorrect", "invalid credentials",
        "unauthorized", "forbidden", "incorrect password", "invalid access key",
        "signaturedoesnotmatch", "invalidaccesskeyid", "530 login",
        "no supported authentication methods", "publickey", "password failed",
    )
    return "authentication" if any(word in text for word in auth_words) else "connection"


def _confirm_rclone_absent(base, object_name, cfg):
    code, out, _err = _capture_command([
        "rclone", "lsf", base, "--files-only", "--include", object_name, "--config", str(cfg)
    ], timeout=60)
    if code != 0:
        return False
    return not any(line.strip() == object_name for line in out.splitlines())


def validate_rclone_roundtrip(config, destination, payload, expected_hash, result, log, temp, object_name):
    try:
        cfg = make_rclone_config(config, destination, temp, log)
    except Exception as exc:
        _validation_fail(result, "configuration", str(exc))
    result["checks"]["configuration"] = "passed"
    base = remote_base(destination)
    remote = join_remote(base, object_name)
    created = False
    deleted = False
    original_failure = None
    try:
        # mkdir both proves the configured target namespace can be addressed and
        # mirrors the write semantics used by normal backup fan-out.
        code, _out, err = _capture_command(["rclone", "mkdir", base, "--config", str(cfg)], timeout=120)
        if code != 0:
            stage = _connection_failure_stage(err)
            result["checks"][stage] = "failed"
            if stage == "authentication":
                result["checks"]["connection"] = "passed"
                reason = "authentication failed"
            else:
                reason = "connection failed"
            result["reason"] = reason
            _client_failure_diag(result, stage, err)
            raise OperationFailed(reason, result=result)
        result["checks"]["connection"] = "passed"
        result["checks"]["authentication"] = "passed"

        code, _out, err = _capture_command(["rclone", "lsf", base, "--max-depth", "1", "--config", str(cfg)], timeout=120)
        if code != 0:
            result["checks"]["path_access"] = "failed"
            result["reason"] = "configured path is inaccessible"
            result["stage"], result["reason_code"], result["detail"] = "path_access", "path_inaccessible", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["path_access"] = "passed"

        code, _out, err = _capture_command(["rclone", "copyto", str(payload), remote, "--config", str(cfg)], timeout=300)
        if code != 0:
            result["checks"]["write"] = "failed"
            result["reason"] = "write failed"
            result["stage"], result["reason_code"], result["detail"] = "write", "write_failed", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        created = True
        result["checks"]["write"] = "passed"

        downloaded = temp / "validation-download.bin"
        code, _out, err = _capture_command(["rclone", "copyto", remote, str(downloaded), "--config", str(cfg)], timeout=300)
        if code != 0 or not downloaded.is_file():
            result["checks"]["read"] = "failed"
            result["reason"] = "read failed"
            result["stage"], result["reason_code"], result["detail"] = "read", "read_failed", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["read"] = "passed"
        if downloaded.stat().st_size != payload.stat().st_size or sha256_file(downloaded) != expected_hash:
            result["checks"]["integrity"] = "failed"
            result["reason"] = "round-trip integrity verification failed"
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["integrity"] = "passed"

        code, _out, err = _capture_command(["rclone", "deletefile", remote, "--config", str(cfg)], timeout=120)
        if code != 0:
            result["checks"]["delete"] = "failed"
            result["reason"] = "delete failed"
            raise OperationFailed(result["reason"], result=result)
        if not _confirm_rclone_absent(base, object_name, cfg):
            result["checks"]["delete"] = "failed"
            result["reason"] = "delete could not be confirmed"
            raise OperationFailed(result["reason"], result=result)
        deleted = True
        result["checks"]["delete"] = "passed"
    except OperationFailed as exc:
        original_failure = exc
        raise
    finally:
        if created and not deleted:
            code, _out, _err = _capture_command(["rclone", "deletefile", remote, "--config", str(cfg)], timeout=120)
            if code == 0 and _confirm_rclone_absent(base, object_name, cfg):
                result["checks"]["delete"] = "passed"
            else:
                result["checks"]["delete"] = "failed"
                if original_failure is None:
                    result["reason"] = "validation object cleanup failed"


def validate_scp_roundtrip(config, destination, payload, expected_hash, result, log, temp, object_name):
    try:
        ssh_common, scp_common = scp_args(config, destination, temp, log)
    except Exception as exc:
        _validation_fail(result, "configuration", str(exc))
    result["checks"]["configuration"] = "passed"
    host = f"{destination['username']}@{destination['host']}"
    remote_dir = destination["remote_path"]
    remote_file = remote_dir.rstrip("/") + "/" + object_name
    created = False
    deleted = False
    original_failure = None
    try:
        code, _out, err = _capture_command(["ssh", *ssh_common, host, "true"], timeout=120)
        if code != 0:
            stage = _connection_failure_stage(err)
            result["checks"][stage] = "failed"
            if stage == "authentication":
                result["checks"]["connection"] = "passed"
                reason = "authentication failed"
            else:
                reason = "connection failed"
            result["reason"] = reason
            _client_failure_diag(result, stage, err)
            raise OperationFailed(reason, result=result)
        result["checks"]["connection"] = "passed"
        result["checks"]["authentication"] = "passed"

        code, _out, err = _capture_command(["ssh", *ssh_common, host, "mkdir", "-p", "--", remote_dir], timeout=120)
        if code != 0:
            result["checks"]["path_access"] = "failed"
            result["reason"] = "configured path is inaccessible"
            result["stage"], result["reason_code"], result["detail"] = "path_access", "path_inaccessible", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["path_access"] = "passed"

        code, _out, err = _capture_command(["scp", *scp_common, str(payload), f"{host}:{remote_file}"], timeout=300)
        if code != 0:
            result["checks"]["write"] = "failed"
            result["reason"] = "write failed"
            result["stage"], result["reason_code"], result["detail"] = "write", "write_failed", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        created = True
        result["checks"]["write"] = "passed"

        downloaded = temp / "validation-download.bin"
        code, _out, err = _capture_command(["scp", *scp_common, f"{host}:{remote_file}", str(downloaded)], timeout=300)
        if code != 0 or not downloaded.is_file():
            result["checks"]["read"] = "failed"
            result["reason"] = "read failed"
            result["stage"], result["reason_code"], result["detail"] = "read", "read_failed", str(err or "")
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["read"] = "passed"
        if downloaded.stat().st_size != payload.stat().st_size or sha256_file(downloaded) != expected_hash:
            result["checks"]["integrity"] = "failed"
            result["reason"] = "round-trip integrity verification failed"
            raise OperationFailed(result["reason"], result=result)
        result["checks"]["integrity"] = "passed"

        code, _out, err = _capture_command(["ssh", *ssh_common, host, "rm", "-f", "--", remote_file], timeout=120)
        if code != 0:
            result["checks"]["delete"] = "failed"
            result["reason"] = "delete failed"
            raise OperationFailed(result["reason"], result=result)
        code, _out, err = _capture_command(["ssh", *ssh_common, host, "test", "!", "-e", remote_file], timeout=120)
        if code != 0:
            result["checks"]["delete"] = "failed"
            result["reason"] = "delete could not be confirmed"
            raise OperationFailed(result["reason"], result=result)
        deleted = True
        result["checks"]["delete"] = "passed"
    except OperationFailed as exc:
        original_failure = exc
        raise
    finally:
        if created and not deleted:
            code, _out, _err = _capture_command(["ssh", *ssh_common, host, "rm", "-f", "--", remote_file], timeout=120)
            if code == 0:
                result["checks"]["delete"] = "passed"
            else:
                result["checks"]["delete"] = "failed"
                if original_failure is None:
                    result["reason"] = "validation object cleanup failed"


def validate_ftp_roundtrip(config, destination, payload, expected_hash, result, object_name):
    ftp=None; created=False
    try:
        try:
            destination=validate_destination(destination,config)
            result["checks"]["configuration"]="passed"
        except Exception as exc:
            _validation_fail(result,"configuration",str(exc))
        progress={}
        try:
            ftp=ftp_connect(config,destination,timeout=60,progress=progress)
            result["checks"]["connection"]="passed"
            result["checks"]["authentication"]="passed"
        except ftplib.error_perm as exc:
            result["checks"]["connection"]="passed"
            _validation_fail(result,"authentication","authentication failed",diag=_classify_ftp_exception(exc,progress.get("step")),detail=exc)
        except Exception as exc:
            _validation_fail(result,"connection","connection failed",diag=_classify_ftp_exception(exc,progress.get("step")),detail=exc)
        try:
            ftp_prepare_path(ftp,destination["remote_path"],create=True)
            result["checks"]["path_access"]="passed"
        except Exception as exc:
            _validation_fail(result,"path_access","configured path is inaccessible",detail=exc)
        try:
            with payload.open("rb") as fh:
                ftp.storbinary(f"STOR {object_name}",fh,blocksize=65536)
            created=True; result["checks"]["write"]="passed"
        except Exception as exc:
            _validation_fail(result,"write","write failed",diag=_classify_ftp_transfer_exception(exc,"write","write_failed"),detail=exc)
        downloaded=bytearray()
        try:
            ftp.retrbinary(f"RETR {object_name}",downloaded.extend,blocksize=65536)
            result["checks"]["read"]="passed"
        except Exception as exc:
            _validation_fail(result,"read","read failed",diag=_classify_ftp_transfer_exception(exc,"read","read_failed"),detail=exc)
        if len(downloaded)!=payload.stat().st_size or hashlib.sha256(downloaded).hexdigest()!=expected_hash:
            _validation_fail(result,"integrity","round-trip integrity verification failed")
        result["checks"]["integrity"]="passed"
        try:
            ftp.delete(object_name)
            names=[Path(x).name for x in ftp.nlst()]
            if object_name in names:
                raise RuntimeError("delete could not be confirmed")
            created=False; result["checks"]["delete"]="passed"
        except Exception as exc:
            _validation_fail(result,"delete","delete failed",detail=exc)
    finally:
        if ftp is not None and created:
            try:
                ftp.delete(object_name)
                result["checks"]["delete"]="passed"
            except Exception:
                result["checks"]["delete"]="failed"
        if ftp is not None:
            try: ftp.quit()
            except Exception:
                try: ftp.close()
                except Exception: pass


def validate_local_roundtrip(config, destination, payload, expected_hash, result, object_name):
    try:
        destination = validate_destination(destination, config)
        result["checks"]["configuration"] = "passed"
        result["checks"]["connection"] = "not_applicable"
        result["checks"]["authentication"] = "not_applicable"
        root = Path(destination["path"])
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.is_symlink():
            _validation_fail(result, "path_access", "local destination root may not be a symlink")
        result["checks"]["path_access"] = "passed"
        target = root / object_name
        created = False
        try:
            _private_copy(Path(payload), target)
            created = True
            result["checks"]["write"] = "passed"
            with target.open("rb") as fh:
                while fh.read(1024 * 1024):
                    pass
            result["checks"]["read"] = "passed"
            if target.stat().st_size != payload.stat().st_size or sha256_file(target) != expected_hash:
                _validation_fail(result, "integrity", "round-trip integrity verification failed")
            result["checks"]["integrity"] = "passed"
            target.unlink()
            if target.exists():
                _validation_fail(result, "delete", "delete could not be confirmed")
            result["checks"]["delete"] = "passed"
        finally:
            if created and target.exists():
                try:
                    target.unlink()
                    if result["checks"]["delete"] == "not_run":
                        result["checks"]["delete"] = "passed"
                except OSError:
                    result["checks"]["delete"] = "failed"
    except OperationFailed:
        raise
    except Exception as exc:
        stage = next((name for name in VALIDATION_CHECKS if result["checks"][name] == "not_run"), "configuration")
        _validation_fail(result, stage, str(exc))


def operation_validate_destination(config, job, log):
    raw = job["request"].get("destination")
    result = validation_result(raw if isinstance(raw, dict) else {})
    try:
        destination = validate_destination(raw, config)
    except Exception as exc:
        try:
            _validation_fail(result, "configuration", str(exc))
        except OperationFailed:
            # The destination could not be validated, so nothing in it is trusted:
            # report only the type it claimed.
            _finalize_validation(result, {"type": result["type"]}, ())
            raise

    result["destination_id"] = destination["id"]
    result["type"] = destination["type"]
    secret_values = _destination_secret_values(config, destination)
    object_name = f".tectac-validation-{job['id']}.bin"
    with tempfile.TemporaryDirectory(prefix="tectac-validate-") as td:
        temp = Path(td)
        payload = temp / "validation.bin"
        payload.write_bytes(secrets.token_bytes(64 * 1024))
        expected_hash = sha256_file(payload)
        try:
            if destination["type"] == "local":
                validate_local_roundtrip(config, destination, payload, expected_hash, result, object_name)
            elif destination["type"] == "scp":
                validate_scp_roundtrip(config, destination, payload, expected_hash, result, log, temp, object_name)
            elif destination["type"] == "ftp":
                validate_ftp_roundtrip(config, destination, payload, expected_hash, result, object_name)
            else:
                validate_rclone_roundtrip(config, destination, payload, expected_hash, result, log, temp, object_name)
        except OperationFailed as exc:
            result.update(exc.result or {})
            result["ok"] = False
            result["validated_at"] = now()
            _finalize_validation(result, destination, secret_values)
            raise OperationFailed(str(exc), result=result) from exc
    if result["checks"]["delete"] != "passed":
        result["ok"] = False
        result["reason"] = "validation object cleanup was not confirmed"
        result["stage"], result["reason_code"] = "delete", "delete_failed"
        _finalize_validation(result, destination, secret_values)
        raise OperationFailed(result["reason"], result=result)
    result["ok"] = True
    result["validated_at"] = now()
    result.pop("reason", None)
    _finalize_validation(result, destination, secret_values)
    register_destination(config, destination)
    log.write(f"[TEC-TAC-BACKUP] destination validation succeeded and registered id={destination['id']} type={destination['type']}\n")
    return result


TACTICAL_BACKUP_WRITES_TO = ["/rmmbackups/daily", "/rmmbackups/weekly", "/rmmbackups/monthly"]
_TACTICAL_AUTO_BACKUP_RE = re.compile(r"backup\.sh\s+--auto(?:\s+(?:\d*>>?\s*\S+|2>&1|&>>?\s*\S+))*\s*$")


def _nearest_existing_parent(path):
    probe = Path(path)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return probe


def _local_destination_status(destination):
    row = {"id": destination["id"], "path": destination["path"], "available": False, "free_bytes": None, "total_bytes": None}
    try:
        usage = shutil.disk_usage(str(_nearest_existing_parent(destination["path"])))
        row.update(available=True, free_bytes=int(usage.free), total_bytes=int(usage.total))
    except (OSError, ValueError):
        pass
    return row


def _read_tactical_backup_schedule(config):
    """Read-only: the matching lines of the Tactical user's crontab, nothing else."""
    summary = {"checked": False, "present": None, "entries": [], "writes_to": list(TACTICAL_BACKUP_WRITES_TO)}
    user = str(config.get("TACTICAL_USER") or "tactical")
    if not SAFE_USER_RE.fullmatch(user):
        summary["reason"] = "the Tactical user name is not valid"
        return summary
    try:
        code, out, err = _capture_command(["crontab", "-l", "-u", user], timeout=20)
    except OSError:
        summary["reason"] = "crontab is not available"
        return summary
    if code != 0:
        if str(err or "").strip().lower().startswith("no crontab for"):
            summary.update(checked=True, present=False)
        else:
            summary["reason"] = "crontab could not be read"
        return summary
    entries = []
    for line in str(out or "").splitlines():
        text = line.strip()
        if not text or text.startswith("#") or not _TACTICAL_AUTO_BACKUP_RE.search(text):
            continue
        parts = text.split(None, 1) if text.startswith("@") else text.split(None, 5)
        if len(parts) < 2 or (not text.startswith("@") and len(parts) < 6):
            continue
        schedule = parts[0] if text.startswith("@") else " ".join(parts[:5])
        command = parts[1] if text.startswith("@") else parts[5]
        entries.append({"schedule": _scrub_detail(schedule, limit=100), "command": _scrub_detail(command)})
    summary.update(checked=True, present=bool(entries), entries=entries)
    return summary


def operation_get_status(config, job, log):
    destinations = job["request"].get("destinations") or []
    rows = []
    for raw in destinations:
        destination = validate_destination(raw, config)
        if destination["type"] == "local":
            rows.append(_local_destination_status(destination))
    log.write("[TEC-TAC-BACKUP] status read completed\n")
    return {"ok": True, "destinations": rows, "tactical_backup_schedule": _read_tactical_backup_schedule(config)}


def operation_apply_retention(config, job, log):
    policies = job["request"].get("policies") or []
    if not isinstance(policies, list):
        raise RuntimeError("policies must be a list")
    lock = acquire_lock(config)
    try:
        deleted = []
        failures = []
        protected_unreadable = []
        for raw in policies:
            if not isinstance(raw, dict):
                raise RuntimeError("retention policy must be an object")
            destination = validate_destination(raw.get("destination"), config)
            keep = {}
            legacy_unclassified = "keep_unclassified" not in raw
            for cls in ("daily", "weekly", "monthly", "unclassified"):
                if cls == "unclassified" and legacy_unclassified:
                    # Pre-keep_unclassified policies must remain non-destructive.
                    value = 10000
                else:
                    value = int(raw.get("keep_" + cls, 0))
                if value < 0 or value > 10000:
                    raise RuntimeError("retention keep values must be between 0 and 10000")
                keep[cls] = value
            rows = list_destination(config, destination, log)
            grouped = {key: [] for key in keep}
            for item in rows:
                if item.get("sidecar_status") == "unreadable":
                    protected_unreadable.append({
                        "destination_id": destination["id"], "archive_name": item.get("archive_name"),
                        "reason": "metadata sidecar could not be read; retention skipped fail-safe",
                    })
                    continue
                cls = item.get("backup_class") if item.get("backup_class") in BACKUP_CLASSES else "unclassified"
                if cls == "manual":
                    # A manual archive is not a retention class of its own: it
                    # counts as unclassified (and a legacy policy keeps 10000).
                    cls = "unclassified"
                grouped[cls].append(item)
            for cls, items in grouped.items():
                items.sort(key=lambda x: str(x.get("modified_at") or x.get("created_at") or ""), reverse=True)
                for item in items[keep[cls]:]:
                    try:
                        delete_destination(config, destination, item["archive_name"], log)
                        deleted.append({"destination_id": destination["id"], "backup_class": cls, "archive_name": item["archive_name"]})
                    except Exception as exc:
                        failures.append({"destination_id": destination["id"], "archive_name": item["archive_name"], "reason": str(exc)})
        result = {"ok": not failures, "deleted": deleted, "failures": failures, "protected_unreadable": protected_unreadable}
        if failures:
            raise OperationFailed("One or more retention deletions failed.", result=result)
        return result
    finally:
        lock.close()


def operation_store_secret(config, job, log):
    transient = Path(str(job["request"].get("secret_transient") or ""))
    rs = roots(config)
    try:
        transient.resolve().relative_to(rs["staging"].resolve())
    except Exception as exc:
        raise RuntimeError("secret transient path is invalid") from exc
    ensure_regular(transient)
    secret = validate_secret(json.loads(transient.read_text(encoding="utf-8")))
    binding = job["request"].get("binding")
    ref = str(uuid.uuid4())
    target = rs["secrets"] / f"{ref}.json"
    atomic_json(target, {"version": 1, "binding": binding, "secret": secret}, mode=0o600)
    os.chown(target, 0, 0); os.chmod(target, 0o600)
    transient.unlink(missing_ok=True)
    log.write("[TEC-TAC-BACKUP] stored root-only backup credential reference\n")
    return {"ok": True, "secret_ref": ref}


def operation_delete_secret(config, job, log):
    ref = str(job["request"].get("secret_ref") or "")
    path = secret_path(config, ref)
    path.unlink(missing_ok=True)
    log.write("[TEC-TAC-BACKUP] deleted root-only backup credential reference\n")
    return {"ok": True, "secret_ref": ref, "deleted": True}


OPERATIONS = {
    "create_backup": operation_create_backup,
    "list_backups": operation_list_backups,
    "restore_backup": operation_restore_backup,
    "apply_retention": operation_apply_retention,
    "validate_destination": operation_validate_destination,
    "validate_restore": operation_validate_restore,
    "store_secret": operation_store_secret,
    "delete_secret": operation_delete_secret,
    "list_registered_destinations": operation_list_registered_destinations,
    "list_registered_backups": operation_list_registered_backups,
    "validate_registered_restore": operation_validate_registered_restore,
    "restore_registered_backup": operation_restore_registered_backup,
    "get_status": operation_get_status,
}


def run_job(job_id):
    config = load_config()
    rs = ensure_runtime_dirs(config)
    path, job = load_job(job_id, config)
    if job.get("status") not in {"dispatched", "queued"}:
        raise SystemExit("job is not dispatchable")
    log = LimitedLog(rs["logs"] / f"{job_id}.log")
    job.update(status="running", stage="running", stage_label="Running", started_at=job.get("started_at") or now(), error=None, error_type=None)
    if job.get("action") == "create_backup": job["progress"]={"current":0,"total":CREATE_BACKUP_PROGRESS_TOTAL}
    atomic_json(path, job)
    try:
        log.write(f"[TEC-TAC-BACKUP] started {now()} action={job['action']} source={job.get('context', {}).get('source_module')}\n")
        result = OPERATIONS[job["action"]](config, job, log)
        job.update(status="succeeded", stage="complete", stage_label="Complete", finished_at=now(), result=result, error=None, error_type=None)
        if job.get("action") == "create_backup": job["progress"]={"current":CREATE_BACKUP_PROGRESS_TOTAL,"total":CREATE_BACKUP_PROGRESS_TOTAL}
        atomic_json(path, job)
        log.write(f"[TEC-TAC-BACKUP] completed {job['finished_at']}\n")
        if job["action"] == "restore_backup":
            stage = rs["staging"] / f"restore-{job_id}"
            shutil.rmtree(stage, ignore_errors=True)
    except OperationFailed as exc:
        job.update(status="failed", stage="failed", stage_label="Failed", finished_at=now(), result=exc.result, error=str(exc), error_type=exc.__class__.__name__)
        atomic_json(path, job)
        log.write(f"[TEC-TAC-BACKUP] failed {job['finished_at']}: {exc}\n")
    except BaseException as exc:
        job.update(status="failed", stage="failed", stage_label="Failed", finished_at=now(), error=str(exc), error_type=exc.__class__.__name__)
        atomic_json(path, job)
        log.write(f"[TEC-TAC-BACKUP] failed {job['finished_at']}: {exc.__class__.__name__}: {exc}\n")
    finally:
        transient = rs["staging"] / f"secret-{job_id}.json"
        transient.unlink(missing_ok=True)
        log.close()



def _validate_tactical_workspace(config, job_id, workspace):
    rs = roots(config)
    path = Path(workspace)
    # 1.17.110: the root-only binding the job wrote says which work folder this backup.sh version uses.
    binding_path, binding = _load_workspace_binding(config, job_id)
    if binding["mode"] == "var-tmp":
        uid, _, _, _ = tactical_identity(config)
        return _validate_var_tmp_workspace(binding_path, binding, path, uid)
    expected_parent = (rs["staging"] / f"tactical-native-{job_id}").resolve()
    if path.is_symlink() or not path.is_dir():
        raise SystemExit("invalid Tactical backup privileged workspace")
    resolved = path.resolve()
    if resolved.parent != expected_parent or not resolved.name.startswith("tacticalrmm-"):
        raise SystemExit("Tactical backup privileged workspace is outside the active job staging root")
    uid, _, _, _ = tactical_identity(config)
    if path.stat().st_uid != uid:
        raise SystemExit("Tactical backup privileged workspace is not owned by the Tactical service user")
    return path


def _open_workspace_dir(workspace: Path, relative):
    parts = [part for part in PurePosixPath(relative).parts if part not in {"", "."}]
    fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts:
            if part in {".."}:
                raise SystemExit("unsafe Tactical backup workspace path")
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        try: os.close(fd)
        except Exception: pass
        raise


def _write_workspace_file(workspace: Path, relative_dir, filename, source: Path, owner_uid: int, owner_gid: int):
    dirfd = _open_workspace_dir(workspace, relative_dir)
    try:
        outfd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=dirfd)
        try:
            with source.open("rb") as src, os.fdopen(outfd, "wb", closefd=False) as out:
                shutil.copyfileobj(src, out, length=1024 * 1024)
            # The privileged bridge runs as root, but Tactical backup.sh later
            # archives this workspace as the Tactical service account. Hand the
            # completed file to that exact account while keeping it private.
            os.fchown(outfd, owner_uid, owner_gid)
            os.fchmod(outfd, 0o600)
            st = os.fstat(outfd)
            if st.st_uid != owner_uid or st.st_gid != owner_gid:
                raise SystemExit("privileged Tactical backup output ownership verification failed")
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise SystemExit("privileged Tactical backup output mode verification failed")
            if not (st.st_mode & stat.S_IRUSR):
                raise SystemExit("privileged Tactical backup output is not readable by the Tactical service user")
            if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise SystemExit("privileged Tactical backup output is readable or writable by unintended accounts")
        finally:
            os.close(outfd)
    finally:
        os.close(dirfd)


def _resolve_fixed_nginx_site_source(source: Path, allowed_root: Path = Path("/etc/nginx/sites-available")):
    """Resolve one fixed nginx sites-enabled source without relaxing symlink policy elsewhere."""
    try:
        root = allowed_root.resolve(strict=True)
        target = source.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SystemExit(f"required nginx backup source cannot be resolved safely: {source}") from exc
    if not root.is_dir() or root.is_symlink():
        raise SystemExit(f"allowed nginx configuration root is unavailable or unsafe: {root}")
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise SystemExit(f"nginx backup source resolves outside the allowed configuration root: {source} -> {target}") from exc
    ensure_regular(target)
    return target


def _archive_fixed_tree(source: Path, temp_root: Path):
    temp_root.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="tectac-priv-", suffix=".tar.gz", dir=str(temp_root))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        subprocess.run(["/usr/bin/tar", "-czf", str(tmp), "-C", str(source), "."], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=1800)
        return tmp
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def tactical_privileged(job_id, operation, workspace):
    config = load_config()
    path, job = load_job(job_id, config)
    validate_job_file(path, config)
    if job.get("action") != "create_backup" or job.get("status") != "running":
        raise SystemExit("Tactical privileged collection is only available to an active create_backup job")
    ws = _validate_tactical_workspace(config, job_id, workspace)
    tactical_uid, tactical_gid, _, _ = tactical_identity(config)
    nginx = {
        "nginx-rmm": Path("/etc/nginx/sites-enabled/rmm.conf"),
        "nginx-frontend": Path("/etc/nginx/sites-enabled/frontend.conf"),
        "nginx-meshcentral": Path("/etc/nginx/sites-enabled/meshcentral.conf"),
    }
    if operation in nginx:
        set_job_stage(config, job_id, "tactical.collect.nginx", current=2, total=CREATE_BACKUP_PROGRESS_TOTAL)
        requested = nginx[operation]
        src = _resolve_fixed_nginx_site_source(requested)
        # Preserve Tactical's expected archive member name from sites-enabled,
        # even though the bytes are read from the validated sites-available target.
        _write_workspace_file(ws, "nginx", requested.name, src, tactical_uid, tactical_gid)
        return
    if operation == "systemd":
        set_job_stage(config, job_id, "tactical.collect.systemd", current=2, total=CREATE_BACKUP_PROGRESS_TOTAL)
        names = ["rmm.service", "celery.service", "celerybeat.service", "meshcentral.service", "nats.service", "nats-api.service"]
        daphne = Path("/etc/systemd/system/daphne.service")
        uvicorn = Path("/etc/systemd/system/uvicorn.service")
        names.append("daphne.service" if daphne.is_file() else "uvicorn.service")
        for name in names:
            src = Path("/etc/systemd/system") / name; ensure_regular(src)
            _write_workspace_file(ws, "systemd", name, src, tactical_uid, tactical_gid)
        return
    trees = {
        "confd": (Path("/etc/conf.d"), "confd", "etc-confd.tar.gz"),
        "letsencrypt": (Path("/etc/letsencrypt"), "certs", "etc-letsencrypt.tar.gz"),
        "opt-tactical": (Path("/opt/tactical"), "opt", "opt-tactical.tar.gz"),
    }
    if operation in trees:
        substage = {"confd":"tactical.collect.confd","letsencrypt":"tactical.collect.letsencrypt","opt-tactical":"tactical.collect.opt_tactical"}[operation]
        set_job_stage(config, job_id, substage, current=2, total=CREATE_BACKUP_PROGRESS_TOTAL)
        source, rel, filename = trees[operation]
        if not source.is_dir() or source.is_symlink():
            raise SystemExit(f"required privileged Tactical backup source is unavailable: {source}")
        tmp = _archive_fixed_tree(source, roots(config)["staging"])
        try:
            _write_workspace_file(ws, rel, filename, tmp, tactical_uid, tactical_gid)
        finally:
            tmp.unlink(missing_ok=True)
        return
    raise SystemExit("unsupported Tactical backup privileged operation")


def require_root_owned(path: Path):
    target = path.resolve()
    st = target.stat()
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022:
        raise SystemExit(f"refusing unsafe privileged helper ownership/mode: {target}")

def main(argv):
    if os.geteuid() != 0:
        raise SystemExit("tec-tac-server-backup must run as root")
    require_root_owned(SELF)
    if len(argv) == 5 and argv[1] == "--tactical-privileged":
        job_id, operation, workspace = argv[2], argv[3], argv[4]
        if not JOB_RE.fullmatch(job_id):
            raise SystemExit("invalid job id")
        tactical_privileged(job_id, operation, workspace)
        return
    if len(argv) == 2 and argv[1] == "--repair-backup-permissions":
        # Root-only: install.sh calls it. The sudoers lines do not allow it.
        repair_backup_permissions(load_config(), sys.stdout)
        return
    if len(argv) != 3 or argv[1] not in {"--dispatch", "--run"}:
        raise SystemExit("usage: tec-tac-server-backup --dispatch <uuid> | --run <uuid> | --tactical-privileged <uuid> <operation> <workspace> | --repair-backup-permissions")
    job_id = argv[2]
    if not JOB_RE.fullmatch(job_id):
        raise SystemExit("invalid job id")
    if argv[1] == "--dispatch":
        dispatch(job_id)
    else:
        run_job(job_id)


if __name__ == "__main__":
    main(sys.argv)
