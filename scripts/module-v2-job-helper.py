#!/usr/bin/python3
"""Root-owned Tec-Tac Module Management v2 lifecycle worker.

This worker handles enable/disable and multi-package/bundle orchestration. Single
package install/remove jobs continue to use the proven v1 worker.

Rollback scope for bundle/batch failure is code + enabled-state. Database
migrations already applied by a package are intentionally not auto-reversed.

Since Core 1.17.11 (AD-20) an enable or install of a module that replaces another one disables the replaced module in
the same job, but only the modules the operator confirmed (``disable_modules``) and only after this worker has
re-checked the replacement rules itself, from root-owned manifests.

Since Core 1.17.12 (AD-20 hand-back, Johan CQ32 and CQ33) the same job can switch the other way too. Enabling a replaced
module switches its enabled replacement off, but only when the job carries the confirmed list AND
``replacement_confirmed``. Disabling a replacement switches the module it replaces back on (``enable_modules``) in one
state write, with the same rollback.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
from datetime import datetime, timezone
from pathlib import Path

JOB_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PLUGIN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
STATE_ROOT = Path("/var/lib/tec-tac/module-manager")
JOBS_ROOT = STATE_ROOT / "jobs"
STAGED_ROOT = STATE_ROOT / "staged"
RUNNING_ROOT = STATE_ROOT / "running-v2"
LOGS_ROOT = STATE_ROOT / "logs"
BACKUP_ROOT = STATE_ROOT / "bundle-backups"
MODULE_STATE = STATE_ROOT / "module-state.json"
CONFIG = Path("/opt/tec-tac/etc/tec-tac.conf")
LIFECYCLE_LOCK_PATH = Path("/var/lib/tec-tac/lifecycle.lock")
PRIVILEGED_TRUST = Path("/usr/local/lib/tec-tac-security/privileged-trust.py")
RUNNING_REQUEST_ROOT = RUNNING_ROOT / "requests"
_LIFECYCLE_LOCK_HANDLE = None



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


# 1.17.98: the UI module sync script runs as root. It is the root-owned copy the system updater publishes from a verified UI
# tree (/usr/local/lib/tec-tac-ui-sync), never a file in the UI source checkout, which belongs to the Tactical account.
UI_SYNC_PUBLISHED = Path("/usr/local/lib/tec-tac-ui-sync/scripts/sync-modules.sh")
UI_SYNC_OFF_MESSAGE = ("UI module sync is off: no verified UI sync script was published at {path}. Run a UI System Update, "
                       "or reinstall Core (sudo bash install.sh), to publish it; the backend part of the module is unchanged by this.")


def _require_trusted_root_file(path, label):
    """Open without following a link; a regular, root-owned file that is not group/world writable, in folders that are all
    root-owned and not group/world writable, so no other account can change or swap it between this check and the run."""
    path = Path(path)
    if not path.is_absolute():
        raise RuntimeError(f"refusing {label} {path}: the path is not absolute")
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise RuntimeError(f"refusing {label} {path}: it is a symbolic link or cannot be opened ({exc.strerror or exc})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError(f"refusing non-root-owned or writable {label}: {path}")
    finally:
        os.close(fd)
    for parent in path.parents:
        info = os.stat(parent)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError(f"refusing {label} {path}: the folder {parent} is not root-owned or is group/world writable. "
                               "Reinstall Core or run a UI System Update to publish the verified copy.")


def trusted_ui_sync_script(config):
    """The UI sync script to run as root, checked now; None when no verified copy was published (UI sync is then off).

    The config reader it sources from its own folder (tec-tac-config.sh) is held to the same rule.
    """
    path = Path(config.get("UI_SYNC_SCRIPT") or UI_SYNC_PUBLISHED)
    if not os.path.lexists(path):
        return None
    _require_trusted_root_file(path, "UI sync script")
    sourced = path.parent / "tec-tac-config.sh"
    if os.path.lexists(sourced):
        _require_trusted_root_file(sourced, "UI sync config reader")
    return path

def acquire_lifecycle_lock():
    """Serialize module lifecycle work with framework/UI system updates."""
    global _LIFECYCLE_LOCK_HANDLE
    LIFECYCLE_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    handle = LIFECYCLE_LOCK_PATH.open("a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("another Tec-Tac lifecycle operation is already running") from exc
    _LIFECYCLE_LOCK_HANDLE = handle


BUNDLES_ROOT = STAGED_ROOT / "bundles"
BATCHES_ROOT = STAGED_ROOT / "batches"
ALLOWED_ACTIONS = {"enable", "disable", "visibility", "bundle_install", "batch_install"}


def now():
    return datetime.now(timezone.utc).isoformat()


def load_config():
    values = {}
    if CONFIG.is_symlink():
        raise RuntimeError("Tec-Tac config must be a regular non-symlink file")
    if CONFIG.exists():
        if not CONFIG.is_file():
            raise RuntimeError("Tec-Tac config must be a regular non-symlink file")
        info = CONFIG.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Tec-Tac config must be root-owned and not group/world writable")
        for line in CONFIG.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def privileged_env(extra=None):
    """Return a child environment with caller-controlled Tec-Tac overrides removed."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("TEC_TAC_")}
    if extra:
        env.update({str(key): str(value) for key, value in extra.items()})
    return env


def atomic_json(path, payload, mode=0o640, *, uid=None, gid=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data); handle.flush(); os.fsync(handle.fileno())
        os.fchmod(fd, mode)
        if uid is not None or gid is not None:
            os.fchown(fd, -1 if uid is None else int(uid), -1 if gid is None else int(gid))
        os.close(fd); fd = -1
        os.replace(tmp, path)
    finally:
        if fd >= 0: os.close(fd)
        tmp.unlink(missing_ok=True)


def module_state_lock(exclusive=True):
    MODULE_STATE.parent.mkdir(parents=True, exist_ok=True)
    path = MODULE_STATE.with_name("module-state.lock")
    if not path.exists():
        # This is a root-only mutation lock. Tactical readers rely on atomic
        # module-state.json replacement and must not be able to hold an
        # exclusive flock that stalls privileged lifecycle workers.
        path.touch(mode=0o600, exist_ok=True)
        os.chown(path, 0, 0)
        os.chmod(path, 0o600)
    handle = path.open("r+" if exclusive else "r")
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
    return handle


def load_module_state_unlocked(*, mutation=False):
    if not MODULE_STATE.is_file():
        return {"schema": 1, "modules": {}}
    try:
        payload = json.loads(MODULE_STATE.read_text(encoding="utf-8"))
    except Exception as exc:
        if mutation:
            raise RuntimeError(f"module-state.json is unreadable; refusing to overwrite it: {exc}") from exc
        return {"schema": 1, "modules": {}, "_corrupt": True, "_error": str(exc)}
    if not isinstance(payload, dict) or not isinstance(payload.get("modules", {}), dict):
        if mutation:
            raise RuntimeError("module-state.json has an invalid structure; refusing to overwrite it")
        return {"schema": 1, "modules": {}, "_corrupt": True, "_error": "invalid structure"}
    payload.setdefault("schema", 1)
    payload.setdefault("modules", {})
    return payload


def load_module_state():
    handle = module_state_lock(False)
    try:
        return load_module_state_unlocked()
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN); handle.close()


def strip_repository_url(value):
    """1.17.72 (H2): a repository URL as it may be stored in module-state.json: scheme, host, port and path only.

    The query, fragment, ';params' and user info are dropped; the path is kept, so a token in the query or user info does not reach a file that anyone
    on the server can read, but a token in the path does. Do not put a secret in the path. Anything
    that is not an http or https URL with a host gives '' (fail closed). The fetch URL is never changed; only what is written to state is.
    This is the root helper's own copy of tec_tac/module_state.py (it never imports the Tactical-writable tree); change both together.
    tests/module-state-source-url-1.17.72.py runs every copy over one matrix.
    """
    if not isinstance(value, str):
        return ""
    try:
        parts = urllib.parse.urlsplit(value.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not host:
        return ""
    if ":" in host:
        host = "[" + host + "]"
    return parts.scheme.lower() + "://" + host + (":" + str(port) if port is not None else "") + parts.path.split(";", 1)[0]


def scrub_state_sources(state):
    """1.17.72 (H2): clean ``source.repository_url`` of every module record in place. Other keys and fields stay as they were. Returns ``state``."""
    modules = state.get("modules") if isinstance(state, dict) else None
    if isinstance(modules, dict):
        for record in modules.values():
            source = record.get("source") if isinstance(record, dict) else None
            if isinstance(source, dict) and "repository_url" in source:
                source["repository_url"] = strip_repository_url(source["repository_url"])
    return state


def save_module_state_unlocked(state):
    if state.get("_corrupt"):
        raise RuntimeError("corrupt module state cannot be saved")
    scrub_state_sources(state)
    atomic_json(MODULE_STATE, state, 0o644)
    try:
        os.chown(MODULE_STATE, 0, 0)
        os.chmod(MODULE_STATE, 0o644)
    except OSError:
        pass


def mutate_module_state(callback):
    handle = module_state_lock(True)
    try:
        state = load_module_state_unlocked(mutation=True)
        callback(state)
        save_module_state_unlocked(state)
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN); handle.close()


def set_enabled(module_ids, enabled):
    def apply(state):
        for module_id in module_ids:
            record = dict(state["modules"].get(module_id) or {})
            record["enabled"] = bool(enabled)
            state["modules"][module_id] = record
    mutate_module_state(apply)


def set_visible(module_id, visible):
    def apply(state):
        record = dict(state["modules"].get(module_id) or {})
        record["visible"] = bool(visible)
        state["modules"][module_id] = record
    mutate_module_state(apply)


def remember_version(module_id, version, source=None, category=None):
    def apply(state):
        record = dict(state["modules"].get(module_id) or {})
        record.setdefault("enabled", True)
        record["version"] = str(version)
        if category is not None:
            # AD-21 (1.17.13): the manifest's category as the root helper read it, in the same state write.
            record["category"] = str(category)
        if source:
            record["source"] = dict(source)
            if "repository_url" in record["source"]:
                record["source"]["repository_url"] = strip_repository_url(record["source"]["repository_url"])
            record["source"]["installed_at"] = now()
        state["modules"][module_id] = record
    mutate_module_state(apply)

def migrate_module_state_identity(old_id, new_id):
    def apply(state):
        if new_id in state["modules"]:
            raise RuntimeError(f"destination module state already exists: {new_id}")
        record = state["modules"].pop(old_id, None)
        if record is not None:
            state["modules"][new_id] = record
    mutate_module_state(apply)

# ---------------------------------------------------------------------------------------------------------------------
# AD-20 module replacement rules (Core 1.17.11)
#
# This worker runs as root and must never import the Tactical-writable tree, so the rules Core applies in
# tec_tac/module_replacement.py are written a second time here, with a reader of its own that takes manifests only from
# REPO_ROOT/extensions/*/tec_tac.json as regular, root-owned, not group- or world-writable files.
# tests/module-replacement-helper-1.17.11.py runs both implementations over one scenario matrix and asserts the same
# reason codes, so the two cannot drift apart unnoticed. Change a rule in both places.
#
# The helper never disables a module the requesting operator was not shown: whatever it works out to disable must be a
# subset of the job's confirmed ``disable_modules`` list, or the job fails with nothing changed. When that list holds a
# replacement of a module being enabled (1.17.12), the job must also carry ``replacement_confirmed`` (the second
# confirmation). A hand-back enable (``enable_modules`` of a disable job) is held to the same discipline: each module
# must be the replaced module of a replacement the job disables, still disabled, with no other enabled replacement.
# tests/module-replacement-helper-handback-1.17.12.py extends the drift matrix to the 1.17.12 rules.
# ---------------------------------------------------------------------------------------------------------------------
REPLACEABLE_CATEGORIES = frozenset({"core", "server"})
# AD-21 (1.17.13): the values a manifest may write. A missing category counts as test.
KNOWN_CATEGORIES = frozenset({"", "core", "server", "premium", "test"})
_CAPABILITY_ID_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$")
_CAPABILITY_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
_VERSION_CORE_RE = re.compile(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?([-+.][0-9A-Za-z.-]+)?\s*$")
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_CAPABILITIES = 200


def _manifest_stat_ok(info):
    """A manifest or its folder is trusted only when it is root-owned and not writable by group or others."""
    return info.st_uid == 0 and not (info.st_mode & 0o022)


def _read_manifest_nofollow(path):
    """The manifest as a dict, or None when it is missing, a symlink, not a regular root-owned file, or unreadable."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not _manifest_stat_ok(info) or info.st_size > MAX_MANIFEST_BYTES:
            return None
        data = b""
        while len(data) <= MAX_MANIFEST_BYTES:
            block = os.read(fd, 65536)
            if not block:
                break
            data += block
        if len(data) > MAX_MANIFEST_BYTES:
            return None
        value = json.loads(data.decode("utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    finally:
        os.close(fd)


def development_server():
    """True only when the root-owned config says TEC_TAC_ENVIRONMENT=development. Fails closed (AD-21, 1.17.13)."""
    try:
        return str(load_config().get("TEC_TAC_ENVIRONMENT") or "production").strip().lower() == "development"
    except (OSError, RuntimeError, ValueError):
        return False


def category_refused(category, development=None):
    """True when a module of this declared category must not be installed or enabled here: effective test, not a development server."""
    development = development_server() if development is None else development
    return (str(category or "").strip().lower() or "test") == "test" and not development


def replacement_category_ok(category, development=None):
    """AD-20 with AD-21: a replacement is premium, or has no category on a development server (twin of module_category)."""
    category = str(category or "").strip().lower()
    if category == "premium":
        return True
    development = development_server() if development is None else development
    return category == "" and development


def manifest_node(payload):
    """The facts the replacement rules need from one manifest, or None when the manifest breaks Core's own rules
    (the module is then treated as not installed: every rule fails closed)."""
    module_id = payload.get("id")
    if not isinstance(module_id, str) or not PLUGIN_RE.fullmatch(module_id.strip()):
        return None
    module_id = module_id.strip()
    raw_category = payload.get("category", "")
    if not isinstance(raw_category, str):
        return None
    category = raw_category.strip().lower()
    if category not in KNOWN_CATEGORIES:
        return None
    replaces = ""
    if "replaces" in payload:
        raw = payload["replaces"]
        if not isinstance(raw, str) or not PLUGIN_RE.fullmatch(raw.strip()) or raw.strip() == module_id or category in REPLACEABLE_CATEGORIES or category == "test":
            return None
        replaces = raw.strip()
    capabilities = None
    if "capabilities" in payload:
        raw = payload["capabilities"]
        if not isinstance(raw, dict) or len(raw) > MAX_CAPABILITIES:
            return None
        capabilities = {}
        for cap_id, cap_version in raw.items():
            if not isinstance(cap_id, str) or not _CAPABILITY_ID_RE.match(cap_id):
                return None
            if not isinstance(cap_version, str) or not _CAPABILITY_VERSION_RE.match(cap_version):
                return None
            if category in REPLACEABLE_CATEGORIES and not cap_id.startswith(module_id + "."):
                return None
            capabilities[cap_id] = cap_version
    return {"id": module_id, "category": category, "replaces": replaces, "capabilities": capabilities}


def read_installed_manifests(repo_root):
    """{module id: manifest node} for the extensions installed under repo_root, read as root-owned regular files only."""
    root = Path(repo_root) / "extensions"
    nodes = {}
    try:
        folders = sorted(root.iterdir())
    except OSError:
        return nodes
    for folder in folders:
        try:
            info = os.lstat(folder)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or not _manifest_stat_ok(info):
            continue
        payload = _read_manifest_nofollow(folder / "tec_tac.json")
        node = manifest_node(payload) if payload is not None else None
        if node is not None and node["id"] == folder.name:
            nodes[node["id"]] = node
    return nodes


def replacement_model(manifests, state):
    """The manifest nodes with their enabled flag from the (locked) module state, as {id: dict}."""
    modules = state.get("modules") or {}
    model = {}
    for module_id, node in manifests.items():
        record = modules.get(module_id) or {}
        model[module_id] = {**node, "enabled": bool(record.get("enabled", True))}
    return model


def _version_core(value):
    match = _VERSION_CORE_RE.match(str(value or ""))
    if not match:
        raise ValueError(f"invalid version {value!r}")
    major, minor, patch, _ = match.groups()
    return int(major), int(minor or 0), int(patch or 0)


def _version_within_declared(declared, registered):
    """None, or capability-major-mismatch / capability-version-lower (the rule Core shares with registration)."""
    try:
        have = _version_core(registered)
    except ValueError:
        return "capability-major-mismatch"
    want = _version_core(declared)
    if have[0] != want[0]:
        return "capability-major-mismatch"
    if have[1:] < want[1:]:
        return "capability-version-lower"
    return None


def replacement_check(model, replacement_id, *, assume_enabled=False):
    """None when the replacement would be honoured, else Core's reason code (module_replacement.check)."""
    node = model.get(replacement_id)
    if node is None or not node["replaces"]:
        return "target-missing"
    if not node["enabled"] and not assume_enabled:
        return "replacement-disabled"
    if not replacement_category_ok(node["category"]):
        return "replacement-category"
    target = model.get(node["replaces"])
    if target is None:
        return "target-missing"
    if target["category"] not in REPLACEABLE_CATEGORIES:
        return "target-not-core"
    if target["enabled"]:
        return "target-enabled"
    if any(other["id"] != replacement_id and other["enabled"] and other["replaces"] == node["replaces"] for other in model.values()):
        return "competing-replacement"
    if target["capabilities"] is None:
        return "capabilities-undeclared"
    reason = None
    offered = node["capabilities"] or {}
    for cap_id in sorted(target["capabilities"]):
        have = offered.get(cap_id)
        code = "capability-missing" if have is None else _version_within_declared(target["capabilities"][cap_id], have)
        reason = reason or code
    return reason


def _hypothetical_disable(model, node, *, blocked=()):
    """(model with the replaced module disabled, [its id]) when enabling or installing ``node`` would disable it."""
    target = model.get(node["replaces"])
    if target is None or target["category"] not in REPLACEABLE_CATEGORIES or not target["enabled"] or target["id"] in blocked:
        return model, []
    return {**model, target["id"]: {**target, "enabled": False}}, [target["id"]]


def plan_enable_disables(model, module_ids, confirmed, replacement_confirmed=False):
    """The modules an enable job disables. Raises RuntimeError on a rule violation or an unconfirmed disable.

    1.17.12: an enabled replacement of a module being enabled is added to the disables instead of refusing the job. That
    switch needs the confirmed list and ``replacement_confirmed`` (the second confirmation)."""
    disables = []
    switches_replacement = False
    for module_id in module_ids:
        node = model.get(module_id)
        if node is None:
            if confirmed:
                # The operator confirmed a disable for a module this worker cannot read a trusted manifest for.
                raise RuntimeError(f"cannot verify the module replacement rules for {module_id}: no trusted manifest")
            continue
        if node["replaces"]:
            hypothetical, names = (model, []) if node["enabled"] else _hypothetical_disable(model, node)
            reason = replacement_check(hypothetical, module_id, assume_enabled=True)
            if reason:
                raise RuntimeError(f"module replacement rule refuses enabling {module_id}: {reason}")
            disables.extend(names)
        if node["category"] in REPLACEABLE_CATEGORIES and not node["enabled"]:
            for other in sorted(model.values(), key=lambda item: item["id"]):
                if other["enabled"] and other["replaces"] == module_id:
                    if other["id"] in module_ids:
                        raise RuntimeError(f"module replacement rule refuses enabling {module_id}: {other['id']} replaces it and is enabled in the same job")
                    disables.append(other["id"])
                    switches_replacement = True
    disables = sorted(set(disables) - set(module_ids))
    unconfirmed = sorted(set(disables) - set(confirmed))
    if unconfirmed:
        raise RuntimeError("module replacement would disable a module the operator did not confirm: " + ", ".join(unconfirmed))
    if switches_replacement and replacement_confirmed is not True:
        raise RuntimeError("module replacement would switch off a replacement and the operator did not confirm the switch")
    return disables


def conflicted_replacement_ids(model):
    """The enabled replacements whose replaced module is also enabled."""
    return sorted(
        node["id"] for node in model.values()
        if node["replaces"] and node["enabled"]
        and (model.get(node["replaces"]) or {}).get("enabled") and model[node["replaces"]]["category"] in REPLACEABLE_CATEGORIES
    )


def apply_enable_job(repo_root, module_ids, confirmed, replacement_confirmed=False):
    """Enable ``module_ids`` and disable the modules they replace in ONE state write, under the module-state lock.

    Manifests are re-read here, under the lock, and the rules are re-run on the state as it is now. Returns
    (disabled, reconciled, previous): the replaced modules this job disabled, replacements it found enabled next to
    their replaced module and disabled too, and the enabled flag every touched module had before (for rollback)."""
    result = {}

    def apply(state):
        manifests = read_installed_manifests(repo_root)
        # AD-21 (1.17.14, CQ38): the category refusal is install-only (verify_install_categories). A module that is already
        # installed can be enabled, whatever its category.
        model = replacement_model(manifests, state)
        disables = plan_enable_disables(model, module_ids, confirmed, replacement_confirmed)
        modules = state["modules"]
        touched = list(module_ids) + disables
        result["previous"] = {mid: bool((modules.get(mid) or {}).get("enabled", True)) for mid in touched}
        for mid in module_ids:
            modules[mid] = {**(modules.get(mid) or {}), "enabled": True}
        for mid in disables:
            modules[mid] = {**(modules.get(mid) or {}), "enabled": False}
        # A both-enabled pair that was already in the state (a hand edit) is settled the way Core settles it: the
        # replacement is disabled and the replaced module stays.
        reconciled = [mid for mid in conflicted_replacement_ids(replacement_model(manifests, state)) if mid not in module_ids]
        for mid in reconciled:
            result["previous"].setdefault(mid, True)
            modules[mid] = {**(modules.get(mid) or {}), "enabled": False}
        result["disabled"], result["reconciled"] = disables, reconciled

    mutate_module_state(apply)
    return result["disabled"], result["reconciled"], result["previous"]


def plan_hand_back(model, module_ids, confirmed_enable):
    """The modules a disable job switches back on (1.17.12, CQ33): the confirmed ``enable_modules``, each one re-checked.
    Raises RuntimeError unless every one is the replaced module of a replacement this job disables, is a core or server
    module, is disabled now, and has no other enabled replacement. An empty confirmed list returns []."""
    enables = []
    for module_id in sorted(set(confirmed_enable)):
        target = model.get(module_id)
        if target is None:
            raise RuntimeError(f"cannot verify the hand-back of {module_id}: no trusted manifest")
        if target["category"] not in REPLACEABLE_CATEGORIES:
            raise RuntimeError(f"module replacement rule refuses enabling {module_id} as a hand-back: it is not a core or server module")
        if target["enabled"]:
            raise RuntimeError(f"module replacement rule refuses enabling {module_id} as a hand-back: it is enabled already")
        leaving = [mid for mid in module_ids if (model.get(mid) or {}).get("replaces") == module_id and model[mid]["enabled"]]
        if not leaving:
            raise RuntimeError(f"module replacement rule refuses enabling {module_id} as a hand-back: no enabled replacement of it is being disabled")
        rival = sorted(other["id"] for other in model.values()
                       if other["enabled"] and other["replaces"] == module_id and other["id"] not in module_ids)
        if rival:
            raise RuntimeError(f"module replacement rule refuses enabling {module_id} as a hand-back: {', '.join(rival)} also replaces it and stays enabled")
        enables.append(module_id)
    return enables


# Core 1.18.11 (Johan, 18 November 2026): a core module always stays installed and on. The category comes from the root-owned
# manifest (and the category recorded in module state), never from the job file, which the Tactical user can write.
CORE_LOCK_SENTENCE = ("{name} is a core module and always stays installed and on. "
                      "A premium module that replaces it can take over, and a development server can switch it off.")


def core_locked_ids(model, state, module_ids, development=None):
    """The ids among ``module_ids`` that are core modules (manifest or recorded category) with no honoured replacement,
    on a server that is not a development server. Empty when nothing is locked."""
    development = development_server() if development is None else development
    if development:
        return []
    recorded = state.get("modules") or {}
    locked = []
    for module_id in module_ids:
        node = model.get(module_id)
        record = recorded.get(module_id) if isinstance(recorded.get(module_id), dict) else {}
        categories = {str((node or {}).get("category") or "").strip().lower(), str(record.get("category") or "").strip().lower()}
        if "core" not in categories:
            continue
        honoured = any(other["id"] != module_id and other["enabled"] and other["replaces"] == module_id
                       and replacement_check(model, other["id"]) is None for other in model.values())
        if not honoured:
            locked.append(module_id)
    return locked


def refuse_core_locked(model, state, module_ids):
    locked = core_locked_ids(model, state, module_ids)
    if locked:
        raise RuntimeError(CORE_LOCK_SENTENCE.format(name=", ".join(sorted(set(locked)))))


def apply_disable_job(repo_root, module_ids, confirmed_enable, skip_core_lock=False):
    """Disable ``module_ids`` and switch the confirmed replaced modules back on in ONE state write, under the lock.

    Manifests are re-read here, under the lock. Returns (enabled, previous): the modules this job switched on, and the
    enabled flag every touched module had before (for rollback). Raises with nothing changed when a hand-back breaks a
    rule. With no ``confirmed_enable`` it is exactly ``set_enabled(module_ids, False)``."""
    result = {}

    def apply(state):
        modules = state["modules"]
        enables = []
        model = replacement_model(read_installed_manifests(repo_root), state)
        if not skip_core_lock:
            # 1.18.11: refused with nothing changed. Only the root server command skips this, and it is not reachable by sudo.
            refuse_core_locked(model, state, module_ids)
        if confirmed_enable:
            enables = plan_hand_back(model, module_ids, confirmed_enable)
        touched = list(module_ids) + [mid for mid in enables if mid not in module_ids]
        result["previous"] = {mid: bool((modules.get(mid) or {}).get("enabled", True)) for mid in touched}
        for mid in module_ids:
            modules[mid] = {**(modules.get(mid) or {}), "enabled": False}
        for mid in enables:
            modules[mid] = {**(modules.get(mid) or {}), "enabled": True}
        result["enabled"] = enables

    mutate_module_state(apply)
    return result["enabled"], result["previous"]


def restore_enabled_flags(previous):
    """Put the enabled flags back the way a failed job found them."""
    def apply(state):
        for mid, enabled in previous.items():
            state["modules"][mid] = {**(state["modules"].get(mid) or {}), "enabled": bool(enabled)}
    mutate_module_state(apply)


def verify_install_disables(repo_root, order, actions, pre_installed, confirmed):
    """Read-only check run after the packages are installed and before any module state is written.

    Re-reads the installed manifests, works out what each freshly installed replacement would disable, and requires
    that to be a subset of ``confirmed``. Returns the modules to disable. Raises RuntimeError on a violation, which
    the caller's rollback handles."""
    manifests = read_installed_manifests(repo_root)
    model = replacement_model(manifests, load_module_state())
    actions_by_id = {str(item.get("id")): item for item in actions}
    disables = []
    for module_id in order:
        node = model.get(module_id)
        action = actions_by_id.get(module_id) or {}
        if node is None or not node["replaces"] or module_id in pre_installed or action.get("action") != "install" or not node["enabled"]:
            continue
        hypothetical, names = _hypothetical_disable(model, node, blocked=set(order))
        reason = replacement_check(hypothetical, module_id, assume_enabled=True)
        if reason:
            raise RuntimeError(f"module replacement rule refuses installing {module_id}: {reason}")
        disables.extend(names)
    disables = sorted(set(disables))
    unconfirmed = sorted(set(disables) - set(confirmed))
    if unconfirmed:
        raise RuntimeError("module replacement would disable a module the operator did not confirm: " + ", ".join(unconfirmed))
    return disables


def package_replaces(package_path, module_id):
    """The ``replaces`` value of the extension manifest inside the root-private package snapshot (1.17.59), or "".

    Nothing is extracted: the manifest is read from the archive, which is the hash-checked copy this job installs. Raises
    RuntimeError, so the install fails closed, when the archive holds no manifest or more than one at
    extensions/<id>/tec_tac.json, when a manifest name tries to leave the archive, when the id does not match, when the
    manifest is too large, or when ``replaces`` is present and is not a valid module id."""
    package = Path(package_path)
    found = []

    def consider(name, size, reader):
        parts = [part for part in str(name).replace("\\", "/").split("/") if part]
        if len(parts) < 3 or parts[-1] != "tec_tac.json" or parts[-3] != "extensions":
            return
        if ".." in parts or str(name).startswith("/"):
            raise RuntimeError("module package manifest has an unsafe path")
        if size > MAX_MANIFEST_BYTES:
            raise RuntimeError("module manifest is too large")
        data = reader()
        if len(data) > MAX_MANIFEST_BYTES:
            raise RuntimeError("module manifest is too large")
        try:
            payload = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RuntimeError("module manifest is unreadable") from exc
        if isinstance(payload, dict) and payload.get("type") == "extension":
            found.append(payload)

    try:
        if package.name.lower().endswith(".zip"):
            with zipfile.ZipFile(package) as archive:
                for member in archive.infolist():
                    if not member.is_dir():
                        consider(member.filename, member.file_size, lambda m=member: archive.read(m))
        else:
            with tarfile.open(package, "r:*") as archive:
                for member in archive:
                    if member.isfile():
                        consider(member.name, member.size, lambda m=member: archive.extractfile(m).read())
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError) as exc:
        raise RuntimeError(f"module package cannot be read: {exc}") from exc
    if len(found) != 1:
        raise RuntimeError(f"module package must contain exactly one extension manifest; found {len(found)}")
    payload = found[0]
    if payload.get("id") != module_id:
        raise RuntimeError("module package manifest does not match the requested module")
    if "replaces" not in payload:
        return ""
    raw = payload["replaces"]
    if not isinstance(raw, str) or not PLUGIN_RE.fullmatch(raw.strip()):
        raise RuntimeError("module manifest names an invalid replaces value")
    return raw.strip()


def apply_install_prepare_disable(repo_root, replaced_id, confirmed, order, record=None):
    """Disable the confirmed replaced module right before its replacement's install shell runs (1.17.59, CQ169).

    The replacement cannot import or migrate while its replaced module is enabled (Core's loader drops it), so the job does
    what an operator does by hand: disable first. Everything is re-read under the module-state lock. Acts only when the
    replaced module is installed with a trusted manifest, is a core or server module, is enabled, and is not installed by this
    same job; anything else returns False and changes nothing. An enabled replaced module the operator did not confirm raises
    the same sentence verify_install_disables uses, before the module's script runs. One state write; the name is added to
    ``record`` (the job's rollback list) in the same step. Returns True when it disabled the module."""
    result = {"done": False}

    def apply(state):
        model = replacement_model(read_installed_manifests(repo_root), state)
        target = model.get(replaced_id)
        if target is None or target["category"] not in REPLACEABLE_CATEGORIES or not target["enabled"] or replaced_id in order:
            return
        if replaced_id not in set(confirmed):
            raise RuntimeError("module replacement would disable a module the operator did not confirm: " + replaced_id)
        state["modules"][replaced_id] = {**(state["modules"].get(replaced_id) or {}), "enabled": False}
        if record is not None and replaced_id not in record:
            record.append(replaced_id)
        result["done"] = True

    mutate_module_state(apply)
    return result["done"]


def verify_install_categories(repo_root, order):
    """Read-only, after the packages are installed and before any module state is written (AD-21, 1.17.13).

    Re-reads the installed manifests as root and refuses a module whose effective category is test on a server that is
    not a development server. Returns {module id: declared category} for the state write. Raises RuntimeError, which the
    caller's rollback handles."""
    manifests = read_installed_manifests(repo_root)
    development = development_server()
    categories = {}
    for module_id in order:
        node = manifests.get(module_id)
        if node is None:
            continue
        if category_refused(node["category"], development):
            raise RuntimeError(f"module {module_id} is a Test module (or states no category) and this is not a development server: refusing to install it")
        categories[module_id] = node["category"]
    return categories


def run_identity_migration(config, action, log, *, reverse=False):
    old_id = str(action.get("previous_module_id") or "")
    new_id = str(action.get("id") or "")
    migration = action.get("migration") or {}
    if not old_id or not new_id:
        raise RuntimeError("rename action is missing module identities")
    tactical_root = config.get("TACTICAL_ROOT", "/rmm")
    python = Path(tactical_root) / "api/env/bin/python"
    manage = Path(tactical_root) / "api/tacticalrmm/manage.py"
    if not python.is_file() or not manage.is_file():
        raise RuntimeError("Tactical Python/manage.py is unavailable for module identity migration")
    tactical_user = config.get("TACTICAL_USER", "tactical")
    env = privileged_env({
        "TEC_TAC_IDENTITY_OLD": old_id,
        "TEC_TAC_IDENTITY_NEW": new_id,
        "TEC_TAC_IDENTITY_MIGRATION": json.dumps(migration, separators=(",", ":")),
        "TEC_TAC_IDENTITY_REVERSE": "1" if reverse else "0",
    })
    code = (
        "import json,os; "
        "from tec_tac.module_identity import apply_identity_migration; "
        "apply_identity_migration("
        "old_id=os.environ['TEC_TAC_IDENTITY_OLD'],"
        "new_id=os.environ['TEC_TAC_IDENTITY_NEW'],"
        "migration=json.loads(os.environ['TEC_TAC_IDENTITY_MIGRATION']),"
        "reverse=os.environ.get('TEC_TAC_IDENTITY_REVERSE')=='1')"
    )
    direction = "rollback" if reverse else "apply"
    log.write(f"[TEC-TAC-MODULE-V2] {direction} identity migration {old_id} -> {new_id}\n")
    log.flush()
    result = subprocess.run(
        ["runuser", "-u", tactical_user, "--", str(python), str(manage), "shell", "-c", code],
        stdout=log, stderr=subprocess.STDOUT, text=True, env=env,
    )
    if result.returncode:
        raise RuntimeError(f"module identity migration {direction} failed with status {result.returncode}")


def _read_json_nofollow(path, *, max_bytes=4 * 1024 * 1024, label="job file"):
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
        data = bytearray()
        while len(data) <= max_bytes:
            block = os.read(fd, min(65536, max_bytes + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > max_bytes:
            raise SystemExit(f"{label} is unexpectedly large")
        try:
            value = json.loads(bytes(data).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SystemExit(f"{label} is invalid") from exc
        if not isinstance(value, dict):
            raise SystemExit(f"{label} is invalid")
        return value
    finally:
        os.close(fd)


def job_path(job_id):
    if not JOB_RE.fullmatch(job_id):
        raise SystemExit("invalid job id")
    return JOBS_ROOT / f"{job_id}.json"


def load_job(job_id):
    path = job_path(job_id)
    try:
        job = _read_json_nofollow(path, label="module v2 job")
    except SystemExit as exc:
        if not path.exists():
            raise SystemExit("job not found") from exc
        raise
    if job.get("id") != job_id or job.get("action") not in ALLOWED_ACTIONS:
        raise SystemExit("invalid v2 job")
    return path, job


def tactical_gid(config=None):
    config = config or load_config()
    return pwd.getpwnam(config.get("TACTICAL_USER", "tactical")).pw_gid


def running_request_path(job_id):
    if not JOB_RE.fullmatch(job_id):
        raise SystemExit("invalid job id")
    return RUNNING_REQUEST_ROOT / f"{job_id}.json"


def load_running_request(job_id):
    path = running_request_path(job_id)
    try:
        job = _read_json_nofollow(path, label="claimed v2 request")
    except SystemExit as exc:
        if not path.exists():
            raise SystemExit("claimed v2 request not found") from exc
        raise
    if job.get("id") != job_id or job.get("action") not in ALLOWED_ACTIONS:
        raise SystemExit("claimed v2 request is invalid")
    return path, job


def _claim_artifact(source_value, claim_dir, label):
    """Snapshot one direct staged artifact into a new root-private inode.

    Standalone package artifacts may be direct children of ``STAGED_ROOT``;
    bundles and their sidecars may be direct children of ``BUNDLES_ROOT``.
    No deeper path is accepted.  Source open/stat/unlink operations are all
    relative to directory fds opened with ``O_NOFOLLOW``.
    """
    source = Path(os.path.abspath(str(source_value or "")))
    staged_root = Path(os.path.abspath(str(STAGED_ROOT)))
    bundles_root = Path(os.path.abspath(str(BUNDLES_ROOT)))
    name = source.name
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", name):
        raise SystemExit(f"invalid staged {label} path")
    if source.parent == staged_root:
        root_kind = "staged"
    elif source.parent == bundles_root:
        root_kind = "bundles"
    else:
        raise SystemExit(f"invalid staged {label} path")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        staged_fd = os.open(staged_root, dir_flags)
    except OSError as exc:
        raise SystemExit("managed v2 staging root is unsafe or unreadable") from exc
    root_fd = staged_fd
    bundles_fd = None
    try:
        if root_kind == "bundles":
            try:
                bundles_fd = os.open("bundles", dir_flags, dir_fd=staged_fd)
            except OSError as exc:
                raise SystemExit("managed v2 bundle staging root is unsafe or unreadable") from exc
            root_fd = bundles_fd

        target = claim_dir / name
        if target.exists():
            target = claim_dir / f"{label}-{name}"

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            src_fd = os.open(name, flags, dir_fd=root_fd)
        except OSError as exc:
            raise SystemExit(f"staged {label} is unsafe or unreadable") from exc
        try:
            src_stat = os.fstat(src_fd)
            if not stat.S_ISREG(src_stat.st_mode):
                raise SystemExit(f"staged {label} is not a regular file")
            parent_stat = claim_dir.stat()
            if parent_stat.st_uid != 0 or parent_stat.st_mode & 0o077:
                raise SystemExit("root-private v2 claim directory has unsafe ownership or permissions")

            out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                dst_fd = os.open(target, out_flags, 0o600)
            except OSError as exc:
                raise SystemExit(f"unable to create root-private {label} snapshot") from exc
            try:
                os.fchmod(dst_fd, 0o600)
                os.fchown(dst_fd, 0, 0)
                while True:
                    block = os.read(src_fd, 1024 * 1024)
                    if not block:
                        break
                    view = memoryview(block)
                    while view:
                        written = os.write(dst_fd, view)
                        if written <= 0:
                            raise OSError("short write while claiming v2 artifact")
                        view = view[written:]
                os.fsync(dst_fd)
            finally:
                os.close(dst_fd)

            try:
                current = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                current = None
            if current is not None and current.st_dev == src_stat.st_dev and current.st_ino == src_stat.st_ino:
                os.unlink(name, dir_fd=root_fd)
        finally:
            os.close(src_fd)
    finally:
        if bundles_fd is not None:
            os.close(bundles_fd)
        os.close(staged_fd)
    return str(target)


def _execution_artifact_copy(source_value, claim_dir, execution_root, label):
    """Copy one already-claimed artifact into the final root-private execution set.

    Verification, extraction and installation must all operate on this new inode.
    The claimed request path is used only as an input to this copy step and is
    never reopened later in the lifecycle.
    """
    source = Path(os.path.abspath(str(source_value or "")))
    expected_parent = Path(os.path.abspath(str(claim_dir)))
    if source.parent != expected_parent:
        raise RuntimeError(f"{label} is outside the root-private v2 claim directory")
    name = source.name
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", name):
        raise RuntimeError(f"invalid claimed {label} filename")

    execution_root.mkdir(parents=True, exist_ok=True)
    root_stat = execution_root.stat()
    if root_stat.st_uid != 0 or root_stat.st_mode & 0o077:
        raise RuntimeError("root-private v2 execution directory has unsafe ownership or permissions")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        claim_fd = os.open(expected_parent, dir_flags)
    except OSError as exc:
        raise RuntimeError("root-private v2 claim directory is unsafe or unreadable") from exc
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            src_fd = os.open(name, flags, dir_fd=claim_fd)
        except OSError as exc:
            raise RuntimeError(f"claimed {label} is unsafe or unreadable") from exc
        try:
            src_stat = os.fstat(src_fd)
            if not stat.S_ISREG(src_stat.st_mode):
                raise RuntimeError(f"claimed {label} is not a regular file")
            if src_stat.st_uid != 0 or src_stat.st_mode & 0o022:
                raise RuntimeError(f"claimed {label} is not root-owned and immutable")

            target = execution_root / f"{label}-{name}"
            out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                dst_fd = os.open(target, out_flags, 0o600)
            except OSError as exc:
                raise RuntimeError(f"unable to create root-private execution snapshot for {label}") from exc
            try:
                os.fchmod(dst_fd, 0o600)
                os.fchown(dst_fd, 0, 0)
                while True:
                    block = os.read(src_fd, 1024 * 1024)
                    if not block:
                        break
                    view = memoryview(block)
                    while view:
                        written = os.write(dst_fd, view)
                        if written <= 0:
                            raise OSError("short write while snapshotting v2 execution artifact")
                        view = view[written:]
                os.fsync(dst_fd)
            finally:
                os.close(dst_fd)
        finally:
            os.close(src_fd)
    finally:
        os.close(claim_fd)
    return str(target)


def _snapshot_v2_job_artifacts(job_id, job, execution_root):
    """Return a job whose artifact paths are final root-private execution copies."""
    claim_dir = RUNNING_ROOT / f"{job_id}.claimed"
    snap = json.loads(json.dumps(job))
    action = snap.get("action")
    if action == "bundle_install":
        snap["bundle_path"] = _execution_artifact_copy(snap.get("bundle_path"), claim_dir, execution_root, "bundle")
        for key in ("signature_path", "release_metadata_path"):
            if snap.get(key):
                snap[key] = _execution_artifact_copy(snap.get(key), claim_dir, execution_root, key)
    elif action == "batch_install":
        artifacts = snap.get("artifacts") if isinstance(snap.get("artifacts"), list) else [{**item, "kind": "package"} for item in (snap.get("packages") or [])]
        rewritten = []
        for index, item in enumerate(artifacts):
            row = dict(item)
            kind = str(row.get("kind") or "package")
            path_key = "bundle_path" if kind == "bundle" else "path"
            row[path_key] = _execution_artifact_copy(row.get(path_key), claim_dir, execution_root, f"artifact-{index}")
            for key in ("signature_path", "release_metadata_path"):
                if row.get(key):
                    row[key] = _execution_artifact_copy(row.get(key), claim_dir, execution_root, f"{key}-{index}")
            rewritten.append(row)
        snap["artifacts"] = rewritten
        snap.pop("packages", None)
    return snap

ORPHAN_LOG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.log$")


def sweep_orphan_logs(logs_root, jobs_root, limit=100):
    """1.17.60: remove a job log whose job record is gone. Only root can delete here (the logs folder is root:tactical 2750);
    Core's scheduler tick removes the record once it is past its retention, so the retention period lives in one place
    (Django side) and this function has no number of days. Only a regular file named <uuid>.log, older than one day, with no
    <uuid>.json in the jobs folder. It reads no job state and never raises: a failure here must not touch the job at hand."""
    removed = 0
    try:
        for entry in os.scandir(logs_root):
            if removed >= limit:
                break
            if not ORPHAN_LOG_RE.fullmatch(entry.name):
                continue
            path = os.path.join(logs_root, entry.name)
            try:
                info = os.lstat(path)
                if not stat.S_ISREG(info.st_mode) or time.time() - info.st_mtime < 86400:
                    continue
                if os.path.lexists(os.path.join(jobs_root, entry.name[:-4] + ".json")):
                    continue
                os.unlink(path)
                removed += 1
            except OSError:
                continue
    except OSError:
        pass
    return removed


def claim_job(job_id):
    path, job = load_job(job_id)
    if job.get("status") != "queued":
        raise SystemExit("job is not queued")
    gid = tactical_gid()
    for directory in (RUNNING_ROOT, LOGS_ROOT, BACKUP_ROOT):
        directory.mkdir(parents=True, exist_ok=True)
        os.chown(directory, 0, gid); os.chmod(directory, 0o2750)
    RUNNING_REQUEST_ROOT.mkdir(parents=True, exist_ok=True)
    os.chown(RUNNING_REQUEST_ROOT, 0, 0); os.chmod(RUNNING_REQUEST_ROOT, 0o700)
    try:
        sweep_orphan_logs(LOGS_ROOT, JOBS_ROOT)
    except Exception:
        pass
    claim_dir = RUNNING_ROOT / f"{job_id}.claimed"
    claim_dir.mkdir(parents=True, exist_ok=False)
    os.chown(claim_dir, 0, 0); os.chmod(claim_dir, 0o700)

    immutable = {key: value for key, value in job.items() if key not in {"status", "stage", "created_at", "started_at", "finished_at", "error", "error_type", "publisher_trust"}}
    immutable["id"] = job_id
    if job.get("action") == "bundle_install":
        immutable["bundle_path"] = _claim_artifact(job.get("bundle_path"), claim_dir, "bundle")
        for key in ("signature_path", "release_metadata_path"):
            if job.get(key):
                immutable[key] = _claim_artifact(job.get(key), claim_dir, key)
    elif job.get("action") == "batch_install":
        artifacts = []
        source_artifacts = job.get("artifacts") if isinstance(job.get("artifacts"), list) else [{**item, "kind": "package"} for item in (job.get("packages") or [])]
        for index, item in enumerate(source_artifacts):
            row = {k: v for k, v in item.items() if k not in {"publisher_trust", "package_sha256"}}
            kind = str(row.get("kind") or "package")
            path_key = "bundle_path" if kind == "bundle" else "path"
            row[path_key] = _claim_artifact(item.get(path_key), claim_dir, f"artifact-{index}")
            for key in ("signature_path", "release_metadata_path"):
                if item.get(key):
                    row[key] = _claim_artifact(item.get(key), claim_dir, f"{key}-{index}")
            artifacts.append(row)
        immutable["artifacts"] = artifacts
        immutable.pop("packages", None)

    req_path = running_request_path(job_id)
    atomic_json(req_path, immutable, 0o600, uid=0, gid=0)
    job["status"] = "dispatched"; job["stage"] = "dispatched"
    atomic_json(path, job, 0o640, uid=0, gid=gid)
    return path, immutable

def _cleanup_claimed_job_inputs(job_id):
    # These inputs exist only to bridge the Tactical-writable staging area to
    # the root-private execution set. They must not survive a failed snapshot
    # or trust-verification step.
    try:
        running_request_path(job_id).unlink(missing_ok=True)
    except OSError:
        pass
    claim_dir = RUNNING_ROOT / f"{job_id}.claimed"
    try:
        if claim_dir.is_dir():
            shutil.rmtree(claim_dir)
    except OSError:
        pass


def dispatch(job_id):
    """Claim the job, then start the worker as its own transient systemd unit (Core 1.18.42), the way system-update-helper.py and
    server-backup-helper.py do. A Popen child stays in the cgroup of the Celery worker that called sudo, and the job's own
    'systemctl restart celery' killed it mid-job. The job id is a uuid (load_job and claim_job check it), so the unit name is safe.
    There is no fallback to Popen: it would bring the stuck job back."""
    claim_job(job_id)
    command = [
        "systemd-run", "--quiet", "--collect", f"--unit=tec-tac-module-v2-job-{job_id}",
        "--property=Type=exec",
        sys.executable, str(Path(__file__).resolve()), "--run", job_id,
    ]
    result = subprocess.run(command, capture_output=True, text=True, env=privileged_env(), check=False)
    if result.returncode != 0:
        message = (result.stderr or "unable to create module job worker unit").strip()
        path, job = load_job(job_id)
        job["status"] = "failed"
        job["stage"] = "dispatch"
        job["finished_at"] = now()
        job["error"] = message
        job["error_type"] = "DispatchError"
        atomic_json(path, job, 0o640, uid=0, gid=tactical_gid())  # as claim_job wrote it, so Core can read why
        _cleanup_claimed_job_inputs(job_id)
        raise SystemExit(message)


def require_root_owned(path):
    info = path.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError(f"refusing non-root-owned or writable lifecycle script: {path}")


def sync_and_reload(config, log, *, refresh_workers=False):
    ui_sync = trusted_ui_sync_script(config)  # 1.17.98: the published root-owned copy only, checked just before it runs
    ui_root = config.get("UI_ROOT", "/var/lib/tec-tac/ui/tec-tac")
    reload_script = Path(config.get("REPO_ROOT", "/opt/tec-tac")) / "scripts/reload-rmm-uwsgi.sh"
    if ui_sync is None:
        log.write("[TEC-TAC-MODULE-V2] " + UI_SYNC_OFF_MESSAGE.format(path=config.get("UI_SYNC_SCRIPT") or UI_SYNC_PUBLISHED) + "\n")
        log.flush()
    else:
        env = privileged_env({"TEC_TAC_UI_ROOT": ui_root})
        result = subprocess.run([TRUSTED_BASH, str(ui_sync)], stdout=log, stderr=subprocess.STDOUT, text=True, env=env)
        if result.returncode:
            raise RuntimeError(f"UI module synchronization failed with status {result.returncode}")
    if reload_script.is_file():
        require_root_owned(reload_script)
        result = subprocess.run([TRUSTED_BASH, str(reload_script)], stdout=log, stderr=subprocess.STDOUT, text=True, env=privileged_env())
        if result.returncode:
            raise RuntimeError(f"Tactical graceful reload failed with status {result.returncode}")
    if refresh_workers:
        log.write("[TEC-TAC-MODULE-V2] restarting Tactical Celery worker for module runtime refresh\n")
        log.flush()
        last_restart_rc = 0
        for attempt in range(1, 4):
            log.write(f"[TEC-TAC-MODULE-V2] Celery refresh attempt {attempt}/3\n")
            log.flush()
            result = subprocess.run(["systemctl", "restart", "celery"], stdout=log, stderr=subprocess.STDOUT, text=True)
            last_restart_rc = result.returncode
            for _ in range(10):
                active = subprocess.run(["systemctl", "is-active", "--quiet", "celery"], stdout=log, stderr=subprocess.STDOUT, text=True)
                if active.returncode == 0:
                    log.write("[TEC-TAC-MODULE-V2] celery: active (module runtime refreshed)\n")
                    log.flush()
                    return
                time.sleep(1)
            log.write(f"[TEC-TAC-MODULE-V2] Celery did not become active after attempt {attempt}; restart status={last_restart_rc}\n")
            subprocess.run(["systemctl", "status", "celery", "--no-pager", "-l"], stdout=log, stderr=subprocess.STDOUT, text=True)
            subprocess.run(["journalctl", "-u", "celery", "-n", "25", "--no-pager"], stdout=log, stderr=subprocess.STDOUT, text=True)
            subprocess.run(["systemctl", "reset-failed", "celery"], stdout=log, stderr=subprocess.STDOUT, text=True)
            log.flush()
            time.sleep(2)
        raise RuntimeError(f"Tactical Celery is not active after three refresh attempts (last restart status {last_restart_rc})")


# 1.17.17: a signed module registers its Core server-maintenance actions from its manifest (``server_maintenance_actions``) when it is
# installed, and they are removed when it is removed. The work is done by Core's root server-maintenance helper, which re-checks the
# root-owned installed manifest. This helper only asks for it: --register-module and --unregister-module are reachable here and
# never through the Tactical account's sudo rule.
SERVER_MAINTENANCE_HELPER = Path("/usr/local/sbin/tec-tac-server-maintenance")
MAX_SERVER_ACTION_MANIFEST_BYTES = 1024 * 1024


def manifest_declares_server_actions(repo_root, module_id):
    """True when the installed manifest declares at least one server_maintenance_actions entry. Only the decision is made here, so
    the read is lenient; the root helper checks the owner, the mode and every rule before it registers anything."""
    path = Path(repo_root) / "extensions" / module_id / "tec_tac.json"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        data = os.read(fd, MAX_SERVER_ACTION_MANIFEST_BYTES + 1)
    except OSError:
        return False
    finally:
        os.close(fd)
    try:
        payload = json.loads(data[:MAX_SERVER_ACTION_MANIFEST_BYTES].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    actions = payload.get("server_maintenance_actions") if isinstance(payload, dict) else None
    return isinstance(actions, list) and bool(actions)


def sync_server_maintenance_actions(repo_root, module_id, log, *, remove=False):
    """Register (or, with ``remove``, unregister) the server-maintenance actions of one module. A module that declares none has
    its earlier actions dropped, which is how an upgrade removes a stale action. Raises RuntimeError with a plain message when the
    root helper refuses or fails, so the job fails."""
    declared = (not remove) and manifest_declares_server_actions(repo_root, module_id)
    helper = SERVER_MAINTENANCE_HELPER
    if not helper.is_file():
        if declared:
            raise RuntimeError(f"module {module_id} declares server-maintenance actions but the Core server-maintenance helper is not installed")
        return
    info = helper.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError(f"refusing to run a non-root-owned or writable server-maintenance helper: {helper}")
    flag = "--register-module" if declared else "--unregister-module"
    log.write(f"[TEC-TAC-SERVER-MAINTENANCE] {'registering' if declared else 'removing'} server-maintenance actions of {module_id}\n")
    log.flush()
    result = subprocess.run([str(helper), flag, module_id], stdout=log, stderr=subprocess.STDOUT, text=True, env=privileged_env(), check=False)
    if result.returncode:
        verb = "registration" if declared else "removal"
        raise RuntimeError(f"server-maintenance action {verb} failed for module {module_id} (status {result.returncode}). See the job log for the reason.")

# 1.17.116: a signed module registers the programs core.sandbox may run (``sandbox_runners``) when it is installed, and they are removed
# when it is removed. The work is done by Core's root sandbox helper, which re-checks the root-owned installed manifest. This helper only
# asks for it: --register-module and --unregister-module are reachable here and never through the Tactical account's sudo rule. On a
# server that has no sandbox helper (older Core) a module that declares no runners is not touched at all.
SANDBOX_HELPER = Path("/usr/local/sbin/tec-tac-sandbox")


def manifest_declares_sandbox_runners(repo_root, module_id):
    """True when the installed manifest declares at least one sandbox_runners entry. Only the decision is made here, so the read is
    lenient; the root helper checks the owner, the mode and every rule before it registers anything."""
    path = Path(repo_root) / "extensions" / module_id / "tec_tac.json"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        data = os.read(fd, MAX_SERVER_ACTION_MANIFEST_BYTES + 1)
    except OSError:
        return False
    finally:
        os.close(fd)
    try:
        payload = json.loads(data[:MAX_SERVER_ACTION_MANIFEST_BYTES].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    runners = payload.get("sandbox_runners") if isinstance(payload, dict) else None
    return isinstance(runners, list) and bool(runners)


def sync_sandbox_runners(repo_root, module_id, log, *, remove=False):
    """Register (or, with ``remove``, unregister) the sandbox runners of one module. A module that declares none has its earlier runners
    dropped, which is how an upgrade removes a stale runner. No helper and nothing declared is a silent no-op. Raises RuntimeError with a
    plain message when the root helper is missing for a module that declares runners, refuses or fails, so the job fails."""
    declared = (not remove) and manifest_declares_sandbox_runners(repo_root, module_id)
    helper = SANDBOX_HELPER
    if not helper.is_file():
        if declared:
            raise RuntimeError(f"module {module_id} declares sandbox runners but the Core sandbox helper is not installed")
        return
    info = helper.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError(f"refusing to run a non-root-owned or writable sandbox helper: {helper}")
    flag = "--register-module" if declared else "--unregister-module"
    log.write(f"[TEC-TAC-SANDBOX] {'registering' if declared else 'removing'} sandbox runners of {module_id}\n")
    log.flush()
    result = subprocess.run([str(helper), flag, module_id], stdout=log, stderr=subprocess.STDOUT, text=True, env=privileged_env(), check=False)
    if result.returncode:
        verb = "registration" if declared else "removal"
        raise RuntimeError(f"sandbox runner {verb} failed for module {module_id} (status {result.returncode}). See the job log for the reason.")


def restore_server_maintenance_actions(repo_root, module_ids, log):
    """After restore_modules put the earlier module code back, put its registered actions back too: re-register the restored version,
    or remove the actions when there is no restored module. One module failing never hides the original error."""
    for module_id in module_ids:
        try:
            restored = (Path(repo_root) / "extensions" / module_id / "tec_tac.json").is_file()
            sync_server_maintenance_actions(repo_root, module_id, log, remove=not restored)
        except Exception as exc:
            log.write(f"[TEC-TAC-MODULE-V2] restoring server-maintenance actions of {module_id} failed: {exc}\n")

def restore_sandbox_runners(repo_root, module_ids, log):
    """After restore_modules put the earlier module code back, put its registered sandbox runners back too: re-register the restored
    version, or remove the runners when there is no restored module. One module failing never hides the original error."""
    for module_id in module_ids:
        try:
            restored = (Path(repo_root) / "extensions" / module_id / "tec_tac.json").is_file()
            sync_sandbox_runners(repo_root, module_id, log, remove=not restored)
        except Exception as exc:
            log.write(f"[TEC-TAC-MODULE-V2] restoring sandbox runners of {module_id} failed: {exc}\n")


def backup_modules(repo_root, module_ids, backup_root):
    records = {}
    for module_id in module_ids:
        record = {"extension": False, "reportset": False}
        for kind in ("extensions", "reportsets"):
            src = repo_root / kind / module_id
            if src.is_dir():
                dst = backup_root / kind / module_id
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src, dst)
                record["extension" if kind == "extensions" else "reportset"] = True
        records[module_id] = record
    atomic_json(backup_root / "contents.json", records)
    if MODULE_STATE.is_file():
        shutil.copy2(MODULE_STATE, backup_root / "module-state.json")
    return records


def restore_modules(repo_root, module_ids, backup_root, log):
    records_path = backup_root / "contents.json"
    records = json.loads(records_path.read_text(encoding="utf-8")) if records_path.is_file() else {}
    log.write("[TEC-TAC-MODULE-V2] restoring pre-job module code/state\n")
    for module_id in module_ids:
        for kind, key in (("extensions", "extension"), ("reportsets", "reportset")):
            target = repo_root / kind / module_id
            if target.exists():
                shutil.rmtree(target)
            source = backup_root / kind / module_id
            if records.get(module_id, {}).get(key) and source.is_dir():
                shutil.copytree(source, target)
    state_backup = backup_root / "module-state.json"
    if state_backup.is_file():
        shutil.copy2(state_backup, MODULE_STATE)
    elif MODULE_STATE.is_file():
        MODULE_STATE.unlink()


_INSTALLER_REFUSAL = re.compile(r"^\[TEC-TAC\] ERROR: ([^\r\n]{1,400} install again\.)[ \t\r]*$", re.M)


def installer_refusal(log_path):
    """The plain sentence install-extension.sh printed when it refused a disabled module (1.17.18, CQ59), else None.

    The script writes ``[TEC-TAC] ERROR: <Module> is disabled ... then install again.`` to the job log. The job shows that
    sentence instead of a bare exit status. Only the last 16 KiB of the log is read."""
    try:
        with Path(log_path).open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 16384))
            tail = handle.read().decode("utf-8", "replace")
    except (OSError, TypeError, ValueError):
        return None
    found = _INSTALLER_REFUSAL.findall(tail)
    return found[-1] if found else None


def install_packages(repo_root, packages, order, actions, log, backup_root, prepare=None):
    install_script = repo_root / "scripts/install-extension.sh"
    if not install_script.is_file():
        raise RuntimeError("Tec-Tac install-extension.sh is missing")
    require_root_owned(install_script)
    package_by_id = {item["id"]: Path(item["path"]) for item in packages}
    actions_by_id = {item["id"]: item for item in actions}
    backup_ids = list(order)
    for action in actions:
        previous = str(action.get("previous_module_id") or "")
        if previous and previous not in backup_ids:
            backup_ids.append(previous)
    backup_modules(repo_root, backup_ids, backup_root)
    for module_id in order:
        package = package_by_id[module_id]
        if not package.is_file():
            raise RuntimeError(f"staged package missing for {module_id}: {package}")
        action = actions_by_id.get(module_id) or {}
        rename_from = str(action.get("previous_module_id") or "") if action.get("action") == "rename" else ""
        if rename_from:
            for kind in ("extensions", "reportsets"):
                old_root = repo_root / kind / rename_from
                if old_root.exists():
                    shutil.rmtree(old_root)
            log.write(f"[TEC-TAC-MODULE-V2] renaming module identity {rename_from} -> {module_id}\n")
            replace = False
        else:
            replace = (repo_root / "extensions" / module_id).is_dir()
        command = [TRUSTED_BASH, str(install_script), str(package)]
        if replace:
            command.append("--replace")
        verb = "renaming" if rename_from else ("replacing" if replace else "installing")
        log.write(f"[TEC-TAC-MODULE-V2] {verb} {module_id}\n")
        log.flush()
        if prepare is not None:
            # 1.17.59: after the backup, before this module's install shell (copy, check, migrate).
            prepare(module_id, package)
        env = privileged_env({"TEC_TAC_DEFER_WORKER_REFRESH": "1"})
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, text=True, env=env)
        if result.returncode:
            log.flush()
            refusal = installer_refusal(getattr(log, "name", None))  # 1.17.18 (CQ59): the plain reason for a disabled module
            if refusal:
                raise RuntimeError(refusal)
            raise RuntimeError(f"install failed for {module_id} with status {result.returncode}")
    return backup_ids


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _require_expected_hash(path, expected, label):
    expected = str(expected or "").strip().lower()
    if not expected:
        raise RuntimeError(f"{label} is missing package_sha256")
    actual = _sha256_file(path)
    if actual != expected:
        raise RuntimeError(f"{label} SHA-256 changed after trust verification")


def _privileged_verify_artifact(config, path, signature=None, metadata=None):
    if not PRIVILEGED_TRUST.is_file():
        raise RuntimeError(f"privileged trust verifier is missing: {PRIVILEGED_TRUST}")
    st = PRIVILEGED_TRUST.stat()
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise RuntimeError("privileged trust verifier is not root-owned or is writable")
    command = [sys.executable, str(PRIVILEGED_TRUST), "verify-package", str(path)]
    if signature: command += ["--signature", str(signature)]
    if metadata: command += ["--metadata", str(metadata)]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, env=privileged_env())
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "root v2 trust verification failed").strip())
    try:
        payload = json.loads(result.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError("root v2 trust verifier returned invalid output") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("root v2 trust verifier returned invalid data")
    return payload


def _verify_v2_job_trust(config, job):
    if job.get("action") == "bundle_install":
        return [_privileged_verify_artifact(config, job["bundle_path"], job.get("signature_path"), job.get("release_metadata_path"))]
    if job.get("action") == "batch_install":
        rows = []
        for item in job.get("artifacts") or []:
            kind = str(item.get("kind") or "package")
            path = item.get("bundle_path") if kind == "bundle" else item.get("path")
            rows.append(_privileged_verify_artifact(config, path, item.get("signature_path"), item.get("release_metadata_path")))
        return rows
    return []



def _authenticated_module_facts(root_trust):
    facts = {}
    for trust in root_trust or []:
        for row in trust.get("artifact_modules") or []:
            module_id = str(row.get("id") or "")
            if not PLUGIN_RE.fullmatch(module_id):
                raise RuntimeError("root verifier returned invalid module identity")
            if module_id in facts:
                raise RuntimeError(f"duplicate authenticated module id: {module_id}")
            facts[module_id] = {
                "version": str(row.get("version") or ""),
                "previous_module_ids": set(str(v) for v in (row.get("previous_module_ids") or [])),
            }
    return facts


def _validate_install_plan_against_signed_artifacts(job, packages, root_trust):
    """Bind mutable orchestration fields to facts extracted from signed bytes."""
    facts = _authenticated_module_facts(root_trust)
    package_ids = {str(item.get("id") or "") for item in packages}
    if not package_ids or package_ids != set(facts):
        raise RuntimeError("install plan package identities do not match root-verified signed artifacts")
    for item in packages:
        module_id = str(item.get("id") or "")
        supplied_version = str(item.get("version") or "").strip()
        signed_version = facts[module_id]["version"]
        if supplied_version and supplied_version != signed_version:
            raise RuntimeError(f"install plan version mismatch for {module_id}")
        item["version"] = signed_version

    plan = job.get("plan") if isinstance(job.get("plan"), dict) else {}
    order = [str(value) for value in (plan.get("order") or [])]
    if len(order) != len(set(order)) or set(order) != package_ids:
        raise RuntimeError("install order does not exactly match root-verified signed artifacts")
    actions = plan.get("actions") or []
    if not isinstance(actions, list):
        raise RuntimeError("install actions are invalid")
    action_ids = []
    for action in actions:
        if not isinstance(action, dict):
            raise RuntimeError("install action is invalid")
        module_id = str(action.get("id") or "")
        if module_id not in facts:
            raise RuntimeError("install action targets an unauthenticated module")
        action_ids.append(module_id)
        supplied_version = str(action.get("version") or "").strip()
        if supplied_version and supplied_version != facts[module_id]["version"]:
            raise RuntimeError(f"install action version mismatch for {module_id}")
        action["version"] = facts[module_id]["version"]
        previous = str(action.get("previous_module_id") or "").strip()
        if previous and previous not in facts[module_id]["previous_module_ids"]:
            raise RuntimeError(f"rename source for {module_id} is not authorized by the signed module manifest")
    if set(action_ids) != package_ids or len(action_ids) != len(package_ids):
        raise RuntimeError("install actions do not exactly match root-verified signed artifacts")
    return order, actions

def _authenticated_bundle_files(trust):
    rows = trust.get("artifact_package_files") if isinstance(trust, dict) else None
    if not isinstance(rows, list) or not rows:
        raise RuntimeError("root verifier did not return authenticated bundle package mapping")
    result = []
    seen_ids = set()
    seen_files = set()
    for row in rows:
        if not isinstance(row, dict):
            raise RuntimeError("root verifier returned invalid bundle package mapping")
        module_id = str(row.get("id") or "")
        filename = str(row.get("file") or "")
        version = str(row.get("version") or "")
        if not PLUGIN_RE.fullmatch(module_id) or not filename or not version:
            raise RuntimeError("root verifier returned invalid bundle package mapping")
        normalized = Path(filename)
        if normalized.is_absolute() or ".." in normalized.parts or len(normalized.parts) < 1:
            raise RuntimeError("root verifier returned unsafe bundle package path")
        if module_id in seen_ids or filename in seen_files:
            raise RuntimeError("root verifier returned duplicate bundle package mapping")
        seen_ids.add(module_id); seen_files.add(filename)
        result.append({"id": module_id, "file": filename, "version": version})
    return result


def _validated_bundle_member_name(raw_name):
    # ZIP paths are POSIX paths regardless of the host platform. Reject path
    # aliases (for example ./x.zip, a//b or a/./b) instead of letting
    # ZipFile.extractall collapse them onto an already verified child path.
    raw = str(raw_name or "")
    if not raw or "\\" in raw or raw.startswith("/"):
        raise RuntimeError("unsafe path in bundle")
    directory = raw.endswith("/")
    body = raw[:-1] if directory else raw
    parts = body.split("/")
    if not body or any(part in {"", ".", ".."} for part in parts):
        raise RuntimeError("unsafe or aliased path in bundle")
    canonical = "/".join(parts)
    return canonical + ("/" if directory else "")


def _extract_verified_bundle(source, extract, expected_hash, label):
    if not source.is_file():
        raise RuntimeError("root-private bundle snapshot is missing")
    _require_expected_hash(source, expected_hash, label)
    extract.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as zf:
        seen = set()
        for member in zf.infolist():
            canonical = _validated_bundle_member_name(member.filename)
            collision_key = canonical.rstrip("/")
            if collision_key in seen:
                raise RuntimeError("duplicate or aliased path in bundle")
            seen.add(collision_key)
            # Symlink entries are not valid bundle content. Their external
            # attributes encode the Unix file type when created on Unix.
            mode = (member.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise RuntimeError("symlink entry in bundle is not allowed")
        zf.extractall(extract)


def _resolve_authenticated_bundle_packages(extract, mapping, source_label):
    result = []
    for item in mapping:
        filename = str(item["file"])
        candidate = (extract / filename).resolve()
        try:
            candidate.relative_to(extract.resolve())
        except ValueError as exc:
            raise RuntimeError(f"authenticated bundle package path escapes bundle: {filename}") from exc
        if not candidate.is_file():
            raise RuntimeError(f"authenticated bundle package file is missing: {filename}")
        result.append({"id": item["id"], "path": str(candidate), "version": item["version"], "source": source_label})
    return result


def bundle_packages(job, running_root, root_trust):
    source = Path(str(job.get("bundle_path", ""))).resolve()
    extract = running_root / "bundle"
    _extract_verified_bundle(source, extract, root_trust.get("package_sha256"), "bundle")
    mapping = _authenticated_bundle_files(root_trust)
    return _resolve_authenticated_bundle_packages(extract, mapping, job.get("source"))


def batch_packages(job, running_root, root_trust):
    result = []
    artifacts = job.get("artifacts")
    if not isinstance(artifacts, list):
        # Compatibility with pre-1.15.8 jobs.
        artifacts = [{**item, "kind": "package"} for item in (job.get("packages") or [])]

    seen_ids = set()
    if not isinstance(root_trust, list) or len(root_trust) != len(artifacts):
        raise RuntimeError("root trust results do not match staged batch artifacts")
    for index, item in enumerate(artifacts):
        kind = str(item.get("kind") or "package")
        artifact_trust = root_trust[index]
        source = Path(str(item.get("bundle_path") if kind == "bundle" else item.get("path", ""))).resolve()
        if not source.is_file():
            raise RuntimeError(f"staged batch artifact missing: {item.get('id') or item.get('bundle_id') or index}")

        if kind == "bundle":
            extract = running_root / f"bundle-{index}"
            _extract_verified_bundle(source, extract, artifact_trust.get("package_sha256"), f"batch bundle {index}")
            mapping = _authenticated_bundle_files(artifact_trust)
            expanded = _resolve_authenticated_bundle_packages(extract, mapping, item.get("source"))
            for package in expanded:
                module_id = str(package["id"])
                if module_id in seen_ids:
                    raise RuntimeError(f"duplicate module id in batch: {module_id}")
                seen_ids.add(module_id)
                result.append(package)
            continue

        authenticated_modules = artifact_trust.get("artifact_modules") if isinstance(artifact_trust, dict) else None
        if not isinstance(authenticated_modules, list) or len(authenticated_modules) != 1:
            raise RuntimeError("root verifier must return exactly one authenticated module for a standalone batch package")
        authenticated = authenticated_modules[0]
        if not isinstance(authenticated, dict):
            raise RuntimeError("root verifier returned invalid standalone module identity")
        module_id = str(authenticated.get("id") or "")
        version = str(authenticated.get("version") or "")
        if not PLUGIN_RE.fullmatch(module_id) or not version:
            raise RuntimeError("root verifier returned invalid standalone module identity")
        if module_id in seen_ids:
            raise RuntimeError(f"duplicate module id in batch: {module_id}")
        seen_ids.add(module_id)
        _require_expected_hash(source, artifact_trust.get("package_sha256"), f"batch package {module_id}")
        result.append({"id": module_id, "version": version, "path": str(source), "source": item.get("source")})
    return result



def cleanup_successful_stage(job, log):
    """Remove staging artifacts after a successful v2 install job."""
    if job.get("action") == "bundle_install":
        source = Path(str(job.get("bundle_path", "")))
        try:
            source.resolve().relative_to(STAGED_ROOT.resolve())
            source.unlink(missing_ok=True)
        except Exception:
            pass
        for key in ("signature_path", "release_metadata_path"):
            if job.get(key):
                try: Path(str(job[key])).unlink(missing_ok=True)
                except OSError: pass
        upload_id = str(job.get("upload_id") or "")
        if JOB_RE.fullmatch(upload_id):
            (BUNDLES_ROOT / f"{upload_id}.json").unlink(missing_ok=True)
    elif job.get("action") == "batch_install":
        artifacts = job.get("artifacts")
        if not isinstance(artifacts, list):
            artifacts = [{**item, "kind": "package"} for item in (job.get("packages") or [])]
        for item in artifacts:
            kind = str(item.get("kind") or "package")
            source = Path(str(item.get("bundle_path") if kind == "bundle" else item.get("path", "")))
            try:
                source.resolve().relative_to(STAGED_ROOT.resolve())
                source.unlink(missing_ok=True)
            except Exception:
                pass
            for key in ("signature_path", "release_metadata_path"):
                if item.get(key):
                    try: Path(str(item[key])).unlink(missing_ok=True)
                    except OSError: pass
            upload_id = str(item.get("upload_id") or "")
            if JOB_RE.fullmatch(upload_id):
                root = BUNDLES_ROOT if kind == "bundle" else STAGED_ROOT
                (root / f"{upload_id}.json").unlink(missing_ok=True)
        batch_id = str(job.get("batch_id") or "")
        if JOB_RE.fullmatch(batch_id):
            (BATCHES_ROOT / f"{batch_id}.json").unlink(missing_ok=True)
    log.write("[TEC-TAC-MODULE-V2] cleaned successful staged artifacts\n")

def _confirmed_disable_modules(job):
    """The module ids the operator confirmed this job may disable (Core 1.17.11), validated."""
    values = job.get("disable_modules") or []
    if not isinstance(values, list) or any(not isinstance(value, str) or not PLUGIN_RE.fullmatch(value) for value in values):
        raise RuntimeError("invalid disable_modules")
    return [str(value) for value in values]


def _confirmed_enable_modules(job):
    """The module ids a disable job may switch back on (Core 1.17.12), validated."""
    values = job.get("enable_modules") or []
    if not isinstance(values, list) or any(not isinstance(value, str) or not PLUGIN_RE.fullmatch(value) for value in values):
        raise RuntimeError("invalid enable_modules")
    return [str(value) for value in values]


def _printable_text(value):
    return "".join(ch for ch in str(value) if 32 <= ord(ch) < 127)


def run_job(job_id):
    path, status = load_job(job_id)
    if status.get("status") not in {"dispatched", "running"}:
        raise SystemExit("job was not dispatched")
    _, immutable = load_running_request(job_id)
    job = {**immutable, "status": status.get("status"), "stage": status.get("stage"), "created_at": status.get("created_at")}
    acquire_lifecycle_lock()
    config = load_config()
    repo_root = Path(config.get("REPO_ROOT", "/opt/tec-tac")).resolve()
    log_path = LOGS_ROOT / f"{job_id}.log"
    running = RUNNING_ROOT / job_id
    backup = BACKUP_ROOT / job_id
    running.mkdir(parents=True, exist_ok=False)
    os.chown(running, 0, 0); os.chmod(running, 0o700)
    backup.mkdir(parents=True, exist_ok=True)

    # Finalize the immutable execution set before invoking any trust verifier.
    # Every later verification, extraction and install consumes only these
    # root-owned 0600 snapshots, never the claimed/request staging paths.
    try:
        job = _snapshot_v2_job_artifacts(job_id, job, running)
        root_trust = _verify_v2_job_trust(config, job)
    except BaseException:
        _cleanup_claimed_job_inputs(job_id)
        raise
    if root_trust:
        job["root_publisher_trust"] = root_trust

    job["status"] = "running"
    job["stage"] = "lifecycle"
    job["started_at"] = now()
    atomic_json(path, job)

    rc = 1
    touched = []
    try:
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"[TEC-TAC-MODULE-V2] started {now()} action={job['action']} target={job.get('plugin_id')}\n")
            trust = job.get("publisher_trust") if isinstance(job.get("publisher_trust"), dict) else {}
            if trust:
                log.write(f"[TEC-TAC-MODULE-V2] publisher_trust state={trust.get('state','unknown')} publisher={trust.get('publisher_id','')} key={trust.get('key_id','')} sha256={job.get('package_sha256','')}\n")
            if job["action"] in {"enable", "disable"}:
                affected = [str(value) for value in job.get("affected_modules") or [job["plugin_id"]]]
                if any(not PLUGIN_RE.fullmatch(value) for value in affected):
                    raise RuntimeError("invalid affected module id")
                # Enable one target; disable may cascade through dependants.
                enabled = job["action"] == "enable"
                disabled, reconciled, enabled_back, previous = [], [], [], {}
                if enabled:
                    confirmed = _confirmed_disable_modules(job)
                    # One state write under the lock: the rules are re-run on the state as it is now. The second
                    # confirmation (1.17.12) is read from the root-owned copy of the job, never from the web side.
                    disabled, reconciled, previous = apply_enable_job(repo_root, affected, confirmed, job.get("replacement_confirmed") is True)
                    if disabled:
                        log.write(f"[TEC-TAC-MODULE-V2] disabled replaced module(s): {', '.join(disabled)}\n")
                    if reconciled:
                        log.write(f"[TEC-TAC-MODULE-V2] disabled replacement(s) found enabled next to their replaced module: {', '.join(reconciled)}\n")
                    job["disabled_modules"], job["reconciled_modules"] = disabled, reconciled
                else:
                    # One state write under the lock (1.17.12): the disable and, for a replacement, the hand-back.
                    enabled_back, previous = apply_disable_job(repo_root, affected, _confirmed_enable_modules(job))
                    if enabled_back:
                        log.write(f"[TEC-TAC-MODULE-V2] enabled replaced module(s) handed back: {', '.join(enabled_back)}\n")
                    job["enabled_modules"] = enabled_back
                touched = affected + disabled + reconciled + enabled_back
                job["stage"] = "runtime-sync"
                atomic_json(path, job)
                try:
                    sync_and_reload(config, log, refresh_workers=True)
                except Exception:
                    if disabled or reconciled or enabled_back:
                        # Put every flag this job changed back, so the state is not left with a half-done replacement.
                        # 1.17.13: the job records what actually happened. ``rolled_back`` is set only after the flags
                        # were restored, ``rollback_error`` when restoring them raised; the audit row reads these fields.
                        job["stage"] = "rollback"
                        atomic_json(path, job)
                        try:
                            restore_enabled_flags(previous)
                            job["rolled_back"] = True
                        except (OSError, RuntimeError, ValueError) as restore_exc:
                            job["rollback_error"] = (_printable_text(restore_exc) or restore_exc.__class__.__name__)[:300]
                            log.write(f"[TEC-TAC-MODULE-V2] restoring the enabled flags failed: {restore_exc}\n")
                        atomic_json(path, job)
                        if job.get("rolled_back"):
                            try:
                                sync_and_reload(config, log, refresh_workers=True)
                            except Exception as rollback_exc:
                                log.write(f"[TEC-TAC-MODULE-V2] rollback runtime sync failed: {rollback_exc}\n")
                    raise
            elif job["action"] == "visibility":
                module_id = str(job.get("plugin_id") or "")
                if not PLUGIN_RE.fullmatch(module_id):
                    raise RuntimeError("invalid module id")
                set_visible(module_id, bool(job.get("visible", True)))
                touched = [module_id]
                job["stage"] = "ui-sync"
                atomic_json(path, job)
                sync_and_reload(config, log)
            else:
                packages = bundle_packages(job, running, root_trust[0]) if job["action"] == "bundle_install" else batch_packages(job, running, root_trust)
                order, actions = _validate_install_plan_against_signed_artifacts(job, packages, root_trust)
                if any(not PLUGIN_RE.fullmatch(value) for value in order):
                    raise RuntimeError("invalid install order")
                touched = order
                applied_renames = []
                # 1.18.64: a failed install_packages never returns its widened list, so start with the renamed-from ids too.
                backup_ids = list(order)
                for action in actions:
                    previous = str(action.get("previous_module_id") or "")
                    if previous and previous not in backup_ids:
                        backup_ids.append(previous)
                confirmed = _confirmed_disable_modules(job)
                pre_installed = set(read_installed_manifests(repo_root))
                disabled_by_job = []
                try:
                    actions_by_id = {str(item.get("id")): item for item in actions}

                    def prepare_install(module_id, package):
                        # 1.17.59: a fresh replacement is installed with its confirmed replaced module already disabled.
                        # The module state is backed up by now, so a failure puts the enabled flag back (see the except).
                        if module_id in pre_installed or (actions_by_id.get(module_id) or {}).get("action") != "install":
                            return
                        replaced = package_replaces(package, module_id)
                        if replaced and apply_install_prepare_disable(repo_root, replaced, confirmed, order, disabled_by_job):
                            log.write(f"[TEC-TAC-MODULE-V2] disabled replaced module before installing {module_id}: {replaced}\n")
                            log.flush()

                    backup_ids = install_packages(repo_root, packages, order, actions, log, backup, prepare=prepare_install)
                    # Read-only, before any further state is written: what would the new replacements disable? A replaced
                    # module switched off before its install shell is off already; the rules still run in full.
                    disables = verify_install_disables(repo_root, order, actions, pre_installed, confirmed)
                    categories = verify_install_categories(repo_root, order)
                    sources = {item.get("id"): item.get("source") for item in packages}
                    for action in actions:
                        if action.get("action") == "rename":
                            run_identity_migration(config, action, log)
                            migrate_module_state_identity(action["previous_module_id"], action["id"])
                            applied_renames.append(action)
                        remember_version(action["id"], action.get("version") or "0.0.0", sources.get(action["id"]), categories.get(action["id"]))
                    later = [name for name in disables if name not in disabled_by_job]
                    if later:
                        set_enabled(later, False)
                        disabled_by_job.extend(later)
                        log.write(f"[TEC-TAC-MODULE-V2] disabled replaced module(s): {', '.join(later)}\n")
                    if disabled_by_job:
                        job["disabled_modules"] = sorted(disabled_by_job)
                    job["stage"] = "runtime-sync"
                    atomic_json(path, job)
                    sync_and_reload(config, log, refresh_workers=True)
                    # 1.17.17: register the actions the installed modules declare (and drop what an upgrade dropped). A failure here
                    # fails the job and takes the rollback below, which puts the earlier registration back.
                    job["stage"] = "server-maintenance-actions"
                    atomic_json(path, job)
                    for action in actions:
                        if action.get("action") == "rename" and action.get("previous_module_id"):
                            sync_server_maintenance_actions(repo_root, str(action["previous_module_id"]), log, remove=True)
                    for module_id in order:
                        sync_server_maintenance_actions(repo_root, module_id, log)
                    # 1.17.116: then the sandbox runners (same order, same rollback).
                    job["stage"] = "sandbox-runners"
                    atomic_json(path, job)
                    for action in actions:
                        if action.get("action") == "rename" and action.get("previous_module_id"):
                            sync_sandbox_runners(repo_root, str(action["previous_module_id"]), log, remove=True)
                    for module_id in order:
                        sync_sandbox_runners(repo_root, module_id, log)
                    cleanup_successful_stage(job, log)
                except Exception:
                    job["stage"] = "rollback"
                    atomic_json(path, job)
                    for action in reversed(applied_renames):
                        try:
                            run_identity_migration(config, action, log, reverse=True)
                        except Exception as identity_rollback_exc:
                            log.write(f"[TEC-TAC-MODULE-V2] identity rollback failed: {identity_rollback_exc}\n")
                    restore_modules(repo_root, backup_ids, backup, log)
                    restore_server_maintenance_actions(repo_root, backup_ids, log)
                    restore_sandbox_runners(repo_root, backup_ids, log)
                    if disabled_by_job:
                        try:
                            set_enabled(disabled_by_job, True)
                        except Exception as reenable_exc:
                            log.write(f"[TEC-TAC-MODULE-V2] re-enabling replaced module(s) failed: {reenable_exc}\n")
                    try:
                        sync_and_reload(config, log, refresh_workers=True)
                    except Exception as rollback_exc:
                        log.write(f"[TEC-TAC-MODULE-V2] rollback runtime sync failed: {rollback_exc}\n")
                    raise
            rc = 0
    except Exception as exc:
        job["error"] = str(exc)
        job["error_type"] = exc.__class__.__name__
        try:
            with log_path.open("a", encoding="utf-8") as log:
                log.write(f"[TEC-TAC-MODULE-V2] failed: {exc}\n")
        except OSError:
            pass

    job["finished_at"] = now()
    if rc == 0:
        job["status"] = "succeeded"
        job["stage"] = "complete"
        job["error"] = None
        job["error_type"] = None
    else:
        job["status"] = "failed"
        if not job.get("stage"):
            job["stage"] = "failed"
    atomic_json(path, job)
    _cleanup_claimed_job_inputs(job_id)


def installed_dependencies(repo_root):
    """{module id: [ids it hard-depends on]} from the root-owned installed manifests (same trust rules as read_installed_manifests)."""
    root = Path(repo_root) / "extensions"
    found = {}
    try:
        folders = sorted(root.iterdir())
    except OSError:
        return found
    for folder in folders:
        try:
            info = os.lstat(folder)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or not _manifest_stat_ok(info):
            continue
        payload = _read_manifest_nofollow(folder / "tec_tac.json") or {}
        raw = payload.get("dependencies")
        found[folder.name] = sorted(key for key in raw if isinstance(key, str)) if isinstance(raw, dict) else []
    return found


def server_command(action, module_id, cascade=False, log=None):
    """Root-only enable or disable for ``sudo tec-tac-module-v2-job --server-command`` (1.18.11).

    Same rules as the browser path: an enable that would switch a replacement off is refused with the list (the command
    does not confirm that switch), a disable with enabled dependants is refused unless ``cascade``, and a disabled
    replacement hands its replaced module back. The one thing it skips is the core-module lock. Returns a result dict."""
    if action not in ("enable", "disable") or not PLUGIN_RE.fullmatch(str(module_id)):
        raise RuntimeError("usage: --server-command enable|disable <module-id> [--cascade]")
    log = log or sys.stderr
    acquire_lifecycle_lock()
    config = load_config()
    repo_root = Path(config.get("REPO_ROOT", "/opt/tec-tac")).resolve()
    manifests = read_installed_manifests(repo_root)
    if module_id not in manifests:
        raise RuntimeError(f"module {module_id} is not installed or has no trusted manifest")
    model = replacement_model(manifests, load_module_state())
    before = model[module_id]["enabled"]
    result = {"ok": True, "module": module_id, "action": action, "cascade": bool(cascade), "before": before,
              "after": action == "enable", "changed": before != (action == "enable"), "affected": [module_id], "enabled_back": []}
    if not result["changed"]:
        return result
    if action == "enable":
        disabled, reconciled, previous = apply_enable_job(repo_root, [module_id], [], False)
        result["disabled"] = disabled + reconciled
    else:
        dependencies = installed_dependencies(repo_root)
        affected = [module_id]
        pending = [module_id]
        while pending:
            current = pending.pop()
            for other, needs in sorted(dependencies.items()):
                if current in needs and other not in affected and (model.get(other) or {}).get("enabled"):
                    affected.insert(0, other)
                    pending.append(other)
        dependants = [mid for mid in affected if mid != module_id]
        if dependants and not cascade:
            raise RuntimeError(f"module {module_id} is required by enabled module(s): {', '.join(sorted(dependants))}. Use --cascade to switch them off too.")
        hand_back = []
        for mid in affected:
            node = model.get(mid) or {}
            target = model.get(node.get("replaces") or "")
            if node.get("enabled") and target and target["category"] in REPLACEABLE_CATEGORIES and not target["enabled"] and target["id"] not in affected:
                hand_back.append(target["id"])
        enabled_back, previous = apply_disable_job(repo_root, affected, sorted(set(hand_back)), skip_core_lock=True)
        result["affected"], result["enabled_back"] = affected, enabled_back
    try:
        sync_and_reload(config, log, refresh_workers=True)
    except Exception:
        restore_enabled_flags(previous)
        try:
            sync_and_reload(config, log, refresh_workers=True)
        except (RuntimeError, OSError) as rollback_exc:
            log.write(f"[TEC-TAC-MODULE-V2] rollback runtime sync failed: {rollback_exc}\n")
        raise
    return result


def record_server_command_audit(config, module_id, result, cascade, log):
    """Write the ``modify`` audit row of a server command without running Django as root (1.18.11).

    manage.py imports Tactical's virtualenv, settings and local_settings.py, all Tactical-owned, so it is demoted with
    runuser to the Tactical user, the way system-update-helper does. The state change is already done; a failed audit
    step is reported on stderr and never undoes it."""
    tactical_user = config.get("TACTICAL_USER", "tactical")
    py = Path(config.get("TACTICAL_PYTHON", "/rmm/api/env/bin/python"))
    manage = Path(config.get("TACTICAL_BACKEND_ROOT", "/rmm/api/tacticalrmm")) / "manage.py"
    framework = Path(config.get("TEC_TAC_FRAMEWORK_ROOT", "/opt/tec-tac/framework"))
    outcome = {key: result.get(key) for key in ("before", "after", "affected", "enabled_back")}
    outcome["cascade"] = bool(cascade)
    command = ["runuser", "-u", tactical_user, "--", str(py), str(manage), "tectac_module_state", module_id,
               "--record-outcome", json.dumps(outcome, sort_keys=True)]
    env = privileged_env({"PYTHONPATH": str(framework)})
    try:
        done = subprocess.run(command, cwd=str(manage.parent), env=env, capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        log.write(f"[TEC-TAC-MODULE-V2] the audit step could not run: {exc}\n")
        return False
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "").strip().splitlines()
        log.write(f"[TEC-TAC-MODULE-V2] the audit step failed: {detail[-1] if detail else done.returncode}\n")
        return False
    return True


def server_command_main(argv):
    """The ``--server-command`` entry point: ``argv`` is ``[script, "--server-command", action, module id, ["--cascade"]]``.

    Returns the exit code. The root check stays in the ``__main__`` block (1.18.11)."""
    # 1.18.11: the root entry point, run by the server owner as ``sudo tec-tac-module-v2-job --server-command ...``.
    # The sudoers lines allow ``--dispatch *`` only. The audit row is written by manage.py demoted to the Tactical user.
    if len(argv) == 5 and argv[4] != "--cascade":
        raise SystemExit("usage: tec-tac-module-v2-job --server-command enable|disable <module-id> [--cascade]")
    action, module_id = argv[2], argv[3]
    cascade = len(argv) == 5
    try:
        outcome = server_command(action, module_id, cascade=cascade)
    except RuntimeError as exc:
        raise SystemExit(f"refused: {exc}")
    if not outcome.get("changed"):
        print(f"{module_id} is already {'on' if outcome.get('after') else 'off'}. Nothing changed.")
        return 0
    audited = record_server_command_audit(load_config(), module_id, outcome, cascade, sys.stderr)
    print(f"{module_id} is now {'on' if outcome.get('after') else 'off'}." + (" An audit row was written." if audited else " The audit row could not be written; see the message above."))
    for label, key in (("Also switched off", "affected"), ("Switched back on", "enabled_back"), ("Also switched off by the replacement rule", "disabled")):
        extra = [item for item in (outcome.get(key) or []) if item != module_id]
        if extra:
            print(f"{label}: " + ", ".join(extra) + ".")
    return 0


def mark_failed(job_id, error):
    try:
        path, job = load_job(job_id)
        job["status"] = "failed"
        job["finished_at"] = now()
        job["error"] = str(error) or error.__class__.__name__
        job["error_type"] = error.__class__.__name__
        atomic_json(path, job)
    except Exception:
        pass


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    if len(sys.argv) in (4, 5) and sys.argv[1] == "--server-command":
        raise SystemExit(server_command_main(sys.argv))
    if len(sys.argv) != 3 or sys.argv[1] not in {"--dispatch", "--run"}:
        raise SystemExit("usage: tec-tac-module-v2-job --dispatch|--run <job-id>")
    if sys.argv[1] == "--dispatch":
        dispatch(sys.argv[2])
    else:
        try:
            run_job(sys.argv[2])
        except BaseException as exc:
            mark_failed(sys.argv[2], exc)
            raise
