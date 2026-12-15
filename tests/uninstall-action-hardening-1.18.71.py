#!/usr/bin/env python3
"""1.18.71 regression (AD-90, the five items the 1.18.70 review held): the public provider has no way round the permission check; the
uninstall action runs at most once; an uninstall action with secret_inputs is refused.

Django-free, same stub style as tests/uninstall-action-queue-1.18.70.py. Covered:
* ``get_capability('core.server_maintenance')`` (the provider) and its class have no attribute, method or parameter named
  ``check_permission`` or ``_start``; ``start``'s signature line is byte-identical; a permission-gated action started through the
  provider with no user or an unpermitted user raises ServerMaintenancePermissionDenied and creates no job file; a permitted user starts it;
  ``start_uninstall_action`` works for the declared action only and is refused for an action that lists secret_inputs.
* Two sequential remove jobs for one module run the action at most once (the second is refused and creates nothing).
* A registry manifest with secret_inputs on the uninstall action is refused (see also tests/uninstall-action-manifest-1.18.70.py).
"""
from __future__ import annotations

import inspect
import json
import logging
import os
import sys
import tempfile
import types
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "framwork"))
logging.disable(logging.CRITICAL)


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


def _stub(name, **attrs):
    module = types.ModuleType(name)
    module.__dict__.update(attrs)
    sys.modules.setdefault(name, module)


_stub("fcntl", LOCK_EX=2, LOCK_SH=1, LOCK_UN=8, flock=lambda *a: None)
_stub("pwd", getpwnam=lambda name: None)
for _name in ("cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives", "cryptography.hazmat.primitives.asymmetric"):
    _stub(_name)
_stub("cryptography.hazmat.primitives.serialization")
_stub("cryptography.hazmat.primitives.asymmetric.ed25519", Ed25519PublicKey=object)
_stub("cryptography.exceptions", InvalidSignature=Exception)
if not hasattr(os, "fchmod"):
    os.fchmod = lambda *a, **k: None
if not hasattr(os, "chown"):
    os.chown = lambda *a, **k: None

_rbac = types.ModuleType("tec_tac.rbac")
_rbac.CORE_PRIVILEGED_PERMISSION = "core.privileged_operations"
sys.modules["tec_tac.rbac"] = _rbac

from tec_tac import safe_files  # noqa: E402
from tec_tac import module_manager as mm  # noqa: E402
from tec_tac import module_manager_v2 as v2  # noqa: E402
from tec_tac import registry  # noqa: E402
from tec_tac import server_maintenance as sm  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="tt-uninstall-hardening-"))
if os.name == "nt":
    safe_files._fsync_directory = lambda path: None

PLUGINS = {"waf": "waf.guard-remove"}
HOLDERS = {"alice": True}      # may manage privileged operations (module manager)
ACTION_HOLDERS = {"carol": True}  # holds the action's own permission
DISPATCHES = []
REMOVE_DISPATCHES = []
ACTIONS = {}


def plugin(module_id, action=""):
    return SimpleNamespace(plugin_type="extension", plugin_id=module_id, uninstall_action=action)


mm.get_plugins = lambda: tuple(plugin(mid, act) for mid, act in PLUGINS.items())
registry.get_plugins = mm.get_plugins
mm.installed_catalog = lambda: [{"id": mid, "managed": True} for mid in PLUGINS]
v2.installed_catalog_v2 = lambda: []
v2.enforce_core_lock = lambda *a, **k: None
v2._iter_jobs = lambda: [json.loads(p.read_text(encoding="utf-8")) for p in sorted(mm.JOBS_ROOT.glob("*.json"))] if mm.JOBS_ROOT.is_dir() else []
mm._remove_hand_back = lambda plugin_id, confirm: ([], [])
mm._dispatch = lambda job_id: REMOVE_DISPATCHES.append(job_id)
mm.JOBS_ROOT = TMP / "jobs"
mm.LOGS_ROOT = TMP / "logs"
_rbac.can_manage_privileged_operations = lambda user: bool(HOLDERS.get(getattr(user, "username", None)))
sm._jobs_root = lambda: TMP / "sm-jobs"
sm._state_root = lambda: TMP / "sm-state"
(TMP / "sm-jobs").mkdir()
sm.holds_action_permission = lambda user, permission: bool(ACTION_HOLDERS.get(getattr(user, "username", None)))
sm._record_permission_denied = lambda **kw: None
sm._read_action = lambda action_id: dict(ACTIONS[action_id]) if action_id in ACTIONS else (_ for _ in ()).throw(
    sm.ServerMaintenanceNotFound("not registered", classification="action_not_found"))
sm._dispatch = lambda command, job_id, handover=None: DISPATCHES.append((command, job_id))
sm._public_job = lambda job, include_output=True: {"id": job["id"], "status": job["status"], "action": job["action"]}
sm._read_job = lambda job_id: json.loads((TMP / "sm-jobs" / f"{job_id}.json").read_text(encoding="utf-8"))
module_state = types.ModuleType("tec_tac.module_state")
module_state.is_enabled = lambda module_id: True
sys.modules["tec_tac.module_state"] = module_state
import tec_tac  # noqa: E402

tec_tac.module_state = module_state


def sm_files():
    return sorted((TMP / "sm-jobs").glob("*.json"))


def clear():
    for folder in (TMP / "sm-jobs", mm.JOBS_ROOT):
        if folder.is_dir():
            for f in folder.glob("*.json"):
                f.unlink()
    DISPATCHES.clear()
    REMOVE_DISPATCHES.clear()


ACTIONS["waf.guard-remove"] = {"id": "waf.guard-remove", "owner_module": "waf", "permission": "waf.guard-remove", "revision": "1", "parameters": {}}
CONTEXT = {"source_module": "x", "source_action": "y", "requested_by": "someone"}
ALICE, CAROL, NOBODY = (SimpleNamespace(username=n, is_authenticated=True) for n in ("alice", "carol", "nobody"))

# ------------------------------------------------------------------------------------------ item 1: no way round the permission check
sm.HELPER = types.SimpleNamespace(is_file=lambda: True)  # the capability reports healthy when the root helper is installed
sm.register_core_server_maintenance_capability()
from tec_tac import capabilities  # noqa: E402

handle = capabilities.get_capability("core.server_maintenance")
must(isinstance(handle, sm.ServerMaintenanceProvider), "the capability handle is the provider")
for obj in (handle, type(handle), sm.get_server_maintenance_provider(), sm.ServerMaintenanceProvider):
    names = dir(obj)
    must("check_permission" not in names and "_start" not in names, f"{obj!r} exposes no bypass attribute")
    for name in names:
        member = getattr(obj, name, None)
        if callable(member):
            try:
                params = inspect.signature(member).parameters
            except (TypeError, ValueError):
                continue
            must("check_permission" not in params, f"{name} takes no check_permission parameter")
src = (ROOT / "framwork" / "tec_tac" / "server_maintenance.py").read_text(encoding="utf-8")
provider_src = src[src.index("class ServerMaintenanceProvider:"):src.index("_PROVIDER = ServerMaintenanceProvider()")]
must("check_permission=True" in provider_src and "check_permission=False" not in provider_src, "the provider always passes True")
must(src.count("check_permission=False") == 1 and "_validate_start(declared, None, context, actor, check_permission=False)" in src, "start_uninstall_action is the only caller that passes False")
# the signature line start's tests assert is byte-identical
must("    def start(self, *, action: str, parameters: dict | None = None, context: dict, user=None) -> dict:" in src, "start's signature line")
# 1.18.71 rebuild: _resolve_secret_inputs is NOT stubbed here, so its code-object caller guard runs for real. start() and
# start_uninstall_action() must pass it; _prepare_job (which broke it) is gone and no other function may call the resolver.
must(sm._resolve_secret_inputs.__name__ == "_resolve_secret_inputs" and "_prepare_job" not in src, "the resolver is real and _prepare_job is gone")
must(src.count("_resolve_secret_inputs(str(action_def") == 1, "the resolver has one caller")
try:
    sm._resolve_secret_inputs("waf.guard-remove")  # called from module level: the guard must refuse
    raise AssertionError("the caller guard accepted a foreign caller")
except sm.ServerMaintenanceValidationError as exc:
    must(getattr(exc, "classification", "") == "secret_not_allowed", exc)
print("       the capability handle exposes no callable that can skip the permission or owner-enabled check")

# a permission-gated action through the provider: no user, an unpermitted user -> refused, no job file
clear()
for user in (None, NOBODY, ALICE):  # ALICE manages modules but does not hold the action's own permission
    try:
        handle.start(action="waf.guard-remove", context=CONTEXT, user=user)
        raise AssertionError(f"started for {user!r}")
    except sm.ServerMaintenancePermissionDenied:
        pass
must(sm_files() == [] and DISPATCHES == [], "a refused start creates no job file and dispatches nothing")
started = handle.start(action="waf.guard-remove", context=CONTEXT, user=CAROL)
must(len(sm_files()) == 1 and DISPATCHES == [("--dispatch", started["id"])], "a permitted user still starts it, and it dispatches")
# the owner module must be enabled
clear()
module_state.is_enabled = lambda module_id: False
try:
    handle.start(action="waf.guard-remove", context=CONTEXT, user=CAROL)
    raise AssertionError("a disabled owner module is refused")
except sm.ServerMaintenanceValidationError as exc:
    must(getattr(exc, "classification", "") == "action_disabled", exc)
must(sm_files() == [], "no job for a disabled owner")
module_state.is_enabled = lambda module_id: True
print("       through the provider: no user or an unpermitted user is refused and creates no job; a permitted user still starts it")

# start_uninstall_action: declared action only; creates the job, does not dispatch
clear()
made = sm.start_uninstall_action(plugin_id="waf", action_id="waf.guard-remove", actor=ALICE)
must(len(sm_files()) == 1 and DISPATCHES == [] and made["status"] == "queued", "created queued, not dispatched")
for bad in ("waf.other", "", "other.x"):
    try:
        sm.start_uninstall_action(plugin_id="waf", action_id=bad, actor=ALICE)
        raise AssertionError(f"refused {bad!r}")
    except sm.ServerMaintenanceValidationError:
        pass
try:
    sm.start_uninstall_action(plugin_id="waf", action_id="waf.guard-remove", actor=NOBODY)
    raise AssertionError("module-manager permission needed")
except sm.ServerMaintenancePermissionDenied:
    pass
must(len(sm_files()) == 1, "only the first call made a job")
# an action that lists secret_inputs is refused, with no job and no secret handling
clear()
ACTIONS["waf.guard-remove"]["secret_inputs"] = [{"name": "api_key", "required": True}]
try:
    sm.start_uninstall_action(plugin_id="waf", action_id="waf.guard-remove", actor=ALICE)
    raise AssertionError("secret_inputs refused")
except sm.ServerMaintenanceValidationError as exc:
    must("secret" in str(exc), exc)
must(sm_files() == [] and DISPATCHES == [])
del ACTIONS["waf.guard-remove"]["secret_inputs"]
print("       start_uninstall_action: the declared action only; refused for secret_inputs; creates a queued job and dispatches nothing")

# ------------------------------------------------------------------------------------------ item 2: at most once
clear()
first = mm.queue_remove("waf", requested_by="alice", actor=ALICE)
try:
    mm.queue_remove("waf", requested_by="alice", actor=ALICE)
    raise AssertionError("a second remove of the same module is refused while the first is pending")
except mm.ModuleManagerError:
    pass
must(len(sm_files()) == 1 and len(list(mm.JOBS_ROOT.glob("*.json"))) == 1 and REMOVE_DISPATCHES == [first["id"]] and DISPATCHES == [],
     "two sequential removes create one action job, one remove job and no Core-side dispatch of the action")
print("       two sequential removes for one module create the action job once")

# ------------------------------------------------------------------------------------------ 1.18.71 rebuild: the lock lives where the web process can write
clear()
lock_src = (ROOT / "framwork" / "tec_tac" / "module_manager.py").read_text(encoding="utf-8")
must('(JOBS_ROOT / ".remove.lock").open("a+")' in lock_src and 'JOBS_ROOT.parent / "remove.lock"' not in lock_src, "the lock is in the writable jobs folder")
_real_open = Path.open


def _denied(self, *a, **k):
    if self.name == ".remove.lock":
        raise PermissionError(13, "denied")
    return _real_open(self, *a, **k)


Path.open = _denied
try:
    clear()
    try:
        mm.queue_remove("waf", requested_by="alice", actor=ALICE)
        raise AssertionError("an unwritable lock is a plain refusal")
    except mm.ModuleManagerError as exc:
        must("could not be queued" in str(exc), exc)
    must(not list(mm.JOBS_ROOT.glob("*.json")), "nothing created when the lock cannot be taken")
finally:
    Path.open = _real_open
clear()
mm.queue_remove("waf", requested_by="alice", actor=ALICE)
must((mm.JOBS_ROOT / ".remove.lock").is_file(), "the lock file is created in the jobs folder")
installer = (ROOT / "install.sh").read_text(encoding="utf-8")
must('"$1/.remove.lock"' in installer and 'run_as_tactical bash -c' in installer, "install.sh VERIFY: the Tactical user can create the lock")
print("       remove lock: in the jobs folder, an OSError is a plain refusal, install.sh verifies it")
# rebuild label gate: source files outside the allowed list must not carry the -N label
for rel in ("framwork/tec_tac/module_manager.py", "install.sh", "tests/uninstall-action-hardening-1.18.71.py"):
    must("1.18.71" + "-1" not in (ROOT / rel).read_text(encoding="utf-8"), rel + " carries no rebuild label")

# ------------------------------------------------------------------------------------------ the registry refuses secret_inputs on the uninstall action
manifest_test = (ROOT / "tests" / "uninstall-action-manifest-1.18.70.py").read_text(encoding="utf-8")
must('secret_inputs=[{"name": "api_key", "required": True}]' in manifest_test, "the manifest test covers it")
reg_src = (ROOT / "framwork" / "tec_tac" / "registry.py").read_text(encoding="utf-8")
must('if entry.get("secret_inputs"):' in reg_src and "cannot hand secrets over" in reg_src)
print("PASS uninstall action hardening 1.18.71")
