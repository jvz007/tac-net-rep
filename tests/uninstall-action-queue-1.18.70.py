#!/usr/bin/env python3
"""1.18.70 regression (AD-90), updated for 1.18.71 (the action is created, not dispatched, at queue time; one remove at a time): ``queue_remove`` starts the module's ``uninstall_action`` once, through the server-maintenance runner.

Django-free. The real ``module_manager.queue_remove`` and the real ``server_maintenance.start_uninstall_action`` run over stubs: the
installed plugin list, the registered action, the permission check and the root dispatch are replaced. Covered: the action runs once
with no parameters and the uninstalling person's name; that person needs only the module-manager permission (not the action's own, and
the owner module need not be enabled); no key means no runner call and a job with none of the new fields; a refusal, a validation error,
a dispatch failure and a missing action each still queue the remove job with a plain warning; a person without the module-manager
permission cannot trigger it (the remove still queues, with a warning); the action must be the one in the installed manifest and owned
by the module; public_job lets the new keys through.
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

_rbac = types.ModuleType("tec_tac.rbac")  # the real one needs Django models
_rbac.CORE_PRIVILEGED_PERMISSION = "core.privileged_operations"
sys.modules["tec_tac.rbac"] = _rbac

from tec_tac import safe_files  # noqa: E402
from tec_tac import module_manager as mm  # noqa: E402
from tec_tac import module_manager_v2 as v2  # noqa: E402
rbac = _rbac
from tec_tac import server_maintenance as sm  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="tt-uninstall-queue-"))
if os.name == "nt":
    safe_files._fsync_directory = lambda path: None

# ------------------------------------------------------------------------------------------ seams
PLUGINS = {}      # module id -> declared uninstall_action
ACTIONS = {}      # action id -> registered action definition
PRIVILEGED = {"alice": True, "bob": False}
DISPATCHES = []   # (command, job id) of the server-maintenance runner
DISPATCH_ERROR = []
READ_COUNT = []


def plugin(module_id, action=""):
    return SimpleNamespace(plugin_type="extension", plugin_id=module_id, uninstall_action=action)


mm.get_plugins = lambda: tuple(plugin(mid, act) for mid, act in PLUGINS.items())
from tec_tac import registry  # noqa: E402

registry.get_plugins = mm.get_plugins  # start_uninstall_action reads the installed manifest through the registry
mm.installed_catalog = lambda: [{"id": mid, "managed": True} for mid in PLUGINS]
v2.installed_catalog_v2 = lambda: [{"id": mid, "category": "premium", "enabled": False, "replaces": "", "managed": True, "protected": False,
                                    "legacy": False, "dependencies": {}, "runtime_requirements": [], "extension_version": "1.0.0"} for mid in PLUGINS]
v2.enforce_core_lock = lambda *a, **k: None
v2._iter_jobs = lambda: [json.loads(p.read_text(encoding="utf-8")) for p in sorted(mm.JOBS_ROOT.glob("*.json"))] if mm.JOBS_ROOT.is_dir() else []
mm._remove_hand_back = lambda plugin_id, confirm: ([], [])
REMOVE_DISPATCHES = []
REMOVE_DISPATCH_ERROR = []


def fake_remove_dispatch(job_id):
    if REMOVE_DISPATCH_ERROR:
        raise mm.ModuleManagerError("Privileged module helper is not installed.")
    REMOVE_DISPATCHES.append(job_id)


mm._dispatch = fake_remove_dispatch
mm.JOBS_ROOT = TMP / "jobs"
mm.LOGS_ROOT = TMP / "logs"

rbac.can_manage_privileged_operations = lambda user: bool(PRIVILEGED.get(getattr(user, "username", None)))
sm._jobs_root = lambda: TMP / "sm-jobs"
(TMP / "sm-jobs").mkdir()


def read_action(action_id):
    READ_COUNT.append(action_id)
    if action_id not in ACTIONS:
        raise sm.ServerMaintenanceNotFound(f"Action {action_id!r} is not registered.", classification="action_not_found")
    return dict(ACTIONS[action_id])


sm._read_action = read_action


def fake_dispatch(command, job_id, handover=None):
    if DISPATCH_ERROR:
        raise sm.ServerMaintenanceError("Unable to dispatch privileged server-maintenance operation: sudo failed", job_id=job_id, classification="dispatch_failed")
    DISPATCHES.append((command, job_id))


sm._dispatch = fake_dispatch
sm._public_job = lambda job, include_output=True: {"id": job["id"], "status": job["status"], "action": job["action"]}


def reset():
    for folder in (mm.JOBS_ROOT, TMP / "sm-jobs"):
        if folder.is_dir():
            for f in folder.glob("*.json"):
                f.unlink()
    DISPATCHES.clear(); DISPATCH_ERROR.clear(); READ_COUNT.clear(); REMOVE_DISPATCHES.clear(); REMOVE_DISPATCH_ERROR.clear()


def action(owner="waf", permission="waf.guard-remove", **extra):
    base = {"id": "waf.guard-remove", "owner_module": owner, "permission": permission, "revision": "1",
            "parameters": {"keep_previous_deb": {"type": "boolean", "default": True}}}
    base.update(extra)
    return base


def stored_remove_job():
    files = sorted(mm.JOBS_ROOT.glob("*.json"))
    must(len(files) == 1, files)
    return json.loads(files[0].read_text(encoding="utf-8"))


def sm_jobs():
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((TMP / "sm-jobs").glob("*.json"))]


ALICE, BOB = SimpleNamespace(username="alice", is_authenticated=True), SimpleNamespace(username="bob", is_authenticated=True)

# ------------------------------------------------------------------------------------------ it runs once, with no parameters
reset()
PLUGINS.clear(); PLUGINS["waf"] = "waf.guard-remove"
ACTIONS["waf.guard-remove"] = action()
result = mm.queue_remove("waf", requested_by="alice", actor=ALICE)
must(DISPATCHES == [], "1.18.71: Core does not dispatch the action when the uninstall is queued")
must(REMOVE_DISPATCHES == [result["id"]], "only the remove job is dispatched")
job = stored_remove_job()
ua = job["uninstall_action"]
must(ua["action"] == "waf.guard-remove" and ua["server_job_id"] and ua["refused_reason"] is None, ua)
must(job["warnings"] == [], job)
must(result["uninstall_action"] == ua and result["warnings"] == [], "public_job carries the new keys")
(sm_job,) = sm_jobs()
must(sm_job["id"] == ua["server_job_id"] and sm_job["status"] == "queued" and sm_job["stage"] == "queued", "the server job is created and left queued")
must(sm_job["parameters"] == {"keep_previous_deb": True}, "the action's own default, nothing passed in")
must(sm_job["context"]["requested_by"] == "alice" and sm_job["context"]["source_module"] == "core", sm_job["context"])
must(sm_job["owner_module"] == "waf" and sm_job["action"] == "waf.guard-remove", sm_job)
print("       created once (queued, not dispatched), no parameters, for the uninstalling person; the 202 body and the job carry uninstall_action and warnings")

# the action's own permission is not asked for, and the owner module does not need to be enabled (alice holds nothing but module-manager)
must(sm_job["action_permission"] == "waf.guard-remove", "the permission is recorded on the job for cancel and read")

# ------------------------------------------------------------------------------------------ no key: nothing changes
reset()
PLUGINS.clear(); PLUGINS["plain"] = ""
result = mm.queue_remove("plain", requested_by="alice", actor=ALICE)
job = stored_remove_job()
must(READ_COUNT == [] and DISPATCHES == [] and sm_jobs() == [], "no runner call")
must("uninstall_action" not in job and "warnings" not in job, job)
must("uninstall_action" not in result and "warnings" not in result, result)
print("       no key: no runner call and a job with none of the new fields")

# ------------------------------------------------------------------------------------------ refusals never block the uninstall
PLUGINS.clear(); PLUGINS["waf"] = "waf.guard-remove"


def blocked_case(label, setup, expect_text):
    reset()
    setup()
    result = mm.queue_remove("waf", requested_by="alice", actor=ALICE if label != "nopermission" else BOB)
    job = stored_remove_job()
    must(job["status"] == "queued" and job["action"] == "remove", (label, job))
    ua = job["uninstall_action"]
    must(ua["server_job_id"] is None and expect_text in ua["refused_reason"], (label, ua))
    must(len(job["warnings"]) == 1 and "waf.guard-remove" in job["warnings"][0] and "still being uninstalled" in job["warnings"][0], (label, job["warnings"]))
    must(result["warnings"] == job["warnings"], label)
    return job


blocked_case("missing", lambda: ACTIONS.clear(), "not registered")
ACTIONS["waf.guard-remove"] = action()
blocked_case("secret inputs", lambda: ACTIONS.update({"waf.guard-remove": action(secret_inputs=[{"name": "tok", "required": True}])}), "secret inputs")
ACTIONS["waf.guard-remove"] = action()
blocked_case("nopermission", lambda: None, "module-manager permission")
must(DISPATCHES == [] and sm_jobs() == [], "a person without the module-manager permission starts nothing")
blocked_case("foreign owner", lambda: ACTIONS.update({"waf.guard-remove": action(owner="other")}), "not registered by module")
ACTIONS["waf.guard-remove"] = action()
PLUGINS["waf"] = "waf.guard-remove"

# a validation error from the runner (bad stored parameter schema) is a warning too
reset()
ACTIONS["waf.guard-remove"] = action(parameters={"need": {"type": "string", "required": True}})
result = mm.queue_remove("waf", requested_by="alice", actor=ALICE)
job = stored_remove_job()
must(job["status"] == "queued" and "need" in job["uninstall_action"]["refused_reason"] and job["warnings"], job)
must(DISPATCHES == [], "nothing was started")

# an unexpected error is a warning with a fixed text, never the raw error
reset()
ACTIONS["waf.guard-remove"] = action()
sm._read_action = lambda action_id: (_ for _ in ()).throw(RuntimeError("secret internal path /root/x"))
result = mm.queue_remove("waf", requested_by="alice", actor=ALICE)
job = stored_remove_job()
must("secret internal path" not in json.dumps(job) and "unexpected error" in job["uninstall_action"]["refused_reason"], job)
sm._read_action = read_action
print("       a refusal, a validation error, a dispatch failure and a missing action each still queue the remove job with a warning")

# ------------------------------------------------------------------------------------------ 1.18.71: one remove at a time
reset()
ACTIONS["waf.guard-remove"] = action()
first = mm.queue_remove("waf", requested_by="alice", actor=ALICE)
must(len(sm_jobs()) == 1 and len(REMOVE_DISPATCHES) == 1)
try:
    mm.queue_remove("waf", requested_by="alice", actor=ALICE)
    raise AssertionError("a second remove while one is queued must be refused")
except mm.ModuleManagerError as exc:
    must("already queued or running" in str(exc), exc)
must(len(sm_jobs()) == 1 and len(list(mm.JOBS_ROOT.glob("*.json"))) == 1 and len(REMOVE_DISPATCHES) == 1, "the refused second remove created and dispatched nothing")
for state in ("dispatched", "running"):
    path = mm.JOBS_ROOT / f"{first['id']}.json"
    data = json.loads(path.read_text(encoding="utf-8")); data["status"] = state; path.write_text(json.dumps(data), encoding="utf-8")
    try:
        mm.queue_remove("waf", requested_by="alice", actor=ALICE)
        raise AssertionError(f"refused while {state}")
    except mm.ModuleManagerError:
        pass
# another module is not blocked; a finished or failed remove does not block
PLUGINS["other"] = ""
mm.queue_remove("other", requested_by="alice", actor=ALICE)
for state in ("succeeded", "failed", "dispatch_failed"):
    path = mm.JOBS_ROOT / f"{first['id']}.json"
    data = json.loads(path.read_text(encoding="utf-8")); data["status"] = state; path.write_text(json.dumps(data), encoding="utf-8")
    mm.queue_remove("waf", requested_by="alice", actor=ALICE)
    for p in list(mm.JOBS_ROOT.glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if p.name != f"{first['id']}.json" and d["plugin_id"] == "waf":
            p.unlink()
PLUGINS.pop("other")
lock_src = inspect.getsource(mm._RemoveQueueLock) + inspect.getsource(mm.queue_remove)
must("LOCK_EX" in lock_src and "remove.lock" in lock_src, "a flock on a lock file in the module-manager state folder")
body = inspect.getsource(mm.queue_remove)
must(body.index("_RemoveQueueLock()") < body.index("_remove_already_pending") < body.index("_start_uninstall_action") < body.index("_new_job(payload)") < body.index("_dispatch(job"),
     "check, server job and remove job file are written under the lock; the dispatch is after it")
print("       a second remove is refused while one is queued, dispatched or running; it creates nothing")

# ------------------------------------------------------------------------------------------ 1.18.71: the remove job cannot be dispatched
reset()
REMOVE_DISPATCH_ERROR.append(1)
try:
    mm.queue_remove("waf", requested_by="alice", actor=ALICE)
    raise AssertionError("the dispatch error still reaches the caller")
except mm.ModuleManagerError:
    pass
job = stored_remove_job()
must(job["status"] == "dispatch_failed", job)
must(job["uninstall_action"]["result"] == "not_run" and "did not run" in job["uninstall_action"]["reason"], job["uninstall_action"])
must(sm_jobs() == [] and DISPATCHES == [], "the never-started server job is deleted; it was never dispatched")
reset()
mm.queue_remove("waf", requested_by="alice", actor=ALICE)  # dispatch works again: the earlier failure does not block a retry
must(len(sm_jobs()) == 1)
print("       when the remove job cannot be dispatched, the unstarted action job is deleted and not_run is recorded")

# ------------------------------------------------------------------------------------------ the manifest decides which action
reset()
PLUGINS["waf"] = "waf.guard-remove"
try:
    sm.start_uninstall_action(plugin_id="waf", action_id="waf.something-else", actor=ALICE)
    raise AssertionError("an action the installed manifest does not name must be refused")
except sm.ServerMaintenanceValidationError:
    pass
try:
    sm.start_uninstall_action(plugin_id="waf", action_id="waf.guard-remove", actor=None)
    raise AssertionError("no person, no run")
except sm.ServerMaintenancePermissionDenied:
    pass
must(DISPATCHES == [] and sm_jobs() == [])

# the public provider is unchanged: start() still needs the action's own permission
provider = sm.ServerMaintenanceProvider()
try:
    provider.start(action="waf.guard-remove", context={"source_module": "x", "source_action": "y", "requested_by": "alice"}, user=ALICE)
    raise AssertionError("start() still checks the action's own permission")
except sm.ServerMaintenancePermissionDenied:
    pass
must("start_uninstall_action" not in dir(sm.ServerMaintenanceProvider), "not an operation of the public provider")
must(list(inspect.signature(sm.ServerMaintenanceProvider.start).parameters) == ["self", "action", "parameters", "context", "user"], "start() keeps its signature")
print("       the manifest decides the action; the public start() keeps its permission check and signature")
print("PASS uninstall action queue 1.18.70")
