#!/usr/bin/env python3
"""1.18.72 regression (AD-90): the held items of the 1.18.71 review on the uninstall action.

Django-free. Three parts. (1) The root helper (scripts/module-job-helper.py, loaded by path like uninstall-action-helper-1.18.70.py): a job
the maintenance helper may already have started is waited for, never reported as not_run; the public job must still be queued for the same
action before ``--dispatch``; ``--dispatch`` and ``--cancel`` get no stdin. (2) ``queue_remove`` expires a remove job of the same module that
has been pending longer than REMOVE_JOB_STALE_SECONDS. (3) The audit sweep writes "did not run" only for a dispatch_failed job whose record
says not_run; a 1.18.70 job gets a neutral reason. Linux-only behaviour (real lock, root dispatch, dir_fd) cannot run here.
"""
from __future__ import annotations

import inspect
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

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
if not hasattr(os, "fchmod"):
    os.fchmod = lambda *a, **k: None
if not hasattr(os, "chown"):
    os.chown = lambda *a, **k: None

# ============================================================================================ 1. the root helper
HELPER_PATH = ROOT / "scripts" / "module-job-helper.py"
helper_source = HELPER_PATH.read_text(encoding="utf-8")
helper = types.ModuleType("module_job_helper_held_under_test")
helper.__file__ = str(HELPER_PATH)
exec(compile(helper_source.replace("TRUSTED_BASH = _resolve_trusted_bash()", 'TRUSTED_BASH = "/bin/bash"'), str(HELPER_PATH), "exec"), helper.__dict__)

TMP = Path(tempfile.mkdtemp(prefix="tt-uninstall-held-"))
REPO, SMROOT = TMP / "repo", TMP / "sm-root"
JOBS = SMROOT / "jobs"
JOBS.mkdir(parents=True)
helper.load_config = lambda: {"TEC_TAC_SERVER_MAINTENANCE_ROOT": str(SMROOT)}
helper._trusted_stat = lambda info: True
UUID_A = "11111111-2222-3333-4444-555555555555"
REQUEST = {"action": "waf.guard-remove", "server_job_id": UUID_A}


class Log:
    def __init__(self):
        self.lines = []

    def write(self, text):
        self.lines.append(text)

    def flush(self):
        pass

    def text(self):
        return "".join(self.lines)


def manifest(action="waf.guard-remove"):
    folder = REPO / "extensions" / "waf"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tec_tac.json").write_text(json.dumps({"id": "waf", "uninstall_action": action,
                                                     "server_maintenance_actions": [{"id": "waf.guard-remove", "timeout_seconds": 300}]}), encoding="utf-8")


def write_job(status="queued", action="waf.guard-remove", claimed=False):
    body = json.dumps({"id": UUID_A, "action": action, "status": status})
    if claimed:
        (SMROOT / "running" / UUID_A).mkdir(parents=True, exist_ok=True)
        (SMROOT / "running" / UUID_A / "job.json").write_text(body, encoding="utf-8")
    else:
        (JOBS / f"{UUID_A}.json").write_text(body, encoding="utf-8")


def clear_jobs():
    shutil.rmtree(SMROOT / "running", ignore_errors=True)
    for f in JOBS.glob("*.json"):
        f.unlink()


class Proc:
    def __init__(self, rc):
        self.returncode = rc


CALLS = []


def fake_run(rc=0, raises=None, on_call=None):
    def run(command, **kwargs):
        CALLS.append((command, kwargs))
        if on_call:
            on_call()
        if raises:
            raise raises
        return Proc(rc)
    return run


class FakeHelper:
    def stat(self):
        return types.SimpleNamespace(st_uid=0, st_mode=0o755)

    def __str__(self):
        return "/usr/local/sbin/tec-tac-server-maintenance"


helper.SERVER_MAINTENANCE_HELPER = FakeHelper()
manifest()
dispatch = lambda: helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), Log())

# (a) --dispatch fails but the maintenance helper has already claimed the job: wait, no not_run, nothing deleted
clear_jobs()
write_job("queued")
helper.subprocess.run = fake_run(1, on_call=lambda: write_job("running", claimed=True))
log = Log()
must(helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), log) is None, "claimed copy: wait")
must((JOBS / f"{UUID_A}.json").exists() and "may have started" in log.text() and "not_run" not in log.text(), log.text())
# (b) a timeout with a claimed copy
clear_jobs()
write_job("queued")
helper.subprocess.run = fake_run(raises=helper.subprocess.TimeoutExpired("x", 60), on_call=lambda: write_job("running", claimed=True))
must(dispatch() is None and (JOBS / f"{UUID_A}.json").exists(), "timeout with a claimed copy: wait")
# (c) an OSError with the job still queued and no claimed copy: deleted, not_run
clear_jobs()
write_job("queued")
helper.subprocess.run = fake_run(raises=OSError("boom"))
outcome = dispatch()
must(outcome and outcome["result"] == "not_run" and not (JOBS / f"{UUID_A}.json").exists(), outcome)
# (d) the file cannot be deleted: wait, never not_run
clear_jobs()
write_job("queued")
helper.subprocess.run = fake_run(1)
real_discard = helper.discard_unstarted_uninstall_job
helper.discard_unstarted_uninstall_job = lambda job_id, log=None: False  # read-only jobs folder
must(dispatch() is None and (JOBS / f"{UUID_A}.json").exists(), "undeletable job: wait")
helper.discard_unstarted_uninstall_job = real_discard
# an untrusted helper and a mismatched manifest still give not_run when the job is deleted, and wait when it cannot be
clear_jobs()
write_job("queued")
manifest("waf.other")
must(dispatch()["result"] == "not_run" and not (JOBS / f"{UUID_A}.json").exists(), "mismatch, deleted: not_run")
manifest()
print("       a claimed or undeletable job is waited for; not_run only when the job was deleted")

# (f) the job names another action while queued: no call, deleted, not_run
CALLS.clear()
clear_jobs()
write_job("queued", action="other.action")
helper.subprocess.run = fake_run(0)
outcome = dispatch()
must(outcome and outcome["result"] == "not_run" and CALLS == [] and not (JOBS / f"{UUID_A}.json").exists(), (outcome, CALLS))
# (g) already running / claimed: no second --dispatch, wait
for claimed, status in ((False, "running"), (True, "running"), (True, "queued"), (False, "succeeded")):
    clear_jobs()
    write_job(status, claimed=claimed)
    CALLS.clear()
    must(dispatch() is None and CALLS == [], (claimed, status, len(CALLS)))
# (i) an unreadable job with no claimed copy: not_run, no call
clear_jobs()
(JOBS / f"{UUID_A}.json").write_text("{bad", encoding="utf-8")
CALLS.clear()
outcome = dispatch()
must(outcome and outcome["result"] == "not_run" and CALLS == [], outcome)
clear_jobs()
CALLS.clear()
must(dispatch()["result"] == "not_run" and CALLS == [], "a missing job file with no claimed copy")
# the good path still dispatches once
clear_jobs()
write_job("queued")
CALLS.clear()
must(dispatch() is None and [c[0] for c in CALLS] == [["/usr/local/sbin/tec-tac-server-maintenance", "--dispatch", UUID_A]], CALLS)
# (h) --dispatch and --cancel get no stdin
must(CALLS[0][1].get("stdin") is helper.subprocess.DEVNULL, "--dispatch stdin is DEVNULL")
CALLS.clear()
helper._cancel_uninstall_job(UUID_A, Log())
must(CALLS and CALLS[0][0][1] == "--cancel" and CALLS[0][1].get("stdin") is helper.subprocess.DEVNULL, CALLS)
print("       the job is checked (queued, same action) before --dispatch; no second dispatch; --dispatch and --cancel get no stdin")

# (e) run_job order is unchanged
run_job = helper_source[helper_source.index('if job["action"] == "remove":\n                    # 1.18.70 (AD-90)'):]
must(run_job.index("dispatch_uninstall_job(") < run_job.index("wait_for_uninstall_action(") < run_job.index("subprocess.run(command"), "dispatch, wait, then the remove script")
must("if waited is None:" in run_job, "None means wait")

# ============================================================================================ 2. the stale remove job
_stub("cryptography")
for _name in ("cryptography.hazmat", "cryptography.hazmat.primitives", "cryptography.hazmat.primitives.asymmetric"):
    _stub(_name)
_stub("cryptography.hazmat.primitives.serialization")
_stub("cryptography.hazmat.primitives.asymmetric.ed25519", Ed25519PublicKey=object)
_stub("cryptography.exceptions", InvalidSignature=Exception)
_rbac = types.ModuleType("tec_tac.rbac")
_rbac.CORE_PRIVILEGED_PERMISSION = "core.privileged_operations"
sys.modules.setdefault("tec_tac.rbac", _rbac)
from tec_tac import module_manager as mm
from tec_tac import module_manager_v2 as v2
from tec_tac import safe_files

if os.name == "nt":
    safe_files._fsync_directory = lambda path: None
mm.JOBS_ROOT = TMP / "jobs"
mm.LOGS_ROOT = TMP / "logs"
mm.JOBS_ROOT.mkdir()
mm.installed_catalog = lambda: [{"id": "waf", "managed": True}, {"id": "other", "managed": True}]
v2.enforce_core_lock = lambda *a, **k: None
v2.installed_catalog_v2 = list
v2._iter_jobs = lambda: [json.loads(p.read_text(encoding="utf-8")) for p in sorted(mm.JOBS_ROOT.glob("*.json"))]
mm._remove_hand_back = lambda plugin_id, confirm: ([], [])
mm._start_uninstall_action = lambda plugin_id, actor: {}
mm._dispatch = lambda job_id: None
mm._RemoveQueueLock = type("L", (), {"__enter__": lambda self: self, "__exit__": lambda self, *a: False})
DISCARDED = []
mm._discard_unstarted_uninstall_job = lambda record: DISCARDED.append(record)


def put(job_id, hours, status="queued", action="remove", plugin="waf", **extra):
    created = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    job = {"id": job_id, "action": action, "plugin_id": plugin, "status": status, "created_at": created, **extra}
    (mm.JOBS_ROOT / f"{job_id}.json").write_text(json.dumps(job), encoding="utf-8")


def read(job_id):
    return json.loads((mm.JOBS_ROOT / f"{job_id}.json").read_text(encoding="utf-8"))


def reset():
    for f in mm.JOBS_ROOT.glob("*.json"):
        f.unlink()
    DISCARDED.clear()


# (j) a queued remove job 3 h old does not block; it reads failed/abandoned and its unstarted server job is discarded
reset()
put("old1", 3, "queued", uninstall_action={"action": "waf.guard-remove", "server_job_id": UUID_A})
result = mm.queue_remove("waf", requested_by="alice")
old = read("old1")
must(old["status"] == "failed" and old["stage"] == "abandoned" and old["error_type"] == "StaleRemoveJob" and old["finished_at"], old)
must(old["error"] == "The uninstall did not finish and was treated as abandoned." and len(old["warnings"]) == 1, old)
must(DISCARDED == [{"action": "waf.guard-remove", "server_job_id": UUID_A}], DISCARDED)
must(result["status"] == "queued" or result.get("id"), result)
# (k) a running job 3 h old is marked failed (no discard); a running job 1 h old still blocks with the same refusal text
reset()
put("old2", 3, "running", uninstall_action={"action": "waf.guard-remove", "server_job_id": UUID_A})
mm.queue_remove("waf", requested_by="alice")
must(read("old2")["status"] == "failed" and DISCARDED == [], "running: failed, nothing to discard")
reset()
put("fresh", 1, "running")
try:
    mm.queue_remove("waf", requested_by="alice")
    must(False, "a fresh pending job blocks")
except mm.ModuleManagerError as exc:
    must(str(exc) == "An uninstall of waf is already queued or running. Wait for it to finish.", str(exc))
must(read("fresh")["status"] == "running", "a fresh job is untouched")
# an unparseable created_at falls back to the file's mtime (fresh file: still blocks)
reset()
put("badtime", 0, "queued")
data = read("badtime"); data["created_at"] = "not a date"; (mm.JOBS_ROOT / "badtime.json").write_text(json.dumps(data), encoding="utf-8")
try:
    mm.queue_remove("waf", requested_by="alice")
    must(False, "mtime fallback: a new file is fresh")
except mm.ModuleManagerError:
    pass
os.utime(mm.JOBS_ROOT / "badtime.json", (0, 0))
mm.queue_remove("waf", requested_by="alice")
must(read("badtime")["status"] == "failed", "an old file with a bad created_at is stale")
# (l) another module's old job and (m) a non-remove job are untouched
reset()
put("otherjob", 5, "running", plugin="other")
put("installjob", 5, "running", action="install")
put("donejob", 5, "succeeded")
mm.queue_remove("waf", requested_by="alice")
must(read("otherjob")["status"] == "running" and read("installjob")["status"] == "running" and read("donejob")["status"] == "succeeded", "untouched")
# (n) lock order
body = inspect.getsource(mm.queue_remove)
must(body.index("_RemoveQueueLock()") < body.index("_expire_stale_remove_jobs") < body.index("_remove_already_pending") < body.index("_start_uninstall_action")
     < body.index("_new_job(payload)") < body.index("_dispatch(job"), "lock order")
# (o) the constant covers the root helper's bounds
consts = {name: int(re.search(rf"^{name} = (.+)$", helper_source, re.MULTILINE).group(1).replace("2 * 60 * 60", "7200")) for name in
          ("UNINSTALL_ACTION_HARD_CAP_SECONDS", "UNINSTALL_ACTION_SLACK_SECONDS", "UNINSTALL_ACTION_CANCEL_GRACE_SECONDS")}
must(mm.REMOVE_JOB_STALE_SECONDS >= sum(consts.values()) + 60, (mm.REMOVE_JOB_STALE_SECONDS, consts))
print("       a remove job pending longer than 2 h 10 min is abandoned (failed); a fresh one still blocks; other modules and other actions are untouched")

# ============================================================================================ 3. the audit sweep
BASE = Path(__file__).resolve().parent / "module-replacement-audit-1.17.12.py"
source = BASE.read_text(encoding="utf-8")
cut = source.index("# ------------------------------------------------------------------------------------------ queue time: a request, not a change")
G = {"__name__": "stubs", "__file__": str(BASE)}
exec(compile(source[:cut], str(BASE), "exec"), G)
mr, LOG, finished, NOW = (G[k] for k in ("mr", "LOG", "finished", "NOW"))
NAME = "securityWAF.guard-remove"


def df_job(job_id, **record_extra):
    return finished(id=job_id, action="remove", plugin_id="securityWAF", status="dispatch_failed",
                    uninstall_action={"action": NAME, "server_job_id": "sm-1", "refused_reason": None, **record_extra})


sweep = lambda *jobs: mr.audit_finished_jobs(now=NOW, jobs=list(jobs))
LOG.clear()
j = df_job("p1", result="not_run", reason="x")
must(sweep(j) == 1 and sweep(j) == 0, "(r) one row, a second sweep writes nothing")
must(LOG[0]["metadata"]["reason"] == mr.UNINSTALL_DISPATCH_FAILED_REASON and "did not run" in LOG[0]["metadata"]["reason"], LOG)
LOG.clear()
sweep(df_job("q1"))
reason = LOG[0]["metadata"]["reason"]
must(reason == mr.UNINSTALL_DISPATCH_FAILED_UNKNOWN_REASON and "did not run" not in reason and len(reason) <= 200, reason)
must("did not run" not in LOG[0]["message"], LOG[0]["message"])
print("       dispatch_failed: 'did not run' only when the record says not_run; the 1.18.70 shape gets a neutral reason; still one row")

# (s) line endings
data = (ROOT / "framwork/tec_tac/module_replacement.py").read_bytes()
must(data.count(b"\r\n") == data.count(b"\n"), "module_replacement.py keeps CRLF")
for rel in ("framwork/tec_tac/module_manager.py", "scripts/module-job-helper.py"):
    must(b"\r" not in (ROOT / rel).read_bytes(), f"{rel} stays LF")
print("uninstall-action-held 1.18.72: PASS")
