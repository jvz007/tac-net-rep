#!/usr/bin/env python3
"""1.18.70 regression (AD-90): the root remove job waits for the module's uninstall action before it removes any file.

Django-free. ``scripts/module-job-helper.py`` is loaded by path (its main guard keeps the worker from running) with a fake clock and a
fake sleep. Covered: the root-private request keeps only a valid action name and a UUID job id; the wait reads the root-owned installed
manifest and uses the job id only when the manifest names the same action and the job record is for that action; it waits for a
terminal job, then returns succeeded or failed; a timeout (the action's timeout plus 120 s, capped) cancels the job and still returns;
an absent, symlinked, oversized or foreign job file is a warning (not_found), never a stop; no request means no wait; the source runs
the wait before the remove script and builds the same command line as before.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import types
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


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

HELPER_PATH = ROOT / "scripts" / "module-job-helper.py"
source = HELPER_PATH.read_text(encoding="utf-8")
helper = types.ModuleType("module_job_helper_uninstall_under_test")
helper.__file__ = str(HELPER_PATH)
exec(compile(source.replace("TRUSTED_BASH = _resolve_trusted_bash()", 'TRUSTED_BASH = "/bin/bash"'), str(HELPER_PATH), "exec"), helper.__dict__)

TMP = Path(tempfile.mkdtemp(prefix="tt-uninstall-helper-"))
REPO = TMP / "repo"
SMROOT = TMP / "sm-root"
JOBS = SMROOT / "jobs"
JOBS.mkdir(parents=True)
CONFIG = {"TEC_TAC_SERVER_MAINTENANCE_ROOT": str(SMROOT)}  # the stub of the root-owned Tec-Tac config (1.18.71)
helper.load_config = lambda: dict(CONFIG)
helper._trusted_stat = lambda info: True  # the owner check needs Linux; the manifest rules are what is tested here

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


class Log:
    def __init__(self):
        self.lines = []

    def write(self, text):
        self.lines.append(text)

    def flush(self):
        pass

    def text(self):
        return "".join(self.lines)


def manifest(module_id="waf", action="waf.guard-remove", timeout=300, extra_actions=()):
    folder = REPO / "extensions" / module_id
    folder.mkdir(parents=True, exist_ok=True)
    payload = {"id": module_id, "server_maintenance_actions": [{"id": "waf.guard-remove", "timeout_seconds": timeout}, *extra_actions]}
    if action is not None:
        payload["uninstall_action"] = action
    (folder / "tec_tac.json").write_text(json.dumps(payload), encoding="utf-8")


def write_job(job_id=UUID_A, status="running", action="waf.guard-remove", failure=None, claimed=False):
    body = json.dumps({"id": job_id, "action": action, "status": status, "failure": failure})
    if claimed:
        (SMROOT / "running" / job_id).mkdir(parents=True, exist_ok=True)
        (SMROOT / "running" / job_id / "job.json").write_text(body, encoding="utf-8")
    else:
        (JOBS / f"{job_id}.json").write_text(body, encoding="utf-8")


class Clock:
    """A fake clock: every sleep advances it. ``on_sleep`` lets a test change the job file while the wait runs."""

    def __init__(self, on_sleep=None):
        self.now, self.sleeps, self.on_sleep = 0.0, 0, on_sleep

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        self.sleeps += 1
        if self.on_sleep:
            self.on_sleep(self)


CANCELS = []
helper._cancel_uninstall_job = lambda job_id, log: CANCELS.append(job_id)


def wait(request, clock=None, module_id="waf"):
    clock = clock or Clock()
    log = Log()
    return helper.wait_for_uninstall_action(REPO, module_id, request, log, sleep=clock.sleep, clock=clock.clock), log, clock


REQUEST = {"action": "waf.guard-remove", "server_job_id": UUID_A}

# ------------------------------------------------------------------------------------------ the root-private request
must(helper.uninstall_action_request({"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": "x", "extra": 1}) == REQUEST)
must(helper.uninstall_action_request({"action": "waf.guard-remove", "server_job_id": "../../etc/passwd"}) == {"action": "waf.guard-remove", "server_job_id": None})
must(helper.uninstall_action_request({"action": "waf.guard-remove", "server_job_id": 5}) == {"action": "waf.guard-remove", "server_job_id": None})
must(helper.uninstall_action_request({"action": "waf.guard-remove", "refused_reason": "no"}) == {"action": "waf.guard-remove", "server_job_id": None})
for bad in (None, "waf.guard-remove", ["x"], {}, {"action": ""}, {"action": "bad action"}, {"action": "../x"}, {"action": 5}, {"action": "a" * 200}):
    must(helper.uninstall_action_request(bad) is None, bad)
print("       the root-private request keeps only a valid action name and a UUID job id")

# ------------------------------------------------------------------------------------------ waits for a terminal job, then returns
manifest()
write_job(status="running")


def finish(clock):
    if clock.sleeps == 3:
        write_job(status="succeeded")


outcome, log, clock = wait(REQUEST, Clock(finish))
must(outcome == {"result": "succeeded", "reason": ""} and clock.sleeps == 3, (outcome, clock.sleeps))
must("waiting for waf.guard-remove" in log.text() and "succeeded" in log.text(), log.text())
write_job(status="succeeded")
outcome, _, clock = wait(REQUEST)
must(outcome["result"] == "succeeded" and clock.sleeps == 0, "a job that has already finished is not waited for")
write_job(status="failed", failure={"message": "dpkg is busy", "classification": "validation_failed"})
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "failed" and "failed" in outcome["reason"] and "validation_failed" in outcome["reason"], outcome)
must("dpkg is busy" not in repr(outcome), "1.18.71: the failure message never reaches the reason")
write_job(status="cancelled")
must(wait(REQUEST)[0]["result"] == "failed", "a cancelled job reads as failed")
write_job(status="dispatch_failed")
must(wait(REQUEST)[0]["result"] == "failed")
print("       it waits for a terminal job: succeeded, failed, cancelled and dispatch_failed")

# ------------------------------------------------------------------------------------------ a timeout cancels the job and carries on
CANCELS.clear()
write_job(status="running")
manifest(timeout=300)
outcome, log, clock = wait(REQUEST)
must(outcome["result"] == "timeout" and "cancelled" in outcome["reason"] and "420" in outcome["reason"], outcome)  # 300 s + 120 s slack
must(CANCELS == [UUID_A], CANCELS)
must(clock.now >= 420, clock.now)
# a very long manifest timeout is capped
CANCELS.clear()
manifest(timeout=7 * 24 * 3600)
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "timeout" and str(helper.UNINSTALL_ACTION_HARD_CAP_SECONDS) in outcome["reason"], outcome)
must(helper.UNINSTALL_ACTION_HARD_CAP_SECONDS == 7200 and helper.UNINSTALL_ACTION_SLACK_SECONDS == 120)
print("       a timeout (manifest timeout + 120 s, capped at 2 hours) cancels the job and still returns")

# ------------------------------------------------------------------------------------------ a job the manifest does not back is ignored
manifest(action="waf.other")
write_job(status="running")
CANCELS.clear()
outcome, _, clock = wait(REQUEST)
must(outcome["result"] == "not_found" and "does not name" in outcome["reason"] and clock.sleeps == 0 and CANCELS == [], outcome)
manifest(action=None)
must(wait(REQUEST)[0]["result"] == "not_found", "no uninstall_action in the installed manifest")
manifest(module_id="waf")
(REPO / "extensions" / "waf" / "tec_tac.json").write_text("{not json", encoding="utf-8")
must(wait(REQUEST)[0]["result"] == "not_found", "an unreadable manifest is a warning")
manifest()
write_job(status="running", action="waf.something-else")
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "not_found" and "not for this uninstall action" in outcome["reason"], outcome)
real_installed = helper.installed_uninstall_action
real_trusted = helper._trusted_stat
helper._trusted_stat = lambda info: False
write_job(status="succeeded")
must(wait(REQUEST)[0]["result"] == "not_found", "a manifest that is not root-owned is not trusted")
helper._trusted_stat = real_trusted
print("       an id the installed manifest does not back, or an unreadable manifest, is a warning and no wait")

# ------------------------------------------------------------------------------------------ absent, symlinked, oversized job files
(JOBS / f"{UUID_A}.json").unlink()
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "not_found" and "could not be read" in outcome["reason"], outcome)
(JOBS / f"{UUID_A}.json").write_text("x" * (2 * 1024 * 1024 + 10), encoding="utf-8")
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "not_found" and "large" in outcome["reason"], outcome)
(JOBS / f"{UUID_A}.json").write_text("[1, 2]", encoding="utf-8")
must(wait(REQUEST)[0]["result"] == "not_found", "a job file that is not an object")
target = TMP / "elsewhere.json"
target.write_text(json.dumps({"id": UUID_A, "action": "waf.guard-remove", "status": "succeeded"}), encoding="utf-8")
(JOBS / f"{UUID_A}.json").unlink()
try:
    os.symlink(target, JOBS / f"{UUID_A}.json")
except (OSError, NotImplementedError, AttributeError):
    print("       (symlink check skipped: this platform cannot create one)")
else:
    if getattr(os, "O_NOFOLLOW", 0):
        must(wait(REQUEST)[0]["result"] == "not_found", "a symlinked job file is refused")
    else:
        print("       (symlink refusal needs O_NOFOLLOW; it runs on the server)")
    (JOBS / f"{UUID_A}.json").unlink()
print("       an absent, oversized or malformed job file is a warning, never a stop")

# ------------------------------------------------------------------------------------------ nothing to wait for
for request in (None, {}, {"action": "waf.guard-remove", "server_job_id": None}, {"action": "", "server_job_id": UUID_A}):
    outcome, log, clock = wait(request)
    must(outcome is None and clock.sleeps == 0 and log.text() == "", request)
print("       no request (or no job id, because Core refused to start it) means no wait")

# an unexpected error inside the wait never escapes
helper.installed_uninstall_action = lambda *a: (_ for _ in ()).throw(RuntimeError("boom"))
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "not_found" and "RuntimeError" in outcome["reason"], outcome)

# ------------------------------------------------------------------------------------------ run_job_record keeps Core's note
status = {"id": UUID_B, "action": "remove", "status": "dispatched", "stage": "dispatched", "created_at": "t",
          "uninstall_action": {"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": None}}
record = helper.run_job_record(status, {"id": UUID_B, "action": "remove", "plugin_id": "waf", "uninstall_action": dict(REQUEST)})
must(record["uninstall_action"] == {"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": None}, record)
refused_status = {**status, "uninstall_action": {"action": "waf.guard-remove", "server_job_id": None, "refused_reason": "not registered"}}
record = helper.run_job_record(refused_status, {"id": UUID_B, "action": "remove", "plugin_id": "waf", "uninstall_action": {"action": "waf.guard-remove", "server_job_id": None}})
must(record["uninstall_action"]["refused_reason"] == "not registered", record)
plain = helper.run_job_record({"id": UUID_B, "action": "remove", "status": "dispatched", "stage": "s", "created_at": "t"}, {"id": UUID_B, "action": "remove", "plugin_id": "waf"})
must("uninstall_action" not in plain, "no key means no new field")

# ------------------------------------------------------------------------------------------ 1.18.71: where the job is read from
helper.installed_uninstall_action = real_installed
manifest()
# the claimed (root-private) record wins over a tampered public mirror
write_job(status="succeeded")  # the public mirror says succeeded ...
write_job(status="failed", failure={"classification": "dispatch_failed"}, claimed=True)  # ... the claimed record says failed
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "failed" and "dispatch_failed" in outcome["reason"], outcome)
import shutil
shutil.rmtree(SMROOT / "running")
# the public mirror is used only when no claimed record exists yet
write_job(status="succeeded")
must(wait(REQUEST)[0]["result"] == "succeeded")
# a second root in the stub config is the one that is read
OTHER = TMP / "other-root"
(OTHER / "jobs").mkdir(parents=True)
(OTHER / "jobs" / f"{UUID_A}.json").write_text(json.dumps({"id": UUID_A, "action": "waf.guard-remove", "status": "failed", "failure": {}}), encoding="utf-8")
CONFIG["TEC_TAC_SERVER_MAINTENANCE_ROOT"] = str(OTHER)
must(wait(REQUEST)[0]["result"] == "failed", "the root comes from the config key")
# no key: the default path (absent here) fails closed to not_found; a relative or invalid value fails closed with a warning
CONFIG.clear()
must(str(helper.DEFAULT_SERVER_MAINTENANCE_ROOT).replace("\\", "/") == "/var/lib/tec-tac/server-maintenance", "the default root")
if os.name != "nt":  # a POSIX path is absolute only on the server
    must(helper.maintenance_root() == helper.DEFAULT_SERVER_MAINTENANCE_ROOT)
for bad in ("relative/path", "sm-root", "./x"):
    CONFIG["TEC_TAC_SERVER_MAINTENANCE_ROOT"] = bad
    outcome, _, clock = wait(REQUEST)
    must(outcome["result"] == "not_found" and "absolute" in outcome["reason"] and clock.sleeps == 0 and CANCELS == CANCELS, outcome)
helper.load_config = lambda: (_ for _ in ()).throw(RuntimeError("config must be root-owned"))
must(wait(REQUEST)[0]["result"] == "not_found", "an unreadable config fails closed")
helper.load_config = lambda: dict(CONFIG)
CONFIG["TEC_TAC_SERVER_MAINTENANCE_ROOT"] = str(SMROOT)
# the failure classification is allow-listed; the message (5000 characters, a secret) is never read
secret = "SECRET-xyz-789"
write_job(status="failed", failure={"message": secret + "z" * 5000, "classification": secret})
outcome, _, _ = wait(REQUEST)
must(secret not in repr(outcome) and len(outcome["reason"]) <= 200 and "unknown" in outcome["reason"], outcome)
write_job(status="failed", failure={"message": secret * 100, "classification": "x" * 80})
must("unknown" in wait(REQUEST)[0]["reason"], "a classification that is too long is unknown")
write_job(status="failed", failure=None)
outcome = wait(REQUEST)[0]
must(outcome["result"] == "failed" and outcome["reason"] == "The action ended as failed.", outcome)
write_job(status="succeeded")
print("       the job is read from the configured root; the claimed record wins; a relative root fails closed; no failure text is copied")

# ------------------------------------------------------------------------------------------ 1.18.71: the root job dispatches the action itself
RUNS = []


class Proc:
    def __init__(self, rc):
        self.returncode = rc


def fake_run(rc=0, raises=None):
    def run(command, **kwargs):
        RUNS.append(command)
        if raises:
            raise raises
        return Proc(rc)
    return run


class FakeHelper:
    def __init__(self, uid=0, mode=0o755):
        self.info = types.SimpleNamespace(st_uid=uid, st_mode=mode)

    def stat(self):
        return self.info

    def __str__(self):
        return "/usr/local/sbin/tec-tac-server-maintenance"


real_helper_path, real_subprocess_run = helper.SERVER_MAINTENANCE_HELPER, helper.subprocess.run
helper.SERVER_MAINTENANCE_HELPER = FakeHelper()
queued = lambda: write_job(status="queued")
manifest()

helper.subprocess.run = fake_run(0)
queued()
log = Log()
must(helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), log) is None, "dispatched")
must(RUNS == [["/usr/local/sbin/tec-tac-server-maintenance", "--dispatch", UUID_A]], RUNS)
must((JOBS / f"{UUID_A}.json").exists(), "a dispatched job is not deleted")
RUNS.clear()
for request in (None, {}, {"action": "waf.guard-remove", "server_job_id": None}):
    must(helper.dispatch_uninstall_job(REPO, "waf", request, Log()) is None and RUNS == [], request)

# the module is gone, or names another action: no dispatch, the unstarted job is deleted, not_run
for case in ("action", "missing", "unreadable"):
    queued()
    RUNS.clear()
    if case == "action":
        manifest(action="waf.other")
    elif case == "missing":
        shutil.rmtree(REPO / "extensions" / "waf")
    else:
        manifest()
        (REPO / "extensions" / "waf" / "tec_tac.json").write_text("{bad", encoding="utf-8")
    log = Log()
    outcome = helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), log)
    must(outcome["result"] == "not_run" and "did not run" in outcome["reason"] and RUNS == [], (case, outcome, RUNS))
    must(not (JOBS / f"{UUID_A}.json").exists(), f"{case}: the never-started job file is deleted")
manifest()
# a failing or crashing dispatch deletes the job and is not_run
for runner in (fake_run(1), fake_run(raises=OSError("boom")), fake_run(raises=helper.subprocess.TimeoutExpired("x", 1))):
    helper.subprocess.run = runner
    queued()
    outcome = helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), Log())
    must(outcome["result"] == "not_run" and not (JOBS / f"{UUID_A}.json").exists(), outcome)
# an untrusted helper is not run
helper.subprocess.run = fake_run(0)
helper.SERVER_MAINTENANCE_HELPER = FakeHelper(uid=1000)
queued()
RUNS.clear()
outcome = helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), Log())
must(outcome["result"] == "not_run" and RUNS == [] and not (JOBS / f"{UUID_A}.json").exists(), outcome)
helper.SERVER_MAINTENANCE_HELPER = FakeHelper(mode=0o777)
queued()
must(helper.dispatch_uninstall_job(REPO, "waf", dict(REQUEST), Log())["result"] == "not_run" and RUNS == [])
helper.SERVER_MAINTENANCE_HELPER = real_helper_path
helper.subprocess.run = real_subprocess_run
print("       the root job dispatches once after its checks; a gone module, another action, a failed or untrusted dispatch gives not_run and no job file")

# discard never removes a job that started
write_job(status="running")
must(helper.discard_unstarted_uninstall_job(UUID_A) is False and (JOBS / f"{UUID_A}.json").exists(), "a running job is kept")
write_job(status="queued")
(SMROOT / "running" / UUID_A).mkdir(parents=True)
must(helper.discard_unstarted_uninstall_job(UUID_A) is False and (JOBS / f"{UUID_A}.json").exists(), "a claimed job is kept")
shutil.rmtree(SMROOT / "running")
must(helper.discard_unstarted_uninstall_job("../../etc/passwd") is False and helper.discard_unstarted_uninstall_job(None) is False)
must(helper.discard_unstarted_uninstall_job(UUID_A) is True and not (JOBS / f"{UUID_A}.json").exists())
must(helper.discard_unstarted_uninstall_job(UUID_A) is False, "already gone")

# abandon: not_run recorded only when the unstarted job was deleted; once
write_job(status="queued")
job = {"uninstall_action": {"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": None}}
helper.abandon_uninstall_action(job, dict(REQUEST), "The uninstall could not go on, so the action did not run.")
must(job["uninstall_action"]["result"] == "not_run" and job["uninstall_action"]["refused_reason"] is None and len(job["warnings"]) == 1, job)
before = json.dumps(job)
helper.abandon_uninstall_action(job, dict(REQUEST), "again")
must(json.dumps(job) == before, "an outcome already recorded is not overwritten")
claimed_job = {}
write_job(status="queued")
(SMROOT / "running" / UUID_A).mkdir(parents=True)
helper.abandon_uninstall_action(claimed_job, dict(REQUEST), "x")
must("uninstall_action" not in claimed_job and "warnings" not in claimed_job, "a claimed job may have run: no claim of not_run")
shutil.rmtree(SMROOT / "running")
(JOBS / f"{UUID_A}.json").unlink()
for nothing in (None, {}, {"action": "waf.guard-remove", "server_job_id": None}):
    j = {}
    helper.abandon_uninstall_action(j, nothing, "x")
    must(j == {}, nothing)

# the lifecycle lock is held: run_job raises before anything starts, mark_failed records not_run and deletes the unstarted job; no dispatch
STATUS = {"id": UUID_B, "action": "remove", "plugin_id": "waf", "status": "dispatched", "stage": "dispatched",
          "uninstall_action": {"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": None}}
SAVED = []
helper.load_job = lambda job_id: (TMP / "status.json", dict(STATUS))
helper.load_running_request = lambda job_id: (TMP / "req.json", {"id": UUID_B, "action": "remove", "plugin_id": "waf", "uninstall_action": dict(REQUEST)})
helper.atomic_json = lambda path, payload, **kw: SAVED.append(payload)
helper.subprocess.run = fake_run(0)
RUNS.clear()
write_job(status="queued")
helper.mark_failed(UUID_B, RuntimeError("another Tec-Tac lifecycle operation is already running"))
(saved,) = SAVED
must(saved["status"] == "failed" and saved["uninstall_action"]["result"] == "not_run" and saved["uninstall_action"]["refused_reason"] is None, saved)
must(len(saved["warnings"]) == 1 and RUNS == [] and not (JOBS / f"{UUID_A}.json").exists(), "no --dispatch call, the unstarted job is deleted")
SAVED.clear()
STATUS["action"] = "install"
helper.mark_failed(UUID_B, RuntimeError("x"))
must("uninstall_action" not in SAVED[0] or "result" not in SAVED[0].get("uninstall_action", {}), "an install job is untouched")
helper.subprocess.run = real_subprocess_run
print("       a held lifecycle lock records not_run, deletes the unstarted job and makes no dispatch call")

# ------------------------------------------------------------------------------------------ 1.18.71: warnings on a bad result
for result, expect in (("failed", "did not succeed"), ("timeout", "did not finish in time"), ("not_found", "could not be checked"), ("not_run", "did not run")):
    j = {"uninstall_action": {"action": "waf.guard-remove", "server_job_id": UUID_A, "refused_reason": None}}
    helper.record_uninstall_outcome(j, "waf.guard-remove", {"result": result, "reason": "r" * 900, "classification": "validation_failed"})
    must(len(j["warnings"]) == 1 and expect in j["warnings"][0] and "waf.guard-remove" in j["warnings"][0] and len(j["warnings"][0]) < 200, (result, j))
    must(len(j["uninstall_action"]["reason"]) == 200 and j["uninstall_action"]["classification"] == "validation_failed" and j["uninstall_action"]["refused_reason"] is None, j)
j = {}
helper.record_uninstall_outcome(j, "waf.guard-remove", {"result": "succeeded", "reason": ""})
must("warnings" not in j and j["uninstall_action"]["result"] == "succeeded", "succeeded adds no warning")
j = {"warnings": ["earlier"]}
helper.record_uninstall_outcome(j, "waf.guard-remove", {"result": "failed", "reason": "x"})
must(j["warnings"][0] == "earlier" and len(j["warnings"]) == 2, "an existing list is kept and appended to")
for _ in range(40):
    helper.add_job_warning(j, "w" * 1000)
must(len(j["warnings"]) == helper.UNINSTALL_WARNINGS_MAX and all(len(w) <= 300 for w in j["warnings"]), "bounded")
j = {}
helper.record_uninstall_outcome(j, "bad action; rm -rf", {"result": "failed", "reason": "x", "classification": "A-B"})
must("warnings" not in j and "classification" not in j["uninstall_action"], "an invalid action name or classification is not copied")
print("       a failed, timed-out, not_found or not_run result leaves one bounded sentence in warnings; succeeded adds none")

# ------------------------------------------------------------------------------------------ the order in run_job, and the unchanged command
run_job_source = source[source.index("def run_job(job_id):"):source.index("_INSTALLER_REFUSAL")]
dispatch_at = run_job_source.index("dispatch_uninstall_job(")
wait_at = run_job_source.index("wait_for_uninstall_action(")
lock_at = run_job_source.index("acquire_lifecycle_lock()")
checks_at = run_job_source.index("plan_remove_hand_back(")
must(lock_at < checks_at < dispatch_at < wait_at, "1.18.71: lifecycle lock, then the remove checks, then the dispatch, then the wait")
must("abandon_uninstall_action(job, immutable.get(\"uninstall_action\")" in run_job_source[checks_at:dispatch_at], "a refused hand-back check records not_run")
mark_source = source[source.index("def mark_failed("):source.index('if __name__ == "__main__":')]
must("abandon_uninstall_action(" in mark_source and "load_running_request(job_id)" in mark_source, "a job that stops early (lock held) records not_run")
run_at = run_job_source.index("subprocess.run(command, stdout=log")
sync_at = run_job_source.index("sync_server_maintenance_actions(repo_root, job[\"plugin_id\"], log, remove=True)")
must(dispatch_at < wait_at < run_at < sync_at, "the action finishes first, then the remove script, then the registrations are dropped")
must('if job["action"] == "remove":\n                    # 1.18.70' in run_job_source, "the wait is for a remove job only")
must('command = [TRUSTED_BASH, str(remove_script), job["plugin_id"], "", "--yes"]' in run_job_source, "the remove command line is unchanged")
claim = source[source.index("def claim_job(job_id):"):source.index("def dispatch(job_id):")]
must('immutable["uninstall_action"] = request' in claim and 'uninstall_action_request(job.get("uninstall_action"))' in claim)
must(claim.index('if job["action"] == "remove":') < claim.index("uninstall_action_request("), "kept for a remove job only")
print("       the order is action finished, then the remove script; the remove command line is unchanged")
print("PASS uninstall action helper 1.18.70")
