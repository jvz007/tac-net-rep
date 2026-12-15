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
JOBS = TMP / "sm-jobs"
JOBS.mkdir()
helper.SERVER_MAINTENANCE_JOBS_ROOT = JOBS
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


def write_job(job_id=UUID_A, status="running", action="waf.guard-remove", failure=None):
    (JOBS / f"{job_id}.json").write_text(json.dumps({"id": job_id, "action": action, "status": status, "failure": failure}), encoding="utf-8")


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
write_job(status="failed", failure={"message": "dpkg is busy"})
outcome, _, _ = wait(REQUEST)
must(outcome["result"] == "failed" and "failed" in outcome["reason"] and "dpkg is busy" in outcome["reason"], outcome)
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

# ------------------------------------------------------------------------------------------ the order in run_job, and the unchanged command
run_job_source = source[source.index("def run_job(job_id):"):source.index("_INSTALLER_REFUSAL")]
wait_at = run_job_source.index("wait_for_uninstall_action(")
run_at = run_job_source.index("subprocess.run(command, stdout=log")
sync_at = run_job_source.index("sync_server_maintenance_actions(repo_root, job[\"plugin_id\"], log, remove=True)")
must(wait_at < run_at < sync_at, "the action finishes first, then the remove script, then the registrations are dropped")
must('if job["action"] == "remove":\n                    # 1.18.70' in run_job_source, "the wait is for a remove job only")
must('command = [TRUSTED_BASH, str(remove_script), job["plugin_id"], "", "--yes"]' in run_job_source, "the remove command line is unchanged")
claim = source[source.index("def claim_job(job_id):"):source.index("def dispatch(job_id):")]
must('immutable["uninstall_action"] = request' in claim and 'uninstall_action_request(job.get("uninstall_action"))' in claim)
must(claim.index('if job["action"] == "remove":') < claim.index("uninstall_action_request("), "kept for a remove job only")
print("       the order is action finished, then the remove script; the remove command line is unchanged")
print("PASS uninstall action helper 1.18.70")
