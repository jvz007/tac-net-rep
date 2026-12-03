#!/usr/bin/env python3
# ruff: noqa: F821, E402
"""1.18.65 regression: core.job_outcome 1.0.0 (done, failed, unknown) and the real Scheduler path.

Part 1 loads the real tec_tac/job_outcome.py on its own (it imports no Django). Part 2 runs the real tasks.execute_schedule_run on the stub
harness of scheduler-completion-harness-1.17.61.py with a registered test handler: a JobOutcome of done ends the run succeeded, failed ends it
failed (JobFailed), unknown ends it failed (OutcomeUnknown) and is never succeeded; neither is retried; a handler that returns a plain dict or a
PendingCompletion behaves exactly as before. Django, Celery and the database are dev-server only.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HARNESS = Path(__file__).resolve().parent / "scheduler-completion-harness-1.17.61.py"
exec(compile(HARNESS.read_text(encoding="utf-8"), str(HARNESS), "exec"), globals())  # noqa: S102 - the shared test harness, not user input

spec = importlib.util.spec_from_file_location("job_outcome_standalone", APP / "job_outcome.py")
jo = importlib.util.module_from_spec(spec)
sys.modules["job_outcome_standalone"] = jo
spec.loader.exec_module(jo)
must("django" not in open(APP / "job_outcome.py", encoding="utf-8").read().replace("Django", ""), "no django import in job_outcome.py")


def refuses(call, *errors):
    try:
        call()
    except errors or (Exception,):
        return
    raise AssertionError("accepted")


# ---- the three outcomes and their as_dict
d, f, u = jo.done("All done."), jo.failed("It broke.", "bad_thing"), jo.unknown("Not sure.", "no_reply")
must(d.as_dict() == {"state": "done", "message": "All done.", "code": None}, d.as_dict())
must(f.as_dict() == {"state": "failed", "message": "It broke.", "code": "bad_thing"}, f.as_dict())
must(u.as_dict() == {"state": "unknown", "message": "Not sure.", "code": "no_reply"}, u.as_dict())
must(d.is_success is True and f.is_success is False and u.is_success is False, "unknown is never a success")
refuses(lambda: setattr(d, "state", "failed"), Exception)  # frozen

# ---- invalid input is refused
refuses(lambda: jo.JobOutcome("maybe", "Fine."), jo.JobOutcomeError)
refuses(lambda: jo.done("x" * 501), jo.JobOutcomeError)
must(jo.done("A" * 500).message == "A" * 500, "500 characters is allowed")
for bad in ("", "   ", "Line\nbreak", "Tab\there", "Nul\x00", "bell\x07", "lower case start.", " padded.", None, 5):
    refuses(lambda bad=bad: jo.done(bad), jo.JobOutcomeError)
for bad in ("Bad Code", "9lives", "", "x" * 65, 5):
    refuses(lambda bad=bad: jo.failed("It broke.", bad), jo.JobOutcomeError)

# ---- from_exception
SECRET = "hunter2-SECRET-PATH /etc/shadow"
out = jo.from_exception(ValueError(SECRET))
must(out.state == "failed" and out.code == "value_error" and SECRET not in out.message and "hunter2" not in repr(out.as_dict()), out)
must(jo.from_exception(TimeoutError(SECRET)).state == "unknown", "a timeout may have been sent")
must(jo.from_exception(ConnectionResetError(SECRET)).state == "unknown" and jo.from_exception(BrokenPipeError()).state == "unknown", "broken after it was made")
must(jo.from_exception(ConnectionRefusedError(SECRET)).state == "failed", "refused: nothing was sent")


class ReadTimeout(Exception):
    pass


must(jo.from_exception(ReadTimeout(SECRET), unknown_types=(ReadTimeout,)).state == "unknown", "listed in unknown_types")
must(jo.from_exception(ReadTimeout(SECRET)).state == "failed", "not listed: failed")
must(SECRET not in jo.from_exception(ReadTimeout(SECRET), unknown_types=(ReadTimeout,)).message, "the exception text never reaches the message")

# ---- settle
must(jo.settle(lambda: None).state == "done" and jo.settle(lambda: {"ok": 1}).state == "done", "None or a truthy return is done")
must(jo.settle(lambda: False).state == "failed", "a falsy plain return is failed")
passed = jo.unknown("Waiting.")
must(jo.settle(lambda: passed) is passed, "a JobOutcome passes through")


def boom():
    raise ValueError(SECRET)


must(jo.settle(boom).state == "failed" and SECRET not in jo.settle(boom).message, "an exception maps")


def timeout():
    raise ReadTimeout(SECRET)


must(jo.settle(timeout, unknown_types=(ReadTimeout,)).state == "unknown", "settle passes unknown_types")


def interrupt():
    raise KeyboardInterrupt


for exc_fn in (interrupt, lambda: sys.exit(1)):
    try:
        jo.settle(exc_fn)
    except (KeyboardInterrupt, SystemExit):
        pass
    else:
        raise AssertionError("KeyboardInterrupt and SystemExit must pass through settle")

# ---- the real Scheduler path
alice = User("alice")
MOD = "outcome-demo"
RETURNS = {}


def handler_for(key):
    def handler(context):
        RETURNS["calls"] = RETURNS.get("calls", 0) + 1
        return RETURNS[key]()

    return handler


from tec_tac.job_outcome import JobOutcome as RealOutcome  # the class tasks.py checks with type(result) is JobOutcome
from tec_tac.scheduler_completion import PendingCompletion  # noqa: F401

CASES = {
    "done": lambda: RealOutcome("done", "Backup copied."),
    "failed": lambda: RealOutcome("failed", "The copy failed.", "copy_failed"),
    "unknown": lambda: RealOutcome("unknown", "No reply came back.", "no_reply"),
    "dict": lambda: {"ok": True},
    "pending": lambda: sched.pending_completion("module", "job-9", note="Waiting."),
    "fake": lambda: type("JobOutcome", (), {"state": "done", "message": "Looks like one.", "code": None, "as_dict": lambda self: {}})(),
}
for key in CASES:
    RETURNS[key] = CASES[key]
    sched.register_scheduled_action(id=f"{MOD}.{key}", module_id=MOD, label=key, handler=handler_for(key), target_types=("none",), timeout_seconds=600)


def run_case(key, retries=3):
    reset()
    RETURNS["calls"] = 0
    run = make_run(f"{MOD}.{key}", MOD, user=alice, retries=retries)
    out = go(run, retries=0)
    return run, out


run, out = run_case("done")
must(run.status == "succeeded" and run.result == {"state": "done", "message": "Backup copied.", "code": None} and run.error == "", run.__dict__)
must(run.finished_at is not None and run.schedule.last_run_at is not None and out == run.result, (out, run.__dict__))

run, out = run_case("failed")
must(run.status == "failed" and run.error_type == "JobFailed" and run.error == "The copy failed." and run.finished_at is not None, run.__dict__)
must(run.schedule.last_run_at is not None and RETURNS["calls"] == 1, "failed: ended, handler ran once, no retry")
must(not [t for t in TASK_CALLS], "no retry task was queued")

run, out = run_case("unknown")
must(run.status == "failed" and run.status != "succeeded" and run.error_type == "OutcomeUnknown" and run.error == "No reply came back.", run.__dict__)
must(run.result["state"] == "unknown" and RETURNS["calls"] == 1, "unknown is never succeeded and never retried")
must(out != "retried", out)

# retries are allowed on the schedule (3) and are still not used for an outcome
for key in ("failed", "unknown"):
    run, out = run_case(key, retries=5)
    must(run.status == "failed" and RETURNS["calls"] == 1 and out != "retried", (key, run.__dict__, out))

# a plain dict and a PendingCompletion behave exactly as before
run, out = run_case("dict")
must(run.status == "succeeded" and run.result == {"ok": True} and run.error_type == "", run.__dict__)
run, out = run_case("pending")
must(out == "pending completion" and run.status == "running" and run.completion_state == "pending", (out, run.__dict__))
# an object that only looks like a JobOutcome is a plain result, not an outcome (the check is the exact type)
run, out = run_case("fake")
must(run.status == "succeeded" and run.error_type == "" and run.result.get("value"), run.__dict__)

# ---- a run that is no longer running is left alone
reset()
run = make_run(f"{MOD}.done", MOD, user=alice)
RETURNS["done"] = lambda: (setattr(run, "status", "cancelled") or RealOutcome("done", "Late."))
out = go(run)
must(run.status == "cancelled" and isinstance(out, str) and out.startswith("run no longer active"), (out, run.status))
RETURNS["done"] = CASES["done"]

# ---- the capability
import importlib

reg = []
caps = importlib.import_module("tec_tac.capabilities")
orig = getattr(caps, "register_capability", None)
caps.register_capability = lambda **kw: reg.append(kw) or kw
try:
    jo2 = importlib.import_module("tec_tac.job_outcome")
    jo2.register_core_job_outcome_capability()
finally:
    if orig is not None:
        caps.register_capability = orig
must(len(reg) == 1 and reg[0]["id"] == "core.job_outcome" and reg[0]["version"] == "1.0.0" and reg[0]["module_id"] == "core", reg)
must(tuple(reg[0]["operations"]) == ("done", "failed", "unknown", "from_exception", "settle"), reg[0]["operations"])
must(reg[0]["metadata"]["requires_framework"] == ">=1.18.65", reg[0]["metadata"])
for name in reg[0]["operations"]:
    must(callable(getattr(reg[0]["provider"], name)), name)
print("job outcome 1.18.65: PASS")
