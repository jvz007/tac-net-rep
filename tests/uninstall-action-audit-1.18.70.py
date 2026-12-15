#!/usr/bin/env python3
"""1.18.70 regression (AD-90): one ``uninstall`` audit row per uninstall that ran the module's uninstall action.

Builds on the stubs of tests/module-replacement-audit-1.17.12.py (executed from that file, so the two cannot drift): an in-memory audit
log and the real module_replacement sweep. Covered: one row each for succeeded, failed, timeout and refused (not_found reads as failed);
none for a remove job without the key; none for a job that is not a remove job or has not finished; a second sweep writes nothing; the
row carries the module id, the job id, the action name and the result, a plain bounded reason on a bad result, and no parameter or log
text; the correlation id is module-replacement:uninstall:<job>; the existing hand-back rows of the same job are unchanged.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent / "module-replacement-audit-1.17.12.py"
source = BASE.read_text(encoding="utf-8")
cut = source.index("# ------------------------------------------------------------------------------------------ queue time: a request, not a change")
G = {"__name__": "stubs", "__file__": str(BASE)}
exec(compile(source[:cut], str(BASE), "exec"), G)
mr, LOG, finished, must, NOW = (G[k] for k in ("mr", "LOG", "finished", "must", "NOW"))

NAME = "securityWAF.guard-remove"


def remove_job(job_id="j-un", result=None, reason="", refused=None, server_job_id="sm-1", **extra):
    record = {"action": NAME, "server_job_id": server_job_id, "refused_reason": refused}
    if result is not None:
        record["result"] = result
        record["reason"] = reason
    return finished(id=job_id, action="remove", plugin_id="securityWAF", uninstall_action=record, **extra)


def sweep(*jobs):
    return mr.audit_finished_jobs(now=NOW, jobs=list(jobs))


def uninstall_rows():
    return [row for row in LOG if row["action"] == "uninstall"]


# ------------------------------------------------------------------------------------------ one row per result
LOG.clear()
must(sweep(remove_job(result="succeeded")) == 1, LOG)
(row,) = LOG
must(row["action"] == "uninstall" and row["module_id"] == "core" and row["object_type"] == "module" and row["object_id"] == "securityWAF", row)
must(row["message"] == f"Uninstall action {NAME} of module securityWAF succeeded.", row["message"])
must(row["metadata"] == {"job_id": "j-un", "requested_by": "alice", "uninstall_action": NAME, "result": "succeeded"}, row["metadata"])
must(row["correlation_id"] == "module-replacement:uninstall:j-un", row["correlation_id"])
must(row["strict"] is False, "non-strict like the other sweep rows")

LOG.clear()
must(sweep(remove_job("j-f", result="failed", reason="The action ended as failed. dpkg is busy")) == 1)
(row,) = LOG
must(row["metadata"]["result"] == "failed" and "dpkg is busy" in row["metadata"]["reason"] and "failed." in row["message"], row)

LOG.clear()
must(sweep(remove_job("j-t", result="timeout", reason="The action did not finish within 420 seconds and was cancelled.")) == 1)
(row,) = LOG
must(row["metadata"]["result"] == "timeout" and "timed out." in row["message"] and "420 seconds" in row["message"], row)

LOG.clear()
must(sweep(remove_job("j-r", refused="Action 'x' is not registered.", server_job_id=None)) == 1)
(row,) = LOG
must(row["metadata"]["result"] == "refused" and "was refused." in row["message"] and "not registered" in row["metadata"]["reason"], row)

# a refusal wins even if a result were present; not_found reads as failed; a job that never reached the wait is failed
LOG.clear()
sweep(remove_job("j-nf", result="not_found", reason="The installed manifest does not name this uninstall action, so it was not waited for."))
must(uninstall_rows()[0]["metadata"]["result"] == "failed", LOG)
LOG.clear()
sweep(remove_job("j-fail", status="failed", error="hand-back check failed"))
must(uninstall_rows()[0]["metadata"]["result"] == "failed" and "before the action was waited for" in uninstall_rows()[0]["metadata"]["reason"], LOG)
print("       one row each for succeeded, failed, timeout and refused (not_found and a never-waited job read as failed)")

# ------------------------------------------------------------------------------------------ none when there is nothing to report
LOG.clear()
must(sweep(finished(id="j-plain", action="remove", plugin_id="securityWAF")) == 0 and LOG == [], "a remove job without the key writes nothing")
must(sweep(finished(id="j-none", action="remove", plugin_id="x", uninstall_action=None)) == 0 and LOG == [])
must(sweep(finished(id="j-bad", action="remove", plugin_id="x", uninstall_action="waf.x")) == 0 and LOG == [], "not an object")
must(sweep(finished(id="j-noname", action="remove", plugin_id="x", uninstall_action={"result": "succeeded"})) == 0 and LOG == [], "no action name")
LOG.clear()
for status in ("running", "queued", "dispatch_failed"):
    must(sweep(remove_job(f"j-{status}", result="succeeded", status=status)) == 0, status)
install_like = finished(id="j-i", action="install", plugin_id="securityWAF", uninstall_action={"action": NAME, "result": "succeeded"})
must(sweep(install_like) == 0 and LOG == [], "only a remove job owes the row")
print("       no row without the key, for a job that has not finished, or for a job that is not a remove job")

# ------------------------------------------------------------------------------------------ never twice
LOG.clear()
job = remove_job("j-once", result="succeeded")
must(sweep(job) == 1 and sweep(job) == 0 and sweep(job) == 0 and len(LOG) == 1, LOG)
print("       a second sweep writes nothing")

# ------------------------------------------------------------------------------------------ bounded plain text, no parameters or log text
LOG.clear()
noisy = "x" * 2000 + "\n\x00\x1b[31mred"
sweep(remove_job("j-n", result="failed", reason=noisy, parameters={"keep_previous_deb": True}, log_tail="SECRET LOG LINE"))
(row,) = LOG
must(len(row["metadata"]["reason"]) == 300 and all(32 <= ord(c) < 127 for c in row["message"]), row)
text = repr(row)
must("keep_previous_deb" not in text and "SECRET LOG LINE" not in text, "no parameter or log text in the row")

# ------------------------------------------------------------------------------------------ the hand-back rows are unchanged
LOG.clear()
both = remove_job("j-both", result="succeeded", enabled_modules=["patching"], hand_back_skipped=[])
must(sweep(both) == 2, LOG)
by = {row["action"]: row for row in LOG}
must(set(by) == {"custom:module-replacement-enabled", "uninstall"}, sorted(by))
must(by["custom:module-replacement-enabled"]["message"] == "Module patching was enabled again because its replacement securityWAF was uninstalled.", by)
must(by["custom:module-replacement-enabled"]["metadata"] == {"job_id": "j-both", "requested_by": "alice", "replacement": "securityWAF", "replaced": "patching"})
rows = mr._outcome_rows(finished(id="j-hb", action="remove", plugin_id="adv", enabled_modules=["patching"]), lambda m: "")
must([r["action"] for r in rows] == ["custom:module-replacement-enabled"], "a remove job without the key owes exactly the earlier rows")
print("       the existing hand-back rows are unchanged")
print("PASS uninstall action audit 1.18.70")
