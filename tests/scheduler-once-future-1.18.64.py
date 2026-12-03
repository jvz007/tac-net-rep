#!/usr/bin/env python3
# ruff: noqa: F821
"""1.18.64 regression: a one-time schedule is not skipped and switched off before its run_at.

latest_occurrence returned run_at for a ONCE schedule even when run_at was still ahead. The tick then asked _should_run_occurrence (False,
the occurrence is after now), wrote a SKIPPED MissedSkip/MissedExpired row and set enabled=False, so the schedule never fired. Now a ONCE
schedule has no occurrence until run_at has come (next_occurrence already said so). Same stub harness as scheduler-module-pause-1.17.87.py
(no Django); the REAL scheduler.py runs."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

_here = Path(__file__).resolve().parent
_source = (_here / "scheduler-module-pause-1.17.86.py").read_text(encoding="utf-8")
_cut = _source.index("# (1) disabled module")
exec(compile(_source[:_cut], str(_here / "scheduler-module-pause-1.17.86.py"), "exec"), globals())  # noqa: S102 - the shared test harness, not user input

T0 = NOW[0]
_plain_save = Schedule.save


def _auto_now_save(self, update_fields=None):
    if update_fields is None or "updated_at" in update_fields:
        self.updated_at = CLOCK[0]
    _plain_save(self, update_fields)


CLOCK = [T0]
Schedule.save = _auto_now_save


def make_once(run_at, policy="skip", created=None):
    return Schedule.objects.create(
        name="once", module_id="checks", action_id="checks.provider-run", owner_type="module", owner_module="checks", owner_key="once", enabled=True,
        schedule_type="once", run_at=run_at, missed_policy=policy, missed_grace_minutes=60, targets={"type": "none"},
        updated_at=created or T0, created_at=created or T0,
    )


def runs():
    return [r for r in Run.objects.rows if r.module_id == "checks"]


# (a) before run_at: no occurrence, no SKIPPED row, last_due_key unchanged, still enabled; many ticks
fresh()
s = make_once(T0 + timedelta(minutes=5))
must(sched.latest_occurrence(s, T0) is None, "a future run_at has no occurrence yet")
must(sched.latest_occurrence(s, T0 + timedelta(minutes=5) - timedelta(seconds=1)) is None, "one second before run_at")
for minute in range(5):
    CLOCK[0] = T0 + timedelta(minutes=minute)
    sched.dispatch_due_schedules(CLOCK[0])
must(not runs(), ("no run and no skipped row before run_at", [(r.status, r.error_type) for r in runs()]))
must(s.enabled is True and s.last_due_key == "", ("still enabled, last_due_key unchanged", s.enabled, s.last_due_key))

# (b) at run_at: it runs once, then the schedule ends as before
CLOCK[0] = T0 + timedelta(minutes=5)
must(sched.latest_occurrence(s, CLOCK[0]) == T0 + timedelta(minutes=5), "the occurrence appears at run_at")
out = sched.dispatch_due_schedules(CLOCK[0])
must(len(runs()) == 1 and runs()[0].status == "queued" and out["queued"], ("runs once at run_at", [(r.status, r.error_type) for r in runs()]))
sched.dispatch_due_schedules(CLOCK[0] + timedelta(minutes=1))
must(len(runs()) == 1, "and only once")
# inside the lateness window the run is still on time
fresh()
s = make_once(T0 + timedelta(minutes=5))
CLOCK[0] = T0 + timedelta(minutes=5, seconds=40)
sched.dispatch_due_schedules(CLOCK[0])
must(len(runs()) == 1 and runs()[0].status == "queued", "a tick shortly after run_at runs it")

# (c) a "now" schedule (run_at = creation time) runs on the next tick
fresh()
s = make_once(T0, created=T0 - timedelta(minutes=1))
CLOCK[0] = T0 + timedelta(seconds=20)
sched.dispatch_due_schedules(CLOCK[0])
must(len(runs()) == 1 and runs()[0].status == "queued", ("a now schedule runs on the next tick", [(r.status, r.error_type) for r in runs()]))

# (d) long past with policy skip: still a MissedSkip row and the schedule switches itself off
fresh()
s = make_once(T0 - timedelta(hours=5), created=T0 - timedelta(days=1))
CLOCK[0] = T0
sched.dispatch_due_schedules(CLOCK[0])
must(len(runs()) == 1 and runs()[0].status == "skipped" and runs()[0].error_type == "MissedSkip", ("missed skip unchanged", [(r.status, r.error_type) for r in runs()]))
must(s.enabled is False and s.last_due_key, "disabled after the missed row")
# run_on_recovery: 30 minutes late is inside the 60 minute grace and runs; 5 hours late is outside it and is a missed row
fresh()
s = make_once(T0 - timedelta(minutes=30), policy="run_on_recovery", created=T0 - timedelta(days=1))
sched.dispatch_due_schedules(T0)
must(len(runs()) == 1 and runs()[0].status == "queued", "run_on_recovery inside the grace runs")
fresh()
s = make_once(T0 - timedelta(hours=5), policy="run_on_recovery", created=T0 - timedelta(days=1))
sched.dispatch_due_schedules(T0)
must(len(runs()) == 1 and runs()[0].status == "skipped" and runs()[0].error_type == "MissedRecoveryWindowExpired" and s.enabled is False, "outside the grace: missed row, disabled")
must(sched.latest_occurrence(make_once(None), T0) is None, "a once schedule without run_at has no occurrence")

# (e) the other types answer as before
from datetime import time

daily = Schedule.objects.create(name="d", module_id="checks", action_id="checks.provider-run", schedule_type="daily", run_time=time(9, 0), timezone="UTC", targets={"type": "none"})
must(T0 - timedelta(days=1) < sched.latest_occurrence(daily, T0) <= T0, ("daily", sched.latest_occurrence(daily, T0)))
interval = Schedule.objects.create(name="i", module_id="checks", action_id="checks.provider-run", schedule_type="interval", interval_seconds=3600,
                                   interval_anchor_at=T0 - timedelta(hours=3, minutes=10), timezone="UTC", targets={"type": "none"})
must(sched.latest_occurrence(interval, T0) == T0 - timedelta(minutes=10), ("interval", sched.latest_occurrence(interval, T0)))
must(sched.latest_occurrence(interval, T0 - timedelta(days=1)) is None, "interval before its anchor")
weekly = Schedule.objects.create(name="w", module_id="checks", action_id="checks.provider-run", schedule_type="weekly", run_time=time(9, 0), weekdays=[T0.weekday()], timezone="UTC", targets={"type": "none"})
must(T0 - timedelta(days=1) < sched.latest_occurrence(weekly, T0) <= T0, ("weekly", sched.latest_occurrence(weekly, T0)))
monthly = Schedule.objects.create(name="m", module_id="checks", action_id="checks.provider-run", schedule_type="monthly", run_time=time(9, 0), day_of_month=T0.day, timezone="UTC", targets={"type": "none"})
must(T0 - timedelta(days=1) < sched.latest_occurrence(monthly, T0) <= T0, ("monthly", sched.latest_occurrence(monthly, T0)))
print("PASS scheduler once future 1.18.64")
