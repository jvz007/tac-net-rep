from __future__ import annotations

import json
import logging

from django.db import transaction
from django.utils import timezone
from tacticalrmm.celery import app

from .models import TecTacScheduleRun
from .job_outcome import JobOutcome
from .scheduler_completion import PendingCompletion, park_pending_run
from .scheduler_run_context import issue_run_context
from .capabilities import capability_status, CapabilityDisabled, CapabilityUnavailable, CapabilityVersionMismatch, CapabilityUnhealthy
from .scheduler import (
    SchedulerError, SchedulerPermanentError, SchedulerTransientError, _runtime_authorization_error, effective_retry_delay_seconds,
    _audit_schedule_row, get_scheduled_action, is_one_off_key, scheduled_person_action, manual_person_action, run_blocked_reason,
)

logger = logging.getLogger("tec_tac.tasks")


def _json_result(value):
    if value is None:
        return {}
    if isinstance(value, dict):
        try:
            json.dumps(value)
            return value
        except TypeError:
            pass
    return {"value": str(value)}



def _is_one_off_run(run) -> bool:
    return run.owner_type == "module" and is_one_off_key(run.owner_key)


def _skip_unauthorized_one_off(run, schedule) -> str | None:
    """AD-13 condition 2 (1.17.16): a one-off run is re-checked against the user it was started for just before its handler.

    Returns None when the run may go on. Otherwise the run ends ``skipped`` with the plain reason, one audit row is
    written (best effort) and the reason is returned. It never raises: a check that cannot be made counts as a refusal.

    1.17.68: the one-off that ``delegation.start`` makes for a grant a person confirmed is the continuation of a schedule that person confirmed. It is
    exempt, and only while its marker (signed by Core for that very schedule) verifies and its grant is still enabled and unchanged. The one helper that
    decides is ``scheduler._is_unattended_scheduled_run``; every other one-off, and any doubt, keeps this check."""
    from .scheduler import _is_unattended_scheduled_run  # runtime import: one decision, in one place

    if _is_unattended_scheduled_run(run):
        return None
    if schedule is None:
        reason = "The one-off schedule no longer exists."
    else:
        try:
            reason = _runtime_authorization_error(schedule)
        except Exception:
            logger.exception("The authorization check of a one-off run failed")
            reason = "Schedule authorization could not be verified at run time."
    if not reason:
        return None
    with transaction.atomic():
        current = TecTacScheduleRun.objects.select_for_update().get(pk=run.pk)
        if current.status != TecTacScheduleRun.Status.RUNNING:
            return f"run no longer active: {current.status}"
        current.status = TecTacScheduleRun.Status.SKIPPED
        current.error = reason
        current.error_type = "AuthorizationRevoked"
        current.finished_at = timezone.now()
        current.save(update_fields=["status", "error", "error_type", "finished_at"])
    try:
        from . import audit

        audit.record(
            actor=audit.service_audit_actor(module_id="core", service="scheduler", identity="one-off-run"),
            module_id="core", action="deny", object_type="scheduler_run", object_id=str(run.id),
            message=f"A one-off run of {run.action_id} was skipped: {reason}",
            metadata={"owner_module": run.owner_module, "action_id": run.action_id, "requested_by": "scheduler", "reason": reason},
        )
    except Exception:
        logger.exception("Tec-Tac audit row for a skipped one-off run could not be written")
    return f"run skipped: {reason}"


def _handler_owner(run, schedule) -> dict:
    """The additive owner keys of the handler context (1.17.16). The user fields are set only for a one-off run and for a
    user-owned schedule, the two cases where a person's authority backs the run; otherwise they are None."""
    one_off = _is_one_off_run(run)
    user = None
    if schedule is not None and (one_off or run.owner_type == "user"):
        user = schedule.created_by
    return {
        "owner_type": run.owner_type or (schedule.owner_type if schedule else None),
        "owner_module": run.owner_module or None,
        "owner_key": run.owner_key or None,
        "owner_user_id": getattr(user, "pk", None),
        "owner_username": getattr(user, "username", None),
        "one_off": one_off,
    }


def _retryable(exc) -> bool:
    if isinstance(exc, (SchedulerTransientError, CapabilityUnhealthy)):
        return True
    if isinstance(exc, (SchedulerError, CapabilityDisabled, CapabilityVersionMismatch, CapabilityUnavailable, ValueError, TypeError)):
        return False
    return True


def _settle_job_outcome(run, outcome: JobOutcome):
    """1.18.65 (core.job_outcome): a handler returned a JobOutcome. done ends the run succeeded with the outcome as its result. failed ends it
    failed with error_type JobFailed. unknown ends it failed with error_type OutcomeUnknown (the Scheduler has no unknown status), so it is
    never shown as success. Neither is retried: a second send after an unknown one could duplicate it. The message is stored as the error."""
    with transaction.atomic():
        current = TecTacScheduleRun.objects.select_for_update().get(pk=run.pk)
        if current.status != TecTacScheduleRun.Status.RUNNING:
            return f"run no longer active: {current.status}"
        current.finished_at = timezone.now()
        if outcome.state == "done":
            current.status = TecTacScheduleRun.Status.SUCCEEDED
            current.result = outcome.as_dict()
            fields = ["status", "result", "finished_at"]
        else:
            current.status = TecTacScheduleRun.Status.FAILED
            current.error = outcome.message
            current.error_type = "JobFailed" if outcome.state == "failed" else "OutcomeUnknown"
            current.result = outcome.as_dict()
            fields = ["status", "result", "error", "error_type", "finished_at"]
        current.save(update_fields=fields)
        if current.schedule_id:
            current.schedule.last_run_at = current.finished_at
            current.schedule.save(update_fields=["last_run_at", "updated_at"])
    return outcome.as_dict()


# 1.17.110: explicit soft and hard limits. Tactical 1.6.1 starts its worker with --soft-time-limit=14100, and a task that sets no
# soft limit inherits it, so a run longer than 3 h 55 min would be cut. These defaults cover the longest action (604 800 seconds);
# _queue_run sends the limits for the action it queues (soft = timeout + 240, hard = timeout + 300).
@app.task(bind=True, name="tec_tac.execute_schedule_run", time_limit=605100, soft_time_limit=605040)
def execute_schedule_run(self, run_id: str):
    # Claim exactly once. Duplicate broker delivery must not execute an action
    # twice, and a stale-recovery decision must not be overwritten by a late task.
    with transaction.atomic():
        try:
            run = TecTacScheduleRun.objects.select_for_update(of=("self",)).select_related("schedule").get(pk=run_id)
        except TecTacScheduleRun.DoesNotExist:
            return "run missing"
        if run.status != TecTacScheduleRun.Status.QUEUED:
            return f"run already {run.status}"
        schedule = run.schedule
        # 1.17.97: a run queued before its module was disabled or removed never starts. It ends skipped with a plain reason, and no handler runs.
        blocked = run_blocked_reason(
            run.module_id or (schedule.module_id if schedule else ""), run.owner_module or (schedule.owner_module if schedule else ""), run.owner_type or "module",
        )
        if blocked:
            run.status = TecTacScheduleRun.Status.SKIPPED
            run.error = blocked
            run.error_type = "ModuleUnavailable"
            run.finished_at = timezone.now()
            run.save(update_fields=["status", "error", "error_type", "finished_at"])
            return f"run skipped: {blocked}"
        run.status = TecTacScheduleRun.Status.RUNNING
        run.started_at = timezone.now()
        run.finished_at = None
        run.attempt = int(getattr(self.request, "retries", 0) or 0) + 1
        run.error = ""
        run.error_type = ""
        run.save(update_fields=["status", "started_at", "finished_at", "attempt", "error", "error_type"])

    action_id = run.action_id or (schedule.action_id if schedule else "")
    module_id = run.module_id or (schedule.module_id if schedule else "")
    target_mode = run.target_mode_snapshot or (schedule.target_mode if schedule else "snapshot")
    parameters = run.parameters_snapshot if isinstance(run.parameters_snapshot, dict) else {}
    retries = int(run.retry_count_snapshot or 0)
    retry_delay = effective_retry_delay_seconds(run.retry_delay_seconds_snapshot)

    if _is_one_off_run(run):
        skipped = _skip_unauthorized_one_off(run, schedule)
        if skipped:
            return skipped

    if schedule is not None and not run.manual and scheduled_person_action(schedule, action_id) and not _runtime_authorization_error(schedule):
        # 1.17.80: one audit row per run that uses the stored creator as the person, written only when the creator passes the re-check
        # (best effort: a failed row is logged, the run goes on)
        _audit_schedule_row(None, schedule, "run", "A scheduled run of a module action used the person who confirmed the schedule.",
                            extra={"run_id": str(run.id), "run_as": "creator", "scheduled_run": True})

    # 1.17.85: Run now of a declared person action runs as the person who pressed it, re-checked now. One audit row naming them (best effort).
    if (schedule is not None and run.manual and getattr(run, "started_by_id", None) is not None and manual_person_action(schedule, action_id)
            and not _runtime_authorization_error(schedule, getattr(run, "started_by", None))):
        _audit_schedule_row(run.started_by, schedule, "run", "A manual run of a module action used the person who pressed Run now.",
                            extra={"run_id": str(run.id), "run_as": "clicker", "manual": True, "started_by": run.started_by_username})

    try:
        action = get_scheduled_action(action_id)
        # 1.17.19: Core issues the context (a dict subclass with every key below) so a handler can ask
        # tec_tac.scheduler.verify_run_context whether the run and its owner are real. 1.17.20: the handler names its own
        # module id and action id, and Core refuses a context issued for another module's or action's run.
        context = issue_run_context({
            "schedule_id": str(run.schedule_snapshot_id or (schedule.id if schedule else "")),
            "run_id": str(run.id),
            "module_id": module_id,
            "action_id": action_id,
            "target_mode": target_mode,
            "targets": run.targets_snapshot,
            "parameters": parameters,
            "scheduled_for": run.scheduled_for,
            "manual": run.manual,
            "started_by_username": getattr(run, "started_by_username", "") or None,  # 1.17.85: display only; the verified person comes from verify_run_context
            "attempt": run.attempt,
            **_handler_owner(run, schedule),
        }, run_id=run.id)
        result = action.handler(context)
        if type(result) is PendingCompletion:
            # 1.17.61: "started, finished later". Core keeps the run RUNNING (never SUCCEEDED), does not touch last_run_at and does not
            # retry. complete_pending_run, or the tick for a server-maintenance job, ends it. Anything else returned is as before.
            return park_pending_run(run, result, module_id=module_id)
        if type(result) is JobOutcome:
            return _settle_job_outcome(run, result)
        with transaction.atomic():
            current = TecTacScheduleRun.objects.select_for_update().get(pk=run.pk)
            if current.status != TecTacScheduleRun.Status.RUNNING:
                return f"run no longer active: {current.status}"
            current.status = TecTacScheduleRun.Status.SUCCEEDED
            current.result = _json_result(result)
            current.finished_at = timezone.now()
            current.save(update_fields=["status", "result", "finished_at"])
            if current.schedule_id:
                current.schedule.last_run_at = current.finished_at
                current.schedule.save(update_fields=["last_run_at", "updated_at"])
        return current.result
    except Exception as exc:
        current_retry = int(getattr(self.request, "retries", 0) or 0)
        retry = _retryable(exc) and current_retry < retries
        with transaction.atomic():
            current = TecTacScheduleRun.objects.select_for_update().get(pk=run.pk)
            if current.status != TecTacScheduleRun.Status.RUNNING:
                return f"run no longer active: {current.status}"
            current.error = str(exc) or exc.__class__.__name__
            current.error_type = exc.__class__.__name__
            current.finished_at = None if retry else timezone.now()
            current.status = TecTacScheduleRun.Status.QUEUED if retry else TecTacScheduleRun.Status.FAILED
            if retry:
                current.last_queued_at = timezone.now()
            current.save(update_fields=["status", "error", "error_type", "finished_at", "last_queued_at"] if retry else ["status", "error", "error_type", "finished_at"])
            if not retry and current.schedule_id:
                current.schedule.last_run_at = current.finished_at
                current.schedule.save(update_fields=["last_run_at", "updated_at"])
        if retry:
            raise self.retry(exc=exc, countdown=retry_delay, max_retries=retries)
        raise


@app.task(bind=True, name="tec_tac.execute_event_job", acks_late=True, reject_on_worker_lost=True, ignore_result=True, time_limit=615)
def execute_event_job(self, row_id: str):
    """Run one event-started job (core.event_jobs 1.0.0, Core 1.17.45). The row is the record and this message only names it.

    ``run_event_job`` claims the row under a lock, so a duplicate delivery or a redelivery after a worker loss runs nothing twice, and
    it re-checks the module, the handler and the expiry before it calls the handler. The per-job soft and hard time limits are set by
    ``apply_async`` when the message is sent; ``time_limit`` here is Core's ceiling (the largest soft limit plus 15 seconds)."""
    from .event_jobs import run_event_job

    return run_event_job(row_id, celery_task_id=str(getattr(self.request, "id", "") or ""))


@app.task(name="tec_tac.run_result_check", acks_late=True, ignore_result=True, soft_time_limit=100, time_limit=120)
def run_result_check(check_id: str):
    """One pass over one result check (core.result_checks 1.0.0, Core 1.18.44). The Scheduler tick queues it; ``run_check`` claims the row
    with an atomic update, so a duplicate delivery runs nothing twice, and it calls the module's reader once, as the person who started it."""
    from .result_checks import run_check

    return run_check(check_id)


@app.task(name="tec_tac.note_event_job_refusals", ignore_result=True, time_limit=60)
def note_event_job_refusals(entries):
    """Core-internal (Core 1.17.49, not a module contract). A web process sends the refusal counts of event-job publishes here in bulk, so
    the publish path never calls the shared cache. ``entries`` is a list of [module id, job id, hour, count]; ``apply_refusal_counts``
    validates every entry, writes the shared cache and never raises."""
    from .event_jobs import apply_refusal_counts

    return apply_refusal_counts(entries)


@app.task(name="tec_tac.capability_probe")
def capability_probe(capability_id: str, version: str | None = None):
    """Return capability state from the Celery worker process for diagnostics."""
    return capability_status(capability_id, version=version)


@app.task(name="tec_tac.detect_module_updates", ignore_result=True, time_limit=300, soft_time_limit=240)
def detect_module_updates(trigger: str = "manual-sync"):
    """Core 1.17.104: find installed modules with a newer release and announce each new version once to the superusers. The sync routes
    queue it, so a request thread never does this work; ``detect_and_notify`` never raises and makes no network call."""
    from .module_updates import detect_and_notify

    return detect_and_notify(trigger=trigger)


@app.task(name="tec_tac.end_console_certificate_sessions", ignore_result=True, soft_time_limit=30, time_limit=45)
def end_console_certificate_sessions(kind: str, ref: str):
    """Core 1.18.55: end the live tunnel sessions after a Console certificate was revoked (``kind`` certificate_revoked, ``ref`` the serial) or the
    CA was replaced (``ca_replaced``, the server id). It runs in a worker, not in the web request; the Celery limits bound any hung channel or cache
    call. The cache marker written in the request ends a session within 5 seconds even if this task never runs."""
    from .probe_tunnel import run_end

    return run_end(kind, ref)


@app.task(name="tec_tac.advance_module_install_run", ignore_result=True, acks_late=True, reject_on_worker_lost=True, time_limit=900)
def advance_module_install_run(run_id: str, seq=None):
    """Core 1.18.20 (R1b to R1d): one short tick of a module install run, then the next tick three seconds later. ``seq`` is the tick token of Core 1.18.21 (a message queued by 1.18.20 has none and still runs). The module helper restarts
    Celery during an install, so the run lives in a file and no task waits for a job. ``advance_and_requeue`` never raises."""
    from .module_install_run import advance_and_requeue, live_env

    return advance_and_requeue(live_env(), run_id, seq)
