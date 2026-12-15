# Tec-Tac Framework 1.18.71

Date: 15 December 2026. The 1.18.70 review held five findings on the module uninstall action (AD-90). This release fixes all five. Core only. `main` stays held.

In plain words: the uninstall action now runs at most once, and only when the uninstall can really go ahead. If Core cannot go on (another update holds the lock, the module is already gone, the job cannot start), the action does not run and you see why. The public `core.server_maintenance` start call no longer has any way round its permission check.

## Module-facing change

None of this changes a signature or a contract version. `core.server_maintenance` stays at 1.3.0. Everything below is additive or Core-internal. Modules that call `start()` (ai, certificatemanagement, securityWAF, tacticalupdater, backups) behave as before. securityWAF 0.5.24 is the only module that declares `uninstall_action`.

- **`start()` is unchanged.** Same signature, same permission and owner-enabled checks. The shared body moved to a module-level private function, so the capability handle has no callable that can skip either check. The 1.18.70 `check_permission` flag is gone from the provider.
- **When the action starts (changed timing).** Core creates the action's server-maintenance job when the uninstall is queued, but does not start it. The root remove job starts it, after it holds the lifecycle lock, the core-lock and hand-back checks have passed and the installed manifest still names the action. Then it waits as in 1.18.70.
- **`uninstall_action.result` may now be `not_run`.** It means the action never started and its unstarted job was deleted. The record may also carry `classification` (a short word such as `validation_failed`) when the action failed. `reason` is now at most 200 characters and never holds log or error text.
- **`warnings` now also fills for a bad result.** A `failed`, `timeout`, `not_found` or `not_run` result adds one plain sentence to the remove job's `warnings`.
- **One remove at a time.** `POST /api/tfd/modules/<id>/remove/` is refused with a plain sentence while a remove of the same module is queued, dispatched or running. Nothing is created for the refused call.
- **Audit.** A remove job that could not be dispatched (`dispatch_failed`) and carries an `uninstall_action` record now gets its one `uninstall` row (result `failed`, reason "The uninstall did not start, so the action did not run."). `not_run` reads as `failed` in the row, with its own reason.
- **Manifest rule (additive refusal).** A manifest whose `uninstall_action` lists `secret_inputs` is refused at install. A root dispatch cannot hand secrets over. securityWAF `guard-remove` has none.

## Closes

The five items "held by the 1.18.70 review, for 1.18.71":

1. MEDIUM: the permission-bypass flag on the public provider.
2. MEDIUM: the action could run twice, or run while the module stayed installed.
3. MEDIUM: a failed, timed-out or not-found result added no warning, and `dispatch_failed` wrote no audit row.
4. LOW: the maintenance root path was hard-coded in the root helper.
5. LOW: the failure message was copied into the audit reason.

## What changed and why

- `framwork/tec_tac/server_maintenance.py`: new module-level `_validate_start()` and `_build_payload()` (no secret, no file, no dispatch; `start()` itself calls `_resolve_secret_inputs`) and `_audit_secret_handover()`. `ServerMaintenanceProvider.start()` calls `_validate_start(..., check_permission=True)`, writes the job file and dispatches. `_start()` and the `check_permission` parameter are gone from the class. `start_uninstall_action()` is the only caller that passes `False`, after its own re-checks (module-manager permission, action named in the installed manifest, action owned by the module). It now creates the job without dispatching and refuses an action that lists `secret_inputs`. New Core-internal `discard_unstarted_job()`.
- `framwork/tec_tac/module_manager.py`: `queue_remove` refuses a second remove while one is pending, under a short exclusive lock on `.remove.lock` in the jobs folder (see "Fixed after review, round 1") (the check, the action job file and the remove job file are written under it; the dispatch is after it). If the remove job cannot be dispatched, the unstarted action job is deleted and `not_run` is recorded.
- `scripts/module-job-helper.py`: after the lifecycle lock and the checks, `dispatch_uninstall_job()` re-reads the installed manifest and starts the job once with the root server-maintenance helper (`--dispatch`). When the action cannot run, `abandon_uninstall_action()` deletes the never-started job (only a `queued` job with no claimed copy, opened without following a symlink) and records `not_run`. This covers the held lock (through `mark_failed`), a refused hand-back check, a module that is gone and a failed dispatch. The maintenance root now comes from the root-owned config key `TEC_TAC_SERVER_MAINTENANCE_ROOT` (absolute; default `/var/lib/tec-tac/server-maintenance`), the same source the maintenance helper uses. The root-private claimed record is read first, the public mirror only when none exists. A relative or unreadable value fails closed to `not_found` with a warning. The failure message is never read: only a classification word, allow-listed to `^[a-z_]{1,40}$`, else `unknown`. `record_uninstall_outcome()` writes the outcome and the warning sentence.
- `framwork/tec_tac/module_replacement.py`: the audit reason is rebuilt from fixed sentences plus the classification, capped at 200 characters (was 300), so an old 1.18.70 job file with a raw line never reaches the audit row. A `dispatch_failed` remove job with an `uninstall_action` record is audited once.
- `framwork/tec_tac/registry.py`: refuses `secret_inputs` on the uninstall action.
- `framwork/tec_tac/contracts.py` and `docs/server-maintenance-capability.md`: wording for the new order, `not_run`, the one-at-a-time rule and the `secret_inputs` refusal. The 1.18.70 "known limit" is removed because the case it described can no longer happen.
- Housekeeping: the 1.18.70 notes moved to `docs/releases/`, and `tests/version-1.18.70.py` moved to `tests/legacy/`.

## Assumptions

Recorded in `reviews/questions/core.md` as information. Nothing waits for an answer.

1. This replaces assumption 4 of 1.18.70 (the action starts when the uninstall is queued). Chosen: Core creates the job at queue time, the root remove job dispatches it after the lock and checks. AD-90 says run once, and the review found the old order could leave a module with its guard removed but still installed.
2. An uninstall action that lists `secret_inputs` is refused at install. AD-90 says no parameters, and a root dispatch cannot hand secrets over.
3. A queued, dispatched or running remove blocks a second one. A remove job that is stuck in `queued` blocks retries until its job record is cleared; a dispatch that fails is `dispatch_failed` and does not block.

## New tests

- `tests/uninstall-action-hardening-1.18.71.py`: no bypass on the capability handle or class, a refused start creates no job, a permitted user still starts, the declared action only, `secret_inputs` refused, two removes run the action once.
- Extended and updated for the new order, no earlier assertion about refusal, manifest re-check or timeout dropped: `tests/uninstall-action-queue-1.18.70.py` (no dispatch at queue time, second remove refused, dispatch failure deletes the unstarted job), `tests/uninstall-action-helper-1.18.70.py` (configured root, claimed record wins, relative root fails closed, dispatch once after the checks, held lock and gone module give `not_run` with no dispatch, warnings, no failure text), `tests/uninstall-action-audit-1.18.70.py` (`dispatch_failed` row once, `not_run`, 200 characters, no secret text), `tests/uninstall-action-manifest-1.18.70.py` and `tests/uninstall-action-contract-1.18.70.py`.
- `tests/version-1.18.71.py`: bookkeeping and line endings.

Two 1.18.70 assertions changed on purpose because the behaviour they encoded is gone: "a failed job's message reaches the reason" and "the action starts at queue time".

## What could not be run here

Django is not installed on this PC, and the root remove job, the lifecycle lock and the systemd path need a Linux server. The tests load the real Core and helper code with stubs and a fake clock. The real lock, the real `--dispatch` of the maintenance helper and the sudo path can only be proven on dev02. The symlink refusal and the `dir_fd` delete run on Linux only.

## Johan dev02 checklist

**1. Version.** Update dev02 to Core 1.18.71.
- PASS: the System page shows 1.18.71.
- FAIL: it shows another version, or the update fails.
- Send back: the update job log.

**2. Action runs once, after the lock.** With securityWAF 0.5.24 installed and the guard on, uninstall securityWAF.
- PASS: the job log shows the wait line, then `succeeded`, then the remove. The guard is off afterwards, the Audit page has one `uninstall` row with result `succeeded`, and `/var/lib/tec-tac/server-maintenance/jobs` has one job for `securityWAF.guard-remove`.
- FAIL: the action runs before the remove job starts, runs twice, or the row is missing or doubled.
- Send back: the job log, the audit row and the output of `dpkg -l | grep -i guard`.

**3. A repeated remove is refused.** Click Uninstall twice quickly, or send `POST /remove/` twice, for a module that is still installed.
- PASS: the second call answers with "An uninstall of ... is already queued or running" and only one remove job exists.
- FAIL: two remove jobs, or two action jobs.
- Send back: both answers and the job list.

**4. A held lock gives a warning and no action.** Start a module install or a system update, then uninstall securityWAF while it runs.
- PASS: the remove job fails with the lock message, its `warnings` say the action did not run, `uninstall_action.result` is `not_run`, the guard is still on and no `guard-remove` job file is left.
- FAIL: the guard comes off while the module stays installed.
- Send back: the remove job record and the job log.

**5. No key, no change.** Uninstall a module with no uninstall action.
- PASS: it uninstalls as before and the answer has no `uninstall_action` or `warnings`.
- FAIL: the answer has the new keys, or the uninstall fails.
- Send back: the answer body and the job log tail.

After a pass, export the 1.18.71 public contract into `docs/contracts`.

## Not in this release

- Other open items in `reviews/requests/core.md` and the other held findings in `reviews/core/BACKLOG-new-findings.md`: not on this code, and the release stays reviewable.
- The module storage folder request (unified-agents 0.1.1) and the second anonymous installer for unified-agents: different code, each for its own release.
- Showing the warnings in the browser is UI work, already in `reviews/requests/ui.md`.

## Main stays held

`main` stays at Core 1.17.110 and UI 0.12.127. Only Johan promotes.

## Fixed after review (precheck, round 0)

- Every `start()` failed with `secret_not_allowed`: `_prepare_job` called `_resolve_secret_inputs`, whose code-object caller guard accepts only `ServerMaintenanceProvider.start`. The guard is unchanged. `_prepare_job` is split into `_validate_start` and `_build_payload`; `start()` calls the resolver and the hand-over audit itself, and `start_uninstall_action` builds its payload with no hand-over.
- `tests/uninstall-action-hardening-1.18.71.py` and `tests/uninstall-action-queue-1.18.70.py` no longer stub `_resolve_secret_inputs`, so the real guard runs; the hardening test also checks the guard still refuses a foreign caller.
- Re-ran all `server-maintenance-*`, `module-replacement-*`, `uninstall-action-*` tests that run without Django, `fcntl` or `accounts`.

## Fixed after review (round 1)

- HIGH: every module uninstall failed. The remove queue lock was created as `remove.lock` in the module-manager state folder, which is owned by root (2755). The Tactical web process cannot create a file there, so `POST /remove/` raised a permission error. The lock is now `.remove.lock` in the `jobs` folder, which is root:tactical 2770 and already writable by the web process. The job listings read only `*.json`, so the dotfile is never listed.
- Opening the lock file now sits inside the same `OSError` handling as the lock call. A lock problem gives a plain refusal ("The uninstall could not be queued safely just now. Try again in a moment.") and creates nothing, not a 500.
- `install.sh` VERIFY: the Tactical user must be able to create `.remove.lock` in the jobs folder, or the install fails.
- Test: `tests/uninstall-action-hardening-1.18.71.py` now checks the lock path, makes the lock open raise `PermissionError` and asserts a plain `ModuleManagerError` with no job file, and checks `install.sh` carries the verify. It stubs `fcntl`, so a real `chmod 0555` run needs the dev02 check: POST /remove/ for a module with no `uninstall_action` returns 202.
- Siblings checked: no other file in the state folder root is created by the web process.
