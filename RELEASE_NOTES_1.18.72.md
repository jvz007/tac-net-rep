# Tec-Tac Framework 1.18.72

Date: 15 December 2026. The 1.18.71 review held four findings on the module uninstall action (AD-90), and securityWAF 0.5.25 asked who lifted the Nginx hold on dev02. This release fixes the four findings and answers the question. Core only. `main` stays held.

In plain words: if Core cannot tell whether an uninstall action has started, it now waits for it instead of saying it did not run. A lost uninstall job no longer blocks every later uninstall of that module. The audit no longer says "did not run" for an action that may have run.

## Module-facing change

None of this changes a signature, a manifest key or a contract version. `core.server_maintenance` stays at 1.3.0. securityWAF 0.5.24 and later is the only module that declares `uninstall_action`; it needs no change.

- **`uninstall_action.result` `not_run` now means the job was deleted unstarted.** When the root job cannot start the action (`--dispatch` fails, times out, or the helper is untrusted) and the server-maintenance job has already been claimed, or cannot be deleted, Core no longer records `not_run`. It waits for the job (manifest timeout + 120 s, hard cap 2 h, then it cancels) and records `succeeded`, `failed` or `timeout`. The module is removed only after that.
- **A remove job pending for more than 2 h 10 min is treated as abandoned.** It is marked `failed` with stage `abandoned` and error type `StaleRemoveJob`, so a new `POST /api/tfd/modules/<id>/remove/` is accepted. A younger pending job still blocks with the same refusal text. A `dispatch_failed` row now reads as failed with a neutral reason when the job came from 1.18.70.
- **Audit.** A `dispatch_failed` remove job writes "The uninstall did not start, so the action did not run." only when its record says `not_run`. Any other `dispatch_failed` remove job (the 1.18.70 shape) writes "The uninstall did not start. Whether the action ran was not recorded." Still one row per job.

## Closes

The four items "held by the 1.18.71 review, for 1.18.72", plus the open question from securityWAF 0.5.25:

1. MEDIUM: `dispatch_uninstall_job` recorded `not_run` and skipped the wait after the helper had already claimed or started the job. (Also closes the held LOW "not_run can be recorded for an action whose unit may have started".)
2. MEDIUM: a stale pending remove job blocked every later uninstall of that module.
3. LOW: the root dispatch did not check the job's status and action, and did not close stdin.
4. LOW: the audit sweep wrote a false "did not run" row for remove jobs that ended `dispatch_failed` under 1.18.70.
5. Question from securityWAF 0.5.25 (who lifted the Nginx hold): answered in `reviews/requests/core.md`. No Core step lifts it. No code change.

## What changed and why

- `scripts/module-job-helper.py` (`dispatch_uninstall_job`): before `--dispatch` it checks that no claimed copy exists, then reads the public job and requires status `queued` and the same action. A job already claimed, running or finished is never dispatched again; the function returns None so `run_job` waits. A queued job for another action, or an unreadable job with no claimed copy, is discarded and gives `not_run` with a plain reason. On any failure path `not_run` is returned only when `discard_unstarted_uninstall_job` really deleted the job. If it did not, Core logs that the job may have started and waits. `--dispatch` and `--cancel` now run with `stdin=subprocess.DEVNULL`, so the maintenance helper never reads the root job's stdin. `run_job` is unchanged: None already meant "wait".
- `framwork/tec_tac/module_manager.py`: new `REMOVE_JOB_STALE_SECONDS` (2 h hard cap + slack + cancel grace + dispatch timeout, rounded up to 2 h 10 min) and `_expire_stale_remove_jobs()`, called in `queue_remove` under the existing `_RemoveQueueLock` and before `_remove_already_pending`. It touches only this module's remove jobs in `queued`, `dispatched` or `running`. A job with no readable `created_at` falls back to the file's modified time. A job still `queued` also has its unstarted action job deleted. The job file is rewritten with the same atomic write the `dispatch_failed` branch uses, and gets one plain warning. The existing audit sweep picks the failed record up.
- `framwork/tec_tac/module_replacement.py` (CRLF kept): new `UNINSTALL_DISPATCH_FAILED_UNKNOWN_REASON`; `_uninstall_action_rows` uses the "did not run" sentence only when the record's result is `not_run`.

## The Nginx hold question (securityWAF 0.5.25)

Core never runs `apt-mark` and never installs or upgrades nginx on its own. Re-checked for this release:

```
grep -rniE 'apt-mark|unhold|apt(-get)? +install' workspace/core --include=*.sh --include=*.py   (outside tests and docs)
(no output)
```

The one step that installs nginx is a Tactical restore. Core's backup helper runs Tactical's own `restore.sh`, and Tactical 1.6.1's `restore.sh` does `sudo apt install -y nginx` then stops nginx. Tactical's `update.sh` installs nginx only when the legacy nginx.org repo file is missing, and Core does not run it (that is the Tactical Updater module's step). Neither script calls `apt-mark`, and `apt install -y` does not lift a hold. Not verified on a live server: the apt behaviour with a held package is from apt's documented behaviour, and a restore on dev02 was not run.

## Assumptions

Recorded in `reviews/questions/core.md` as information. Nothing waits for an answer.

1. A pending remove job is abandoned after 2 h 10 min. The remedy 1.18.71 did not give: wait that long, then queue the uninstall again.
2. A `dispatch_failed` remove job from 1.18.70 gets a neutral audit row, because the action may have run.
3. When Core cannot tell whether the action started, the uninstall waits (up to the existing cap) instead of reporting `not_run`. Removing a module's files under a running action is worse than a longer wait.

Known bound: a queued server job that can neither be deleted nor started is waited for up to the existing cap (manifest timeout + 120 s, hard cap 2 h), then cancelled.

## New tests

- `tests/uninstall-action-held-1.18.72.py` (Django-free): a claimed job after a failed or timed-out `--dispatch` is waited for and not deleted; an undeletable job is waited for; `not_run` only when the file was deleted; no second `--dispatch` for a claimed, running or finished job; a queued job for another action is discarded with no call; an unreadable job gives `not_run` with no call; `--dispatch` and `--cancel` get `stdin=DEVNULL`; `run_job` order unchanged; a 3 h old queued or running remove job is abandoned, a 1 h old one still blocks with the same text; other modules and other actions are untouched; an old file with a bad `created_at` is stale by its modified time; lock order; the constant covers the helper's cap, slack and grace; the audit row for `dispatch_failed` with and without `not_run`; one row only; line endings.
- `tests/uninstall-action-audit-1.18.70.py`: the `dispatch_failed` fixture now carries `result: not_run` (the 1.18.71 shape). No assertion was loosened.
- `tests/version-1.18.72.py`: bookkeeping and line endings (`module_replacement.py` stays CRLF; the other two stay LF). `tests/version-1.18.71.py` moved to `tests/legacy/`.

## What could not be run here

Django is not installed on this PC, and `fcntl`, root paths and the systemd path need a Linux server. The new tests load the real helper and Core code with stubs. The real lifecycle lock, root `--dispatch`, sudo and the `dir_fd` and symlink behaviour can only be proven on dev02. `tests/release-integrity.sh` cannot finish here because two backup tests need `fcntl` (as before this release).

## Johan dev02 checklist

**1. Version.** Update dev02 to Core 1.18.72.
- PASS: the System page shows 1.18.72.
- FAIL: it shows another version, or the update fails.
- Send back: the update job log.

**2. Normal uninstall still works.** With securityWAF installed and the guard on, uninstall securityWAF.
- PASS: the job log shows the wait line, then `succeeded`, then the remove. One `uninstall` audit row with result `succeeded`.
- FAIL: the action runs twice, runs after the remove, or the row is missing or doubled.
- Send back: the job log and the audit row.

**3. A lost remove job no longer blocks.** Copy a remove job file for a module in `/var/lib/tec-tac/module-manager/jobs`, set `status` to `running` and `created_at` to three hours ago, then uninstall that module.
- PASS: the uninstall is accepted. The old file reads `failed`, stage `abandoned`, with one warning.
- FAIL: the answer says an uninstall is already queued or running.
- Send back: the answer and the old job file.

**4. A fresh pending job still blocks.** Repeat step 3 with `created_at` one hour ago.
- PASS: the answer says "An uninstall of ... is already queued or running" and the file is unchanged.
- FAIL: the job is marked abandoned or two removes run.
- Send back: the answer and the job file.

**5. No key, no change.** Uninstall a module with no uninstall action.
- PASS: it uninstalls as before and the answer has no `uninstall_action` or `warnings`.
- FAIL: the answer has the new keys, or the uninstall fails.
- Send back: the answer body and the job log tail.

The claimed-job wait (item 1 of Closes) needs a race between `--dispatch` and the maintenance helper, so it has no manual step. It is proven by the stub tests only.

## Not in this release

- Exporting the 1.18.71 public contract into `docs/contracts`: only Johan can do it, from a running dev02. 1.18.72 changes no contract text.
- A guard test that fails if Core ever gains an `apt-mark` or `apt` call: not asked for. Johan may ask for it.
- All other open items in `reviews/requests/core.md`: not on this code.

## Main stays held

`main` stays at Core 1.17.110 and UI 0.12.127. Only Johan promotes.
