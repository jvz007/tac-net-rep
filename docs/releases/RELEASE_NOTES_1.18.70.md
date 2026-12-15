# Tec-Tac Framework 1.18.70

Date: 15 December 2026. A module can name one of its own server actions that Core runs when the module is uninstalled. The first user is securityWAF 0.5.24, which takes its guard off the server without a manual step. Core only. `main` stays held.

In plain words: when you uninstall a module that names an uninstall action, Core runs it first, waits for it, and only then removes the module's files. If the action fails, you see a warning and the uninstall still finishes. Modules that do not name one uninstall exactly as before.

## Module-facing change

One manifest key is added (AD-90, Johan, 15 December 2026). It is additive. The `core.server_maintenance` capability stays at 1.3.0 and has no new operation.

**`uninstall_action` (manifest key, needs framework >=1.18.70).** A string `<module id>.<action>`. Rules, refused at install otherwise:

- Extensions only. One string, not a list.
- It names an action in the same manifest's `server_maintenance_actions`, and the module also declares `publisher_permissions` `server_maintenance.register`.
- The action runs with no parameters: no required parameter without a default (a parameter with a default is fine), and no `waits_for_person`.
- An older Core refuses an unknown manifest key, so a module that uses it must require `framework >=1.18.70`.

At uninstall:

- Core starts the action once, with no parameters, for the person who uninstalls. That person needs the module-manager permission (`core.privileged_operations`), the same one the remove route needs, and not the action's own permission. The module need not be enabled.
- The root remove job waits for the action to finish before it removes any file, because the remove drops the module's registered actions and programs. The wait is the action's `timeout_seconds` plus 120 seconds for the maintenance lock queue, at most 2 hours. On a timeout Core cancels the action's job and carries on.
- A refusal, a failure, a timeout or a missing job never stops the uninstall. It adds a plain sentence to `warnings`.
- One audit row per uninstall that had an action: action `uninstall`, object type `module`, the module id as object, metadata `job_id`, `uninstall_action` and `result` (`succeeded`, `failed`, `timeout` or `refused`) and a plain reason when it did not succeed. No parameters and no log text.

**Changed HTTP (additive).** The 202 body of `POST /api/tfd/modules/<id>/remove/` and the module job record gain `uninstall_action` (`action`, `server_job_id`, `refused_reason`, `result`) and `warnings` (a list of plain sentences). Both are absent when the module declares no `uninstall_action`. The job history route carries the same two keys.

**Compatibility.** No installed module declares the key today, so nothing changes for them. A module uninstall without the key takes the same path as before: no runner call, no new job field, the same remove command line. securityWAF's `guard-remove` has a defaulted `keep_previous_deb`, so it passes the parameter rule.

## Closes

Order of 15 December 2026, Core 1.18.70, module uninstall action (AD-90), parts 1 to 5. Also the bookkeeping drift: the workspace read `1.18.69-1` while 1.18.69 is signed and pushed. The `-1` notes moved to `docs/releases/RELEASE_NOTES_1.18.69.md` (the archive test forbids a `-1` name there) and the 1.18.69 version test moved to `tests/legacy/`.

## What changed and why

- `framwork/tec_tac/registry.py`: `uninstall_action` in `SUPPORTED_KEYS`, a `PluginSpec` field and `_uninstall_action()` with the rules above.
- `framwork/tec_tac/server_maintenance.py`: `start_uninstall_action()`, a Core-internal function. It shares `start()`'s code through a private `_start()` but skips the action's own permission and the owner-enabled check. It re-checks that the person holds the module-manager permission, that the action is the one in the installed manifest and that the module owns it. `start()` keeps its signature and its permission check.
- `framwork/tec_tac/module_manager.py`: `queue_remove` starts the action after the core-lock and hand-back checks and stores `uninstall_action` and `warnings` on the job. `public_job` lets both keys through.
- `scripts/module-job-helper.py`: `claim_job` keeps the action name and the job id (only if it is a UUID) in the root-private request. Before the remove script runs, the helper re-reads the root-owned installed manifest, uses the job id only when the manifest names the same action, and polls the job file (opened with `O_NOFOLLOW`, size limited) until it is finished. On a timeout it asks the root server-maintenance helper to cancel. The result goes into `uninstall_action.result`.
- `framwork/tec_tac/module_replacement.py`: the existing audit sweep writes the `uninstall` row from the finished remove job. It finds the row again by its correlation id, so it never repeats. The hand-back rows are unchanged.
- `framwork/tec_tac/contracts.py` and `docs/server-maintenance-capability.md`: the contract rule, the remove route's HTTP detail and a new section for module authors.

Why the action starts at queue time: the root remove job has to know the action's job id, and the opposite order (queue first, then start) cannot be made to wait.

## Assumptions

Recorded in `reviews/questions/core.md` as information. Nothing waits for an answer.

1. The action also runs when the module is disabled. The action is the module's own signed, registered and hash-pinned one, and AD-90 names no enabled condition. The alternative is to refuse it with a warning.
2. The wait is the manifest timeout plus 120 seconds for the lock queue, then cancel and carry on, so the program is never removed under a running action.
3. "No parameters" means no required parameter without a default and no `waits_for_person`. All-defaulted parameters are fine.
4. Known limit: if the remove job cannot be dispatched after the action started, the action has run and the module stays installed. You see the dispatch error.
5. A hard cap of 2 hours on the wait, whatever the manifest says.

## New tests

- `tests/uninstall-action-manifest-1.18.70.py`: accepted and refused manifests; no key is unchanged.
- `tests/uninstall-action-queue-1.18.70.py`: runs once, no parameters, only the module-manager permission; refusals warn and still queue.
- `tests/uninstall-action-helper-1.18.70.py`: the wait, the timeout and cancel, ids the manifest does not back, unsafe job files, the order before the remove script.
- `tests/uninstall-action-audit-1.18.70.py`: one row per result, none without the key, never twice, hand-back rows unchanged.
- `tests/uninstall-action-contract-1.18.70.py`: the export and the docs.
- `tests/version-1.18.70.py`: version files, notes and line endings. All five run from `tests/release-integrity.sh`.

## What could not be run here

Django is not installed on this PC, and the root remove job and systemd path need a Linux server. The tests above load the real Core and helper code with stubs and a fake clock. The real remove job, the real maintenance helper and the sudo path can only be proven on dev02. The symlink refusal runs on Linux only.

## Johan dev02 checklist

**1. Version.** Update dev02 to Core 1.18.70.
- PASS: the System page shows 1.18.70.
- FAIL: it shows another version, or the update fails.
- Send back: the update job log.

**2. No key, no change.** Uninstall a module that has no uninstall action (a test module).
- PASS: it uninstalls as before and the 202 answer has no `uninstall_action` or `warnings`.
- FAIL: the answer has the new keys, or the uninstall fails.
- Send back: the answer body and the job log tail.

**3. Action runs first.** With securityWAF 0.5.24 installed and the guard on, uninstall securityWAF.
- PASS: the job log shows the wait line, then `succeeded`, then the remove; the guard is off afterwards and the Audit page has one `uninstall` audit row with result `succeeded`.
- FAIL: the files go before the action finishes, the guard stays, or the row is missing or doubled.
- Send back: the job log, the audit row and the output of `dpkg -l | grep -i guard`.

**4. A refusal still uninstalls.** Remove the registered action by hand, then uninstall the module.
- PASS: the answer carries a warning, the module is removed, and the audit row says `refused`.
- FAIL: the uninstall is blocked.
- Send back: the answer body and the audit row.

## Not in this release

- A module uninstall-data hook (Network Probe 0.2.33) and removing a module's own secrets (whatsapp_notifications 0.4.1) stay open as separate requests. The job record has room for a per-hook result.
- Showing the warning in the browser is UI work (request in `reviews/requests/ui.md`).
- The module validator must learn the key before it accepts a manifest that carries it (request in `reviews/requests/_unsorted.md`).
- Held findings in `reviews/core/BACKLOG-new-findings.md` that touch the same helper. One release, one theme.

## Main stays held

`main` stays at Core 1.17.110 and UI 0.12.127. Only Johan promotes.
