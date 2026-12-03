# Tec-Tac Framework 1.18.64

Date: 3 December 2026. Four fixes from the 2 December code review: the Backup and Restore page works again, a failed module rename puts the old module back, one-time schedules now run, and API keys stop being treated like browser sessions. Core only. `main` stays held.

In plain words: four things were broken and you could see each one. The Backup and Restore page failed on every call for registered destinations. A rename that failed halfway deleted the old module and did not restore it. A one-time schedule was switched off before its time came. An API key stopped working after 8 hours, and each refusal signed its owner out of every browser. All four are fixed.

## Module-facing change

No endpoint, capability or import signature changes. The public `SessionSecurityProvider` methods, their return shapes and the capability version are unchanged. Three behaviour changes that modules can see.

- **API keys (every module called with an API key: agents, agent-management, advancedalerts, alerts, alertsmanager, audit, automation, backups, ai).** The browser limits (8 hour absolute lifetime, idle timeout, address change) no longer apply to a key. A key works until someone deletes it or an administrator revokes its row. An administrator revoke still blocks it. Browser sessions are not affected when a key is used or revoked.
- **Scheduler (patchmanagement, wapm, wau, halopsa, sentinelone, cybercns, whatsapp_notifications, endpoint-agent-management).** A one-time schedule whose `run_at` is still ahead now waits and runs once at `run_at`. Before, the tick skipped it as missed and switched it off. A one-time schedule created with `run_at` of now still runs on the next tick. A one-time schedule long past still follows its missed policy.
- **Backups.** The Backup and Restore helper no longer fails for `list_registered_destinations`, `list_registered_backups`, `validate_registered_restore` and `restore_registered_backup`. The validation rules and messages did not change.

## Closes

- The ORDER "Core next patch = code review broken-features fixes" (Johan, 3 December 2026), items High 1, High 3, High 4 and High 6 of `reviews/code-review-02-12-2026/core.md`.

The release manager moves the entry; Core only names the version.

## What changed and why

1. **Backup helper (High 1).** `load_job` assigned `request` only inside four action branches. The four registered-destination actions read the bare name and raised `UnboundLocalError`, so the Backup and Restore page failed, and so did `claim_job`. `request = job["request"]` is now set once after the schema check. The three per-branch copies stay, so the diff is one line.
2. **Module rename rollback (High 3).** `install_packages` deletes the old module's folders for a rename and raises when the install shell fails. The widened backup list it builds was never returned, so the rollback restored only the new id. `run_job` now starts its list with the renamed-from ids, the same rule `install_packages` uses. The `install_packages` call and the `restore_sandbox_runners` line did not change.
3. **One-time schedules (High 4).** `latest_occurrence` returned `run_at` for a one-time schedule even when it was in the future. It now returns nothing until `run_at` has come, which is what `next_occurrence` already said. Nothing else about one-time schedules changed.
4. **API keys (High 6).**
   - `ensure_request_session` and `record_activity` skip the idle, absolute and address-change checks and the expiry refresh when the credential is an API key. The row is still created, checked for revocation and for a user mismatch, and `last_seen_at` and the address are kept current.
   - New field `TecTacSessionTrust.credential_kind` (migration 0054). It is set when a row is made and filled in on the next request for older rows. The migration marks rows with a Knox digest as `knox`, and rows whose fingerprint matches an existing API key as `api-key`.
   - `_invalidate_knox_for_session` never deletes by username for an `api-key` or `django-session` row. A blank row with no digest that matches a live API key does nothing. A blank row that matches nothing keeps the old fail-closed delete. Exact digest deletes are unchanged.
   - A key row that an older release revoked as `absolute-timeout`, `idle-timeout`, `ip-change-reauthenticate` or `ip-change-terminate`, with no revoker named, is reinstated on its next call and audited as `session_reinstated_api_key`. Administrator revokes stay.
   - The sweep skips `api-key` and `django-session` rows inside its per-row check.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- **API keys have no age limit.** Tactical never limited its own API keys by age, so this does not widen trust beyond a signed decision. The key is the limit.
- **`credential_kind` is a small additive column.** Unclassifiable older rows keep the fail-closed path.
- **The sweep skip is in the per-row check, not in the query.** The existing sweep test uses a row without the new field and must run unchanged, so the query itself is not filtered. A key row never has a digest, so the sweep never lists one in practice.
- Housekeeping: `RELEASE_NOTES_1.18.63.md` moved to `docs/releases/` and `tests/version-1.18.63.py` to `tests/legacy/`.

## New tests

- `tests/server-backup-load-job-request-1.18.64.py`: the real `load_job` and `claim_job` for all four registered actions with valid and bad requests, plus the four older actions. Needs Linux.
- `tests/module-rename-failed-rollback-1.18.64.py`: the real `run_job` and `install_packages` on the harness of the 1.17.59 test. A failed rename (install shell fails, or the runtime sync fails) puts back the old extension, reportset and state row and leaves no new folder. A successful rename still removes the old module. A plain install failure is unchanged.
- `tests/scheduler-once-future-1.18.64.py`: the real scheduler on the stub harness. Nothing before `run_at`, one run at `run_at`, a now schedule runs, a long-past schedule still writes `MissedSkip` and switches off, recovery grace unchanged, daily, weekly, monthly and interval unchanged.
- `tests/session-api-key-limits-1.18.64.py`: stubbed Django, the real `session_security.py`. A key works at 9 hours, after an idle gap and from a new address, and no browser token is touched. An administrator revoke blocks the key and deletes no token. Old limit damage is reinstated and an administrator revoke is not. A Django-session row never deletes by username. A Knox row deletes exactly its digest. A legacy row with no match takes the fail-closed path. Browser limits are unchanged. The migration is read against the model and 0053.
- `tests/version-1.18.64.py`: version, notes and release-integrity wiring.
- **Changed, not loosened:** `tests/installer-address-1.18.60.py` asserted that no 0054 migration exists. 0054 now exists, so that clause is gone. The check that 0053 is unique and matches the model is unchanged.

## What could not be run here

Django is not installed on this PC, so no Django test ran and migration 0054 was not applied. It was checked with `python -m py_compile` and by reading it against 0053 and the model. Run `manage.py makemigrations --check --dry-run` on dev02. The Backup helper test needs Linux and ran under WSL. `ruff` is not installed on this PC, so no `ruff` run is claimed. `tests/module-job-retention-1.17.60.py` fails on the unchanged 1.18.63 tree as well (its byte-for-byte check of `module-v2-job-helper.py` is out of date); it is not in `release-integrity.sh`. Four other tests in `release-integrity.sh` fail under WSL on the unchanged 1.18.63 tree too (`system-version-picker-1.18.43`, `probe-transport-identity-1.18.46` needs asgiref, `probe-tunnel-end-1.18.47`, `probe-tunnel-certificates-1.18.53`); every other test in the list passes.

## Johan dev02 checklist

Update dev02 to Core 1.18.64 from dev.

**1. Backup and Restore page.** Open Backup and Restore. PASS: it lists the registered destinations and their backups. FAIL: an error shows. Send back: the message.

**2. Failed rename.** Install a module package that renames an installed module and make the install fail (for example a package whose install step is broken). PASS: the old module is still installed and enabled, with its reports. FAIL: the old module is gone. Send back: the module id and the job log.

**3. One-time schedule.** Create a one-time schedule for 5 minutes ahead. PASS: it stays enabled with no skipped run, runs once at the time, then switches itself off. FAIL: a skipped run appears before the time. Send back: the run list.

**4. API key after 8 hours.** Call any Core route with an API key now, and again after 8 hours or after a long idle gap. PASS: both calls work. FAIL: the second is refused. Send back: the answer.

**5. Browser stays signed in.** Keep a browser signed in, then use an API key, then revoke the key's session row as administrator. PASS: the browser stays signed in and the revoked key is refused. FAIL: the browser is signed out. Send back: what the browser showed.

## Not in this release

- The Mediums in the same files (the enable and disable job marked failed, unremoved job folders) and every other finding in the review. The shared helpers are a later step.
- The other open entries in `reviews/requests/core.md`.

## Main stays held

`main` stays at Core 1.17.110. Johan promotes it. Nothing here changes that.
