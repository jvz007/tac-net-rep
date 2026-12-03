# Tec-Tac Framework 1.18.65

Date: 3 December 2026. Three shared helpers for modules: a scope check on a stored record, one audit helper for success, refusal and failure, and a job outcome of done, failed or unknown. Core only. `main` stays held.

In plain words: modules kept writing their own versions of these three checks, and each version drifted. Core now offers one version of each. Nothing existing moves onto them in this release, so nothing a technician sees changes yet.

## Module-facing change

Three new capabilities. All are additive, and no module changed. Each is at version 1.0.0.

- **`core.stored_scope`** (`tec_tac.stored_scope`: `require_stored_scope`, `stored_scope_allowed`, `require_row_in_scope`). Checks that a person may still use the client, site or endpoint a module's own stored row names. A missing record and an out-of-scope record raise the same refusal with the same sentence. See `docs/stored-scope.md`.
- **`core.audit_outcome`** (`tec_tac.audit`: `record_outcome`, `audited_change`). One audit row for a success, a refusal (`deny`) and a failure (the declared action with `metadata.result` `failed`; the Core-only `custom:operation-failed` is never written from a module-callable helper). See `docs/audit-outcome.md` and `docs/module-audit.md`.
- **`core.job_outcome`** (`tec_tac.job_outcome`: `done`, `failed`, `unknown`, `from_exception`, `settle`). The Scheduler also understands a handler that returns a `JobOutcome`. See `docs/job-outcome.md` and `docs/scheduler.md`.

How a module uses them: feature-detect with `has_capability("core.stored_scope")` (and the other two ids), list the capability under `dependencies`, and set `requires.framework` to `>=1.18.65`. `core.resources` stays at 1.13.0, so no pinned test or installer self-check changes. A handler that returns a dict or a `PendingCompletion` behaves exactly as before. I searched `modules/` and `workspace/core` for the new names. Nothing uses them yet.

## Closes

- The ORDER "Core next patch = shared helpers for scope, audit and job outcome" (Johan, 3 December 2026), parts 1 to 3, in `reviews/requests/core.md`.

The release manager moves the entry; Core only names the version.

## What changed and why

1. **Scope check on a stored record.** New `tec_tac/stored_scope.py`. It takes the ids from the module's own stored row (there is no request parameter), loads the real client, site and endpoint from Tactical, and works out the client of a site or endpoint from the database. A stored client id that disagrees with the real one is refused. A site is allowed on a site grant or a whole-client grant. A client-only record needs the whole client, so a site-only role is refused. An unrestricted caller passes only when every named record exists. Every refusal fails closed and raises the same `ResourceNotFound` with the same sentence. Two small read helpers were added to `resources_adapter.py` (`site_client_ids`, `agent_location`).
2. **Audit helper.** `record_outcome` and `audited_change` live in `tec_tac/audit.py`, because the verified-caller check walks the call stack and skips only that file's frames. `audited_change` is a class, not a generator: a `contextlib` frame between audit.py and the module would read as a library caller and refuse a legitimate row. `_record_row` gained one internal argument, `authority_action`, so a failed row is judged against the action the module declared. Message and metadata are scrubbed of secrets (the job-log scrubber, plus values under secret-named keys). No new table and no migration.
3. **Job outcome.** New `tec_tac/job_outcome.py` (pure Python). In `tasks.py`, a handler that returns exactly a `JobOutcome` ends the run `succeeded` (done) or `failed` (`JobFailed`, or `OutcomeUnknown` for unknown). Neither is retried.
4. **Docs and contract export.** Three new pages, a section in `docs/module-audit.md`, a line in `docs/scheduler.md` and `docs/capabilities.md`, ten entries in `CORE_CONTRACTS` and one rule line.
5. **Housekeeping.** `RELEASE_NOTES_1.18.64.md` moved to `docs/releases/` and `tests/version-1.18.64.py` to `tests/legacy/`.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- **New capabilities, not a bump of `core.resources`.** The three helpers are new capability ids at 1.0.0.
- **Savepoint rule for failure rows.** Success rows commit or roll back with the change. Refusal and failure rows are written after the change's own transaction block is left, so they survive its rollback. This uses a savepoint, not a second database connection.
- **`durable` flag.** When the caller is itself inside an outer transaction that may roll back, `audited_change` reports `durable` as false. The failure row can then be lost with that outer transaction.
- **Unknown is a failed Scheduler run.** The Scheduler has no `unknown` status and no migration was added, so an unknown outcome is stored as `failed` with `error_type` `OutcomeUnknown`. A true unknown status would be a model change for a later release.
- **Scope refusals use one sentence.** A missing, deleted, out-of-scope, malformed and unresolvable record all give "That record was not found."
- **A person the audit rules do not allow gets `recorded: False`.** The helper returns `actor_not_allowed` and does not raise, so a refusal never becomes a 403 or 500.
- **The existing audit code does no secret redaction.** `_safe_metadata` only checks size. The new helper therefore scrubs its own message and metadata. `record()` is unchanged.
- **The plan named `execute_scheduled_run`.** The task is `execute_schedule_run`. The change is in that function.

## New tests

- `tests/stored-scope-1.18.65.py`: the real helper and the real adapter queries on an in-memory Tactical. Two clients share a name, a Head Office site and an agent hostname. Covers site and whole-client grants, unrestricted callers, deleted records, client mismatch, malformed and ambiguous ids, one refusal sentence, a lookup fault, and the capability through the real `capabilities.py`.
- `tests/audit-outcome-1.18.65.py`: the real `audit.py` on the 1.17.0 harness, with a fake transaction layer that really discards writes in a rolled-back block or a failed commit. Success, refused and failed rows, a premium module, reason codes, secrets, persistence errors, `durable`, and the capability.
- `tests/job-outcome-1.18.65.py`: the three outcomes, invalid input, `from_exception`, `settle`, and the real `execute_schedule_run` on the Scheduler harness (done, failed, unknown, no retry, dict and `PendingCompletion` unchanged).
- `tests/version-1.18.65.py`: version, notes and release-integrity wiring.

## What could not be run here

Django is not installed on this PC, so no Django-backed behaviour ran: the real `transaction.atomic()` and savepoints, the real Tactical queries (`site__client_id` style joins were avoided, two plain reads are used instead), and capability registration at start-up. The three new tests are stub-harness scripts. `ruff` is not installed on this PC, so no `ruff` run is claimed. The export of a fresh public contract file into `docs/contracts/` is generated on a running dev server and is not produced here. The new capabilities appear in it once dev02 exports it.

## Johan dev02 checklist

Update dev02 to Core 1.18.65 from dev.

**1. Capabilities listed.** Open `/api/tfd/capabilities`. PASS: `core.stored_scope`, `core.audit_outcome` and `core.job_outcome` are listed at 1.0.0 and available. FAIL: one is missing. Send back: the capability list and the Core log.

**2. Scheduled test run ends done, failed and unknown.** On dev02, start three one-off Scheduler test runs whose handler returns `done`, `failed` and `unknown`. PASS: the runs show succeeded, failed with `JobFailed`, and failed with `OutcomeUnknown`, and no retry follows. FAIL: unknown shows as succeeded, or a retry appears. Send back: the run list.

**3. Refusal and failure rows on the Audit page.** From a shell on dev02, call `record_outcome` once as `refused` and once as `failed` for a server or core module. PASS: the Audit page shows a `deny` row and a `custom:operation-failed` row, each with a reason code and the declared action, and no secret text. FAIL: a row is missing or shows a secret. Send back: the Audit page rows.

**4. Scoped technician.** Sign in as a technician whose role covers one client's sites only. Call `require_stored_scope` for a site of a second client from a shell. PASS: it refuses with "That record was not found." and refuses a missing site with the same sentence. FAIL: it allows the site, or the two sentences differ. Send back: both answers.

## Not in this release

- Moving any module or existing Core route onto the helpers. That happens one module at a time with its next real change.
- The build-gate check that flags a write route with no audit call.
- The module-standard rule text for the three helpers. Only Johan signs standard text.
- Every other review finding and held finding.

## Main stays held

`main` stays at Core 1.17.110. Johan promotes it. Nothing here changes that.
