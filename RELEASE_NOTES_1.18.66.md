# Tec-Tac Framework 1.18.66

Date: 3 December 2026. A module can now declare up to 32 server maintenance actions, up from 16. Core only. `main` stays held.

In plain words: securityWAF needs more than 16 actions for its header work. The old limit stopped it at install. We raised the number and changed nothing else.

## Module-facing change

A pure widening of the `server_maintenance_actions` manifest key: at most 32 entries per module, not 16. Modules that declare 16 or fewer behave exactly as before. Today four modules declare actions: ai 3, certificatemanagement 13, securityWAF 16, tacticalupdater 9. No contract, capability or endpoint changed. Only the number in the contract text changed.

The root helper checks the limit again on the installed manifest. A server that runs a Core older than 1.18.66 refuses a securityWAF with 17 or more actions. securityWAF 0.5.16 therefore needs Core >=1.18.66 in its `requires`.

## Closes

- ORDER Core 1.18.66 (Johan, 3 December 2026): server maintenance action limit.
- From securityWAF 0.5.15: allow more than 16 server maintenance actions per module.

## What changed and why

The limit lived in two places. We changed both to 32, or the install would still have failed.

- `framwork/tec_tac/registry.py`: `SERVER_MAINTENANCE_ACTIONS_MAX` is 32. The refusal message uses the constant, so it now reads "more than 32 entries". The parser docstring says 32.
- `scripts/server-maintenance-helper.py`: `MODULE_ACTIONS_MAX` is 32. This is the root helper's second check of the installed manifest.
- `framwork/tec_tac/contracts.py` and `docs/server-maintenance-capability.md`: the text that states the number now says 32.

Every other rule is unchanged: namespaced id prefix, unique ids, a permission the module declares, an executable below `server_maintenance/actions/`, no symlink, a revision, the publisher permission `server_maintenance.register`, typed argv, and extensions only. Other "at most 16" limits (sandbox allowed hosts, audit_before, query names, forwarder connections, scheduler result size) are different limits and did not move.

The second part of the securityWAF 0.5.15 ask asked for the 1.18.65 helpers (`core.stored_scope`, `core.audit_outcome`, `core.job_outcome`) in the contract export. That needs no code. Johan generates the export on dev02 after the server runs the new Core.

## Assumptions

- 32 is a fixed cap for every module, as Johan ordered. There is no per-module route keyed on `server_maintenance.register`. That route was the other option securityWAF offered.
- Widening a count adds no trust: each action still needs a declared permission and a publisher that holds `server_maintenance.register`.

## New tests

- `tests/server-maintenance-action-limit-1.18.66.py`: both caps are 32 and agree. 17, 19, 20 and 32 entries pass on the web side and in the root helper. 33 is refused in both. A 20-entry manifest with one bad entry is still refused. A reportset may not declare actions. The contract text and the doc say 32.
- `tests/version-1.18.66.py`: release bookkeeping.
- `tests/server-maintenance-module-actions-1.17.17.py`: only the number moved (33 refused, 32 accepted). No guard was weakened.

## What could not be run here

Django is not installed on this PC, so the Django test suite did not run. The new tests load `registry.py` and the root helper with stubs. A signed install of a real module with more than 16 actions was not run. The contract export in `docs/contracts` is not regenerated here. `ruff` results are in the report that came with this release.

## Johan dev02 checklist

**1. Version.** The server shows Core 1.18.66. PASS / FAIL. Send back the version shown.

**2. Existing modules.** certificatemanagement (13 actions) and tacticalupdater (9) still list their actions under server maintenance. PASS / FAIL. Send back the action counts.

**3. Long manifest.** Install securityWAF 0.5.16 once it is built. It registers all its actions with no "more than" error. PASS / FAIL. Send back the job log.

**4. Export.** Generate the contract export and check it lists `core.stored_scope`, `core.audit_outcome` and `core.job_outcome`. PASS / FAIL. Send back the export.

## Not in this release

The three smaller findings of the 1.18.65 review stay in `reviews/core/BACKLOG-new-findings.md`. The Django 5.2 readiness check, the audit writer error on an unauthenticated request context and all older open requests are untouched.

## Main stays held

`main` stays at Core 1.17.110. Only Johan promotes.
