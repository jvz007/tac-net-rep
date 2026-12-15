# Tec-Tac Framework 1.18.69-1

Date: 8 December 2026. Unified Agents can read the address agents register at and ask Tactical for an install token. Its own public installer address is not in this release (see Fixed after review). Core only. `main` stays held.

In plain words: Core hands out the install token only to Unified Agents' own code, for a person who is allowed to install agents on that client and site. The Endpoint Agent that testers use today is not touched.

## Module-facing change

Two capabilities grow. Both changes are additive, and every call that works today keeps working.

**1. `core.agent_downloads` 1.2.0 to 1.3.0 (needs framework >=1.18.69 for what is new).**

- New operation `agent_api_address(module_id)` returns `{outcome, url, host, reason}`: `https://<host>`, the address agents register at (the first `ALLOWED_HOSTS` entry, the host Tactical gives agents). Only the one installer publisher, `endpoint-agent-management`, may call it. Read only: no write, no audit row, nothing logged. `unavailable` reason `host_unavailable`.
- `INSTALLER_PUBLISHERS` stays `endpoint-agent-management`, as AD-74 signed it. There is no `tectac-agent` route and no `tectac-agent-address` regenerate route: both answer `404`. `unified-agents` is denied on `publish_installer`, `unpublish_installer`, `installer_address` and `agent_api_address`. A second anonymous installer publisher waits for Johan's signed AD-74 amendment, which must include the rate-limit condition for the new path.
- Everything the Endpoint Agent uses is unchanged: calls, result keys, route, regenerate route and audit rows.

**2. `core.tactical_operations` 1.18.0 to 1.19.0 (needs framework >=1.18.69 for what is new).**

- Named exception, AD-88 (Johan, 8 December 2026): the server module `unified-agents` may declare `POST agents/installer/` (Tactical's install token, `installMethod: manual`). It is the `core/codesign` pattern: an owner rule plus a category exception, for one module and one route. Agent Management is not changed and still cannot declare it.
- Core refuses the registration unless the operation is `server_only`, `POST`, needs exactly `can_install_agents`, selects `installMethod` equals `manual`, checks both `body:site` and `body:client` scope, names a `module_permission`, and puts nothing from Tactical's answer into the audit row.
- At run time Core checks the verified calling module is `unified-agents`. Anyone else gets `403 operation_caller_not_verified`, one deny row, and nothing reaches Tactical. The person's own signed-in request is still needed; Core re-checks the flag, the module permission and the scope; the browser route refuses it.
- The answer `{cmd, url}` holds the install token. Core relays it in memory only and never stores, logs or audits it.

**Compatibility.** Endpoint Agent Management's calls, results, route, regenerate route and audit rows are unchanged (grep of `modules/endpoint-agent-management` found no use that breaks; the review round removed what was new beside it). No module in `modules/` declares `agents/installer/` or an `agents/{x}/` template that the new rule could newly refuse; the compatibility test registers all 138 declarations of the 14 modules that load here and they register as before. A plain `agents/{x}/` template was never registrable and is not now. Agent Management has no operation on `agents/installer/`.

**What Unified Agents can enable.** After this release, Unified Agents can declare the token operation and call `run_tactical_operation` from its own backend view. It cannot publish a public installer yet and cannot call `agent_api_address()`. It raises its requirement to `framework >=1.18.69`. That is Unified Agents' work, requested in `reviews/requests/unified-agents.md`.

## Closes

- `reviews/requests/core.md`, "From unified-agents 0.1.0 (8 December 2026): three things so a new device can install from one link": Ask 3 as changed by AD-88 (`agents/installer/` for `unified-agents`) and the `agent_api_address` accessor for the existing publisher. Ask 1 (second publisher, own route) stays open until Johan signs the AD-74 amendment. The release-manager closes the entry.
- The older entry "Declared operation for the installer route" (Agent Management) is not built: AD-88 says Agent Management is not changed. The release-manager closes or rewords it, naming AD-88 and this version.

## What changed and why

- `framwork/tec_tac/agent_downloads.py`. `agent_api_address` is new. `slot` arguments and the dormant `unified-agent` slot, part field and URL folder stay in code, mapped to no publisher and no route, so the AD-74 amendment needs no new migration. Capability version 1.3.0, contract metadata and export text updated.
- `framwork/tec_tac/models.py`, `migrations/0055_unified_installer_address_part.py`. One new empty text column on Core's settings row (dormant, unused until the amendment), written by hand (Django is not installed here).
- `framwork/tec_tac/tactical_operations.py`. The owner rule, the exact rule, the category exception, `_forbidden_route` with a narrow allowance used only by registration and dispatch of this one route, the registration checks, the caller check, the refusal code, metadata. `system_commands` and the before read keep the unconditional refusal. `_expansion_rules` never expands a plain parameter into the new rule.
- `framwork/tec_tac/contracts.py` (one export row, two routes, two RULES entries), `docs/agent-downloads.md`, `docs/tactical-operations.md`.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None waits for Johan.

- The token operation is also caller-verified, not only declared. The narrower choice, and it fits AD-88 ("for unified-agents itself").
- `agent_api_address` is for the installer publisher only. Widening it is one change to `INSTALLER_PUBLISHERS` and needs Johan's sign-off.
- Fail closed on the second public installer (review round 1): dropped rather than kept behind a flag.

## New tests

- `tests/agent-downloads-unified-1.18.69.py`: `unified-agents` is denied on all four operations as itself and as any claimed id, nothing is written, the Endpoint Agent publisher still works and reads `agent_api_address`, and no `tectac-agent` route, view or contract row exists.
- `tests/installer-token-operation-1.18.69.py`: registration for `unified-agents` and refusal for every other module and every narrowing rule; the route stays forbidden everywhere else; run-time caller check, person flag and scope, `installMethod`, the browser route; the token never in a row, an error or a log record, on success or on a Tactical 4xx.
- `tests/version-1.18.69.py`: release bookkeeping. `tests/version-1.18.68.py` moved to `tests/legacy/` and the 1.18.68 notes to `docs/releases/`.
- Pins moved to the new versions in earlier tests, with no behaviour change: capability 1.3.0 and the operation list in `agent-downloads-1.18.37.py`, `endpoint-agent-installer-1.18.39.py`, `installer-address-1.18.60.py`, `installer-serve-cost-1.18.40.py` and `installer-fixed-route-removed-1.18.61.py`; capability 1.19.0 in the `tactical-operation*` tests, `contract-export-1.17.16.py`, `browser-contract-rows-1.17.53.py` and `audit-correlation-1.17.16.py`. The source-text pins on `get_installer_part` and `_unavailable` now follow the slot argument.

## What could not be run here

Django is not installed on this PC. Migration 0055, the two views, the new routes and the executor change are proven by stub tests and by reading the source. The real dispatch of `agents/installer/` through Tactical's own view, the real database column and `manage.py makemigrations --check` can only run on dev02. `contract-export-gate-1.17.66.py` reports the export as not run until Johan exports a file for 1.18.69.

## Johan dev02 checklist

**1. Migration and version.** Update dev02 to Core 1.18.69, then run `python manage.py migrate tec_tac` and `python manage.py makemigrations --check --dry-run`.
- PASS: 0055 applies and the check reports no changes.
- FAIL: the check wants a new migration, or 0055 fails.
- Send back: the last 20 lines of both commands.

**2. Installer routes.** Open `/api/tfd/tectac-agent/anything/installer.msi` from a clean device, and the Endpoint Agent address.
- PASS: the first answers an empty `404`; the Endpoint Agent address serves its own file.
- FAIL: the first serves anything, or the Endpoint Agent file changed.
- Send back: the status of both addresses.

**3. Regenerate.** As a superuser, POST `{"confirm": true}` to `/api/tfd/system/tectac-agent-address/regenerate/`, then to `/api/tfd/system/installer-address/regenerate/`.
- PASS: the first answers `404`; the second regenerates as before.
- FAIL: the first does anything.
- Send back: both statuses.

**4. Install token.** From Unified Agents' Install tab, create a token as a person with Install agents on a client and site, then as a person without it, then for a client outside that person's scope.
- PASS: the first gets a command; the other two are refused. The audit trail shows one row for the success with no command, token or address in it. The Core log holds no token.
- FAIL: a refused person gets a command, or the token appears in a row or a log.
- Send back: the audit rows and the Core log lines for `tactical_operations`.

## Not in this release

- Unified Agents' own work (declaring the operation, publishing, reading the address). Requested in `reviews/requests/unified-agents.md`.
- The second public installer route, its regenerate route and the second "Installer address" card in Core UI: all wait for Johan's signed AD-74 amendment.
- Agent Management's own `agents/installer/` declaration (AD-88).
- The contract export for 1.18.66 and the Django 5.2 check stay as they were.

## Fixed after review

Round 1 (one High, AI review): the release added a second anonymous installer publisher, `unified-agents`, with its own public route and regenerate route, without Johan's signed AD-74 amendment. AD-74 allows one.
- Fail-closed fix: `INSTALLER_PUBLISHERS` is `endpoint-agent-management` only. The `tectac-agent` download view and route and the `tectac-agent-address` regenerate view and route are removed, with their contract rows. `unified-agents` is denied on `publish_installer`, `unpublish_installer`, `installer_address` and `agent_api_address`.
- Siblings checked: the regenerate route, the download view, the contract metadata, the export rows, the docs (`docs/agent-downloads.md`) and the two older tests that counted installer routes.
- Test: `tests/agent-downloads-unified-1.18.69.py` now asserts the denials and the missing route, view and rows.
- The AD-74 amendment is recorded as a question in `reviews/questions/core.md`.

## Main stays held

`main` stays at Core 1.17.110. Only Johan promotes it.
