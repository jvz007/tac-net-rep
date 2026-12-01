# Tec-Tac Framework 1.18.61

Date: 1 December 2026. The old fixed Endpoint Agent installer address is removed, and the installer address no longer reaches Core's request log when the route is busy or faulty. Core only. `main` stays held.

In plain words: since 1.18.60 every server has its own installer address with a random part. This release removes the old address that was the same on every server, `/api/tfd/endpoint-agent/installer.msi`. It now answers `404` like any unknown path. It also fixes a small log leak: when the installer route answered "busy" (`503`), Django's request log wrote the full path, random part included, into `django_debug.log`. Core now keeps the part out of that line.

**Admin step.** Install Endpoint Agent Management 0.1.9 before this Core; install commands copied before Core 1.18.60 stop working, copy them again.

## Module-facing change

Capability `core.agent_downloads` stays at **1.2.0**. Every operation is kept (`grant_download`, `revoke_download`, `publish_installer`, `unpublish_installer`, `installer_address`). `installer_address()` was already the only way to the address for a module pinned to >=1.2.0, so no module floor changes. Only the anonymous HTTP route goes.

- **Removed: the fixed route** `GET /api/tfd/endpoint-agent/installer.msi`. It answers `404` like any unknown path. The capability metadata replaces the deprecated `route` entry with `removed_route` ("removed in 1.2.x by Core 1.18.61"). The contract row for the path is gone and the contract text of the address route, the publish row and the capability `added_in` text carry a "REMOVED in 1.18.61" note.
- **`endpoint-agent-management` 0.1.9** (already signed) reads the address from `installer_address()` and does not use the fixed route. `protocol.INSTALLER_PATH` in that module is a legacy constant used only in its own tests, to assert the old path never appears. Nothing else in `modules/` uses the route or the capability.
- **`endpoint-agent-management` 0.1.8 and older** built the fixed address. They stop working after this Core. Install 0.1.9 first.
- **The part route** `GET /api/tfd/endpoint-agent/<part>/installer.msi` now checks the part before it takes an installer slot. A wrong or malformed part gets `404` and never takes a slot. A `503` is only ever answered to a request that already holds the right part.
- Contract text, `docs/agent-downloads.md` and `docs/capabilities.md` are updated. The contract export into `docs/contracts/` is Johan's step on the server after install.

## Closes

- The ORDER "Core next patch, remove the old fixed installer address and fix the 503 log Low" in `reviews/requests/core.md`, parts 1 to 3.
- The held Low from the 1.18.60 review, "the valid part reaches django_debug.log on any 503 from the part route". The release manager moves both entries; Core only names the version.

## What changed and why

1. **Fixed route removed.** The `path()` is deleted from `urls.py`. `InstallerDownloadView.get` takes a required `part`; the `part=None` branch is gone. The docstrings in `agent_download_views.py` and `agent_downloads.py` no longer say the fixed route "stays". `HTTP_CONTRACT_DETAILS` has no row for it, so there is no orphan row.
2. **Order of checks.** The view now answers plain text with `403`, then rejects a part that is not 32 URL-safe characters with the empty `404` (no store read), then reads the stored part and compares it in constant time, and only then takes the installer slot. A wrong or missing part answers the same empty `404`.
3. **Quiet `503`.** Every `503` on the route (busy slots, slot store, part store, installer store, publisher state, file read, response creation) goes through one helper, `_unavailable(request)`. It sets `response._has_been_logged = True`, the flag Django's request logger checks, so `django.request` writes no "Service Unavailable" line. As a second guard it replaces `request.path` and `request.path_info` with `/api/tfd/endpoint-agent/<part>/installer.msi`. `Retry-After: 30` and `Cache-Control: no-store` stay. The view's own log lines are reason codes only, as before.
4. **Honest remainder.** nginx's access log still holds the path. The part is an address, not a credential. The docs and contract text say so.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- Removing the fixed route does not move the capability to 1.3.0. The Python operations are unchanged and only the anonymous route goes, so no module floor changes. The removal is stated in the capability metadata, the HTTP contract text and these notes.
- The part is checked before the slot, as ordered. A flood of well-formed wrong parts now costs one indexed read of the settings singleton each (the same read a valid request makes), instead of one cache increment when both slots are busy. The per-address rate limit stays with the web application firewall.
- Housekeeping: `RELEASE_NOTES_1.18.60.md` moved to `docs/releases/` and `tests/version-1.18.60.py` to `tests/legacy/`, because it asserts the current version is 1.18.60 and that the fixed route is marked deprecated. Neither is true any more.

## New tests

- `tests/installer-fixed-route-removed-1.18.61.py`: `urls.py` holds only the part route and the old path matches no pattern; no contract row for the fixed path and the part row names the removal; the capability metadata has `removed_route`, no deprecated text, the same operations and version 1.2.0; `get` without a part raises `TypeError`; each of the seven `503` paths (busy slots, slot store, part store, installer store, publisher state, file read, response creation) answers an empty `503` with `Retry-After: 30`, sets `_has_been_logged`, no longer carries the part in the request path, writes nothing through a stub of Django's `log_response`, and keeps the part out of that line even if the flag were ignored and out of the view's own log; a wrong, short, long, non-ASCII, empty, slash and old part each answer `404` and never call `acquire_slot`, even while both slots are busy; the right part with both slots busy gets the quiet `503`; the source order (shape, read, compare, slot); the docs; and line endings.
- `tests/version-1.18.61.py`: version, notes, headings, the admin step, the checklist, the new tests in `release-integrity.sh`, the `REMOVED` marker and line endings.
- Changed without loosening, because this release changes what they pinned: `installer-address-1.18.60.py` (fixed route unchanged becomes fixed route gone; deprecated becomes removed), `endpoint-agent-installer-1.18.39.py` and `installer-serve-cost-1.18.40.py` (the serve helpers pass a part and stub its store; the route checks point at the part route and the removed marker). `agent-downloads-1.18.37.py` is unchanged and still passes.

## What could not be run here

Django is not installed on this PC, so live URL routing, the views under real DRF and Django's real `log_response` did not run. The tests read `urls.py` and `contracts.py` as source and run the real `agent_downloads.py` and `agent_download_views.py` on stubs, with a stub that copies what `log_response` does with `_has_been_logged`. No migration changes in this release. PostgreSQL, Redis, nginx and a live dev02 cannot run here. The dev02 checklist is the proof. `ruff` was run with the repository's configuration where one exists.

## Johan dev02 checklist

Install Endpoint Agent Management 0.1.9 first. Then update dev02 to Core 1.18.61 from dev and restart the web workers.

**1. Fixed route gone.** Run `curl -i https://<host>/api/tfd/endpoint-agent/installer.msi`. PASS: `404`. FAIL: any other answer. Send back: the answer.

**2. Part address serves.** In Endpoint Agent Management, copy the install command (it shows the address with the random part) and fetch that address. PASS: `200` with `Content-Length` and `X-Content-SHA256`. FAIL: `404` or `503`. Send back: the status and headers.

**3. Wrong part.** Change one character of the part and fetch. PASS: `404` with an empty body. FAIL: any other answer. Send back: the answer.

**4. Busy answer leaves no part in the log.** Start two slow downloads of the right address (for example `curl --limit-rate 10k` twice) and fetch it a third time. PASS: `503` with `Retry-After: 30`. FAIL: any other answer. Send back: the answer.

**5. No part in Core's log.** Search `django_debug.log` for the part after step 4. PASS: no line holds it, and there is no "Service Unavailable" line for the installer path. (nginx's access log will hold it: that is expected.) FAIL: the part appears in a Core log. Send back: the line.

**6. Regenerate still works.** As a superuser, regenerate the address, then fetch the old one (`404`) and the new one (`200`). PASS: both answers as stated. FAIL: any other answer. Send back: the answers.

**7. Install commands.** Confirm that a command copied before Core 1.18.60 no longer works and a freshly copied one does. PASS: old `404`, new `200`. FAIL: any other result. Send back: the result.

**8. Contract export.** Export a fresh public contract into `docs/contracts/`. PASS: the fixed installer route row is gone and the `core.agent_downloads` text shows the removal. FAIL: either is missing. Send back: what you see.

## Not in this release

The UI 0.13.11 contract text for the forms parts, the possible PATCH `403` check, the module uninstall-data hook and every other open request in `reviews/requests/core.md`. Held findings in `reviews/core/BACKLOG-new-findings.md` other than the 1.18.60 Low. Johan ordered this release to be exactly the installer order.

## Main stays held

`main` stays at Core 1.17.110. Only Johan promotes.
