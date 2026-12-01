# Tec-Tac Framework 1.18.60

Date: 1 December 2026. Every server now gets its own first-install address for the Endpoint Agent installer. Core only. `main` stays held.

In plain words: until now every Tec-Tac server gave out the same public installer address, `/api/tfd/endpoint-agent/installer.msi`. Anyone who knew one server's address knew them all. From this release the address carries a random part that differs on every server, for example `/api/tfd/endpoint-agent/<32 random characters>/installer.msi`. The installer file itself is unchanged: it is public and signed, and it holds no secret. A superuser can make a new random part at any time, and the old address then stops at once.

## Module-facing change

Capability `core.agent_downloads` moves from 1.1.0 to **1.2.0**. The change is additive. It needs framework >=1.18.60. Only `endpoint-agent-management` (0.1.8) uses this capability. It keeps working unchanged: it ignores the extra key in the publish answer, and the fixed route still serves.

- **New operation `installer_address(module_id)`** returns `{outcome: ok|denied|unavailable, url, reason}`. `ok` gives `https://<host>/api/tfd/endpoint-agent/<part>/installer.msi`. The host is the first Django `ALLOWED_HOSTS` entry, the host Tactical gives agents. Core makes the part on first use. Only the publisher may call it, with the same caller check as `publish_installer`. Core itself, an unverifiable caller, a mismatch and every other module get `denied` with `url` None. `unavailable` reasons: `host_unavailable`, `store_unavailable`.
- **`publish_installer` ok result gains a `url` key**, the same value. It is None when the host or the store is unavailable, and it never fails the publish. The `denied`, `invalid` and `unavailable` results did not change.
- **New route** `GET /api/tfd/endpoint-agent/<part>/installer.msi`. Same checks, headers and installer slots as the fixed route. A wrong, short, long, non-ASCII or old part answers the same empty `404` as "nothing published".
- **The fixed route is deprecated.** `GET /api/tfd/endpoint-agent/installer.msi` serves exactly as before. The contract and `docs/agent-downloads.md` mark it deprecated. It goes in the next Core patch after Endpoint Agent Management 0.1.9 is signed.
- **New route** `POST /api/tfd/system/installer-address/regenerate/` (superuser only, body `{"confirm": true}`) makes a new part. The browser control for it is Core UI work and is requested in `reviews/requests/ui.md`.
- Contract text, `docs/agent-downloads.md` and `docs/capabilities.md` are updated. The contract export into `docs/contracts/` is Johan's step on the server.

Endpoint Agent Management 0.1.9 must take the address from `installer_address()`, check the new pattern, raise its Core floor to >=1.18.60 and its downloads version to >=1.2.0. That request is already in `reviews/requests/endpoint-agent-management.md`.

## Closes

- The ORDER "a different first-install address on every server" in `reviews/requests/core.md`, parts 1 to 3: the per-server random part with the new route, `core.agent_downloads` 1.2.0 with `installer_address()` and the publish result, and the superuser regenerate audited without the part. The release manager moves the entry; Core only names the version.

## What changed and why

1. **The random part.** `TecTacRuntimeConfig` (Core's own settings singleton) has a new text column `installer_address_part` (migration 0053, additive, empty default). It is not a runtime setting: it is not in `RUNTIME_SETTING_NAMES`, not in `serialize_runtime_settings` and no settings route returns it. No code loops over the model's fields for the settings, an export or a backup.
2. **Making it.** `get_installer_part(create=True)` makes `secrets.token_urlsafe(24)` (32 characters, `A-Z a-z 0-9 _ -`). It writes with a conditional update that matches only the value it read, then reads again, so two workers end with one value. A stored value that is not 32 well-formed characters counts as none and is replaced the same way. Only `publish_installer` and `installer_address` create it. The anonymous route never writes.
3. **Serving.** The route takes its installer slot, reads the stored part, compares it with the one in the path using `hmac.compare_digest` on UTF-8 bytes, and answers the same empty `404` as "nothing published" on a mismatch. A match continues through the existing publisher check, file check and headers unchanged. Until the first publish or `installer_address()` on a server, the new address answers `404`.
4. **Regenerate.** `regenerate_installer_part(user, confirm)` lives in `agent_downloads.py`; `installer_address_views.py` is a thin view with the runtime-settings write throttles. An effective superuser only: anyone else gets `403` and one best-effort deny row (reason `superuser_required`, never a value). A body without `"confirm": true` gets `400` and changes nothing. In one transaction Core locks the row, writes a new part, sets `updated_by` and writes one strict audit row (modify, core, `agent-installer-address`, `endpoint-agent`, no before, no after, no part). If the audit row fails, the change rolls back and the answer is `503` with the old address still working. The answer is `{"regenerated": true}`. The part is never returned.
5. **No leak.** The part is never put in a log line, an audit row, an exception text or an answer by Core. The code logs reason texts only, with no exception trace on these paths.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- `installer_address()` builds the host from the first `ALLOWED_HOSTS` entry, not from the browser request host that the module uses today. On a server that answers on several names, the install command uses the first.
- The random part is in the URL path, so nginx's access log and any proxy log will hold it. The file is the public signed MSI and carries no secret. A superuser can regenerate the address at once.
- Only the publisher paths create the part. A server shows `404` on the new address until the first publish or `installer_address()` call.
- The regenerate route needs `{"confirm": true}` in the body as well as the UI's Yes/No, so a stray API call cannot change the address.
- A URL part that contains a slash never reaches this view (Django's own `404` answers it). It cannot be a valid part.
- Housekeeping: `RELEASE_NOTES_1.18.59.md` moved to `docs/releases/` and `tests/version-1.18.59.py` to `tests/legacy/`, as 1.18.58 did.

## New tests

- `tests/installer-address-1.18.60.py`: the right part serves 200 with every header and frees its slot; a wrong, one-short, one-long, empty, non-ASCII, case-changed and old part each answer the identical empty `404`; an empty or malformed stored part matches nothing; the comparison is `compare_digest` (source check); an anonymous request creates no part and no row; two creators end with one value; `installer_address()` for the publisher, denied for Core, an unverifiable caller, a mismatch and another module, the exact address shape, `host_unavailable` for an empty, wildcard, leading-dot or malformed `ALLOWED_HOSTS`; the publish result carries the same `url` and the other results are unchanged; regenerate for a non-superuser (403 and a deny row without the part), without confirm (400), by a superuser (the old part gives `404` at once, the new part serves, one strict row without the part), with an audit failure and a store fault (rolled back, the old part still serves); the part is in no log record and no audit row; the view, the routes, the contract rows, the docs, migration 0053 against the model, and line endings.
- `tests/version-1.18.60.py`: version, notes, headings, the checklist, the new tests in `release-integrity.sh` and line endings.
- Updated without loosening, because this release changes them: `agent-downloads-1.18.37.py`, `endpoint-agent-installer-1.18.39.py` and `installer-serve-cost-1.18.40.py` now expect capability 1.2.0 with `installer_address` added (every earlier operation and its version info still asserted exactly) and the `url` key on the publish result. `console-enrolment-pkce-1.18.57.py` and `console-ui-url-setting-1.18.58.py` had a "no 0053 migration yet" check; each now expects exactly one 0053.

## What could not be run here

Django is not installed on this PC, so migration 0053, the views under real DRF and URL routing, `manage.py makemigrations --check --dry-run` and the Django branches of the Console migration tests did not run. The new test reads the model and the migration and compares them, and runs the real `agent_downloads.py` and `agent_download_views.py` on stubs. PostgreSQL, Redis, nginx and a live dev02 cannot run here. The dev02 checklist is the proof. `ruff` was run with the repository's configuration where one exists.

## Johan dev02 checklist

Update dev02 to Core 1.18.60 from dev and restart the web workers. Run `manage.py migrate`, then `manage.py makemigrations --check --dry-run`.

**1. Migration.** PASS: migration 0053 applies and `makemigrations --check` reports nothing to do. FAIL: either fails. Send back: the output.

**2. Before any publish.** From a shell run `curl -i https://<host>/api/tfd/endpoint-agent/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/installer.msi` on a server that never published. PASS: `404` with an empty body. FAIL: any other answer. Send back: the answer.

**3. Publish and fetch.** Publish the installer from Endpoint Agent Management 0.1.8 (its normal button), then ask for the address from a Core shell: `from tec_tac.agent_downloads import get_installer_part; print(len(get_installer_part()))`. PASS: prints 32. Then fetch `https://<host>/api/tfd/endpoint-agent/<part>/installer.msi` (take the part from the shell, do not paste it anywhere else). PASS: `200` with `Content-Length` and `X-Content-SHA256`. FAIL: `404` or `503`. Send back: the status and headers.

**4. Wrong and old addresses.** Change one character of the part and fetch. PASS: `404` with an empty body, identical to step 2. FAIL: any other answer. Send back: the answer.

**5. Fixed route.** Fetch `https://<host>/api/tfd/endpoint-agent/installer.msi`. PASS: `200` as before. FAIL: anything else. Send back: the answer.

**6. Regenerate.** As a superuser, call `POST /api/tfd/system/installer-address/regenerate/` with `{}`. PASS: `400`. Call it with `{"confirm": true}`. PASS: `200` with `{"regenerated": true}` and no address in the answer. Then fetch the old address (`404`) and the new one (`200`). FAIL: any other answer. Send back: the answers.

**7. Non-superuser.** Call the regenerate route as a user who is not a superuser. PASS: `403`, and one deny row in the audit log. FAIL: anything else. Send back: the answer.

**8. No part in the logs.** Search the Core audit log for the regenerate row and the Core log for the part. PASS: one `modify` row for `agent-installer-address` with no address in it, and the part is in no Core log line. (nginx's access log will hold it: that is expected.) FAIL: the part appears in a Core log or audit row. Send back: the line.

## Not in this release

Removing the fixed route (a later Core patch, after Endpoint Agent Management 0.1.9 is signed). The System Configuration button for regenerate (Core UI, requested in `reviews/requests/ui.md`). Any change to device grant links, the agent or the no-sign-in rule. Every other open request in `reviews/requests/core.md`, including the held findings, stays as it was.

## Main stays held

`main` stays at Core 1.17.110. Only Johan promotes.
