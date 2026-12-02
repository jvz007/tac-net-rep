# Tec-Tac Framework 1.18.62

Date: 2 December 2026. Core warns when single sign-on (SSO) would fail because of the address order in Tactical's settings, and, from this release on, it refuses a Core update that an older Endpoint Agent Management would not survive. Core only. `main` stays held.

In plain words: on dev02, SSO gave "CSRF verification failed". Tactical trusts only the first address in `CORS_ORIGIN_WHITELIST` for that step, and the Tec-Tac UI was second. Core now says so in plain words, in System health and at one new read-only route. Core does not edit Tactical's settings. You change the order by hand and restart Tactical.

The second change closes a gap from 1.18.61. That release removed the old fixed installer address, and Endpoint Agent Management 0.1.8 and older still build it. Once 1.18.62 is running, Core refuses to stage a later Core package (1.18.63 or newer), or re-stage 1.18.62, over such a module, and tells you to update the module first. The check runs in the Core that is already installed, so a server still on 1.18.61 or older ignores it. For the 1.18.61 to 1.18.62 step, update Endpoint Agent Management to 0.1.9 first (the 1.18.61 admin step). If that is missed, the `core.modules.minimum` health warning shows after install.

**Admin step.** If the SSO check warns, put the Tec-Tac address first in `CORS_ORIGIN_WHITELIST` in `local_settings.py` and restart Tactical. Tactical's own web UI sign-in then follows that address too.

## Module-facing change

All additive. No capability version moves.

- **`core.agent_downloads` stays at 1.2.0.** Only the contract rules text changed: it said the fixed installer route "is deprecated and stays until Endpoint Agent Management 0.1.9 is signed". It now says the route was removed in Core 1.18.61 and answers 404, and that `installer_address()` is the only way to the address. No behaviour change. `endpoint-agent-management` 0.1.9 already uses `installer_address()`.
- **New route `GET /api/tfd/access/sso-origin/`.** Read-only. Allowed for anyone who may list accounts. Answers `{status, ui_origin, trusted_origin, trusted_origins, summary, fix}`. It has a row in the HTTP contract. Nothing in `modules/` calls it yet. The UI request is filed in `reviews/requests/ui.md`.
- **New diagnostics checks.** `core.sso.ui_origin` (section `runtime`) and `core.modules.minimum` (section `modules`). Welcome reads named check ids only, so new ids change nothing there. `diagnostic_report()` gains an optional `request` keyword. Callers that pass nothing behave as before.
- **`tec_tac_package.json` gains `requires.modules`**, a map of module id to version range. For this release it is `{"endpoint-agent-management": ">=0.1.9"}`. Older Cores read only `requires["tec-tac-framework"]` and ignore the new key. A module that is not installed never blocks. Module authors do not need to change anything.
- **Browser contract text, `ui.authenticated.components`.** `FormSaveBar` is added to `operations` (the seven earlier entries and their order are unchanged). The details now describe `FormRow`'s `required` prop, the red control border on a row that shows an `error`, `FormSaveBar`'s props, and `context.forms` (`fieldErrors(error, { fields })` and `missingRequired(values, names)`; frozen; authenticated modules only; `registerPublic` gets neither). The text copies the UI's own `docs/module-components.md`. Documentation only.

## Closes

- The request "SSO needs the Tec-Tac UI address to be Tactical's CSRF-trusted origin" (coordinator, 2 December 2026), as a read-only warning. Core never edits `local_settings.py`.
- Held Low 1 from the 1.18.61 review: the contract rules sentence that still called the removed route "deprecated".
- Held Low 2 from the 1.18.61 review: Core did not stop a server with Endpoint Agent Management older than 0.1.9 from taking 1.18.61 or newer.
- The browser contract text for the forms parts (UI 0.13.11, 1 December 2026), and the held Low "new module-facing surface not yet in the public contract" for those parts.

The release manager moves the entries; Core only names the version.

## What changed and why

1. **SSO address check.** New `sso_origin.py` with the pure function `sso_origin_report(ui_origin, csrf_origins, cors_whitelist)`. Trusted origins are Tactical's `CSRF_TRUSTED_ORIGINS`, normalised the way Core already normalises origins for the terminal socket. A 1.5.2 server has no such setting, so only the first `CORS_ORIGIN_WHITELIST` entry counts. The UI address is the first that validates: your request's `Origin`, then the origin of its `Referer`, then the origin of the Console web address. `pass` when it is trusted. `warning` when it is not, with "SSO sign-in will fail: put <address> first in CORS_ORIGIN_WHITELIST in `local_settings.py` and restart Tactical." and a note that Tactical keeps one trusted frontend. `unknown` when Core cannot tell, never a guess. It never raises. The address is only used to word a warning: it is normalised, never stored, and echoed only to the caller. It decides nothing.
2. **The route and the health check.** `SsoOriginCheckView` needs a signed-in session and the native `list_accounts` permission. The health check `core.sso.ui_origin` is contained like the 1.18.10 checks and is appended after the secret-key check, so the pinned order in `tests/diagnostics-check-containment-1.18.10.py` still holds unchanged.
3. **Module minimums at update time (from 1.18.62 onward).** `system_update.inspect_archive` reads `requires.modules` from a Core package and compares each installed module's `tec_tac.json` version. Below the floor, the package is not installable: "Core 1.18.62 needs Endpoint Agent Management 0.1.9 or newer; this server has 0.1.8. Update that module first." The row appears in the preview's `compatibility` as `modules.<id>`. A malformed value, or an installed module whose manifest cannot be read, refuses with a plain sentence (fail closed). The install path already stops on `installable` false, so there is no second code path. The shared helpers are `module_minimum_rows`, `module_minimum_sentence` and `module_minimum_problems`.
4. **Module minimums on a running server.** `core.modules.minimum` reads the installed Core's own `tec_tac_package.json` and warns in the same words when an installed module is below the floor. This covers a server that already took 1.18.61, or one installed by hand with `install.sh`.
5. **Text.** The rules sentence, the browser contract text, `docs/sso-origin.md` (new), `docs/troubleshooting-diagnostics.md` and `docs/update-source.md`.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- **The installer does not always put the Tec-Tac UI first.** The request said it does, so this was checked. The older `install.sh` (0.1.2 line) writes only the Tec-Tac address. The signed installer 0.1.2-16 (`install.sh` lines 957 to 990, notes 0.1.2-12) puts Tactical's own web UI first, and Tec-Tac second, whenever Tactical's UI is installed on a separate host name. That is the dev02 layout. New servers installed that way will show the warning until the order is changed. The installer is not Core's file, so a request is filed in `reviews/requests/_unsorted.md`.
- **How Core learns the UI address.** `console_ui_url()` gives nothing when Tactical's CORS list holds two https origins, which is the failing case. So the request's own `Origin`, then `Referer`, then `console_ui_url()` is used. Say if you want it to come only from the Console web address setting.
- **Refuse, not only warn, at update time.** From 1.18.62 onward the preview refuses. A 1.18.61 server cannot refuse the 1.18.61 to 1.18.62 step, because the installed Core runs the check. A warning would let an administrator install a Core that breaks agent installs. The health check warns for servers that already took 1.18.61.
- **The version picker is left alone.** It cannot read each older build's manifest. The preview of the chosen package applies the guard.
- **Tactical's own SSO on/off state is not read.** That would need another Tactical call. The warning is a warning, not a failure, and the text says what to change.
- Housekeeping: `RELEASE_NOTES_1.18.61.md` moved to `docs/releases/` and `tests/version-1.18.61.py` to `tests/legacy/`, because it asserts the current version is 1.18.61.

## New tests

- `tests/sso-origin-check-1.18.62.py`: pass, warning and unknown cases; second in the CSRF list; a 1.5.2 server with no CSRF list; default ports, case and trailing slash; junk `Origin` values (`null`, `*`, a path, user info) ignored; the request, `Referer` and Console address order; a failing settings read gives unknown; source checks for the route, the `list_accounts` rule, the contained check placed after `_secret_key_access_check`, the HTTP contract row, no file writes, CRLF kept.
- `tests/system-update-module-minimum-1.18.62.py`: 0.1.8 refused with the sentence and the compatibility row; 0.1.9, 0.1.10, 0.2.0 and 1.0.0 pass; not installed passes; unreadable manifests and malformed `requires.modules` refuse; a package without the key is unchanged; the framework constraint and the downgrade limits still apply; the version in `tec_tac_package.json` and the 0.1.9 floor.
- `tests/agent-downloads-rules-1.18.62.py` and `tests/browser-contract-forms-1.18.62.py`: the two text changes, and CRLF kept in `contracts.py`.
- `tests/version-1.18.62.py`: version, notes, headings and release-integrity wiring.
- Extended, not loosened: `browser-contract-rows-1.17.50.py`, `1.17.51.py`, `1.17.53.py` and `1.17.66.py` pinned the `operations` list ending at `FilterEditor`. They now pin the same seven entries in the same order plus `FormSaveBar` last.
- `diagnostics-check-containment-1.18.10.py`, `installer-address-1.18.60.py` and `installer-fixed-route-removed-1.18.61.py` pass unchanged.

## What could not be run here

Django is not installed on this PC. The route under real DRF, the health report under a real request and Tactical's real settings did not run. Those parts are covered by source checks, and the pure function and the update guard run on stubs. A fix found while testing: the sentence for a range such as `>=0.1.9,<0.3.0` first read as "0.1.9,<0.3.0 or newer". It now reads "version >=0.1.9,<0.3.0". No migration changes. PostgreSQL, Redis, nginx and a live dev02 cannot run here. `ruff` was run with the repository's configuration where one exists.

## Johan dev02 checklist

Update dev02 to Core 1.18.62 from dev. Endpoint Agent Management 0.1.9 must already be installed.

**1. Warning shows.** Make sure `CORS_ORIGIN_WHITELIST` on dev02 lists the Tactical UI first and Tec-Tac second. Open System health. PASS: `core.sso.ui_origin` shows a warning that names the Tec-Tac address and says to put it first. FAIL: no warning, or the wrong address. Send back: the row's text.

**2. Warning clears.** Put the Tec-Tac address first in `local_settings.py` and restart Tactical. Reload System health. PASS: `core.sso.ui_origin` passes, and SSO sign-in works. FAIL: still a warning, or SSO still fails. Send back: the row's text.

**3. Route.** As an administrator, open `/api/tfd/access/sso-origin/` in the browser tools. PASS: `status` and `summary` match System health. FAIL: any other answer. Send back: the answer.

**4. Route is closed to others.** Call the same route as a user who may not list accounts. PASS: 403. FAIL: any other answer. Send back: the status.

**5. Module minimum, healthy.** With Endpoint Agent Management 0.1.9 installed, open System health. PASS: `core.modules.minimum` passes. FAIL: a warning. Send back: the row's text.

**6. Module minimum, refused.** On a test server already running 1.18.62 with Endpoint Agent Management 0.1.8, stage a later Core package (1.18.63 or newer) or re-stage 1.18.62. PASS: the preview is not installable and says "Update that module first." FAIL: it installs. Send back: the preview text.

**7. Forms contract text.** After the export in the next section, open the exported contract. PASS: `ui.authenticated.components` lists `FormSaveBar` and describes `context.forms`. FAIL: it does not. Send back: the row.

**8. Installer finding.** Look at `CORS_ORIGIN_WHITELIST` on a server installed with the signed installer 0.1.2-16 and a separate Tactical UI host. PASS: the Tactical UI is first, as the notes say. FAIL: Tec-Tac is first. Send back: the list.

## Not in this release

- Changing the installer's address order. The installer is not Core's file. The request is in `reviews/requests/_unsorted.md`.
- Showing the warning in the Settings SSO panel. That is UI work. The request is in `reviews/requests/ui.md`.
- Reading Tactical's own SSO on/off state to hide the warning on servers without SSO.
- Raising `core.agent_downloads` to 1.3.0. It stays at 1.2.0 as decided for 1.18.61. The update-time guard covers the gap.

## Main stays held

`main` stays at Core 1.17.110 and UI 0.12.127. Only Johan promotes it.

**Public contract export.** Core 1.18.61 was never exported. After installing 1.18.62 on dev02, export a fresh public contract into `docs/contracts/`. The newest file there is still 1.18.58-0.13.8. Claude cannot do this: the export is generated on a running server. The 1.18.62 export replaces the missing 1.18.61 one.
