# Tec-Tac Framework 1.18.63

Date: 3 December 2026. Two security fixes from the 2 December code review: a WebDAV backup destination can no longer add options to the rclone config, and a scoped person no longer sees scheduler run history they cannot place in their scope. Core only. `main` stays held.

In plain words: a backup destination's user name or vendor could carry a line break. That line break added a new option to the rclone config, and rclone runs as root. Core now refuses control characters in every rclone field and accepts only rclone's own WebDAV vendor names. Separately, the schedule run history showed a scoped technician runs whose target Core cannot place in scope. Core now hides those runs for scoped people.

## Module-facing change

No endpoint, capability or import signature changes. Two behaviour changes that modules can see.

- **WebDAV backup destinations.** The vendor must be one of rclone's documented WebDAV vendors: `fastmail`, `nextcloud`, `owncloud`, `sharepoint`, `sharepoint-ntlm`, `rclone`, `other`. Case is ignored and an empty vendor means `other`. Any control character in an rclone field is refused. The Backups module sends vendor `other` by default, so it keeps working. A destination stored with any other vendor value is refused at run time until it is edited.
- **Scheduler run history (`/scheduler/runs/`).** A person who is not unrestricted no longer sees runs whose target is none, module-owned, custom or unknown. That includes profile-target runs of Advanced Patch Management, Windows Patching and Maintenance schedules. Managers (native scheduler manager) and unrestricted people are unchanged. No module calls `/scheduler/runs/` itself.

## Closes

- The request "Core next patch = code review security fixes" (Johan, 3 December 2026): WebDAV rclone config injection (High) and the schedule run history scope leak (High), from `reviews/code-review-02-12-2026/core.md`.

The release manager moves the entry; Core only names the version.

## What changed and why

1. **One safe writer for rclone.conf.** `server-backup-helper.py` gains `rclone_config_line(key, value)`. Every line of the generated config goes through it. It refuses U+0000 to U+001F, U+007F, U+0085, U+2028 and U+2029, so no field can add a line. `make_rclone_config` uses it for every sftp, webdav and s3 field, including the paths and the passwords. `safe_config_value` refuses the same set (it refused only line breaks and NUL before).
2. **WebDAV user name and vendor.** `validate_destination` runs the user name through `safe_config_value`. It does not use the stricter user pattern, because WebDAV user names are often e-mail addresses. The vendor is lower-cased and checked against the allow-list. An unknown vendor is refused with a plain message that lists the allowed names.
3. **Stored destinations.** `make_rclone_config` checks the vendor against the same allow-list itself, so a destination saved before this release cannot reach rclone with a free-text vendor.
4. **Run history fails closed.** For a scoped person, `_scope_snapshot_allows` returns False for kind `none` and `module`, and the PostgreSQL prefilter drops the `none` and catch-all branches. Both backends now agree, so counts and pages match the rows shown. Client, site, endpoint, agent and dynamic targets inside the person's scope still show.

## Assumptions

Recorded as information in `reviews/questions/core.md`. None blocks this release.

- **Scoped people lose history for module-owned targets for now.** The schedule list can still show such a schedule when the module's resolver passes, but the SQL paging cannot call a resolver. A resolver-aware history is a later patch if technicians miss it.
- **Unknown WebDAV vendors are refused, not mapped to `other`.** The Backups UI offers `other` by default, so this should affect no real destination.
- Housekeeping: `RELEASE_NOTES_1.18.62.md` moved to `docs/releases/` and `tests/version-1.18.62.py` to `tests/legacy/`.

## New tests

- `tests/server-backup-webdav-rclone-injection-1.18.63.py`: line breaks, NUL, tab, DEL, NEL and the Unicode line separators refused in user name and vendor; unknown vendor refused; poisoned vendor, user name, URL, host, s3 provider, endpoint, region and keys refused by `make_rclone_config` with no `rclone.conf` written; the exact lines of a valid file; valid destinations still pass; a source guard that every line added to the config goes through the writer.
- `tests/scheduler-history-module-none-scope-1.18.63.py`: Django-free. A scoped person gets False for none, module, unscoped dynamic and custom targets and True inside scope; unrestricted people get True; the SQL has no `none` branch and no catch-all and keeps the client, site, endpoint and dynamic branches; unrestricted and non-PostgreSQL are untouched; a source guard against the old line; CRLF kept.
- **Changed, not loosened:** `tests/scheduler-history-scope-snapshot.py` asserted the old leaking behaviour (none and module allowed for a scoped person). Those two lines now assert the opposite, because the old behaviour was the bug. Nothing else in it changed.
- `tests/version-1.18.63.py`: version, notes, headings and release-integrity wiring.
- `scheduler-history-bounded-scope-scan.py` and `scheduler-history-health-1.15.135.py` pass unchanged.

## What could not be run here

Django is not installed on this PC, so no Django test and no `ruff` run is claimed. The helper tests need Linux, so they ran under WSL (Python 3.12). `tests/d5-scope-boundary.py` fails on the unchanged tree as well (direct Tactical imports in files this release does not touch) and is not in `release-integrity.sh`. Six other tests that load the backup helper also fail under WSL on the unchanged tree: `review-batch-1.15.128`, `review-followup-1.15.79`, `secret-store-1.17.100`, `server-backup-root-layout`, `server-backup-transport-security` and `tactical-1.6.1-compat-1.17.110`.

## Johan dev02 checklist

Update dev02 to Core 1.18.63 from dev.

**1. WebDAV still works.** Run a backup to an existing WebDAV destination with vendor `other`. PASS: it completes. FAIL: it is refused. Send back: the message.

**2. Injection refused.** Save a WebDAV destination whose vendor is `other` followed by a line break and any text. PASS: Core refuses it and names the allowed vendors. FAIL: it saves. Send back: what Core said.

**3. Unknown vendor refused.** Save a WebDAV destination with vendor `evil`. PASS: it is refused. FAIL: it saves. Send back: what Core said.

**4. Scoped history.** Sign in as a person limited to one client. Open schedule run history. PASS: runs on that client's targets show, and no module-owned or no-target runs show. FAIL: a module-owned or no-target run shows. Send back: the run id.

**5. Full access unchanged.** Sign in as an administrator. PASS: all runs still show. FAIL: runs are missing. Send back: the count.

## Not in this release

- The Backup & Restore `load_job` crash in the same file (next patch).
- Resolver-aware run history for scoped people.
- Every other finding in `reviews/code-review-02-12-2026/core.md`.

## Main stays held

`main` stays at Core 1.17.110 and UI 0.12.127. Only Johan promotes it.
