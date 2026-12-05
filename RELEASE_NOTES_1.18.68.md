# Tec-Tac Framework 1.18.68

Date: 5 December 2026. The people directory is tighter. A person now needs Tactical's permission to list accounts as well as the module's own permission. Core only. `main` stays held.

In plain words: the directory shows names and roles. We now ask the same question Tactical asks before it shows its own account list. A technician who cannot see accounts in Tactical cannot see them through a module either.

## Module-facing change

`core.user_directory` moves from 1.0.0 to 1.0.1. The change tightens who may read. It adds no operation and no field, and the framework requirement stays `>=1.18.67`.

- A person call (`search_people`, `get_person`, `get_people` with a signed-in person) now needs two things: the module's own registered permission, and Tactical's `can_list_accounts` flag on the person's role. An effective superuser passes both.
- A person who holds the module permission but not `can_list_accounts` gets `DirectoryPermissionDenied` (code `directory_permission_required`). Nothing is read from the user table. The message now says the person also needs permission to list accounts. It names neither the flag nor the caller list.
- The module's own audited global service context (the AD-86 scheduled sync) is unchanged. It needs no `can_list_accounts`.
- No module in `modules/` calls the directory yet, so nothing breaks. When `hadedaremote` adopts it, a person who picks an owner must hold `can_list_accounts`, and the 15-minute sync must use its audited service context.

## Closes

- ORDER Core 1.18.68 item 1 (Medium, fail-closed): the person path also requires `can_list_accounts`.
- ORDER Core 1.18.68 item 2 (Low): the people query is tested on a real Django database, and "one query per call" is reworded.
- Both come from the Core 1.18.67 review held findings.

## What changed and why

- `framwork/tec_tac/user_directory.py`. `_authorize`, on the person path only, asks `rbac.has_tactical_permission(user, "can_list_accounts")` after the module permission check. That function already passes a Django or role superuser and denies an installer user, a user with no role and any lookup failure. No new trust and no new authentication step. The broad fail-closed `except` stays, so a fault refuses. `CAPABILITY_VERSION` is 1.0.1.
- "One query per call" was not exact. The people read is one query with the role name in it. The person path reads the role and the module permission before it. The wording in the module docstring, the metadata notes, `contracts.py`, `docs/user-directory.md` and the 1.18.67 test docstring now says "one query for the people read".
- `framwork/tec_tac/contracts.py` (three operation entries), `docs/user-directory.md` and `docs/capabilities.md` state the new rule and version.
- New `framwork/tec_tac/tests/test_user_directory_db.py`: a Django `TestCase` on real `User` and `Role` rows (active, inactive, installer, agent-linked, dashboard-blocked and role-less people). It checks, with `assertNumQueries(1)`, that each people read is one query including `role__name`, and that the real `values()`, `icontains`, offset slice and `agent__isnull` work. It checks the eight row keys, `has_more`, and that `%` and `_` are plain text. A second class checks that a person without `can_list_accounts` is refused before any read of the user table.
- `tests/version-1.18.67.py` moved to `tests/legacy/` and the 1.18.67 notes to `docs/releases/`.

## Assumptions

Recorded as information in `reviews/questions/core.md` (core.user_directory, items a and b). None waits for Johan.

- The wider form (module permission alone) is not built. Security comes first. It stays as item b for Johan.
- Rules 1.10 and checklist C6 wording for `core.user_directory` is Johan's to sign (item a). It is not in this patch.
- Client and site scope of the directory is unchanged: people are not client-scoped in Core, and the module checks scope itself.

## New tests

- `tests/user-directory-1.18.68.py`: refusal without `can_list_accounts` for all three operations with zero user-table reads; pass with it; superuser; flag without the module permission; Core or another module's permission plus the flag; a Tactical lookup fault; the service context without the flag; the exact flag string; version 1.0.1; the new query wording.
- `tests/version-1.18.68.py`: release bookkeeping.
- `tests/user-directory-1.18.67.py`: its faked `rbac` grants `can_list_accounts`, and its version and wording checks follow 1.0.1.
- `framwork/tec_tac/tests/test_user_directory_db.py`: the real-database TestCase described above.

## What could not be run here

Django is not installed on this PC. The new `test_user_directory_db.py` was checked with `python -m py_compile` and `ruff check` only. It has not run. It runs on the dev server or in the pipeline validator (`python manage.py test tec_tac.tests.test_user_directory_db`). The in-memory tests ran here and keep asserting the query count against their fake.

## Johan dev02 checklist

**1. Database test.** On dev02, run `python manage.py test tec_tac.tests.test_user_directory_db`.
- PASS: all tests pass.
- FAIL: any test errors or fails.
- Send back: the last 40 lines of the output.

**2. Capability version.** In the Django shell, read `has_capability("core.user_directory")` and its version.
- PASS: present, version 1.0.1.
- FAIL: missing, or still 1.0.0.
- Send back: the Core log lines that mention `core.user_directory`.

**3. Contract export.** Regenerate the export.
- PASS: the three `tec_tac.user_directory` entries mention `can_list_accounts` and 1.0.1.
- FAIL: an entry still says 1.0.0.
- Send back: the export file name.

## Not in this release

- Rules 1.10 and checklist C6 wording for the directory: Johan signs it.
- The wider form of the directory without `can_list_accounts`.
- Any other open item in `reviews/requests/core.md`.

## Main stays held

`main` stays at Core 1.17.110. Only Johan promotes it.
