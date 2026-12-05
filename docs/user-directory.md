# People directory for modules (`core.user_directory` 1.0.1)

**Framework baseline:** 1.18.67 (1.0.1: 1.18.68)

A module sometimes has to show or pick a person: a name in a list, the owner of a row. Do not read Django's user model for that. This capability gives you the people Core lets you see, and only the fields Core names.

```python
from tec_tac import resources
from tec_tac.capabilities import has_capability
from tec_tac.user_directory import search_people, get_person, get_people

if has_capability("core.user_directory"):
    context = resources.user_context(request.user)
    page = search_people(context=context, permission="hadedaremote.manage", search="ann", page=1, page_size=50)
    # page = {"data": [row, ...], "page": 1, "page_size": 50, "has_more": False}
    one = get_person(7, context=context, permission="hadedaremote.manage")
    several = get_people([7, 9, 12], context=context, permission="hadedaremote.manage")
```

Require framework `>=1.18.67` and list `core.user_directory` under `dependencies`.

## Who may call it

Core keeps the list of modules. Today it holds `hadedaremote` only. Core finds the caller from the call stack. A module cannot pass its own identity and cannot add itself. A refusal does not say who is on the list. Another module that needs the directory asks Core for it through a request.

## Who may read through it

Two ways, and no other:

1. A signed-in, active person (not an installer account) who holds the `permission` you pass. That permission must be one your own module registers: it starts with your module id and a dot. A Core permission, another module's permission and a string nobody registered are refused. Since 1.18.68 that person must also hold Tactical's `can_list_accounts` permission, the flag Tactical needs to list accounts. A person who has your module's permission but not that flag is refused with `directory_permission_required`, and nothing is read. A superuser passes both checks, as everywhere else in Core.
2. Your module's own audited service context: `resources.trusted_service_context(global_access=True)` with your module id as the actor. Core wrote an audit row when that context was made. That row is the audited event. A read through it writes no further row (module standard 1a). A service context that is not global, or that names another module, is refused.

The service context does not need `can_list_accounts`: it is for the module's scheduled sync, and it is already audited.

Core cannot tell that a service-context call came from your scheduled job and not from another path in your module. Keeping that limit is the module's job.

## Functions

* `search_people(*, context, permission=None, search="", page=1, page_size=100)` returns `{data, page, page_size, has_more}`. `page_size` is clamped to 1 to 100. `search` is trimmed, at most 100 characters, with no control characters. It matches the username, first name and last name, ignoring case. Results are ordered by username, then id. Core reads one row more than the page size, so `has_more` needs no COUNT.
* `get_person(person_id, *, context, permission=None)` returns one row, or raises `PersonNotFound` ("That person was not found.") for a missing, inactive, installer, agent or blocked person. The sentence is the same for every reason.
* `get_people(person_ids, *, context, permission=None)` takes at most 100 positive whole-number ids. Duplicates are dropped. It returns only the active people it found, ordered by id. An id that is missing from the answer means "not an active person". The answer never says which reason.

The people read is one database query, and the role name comes in it. The person path adds a few small authority reads before it (the role, your module permission and the Tactical flag). The service path adds none.

## The row

`id`, `username`, `first_name`, `last_name`, `display_name` (the full name, else the username, at most 200 characters), `role_id`, `role_name`, `active` (always true).

Core never returns a password, an email, two-factor data, a token, a sign-in address or a Tactical preference. Call `effective_permissions` once for each distinct `role_id` when you need to know what a role may do.

## Which people are listed

Active people who are not installer or agent accounts and are not blocked from the dashboard. This is the same set Core sends its own notices to.

## Scope

People are not client-scoped in Core today. A row is visible to every holder of the permission, whatever client or site the person works for. Check client and site scope yourself for what you do with a row.

## Errors

All derive from `UserDirectoryError` and carry a stable `code`.

* `InvalidInput` (`invalid_input`): a malformed page, page size, search or id, or more than 100 ids.
* `PersonNotFound` (`person_not_found`).
* `CallerNotAllowed` (`caller_not_allowed`): the caller is not on Core's list.
* `DirectoryPermissionDenied` (`directory_permission_required`): not signed in, no permission, the wrong permission, no Tactical `can_list_accounts` permission, a non-global service context, or any fault while Core read the permission registry.
* `DirectoryUnavailable` (`directory_unavailable`): the database could not be read. No rows are returned.

Tests: `tests/user-directory-1.18.67.py`, `tests/user-directory-1.18.68.py` and, on a Django test database, `tec_tac.tests.test_user_directory_db`.
