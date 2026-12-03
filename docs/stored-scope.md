# Scope check on a stored record (`core.stored_scope` 1.0.0)

**Framework baseline:** 1.18.65

A module that keeps its own rows (a schedule, a report, a job) sometimes has to ask, later, whether a person may still use the client, site or endpoint a row names. This helper answers that. You do not read Tactical's roles yourself.

```python
from tec_tac import resources
from tec_tac.capabilities import has_capability
from tec_tac.stored_scope import require_stored_scope, require_row_in_scope

if has_capability("core.stored_scope"):
    context = resources.user_context(request.user)
    # ids the module read from its OWN stored row, never from the request body
    scope = require_stored_scope(context=context, client_id=row.client_id, site_id=row.site_id)
    # scope.client_id, scope.site_id and scope.agent_id are the real records, as Tactical holds them
    # or, for a row object or dict:
    scope = require_row_in_scope(row, context=context)
```

List `core.stored_scope` under `dependencies` and require framework `>=1.18.65`.

## Functions

* `require_stored_scope(*, context, client_id=None, site_id=None, agent_id=None)` returns `StoredScope(client_id, site_id, agent_id)` or raises.
* `stored_scope_allowed(...)` takes the same arguments and returns `True` or `False`. It never raises for a refusal. Use it to hide a row. Use `require_stored_scope` before you act on one.
* `require_row_in_scope(row, *, context, client_id_attr="client_id", site_id_attr="site_id", agent_id_attr="agent_id")` reads the three ids from an object or a dict. Pass `None` for an attribute the row does not have. A missing or empty value counts as not named.

There is no request parameter on purpose. A value from a request body is not a stored value, and this helper never accepts one.

## What Core checks

Core loads the real client, site and endpoint from Tactical and works out the client of a site or endpoint from the database. A stored `client_id` that disagrees with the real client of the stored site or endpoint is refused.

* A site is allowed on a grant for that site, or a whole-client grant for the client that owns it.
* An endpoint is allowed when it is inside the person's role scope.
* A client-only record needs a whole-client grant. A role limited to sites never holds the whole client.
* An unrestricted caller (superuser, role superuser, a role with no client or site limits, a trusted global service context) passes only when every named record exists.

## What you get when it says no

Everything fails closed. These cases all raise the same `ResourceNotFound` with the same sentence, "That record was not found.", so the answer never says whether a record exists:

* a missing or deleted record;
* a record outside the person's scope;
* a malformed id, or no id at all;
* an endpoint id that names two different endpoints;
* any lookup error (nothing about the error is logged with the ids).

A caller that is not signed in, or a service context that is not global, raises `ResourcePermissionDenied`, as the other `core.resources` helpers do. `stored_scope_allowed` returns `False` for both.

Name the narrowest record the row is about. For a row with a site, pass the site. Core derives the client.

Test: `tests/stored-scope-1.18.65.py`.
