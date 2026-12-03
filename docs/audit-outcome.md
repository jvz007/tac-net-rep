# Audit rows for success, refusal and failure (`core.audit_outcome` 1.0.0)

**Framework baseline:** 1.18.65

A module should leave the same kind of audit row every time an operation worked, was refused or failed. Two functions in `tec_tac.audit` do this. There is no new table and no migration. `audit.record` and every existing row stay as they are.

```python
from tec_tac import audit
from tec_tac.capabilities import has_capability

if has_capability("core.audit_outcome"):
    ...
```

List `core.audit_outcome` under `dependencies` and require framework `>=1.18.65`.

## The rule

A refusal or failure row survives the rollback of the change it describes. A success row never outlives its change.

## `record_outcome`

`audit.record_outcome(*, actor, module_id, outcome, action, object_type, object_id=None, reason_code=None, message=None, before=None, after=None, metadata=None, request=None, correlation_id=None, strict=False, agent_id=None, verified_run=None)`

`action` is the action your module declares for the operation (`modify`, `delete`, ...). Never pass `custom:operation-failed`: only Core writes it (for a Tactical refusal), and `record_outcome` refuses it.

| `outcome` | Row written |
|---|---|
| `success` | `action` as declared. No `reason_code`. |
| `refused` | `deny`, with `metadata.reason_code` and `metadata.declared_action`. The existing deny-row rules decide who may have it written (a server or core module, with its own code as the verified caller, for a person with none of its permissions). |
| `failed` | `action` as declared, with `metadata.result` `failed`, `metadata.reason_code` and `metadata.declared_action`. The actor is checked against the declared action. Filter on `metadata.result` to tell it from a success row. |

`reason_code` is required for `refused` and `failed`. It must match `^[a-z][a-z0-9_-]{0,63}$`, or `AuditContractError` is raised. Message and metadata are size-limited and scrubbed of secrets first (bearer tokens, `token=` pairs, URL credentials, private keys, and any value under a key that names a secret). Pass no secret on purpose: the scrubber is pattern based.

If the actor may not have the row written (a premium module, or a person the rules refuse), nothing is written and you get `{"recorded": False, "error": "actor_not_allowed"}`. It does not raise, so a refusal never becomes a 403 or 500 by itself. Persistence errors follow `record()`: logged, `recorded` False, and `AuditWriteError` only with `strict=True`.

```python
audit.record_outcome(actor=user, module_id="mymodule", outcome="success", action="modify",
                     object_type="widget", object_id=widget.pk, message="Renamed the widget.")

audit.record_outcome(actor=user, module_id="mymodule", outcome="refused", action="modify",
                     object_type="widget", object_id=widget.pk, reason_code="out_of_scope")

audit.record_outcome(actor=user, module_id="mymodule", outcome="failed", action="delete",
                     object_type="widget", object_id=widget.pk, reason_code="upstream_error")
```

## `audited_change`

```python
with audit.audited_change(actor=user, module_id="mymodule", action="modify",
                          object_type="widget", object_id=widget.pk) as change:
    widget.save()
    change.after = {"name": widget.name}
```

* The block runs in its own `transaction.atomic()` (a savepoint when you are already inside one).
* On a normal exit the success row is written inside the block. It commits or rolls back with the change.
* On an exception the change is rolled back. Core then writes the failed row after leaving the block, so it is not rolled back with the change. The exception is raised again unchanged. `failure_reason_code` (default `operation_failed`) is its reason code.
* `change.durable` is `False` when your code is already inside a transaction that may still roll back. The failed row can then be lost with that outer transaction. Check it if the row must last.
* `strict=True` applies to the success row. A failure to write it rolls the change back. The failed row is never strict, so the change's own exception is the one you see.
* `change.after`, `change.metadata` and `change.message` may be changed inside the block. `change.outcome`, `change.row` and `change.recorded` tell you afterwards what happened.

Core chose a savepoint, not a second database connection, because it keeps one connection per request and works inside tests.

Test: `tests/audit-outcome-1.18.65.py`. See also `docs/module-audit.md`.
