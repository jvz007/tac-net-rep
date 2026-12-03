# Job outcome: done, failed or unknown (`core.job_outcome` 1.0.0)

**Framework baseline:** 1.18.65

A job that sends something to another system can end three ways. It worked. It did not. Or you cannot tell, because the request went out and no reply came back. Calling the third case a success hides a failure. Calling it a failure invites a second send that may duplicate the first. `tec_tac.job_outcome` gives the three a name.

```python
from tec_tac.capabilities import has_capability
from tec_tac import job_outcome

if has_capability("core.job_outcome"):
    ...
```

List `core.job_outcome` under `dependencies` and require framework `>=1.18.65`. The file imports no Django, so your tests can use it without a database.

## What you get

* `done(message)`, `failed(message, code=None)`, `unknown(message, code=None)` return a frozen `JobOutcome`.
* `outcome.state` is `done`, `failed` or `unknown`. `outcome.is_success` is true only for `done`.
* `outcome.as_dict()` gives `{state, message, code}`, plain JSON and a module-side wire format.
* The message is plain text: up to 500 printable characters, sentence case, no control characters. The code is an optional slug (`^[a-z][a-z0-9_-]{0,63}$`). An invalid value raises `JobOutcomeError`.
* `from_exception(exc, *, unknown_types=())`: an exception listed in `unknown_types`, a timeout, or a connection reset, aborted or broken after it was made gives `unknown`. Any other exception gives `failed`. A refused connection is `failed`: nothing was sent. The message is a fixed sentence, never the exception text, so no secret or path leaks.
* `settle(fn, *, unknown_types=())` runs `fn` and returns exactly one `JobOutcome`. A returned `JobOutcome` passes through. `None` or a truthy return is `done`. A falsy plain return is `failed`. An exception maps as above. `KeyboardInterrupt` and `SystemExit` are never swallowed.

## In a Scheduler handler

A handler may return a `JobOutcome`. Core stores it like this:

| Outcome | Run status | `error_type` | `error` |
|---|---|---|---|
| `done` | succeeded, the outcome as its result | | |
| `failed` | failed | `JobFailed` | the message |
| `unknown` | failed | `OutcomeUnknown` | the message |

The Scheduler has no `unknown` run status, so an unknown outcome is stored as a failed run with `error_type` `OutcomeUnknown`. It is never shown as success. Neither `failed` nor `unknown` is retried: a second send after an unknown one could duplicate it. A handler that returns a dict or a `PendingCompletion` behaves exactly as before.

```python
def handler(context):
    return job_outcome.settle(lambda: push_to_vendor(context), unknown_types=(VendorReadTimeout,))
```

Test: `tests/job-outcome-1.18.65.py`. See also `docs/scheduler.md`.
