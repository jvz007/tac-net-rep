"""One honest answer for a finished job: done, failed or unknown (Core 1.18.65, capability ``core.job_outcome`` 1.0.0).

A job that sends something to another system can end three ways. It worked (``done``). It did not (``failed``). Or Core cannot tell, because
the request went out and the reply never came back (``unknown``). Treating ``unknown`` as success hides a failure; treating it as failure
invites a second send that duplicates the first. This module gives the three a name, so every module and the Scheduler say the same thing.

Pure Python: nothing here imports Django, so a module's tests can use it without a database. The Scheduler understands one return value of
a handler, a ``JobOutcome`` (see ``tasks.execute_schedule_run`` and docs/job-outcome.md); a handler that returns a dict or a
``PendingCompletion`` is untouched.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

CAPABILITY_ID = "core.job_outcome"
CAPABILITY_VERSION = "1.0.0"
REQUIRES_FRAMEWORK = ">=1.18.65"
OPERATIONS = ("done", "failed", "unknown", "from_exception", "settle")
STATES = ("done", "failed", "unknown")
MAX_MESSAGE = 500
_CODE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
# Raised after the request may already have been sent: the other side may have acted. ConnectionRefusedError is not here: nothing was sent.
_UNKNOWN_BUILTINS = (TimeoutError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
FAILED_MESSAGE = "The job failed."
UNKNOWN_MESSAGE = "The job may have run, but Core could not confirm the result."
DONE_MESSAGE = "The job finished."


class JobOutcomeError(ValueError):
    """An outcome that is not valid: a wrong state, or a message or code that does not meet the rules."""


def _clean_message(value: Any) -> str:
    if not isinstance(value, str):
        raise JobOutcomeError("The message must be text.")
    if not value.strip():
        raise JobOutcomeError("The message is required.")
    if len(value) > MAX_MESSAGE:
        raise JobOutcomeError(f"The message may not exceed {MAX_MESSAGE} characters.")
    if not value.isprintable():
        raise JobOutcomeError("The message may contain printable characters only.")
    if value != value.strip():
        raise JobOutcomeError("The message may not start or end with a space.")
    if value[0].islower():
        raise JobOutcomeError("The message must start like a sentence, with a capital letter.")
    return value


def _clean_code(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _CODE_RE.fullmatch(value):
        raise JobOutcomeError("The code must match ^[a-z][a-z0-9_-]{0,63}$.")
    return value


@dataclass(frozen=True)
class JobOutcome:
    """How a job ended. ``state`` is done, failed or unknown. ``message`` is plain text for a person (up to 500 printable characters, sentence
    case). ``code`` is an optional short slug. ``unknown`` is never a success: only ``done`` is."""

    state: str
    message: str
    code: str | None = None

    def __post_init__(self):
        if self.state not in STATES:
            raise JobOutcomeError("The state must be done, failed or unknown.")
        object.__setattr__(self, "message", _clean_message(self.message))
        object.__setattr__(self, "code", _clean_code(self.code))

    @property
    def is_success(self) -> bool:
        return self.state == "done"

    def as_dict(self) -> dict[str, Any]:
        """``{state, message, code}``: plain JSON, and the wire format a module may send back."""
        return {"state": self.state, "message": self.message, "code": self.code}


def done(message: str) -> JobOutcome:
    return JobOutcome("done", message)


def failed(message: str, code: str | None = None) -> JobOutcome:
    return JobOutcome("failed", message, code)


def unknown(message: str, code: str | None = None) -> JobOutcome:
    return JobOutcome("unknown", message, code)


def _slug(name: str) -> str:
    slug = re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
    slug = re.sub(r"[^a-z0-9_-]+", "_", slug).strip("_-")
    if not slug or not slug[0].isalpha():
        return "error"
    return slug[:64]


def from_exception(exc: BaseException, *, unknown_types: tuple = ()) -> JobOutcome:
    """The outcome an exception means. An exception in ``unknown_types``, a timeout, or a connection that broke after it was made (reset,
    aborted, broken pipe) gives ``unknown``: the request may have been acted on. Any other exception gives ``failed``. The message is a fixed
    plain sentence and never ``str(exc)``, so no secret and no path leaks; the code is the exception's class name as a slug."""
    types_ = tuple(unknown_types or ())
    code = _slug(type(exc).__name__)
    if (types_ and isinstance(exc, types_)) or isinstance(exc, _UNKNOWN_BUILTINS):
        return unknown(UNKNOWN_MESSAGE, code)
    return failed(FAILED_MESSAGE, code)


def settle(fn: Callable[[], Any], *, unknown_types: tuple = ()) -> JobOutcome:
    """Run ``fn`` and return exactly one ``JobOutcome``. A ``JobOutcome`` return passes through; ``None`` or a truthy plain return is
    ``done``; a falsy plain return (False, 0, empty) is ``failed``; an exception maps as ``from_exception``. ``KeyboardInterrupt`` and
    ``SystemExit`` are never swallowed."""
    try:
        result = fn()
    except Exception as exc:
        return from_exception(exc, unknown_types=unknown_types)
    if isinstance(result, JobOutcome):
        return result
    if result is None or result:
        return done(DONE_MESSAGE)
    return failed(FAILED_MESSAGE, "falsy_result")


class JobOutcomeProvider:
    """Capability provider object; the operations are the module-level functions."""

    done = staticmethod(done)
    failed = staticmethod(failed)
    unknown = staticmethod(unknown)
    from_exception = staticmethod(from_exception)
    settle = staticmethod(settle)


def job_outcome_contract_metadata() -> dict:
    return {
        "id": CAPABILITY_ID,
        "version": CAPABILITY_VERSION,
        "namespace": "tec_tac.job_outcome",
        "operations": list(OPERATIONS),
        "python": "done(message) / failed(message, code=None) / unknown(message, code=None) -> JobOutcome; settle(fn, *, unknown_types=()) -> JobOutcome",
        "states": list(STATES),
        "scheduler": "A handler that returns a JobOutcome ends the run succeeded (done) or failed (failed, or unknown with error_type OutcomeUnknown). Neither is retried.",
        "requires_framework": REQUIRES_FRAMEWORK,
        "notes": "unknown is never rendered as success. The message is plain text; from_exception never puts the exception text in it.",
    }


def register_core_job_outcome_capability():
    from .capabilities import register_capability

    return register_capability(
        id=CAPABILITY_ID,
        module_id="core",
        version=CAPABILITY_VERSION,
        provider=JobOutcomeProvider(),
        description="One honest outcome for a finished job: done, failed or unknown.",
        operations=OPERATIONS,
        metadata=job_outcome_contract_metadata(),
    )
