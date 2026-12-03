#!/usr/bin/env python3
"""1.18.65 regression: core.audit_outcome 1.0.0 (record_outcome and audited_change in tec_tac/audit.py).

Reuses the audit stub harness exactly as tests/audit-server-module-deny-1.17.30.py reuses the 1.17.0 harness: the real audit.py, with fake
AuditLog rows and a fake verified-caller helper. A fake transaction layer really discards the writes made inside a rolled-back atomic block (and a
failed commit), which is what proves the rule: a refusal or failure row survives the rollback of the change it describes, and a success row never
outlives its change. Django is not installed on the development PC.
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
HARNESS = HERE / "audit-declared-browser-events-1.17.0.py"
source = HARNESS.read_text(encoding="utf-8")
marker_line = "# === Q34: denials reach the audit log as Core-owned rows"
H = {"__name__": "audit_harness", "__file__": str(HARNESS)}
exec(compile(source.split(marker_line)[0], "audit-declared-browser-events-1.17.0.py (harness)", "exec"), H)  # noqa: S102 - test-only reuse
audit, ROWS, reset, registry, ROOT, GRANTED, ENABLED = (H[k] for k in ("audit", "ROWS", "reset", "registry", "ROOT", "GRANTED", "ENABLED"))
Manager = H["FakeAuditLog"].objects


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


# ---- the verified caller, faked (the real helper is pinned by tests/caller-identity-core-provider-1.17.27.py)
CALLER = {"value": None}
CALLS = []


def fake_caller(*, provider_file):
    CALLS.append(provider_file)
    return CALLER["value"]


_caller_module = types.ModuleType("tec_tac.caller_identity")
_caller_module.calling_module_for_core_provider = fake_caller
sys.modules["tec_tac.caller_identity"] = _caller_module


def who(module_id):
    return SimpleNamespace(module_id=module_id, kind="module", module_version="1.0.0")


# ---- a fake transaction layer that really discards writes inside a rolled-back block
CHANGES = []  # what the module's change wrote


class Layer:
    depth = 0
    commit_fails = False
    marks = []


class _Atomic:
    def __enter__(self):
        Layer.depth += 1
        Layer.marks.append((len(ROWS), len(CHANGES)))  # a savepoint: the same thing when nested
        return self

    def __exit__(self, exc_type, exc, tb):
        Layer.depth -= 1
        rows_len, changes_len = Layer.marks.pop()
        if exc_type is not None:
            del ROWS[rows_len:], CHANGES[changes_len:]
            return False
        if Layer.commit_fails and Layer.depth == 0:
            del ROWS[rows_len:], CHANGES[changes_len:]
            raise RuntimeError("commit failed")
        return False


class _Connection:
    @property
    def in_atomic_block(self):
        return Layer.depth > 0


django_stub = types.ModuleType("django")
django_stub.__path__ = []
db_stub = types.ModuleType("django.db")
db_stub.transaction = SimpleNamespace(atomic=lambda: _Atomic())
db_stub.connection = _Connection()
sys.modules["django"], sys.modules["django.db"] = django_stub, db_stub
django_stub.db = db_stub


def spec(plugin_id, category, **kwargs):
    return registry.PluginSpec(
        plugin_id=plugin_id, plugin_type="extension", root=ROOT, version="2.0.0", category=category,
        permission_groups=((("Use", (f"{plugin_id}.use",)),)), **kwargs,
    )


server, core_mod, premium = spec("server-demo", "server"), spec("coremod-demo", "core"), spec("premium-demo", "premium")
registry.get_plugins = lambda: (server, core_mod, premium)


class Role:
    is_superuser = False


class User:
    is_authenticated = True
    is_superuser = False
    is_installer_user = False

    def __init__(self, username):
        self.username = username
        self.role = Role()

    def get_and_set_role_cache(self):
        return self.role


nobody, holder = User("nobody"), User("holder")


def fresh(*, grant_holder=True):
    reset()
    del CHANGES[:], CALLS[:]
    Layer.depth, Layer.commit_fails, Layer.marks = 0, False, []
    Manager.fail = False
    CALLER["value"] = who("server-demo")


def has_perm(module="server-demo"):
    GRANTED.add(f"{module}.use")  # the harness answers effective_permissions with this set, for every actor: only "holder" tests use it


def out(**kw):
    base = dict(actor=nobody, module_id="server-demo", object_type="widget", object_id="w-1")
    base.update(kw)
    return audit.record_outcome(**base)


def contract_error(call):
    try:
        call()
    except audit.AuditContractError as exc:
        must(str(exc), "a plain message")
        must(not ROWS, "an invalid call writes nothing")
        return str(exc)
    raise AssertionError("accepted")


# ---- success
fresh()
has_perm()
result = out(actor=holder, outcome="success", action="modify", message="Renamed the widget.", after={"name": "n"}, metadata={"count": 2})
must(result["recorded"] is True and result["outcome"] == "success" and len(ROWS) == 1, result)
row = ROWS[0]
must(row["action"] == "modify" and row["username"] == "holder" and row["object_type"] == "widget", row)
must(row["debug_info"]["metadata"] == {"count": 2} and "reason_code" not in row["debug_info"]["metadata"], row["debug_info"])
must(row["after_value"] == {"name": "n"} and row["debug_info"]["object_id"] == "w-1", row)

# ---- refused: a server module's deny row, for a person with none of its permissions
fresh()
CALLS.clear()
result = out(outcome="refused", action="modify", reason_code="not_allowed", message="The change was refused.")
must(result["recorded"] is True and result["outcome"] == "refused" and len(ROWS) == 1, result)
row = ROWS[0]
must(row["action"] == "deny" and row["debug_info"]["actor_authority"] == "server-module-deny", row)
must(row["debug_info"]["metadata"] == {"reason_code": "not_allowed", "declared_action": "modify"}, row["debug_info"]["metadata"])
must(CALLS and all(Path(c).name == "audit.py" for c in CALLS), CALLS)  # the helper is asked with audit.py's own file
# a module cannot override Core's two keys
fresh()
out(outcome="refused", action="modify", reason_code="real_reason", metadata={"reason_code": "forged", "declared_action": "delete", "extra": 1})
must(ROWS[0]["debug_info"]["metadata"] == {"extra": 1, "reason_code": "real_reason", "declared_action": "modify"}, ROWS[0]["debug_info"]["metadata"])
# a core module may write the deny row too (AD-34, 1.17.95)
fresh()
CALLER["value"] = who("coremod-demo")
must(out(module_id="coremod-demo", outcome="refused", action="add", reason_code="nope")["recorded"] is True and ROWS[0]["action"] == "deny", ROWS)
# the verified caller must be the module itself: another module's code gets recorded False, not an exception
fresh()
CALLER["value"] = who("coremod-demo")
r = out(outcome="refused", action="modify", reason_code="nope")
must(r["recorded"] is False and r["error"] == "actor_not_allowed" and not ROWS, r)

# ---- failed: the declared action with metadata.result failed, the authority judged against the declared action
fresh()
has_perm()
result = out(actor=holder, outcome="failed", action="delete", reason_code="upstream_error", message="The delete failed.")
must(result["recorded"] is True and result["outcome"] == "failed" and len(ROWS) == 1, result)
row = ROWS[0]
must(row["action"] == "delete" and row["debug_info"]["metadata"] == {"reason_code": "upstream_error", "declared_action": "delete", "result": "failed"}, row)
must("actor_authority" not in row["debug_info"], "a person with the permission needs no special authority")
# a person with none of the module's permissions gets the deny-row rules only: no failed row
fresh()
r = out(outcome="failed", action="delete", reason_code="upstream_error")
must(r["recorded"] is False and r["error"] == "actor_not_allowed" and not ROWS, r)
# a module still cannot write the Core-only action through record() or as the declared action
fresh()
has_perm()
try:
    audit.record(actor=holder, module_id="server-demo", action="custom:operation-failed", object_type="widget")
    raise AssertionError("record() accepted the Core-only action")
except audit.AuditContractError:
    pass
contract_error(lambda: out(actor=holder, outcome="success", action="custom:operation-failed"))
contract_error(lambda: out(actor=holder, outcome="failed", action="custom:operation-failed", reason_code="x"))

# ---- a premium module gets the existing refusal as recorded False, never an exception
fresh()
CALLER["value"] = who("premium-demo")
for outcome, code in (("refused", "nope"), ("failed", "boom"), ("success", None)):
    r = out(module_id="premium-demo", outcome=outcome, action="modify", reason_code=code)
    must(r["recorded"] is False and r["error"] == "actor_not_allowed" and r["outcome"] == outcome and not ROWS, (outcome, r))

# ---- contract errors: reason code, outcome, action, shape
fresh()
has_perm()
for bad in (None, "", "Upper", "1abc", "a b", "a" * 65, "x;y", "ünï", 5, ["a"], "a\n"):
    contract_error(lambda bad=bad: out(actor=holder, outcome="refused", action="modify", reason_code=bad))
    contract_error(lambda bad=bad: out(actor=holder, outcome="failed", action="modify", reason_code=bad))
out(actor=holder, outcome="refused", action="modify", reason_code="a" + "b" * 63)
del ROWS[:]
contract_error(lambda: out(actor=holder, outcome="success", action="modify", reason_code="not_allowed"))
for bad in (None, "", "ok", "SUCCESS", "done", 1):
    contract_error(lambda bad=bad: out(actor=holder, outcome=bad, action="modify", reason_code="x"))
contract_error(lambda: out(actor=holder, outcome="success", action="not a valid action"))
contract_error(lambda: out(actor=holder, outcome="success", action="modify", object_type="Bad Type"))
contract_error(lambda: out(actor=holder, outcome="success", action="modify", metadata=["not", "an", "object"]))
contract_error(lambda: out(actor=holder, outcome="success", action="modify", message="x" * 5000 + "é" * 200 and "é" * 3000))
contract_error(lambda: out(actor=holder, outcome="success", action="modify", before={"big": "x" * 600000}))
contract_error(lambda: out(actor=holder, outcome="success", action="modify", agent_id="bad id!"))
try:
    audit.record_outcome(actor=holder, module_id="no-such-module", outcome="success", action="modify", object_type="widget")
    raise AssertionError("unknown module accepted")
except audit.AuditContractError:
    pass

# ---- no secret reaches a row
fresh()
has_perm()
TOKEN = "ghp_AbCdEf0123456789SECRETSECRETSECRET"
BEARER = "eyJhbGciOiJIUzI1NiJ9.SECRETPAYLOADSECRET.sigSIGSIG"
out(
    actor=holder, outcome="failed", action="modify", reason_code="upstream_error",
    message=f"The call failed: token={TOKEN} and Authorization: Bearer {BEARER}",
    metadata={"api_key": TOKEN, "note": f"Bearer {BEARER}", "nested": {"password": "pw-SECRET", "ok": "fine", "list": [f"secret={TOKEN}"]},
              "url": "https://user:pass-SECRET@example.test/x", "count": 3},
)
text = json.dumps(ROWS[0], default=str)
for secret in (TOKEN, BEARER, "pw-SECRET", "pass-SECRET", "SECRETPAYLOAD"):
    must(secret not in text, f"{secret} reached the row")
must(ROWS[0]["debug_info"]["metadata"]["nested"]["ok"] == "fine" and ROWS[0]["debug_info"]["metadata"]["count"] == 3, "ordinary values stay")
must("<redacted>" in text, "the redaction is visible")

# ---- persistence errors follow record()
fresh()
has_perm()
Manager.fail = True
r = out(actor=holder, outcome="success", action="modify")
must(r["recorded"] is False and r["error"] == "audit_write_failed" and r["outcome"] == "success", r)
try:
    out(actor=holder, outcome="success", action="modify", strict=True)
    raise AssertionError("strict did not raise")
except audit.AuditWriteError:
    pass
Manager.fail = False


# ---- audited_change
def change(**kw):
    base = dict(actor=holder, module_id="server-demo", action="modify", object_type="widget", object_id="w-1")
    base.update(kw)
    return audit.audited_change(**base)


# a normal exit: the change and the success row commit together
fresh()
has_perm()
with change(message="Renamed.", metadata={"a": 1}) as block:
    CHANGES.append("renamed")
    block.after = {"name": "new"}
    block.metadata = {"a": 2}
must(CHANGES == ["renamed"] and len(ROWS) == 1, (CHANGES, ROWS))
must(ROWS[0]["action"] == "modify" and ROWS[0]["after_value"] == {"name": "new"} and ROWS[0]["debug_info"]["metadata"] == {"a": 2}, ROWS[0])
must(block.outcome == "success" and block.recorded is True and block.durable is True and block.row["outcome"] == "success", vars(block))
must(Layer.depth == 0 and not Layer.marks, "the atomic block was left")

# an exception: the change is undone, the failed row is still there, the exception is the same object
fresh()
has_perm()
boom = ValueError("the real problem")
try:
    with change(message="Renamed.", failure_reason_code="rename_failed") as block:
        CHANGES.append("half done")
        raise boom
except ValueError as exc:
    must(exc is boom and exc.args == ("the real problem",), "the exception is raised again unchanged")
else:
    raise AssertionError("the exception was swallowed")
must(CHANGES == [], "the change was rolled back")
must(len(ROWS) == 1 and ROWS[0]["action"] == "modify" and ROWS[0]["debug_info"]["metadata"]["result"] == "failed", ROWS)
must(ROWS[0]["debug_info"]["metadata"] == {"reason_code": "rename_failed", "declared_action": "modify", "result": "failed"}, ROWS[0]["debug_info"]["metadata"])
must(block.outcome == "failed" and block.recorded is True and block.durable is True, vars(block))
must("the real problem" not in json.dumps(ROWS[0], default=str), "the exception text is not stored")
must(not any(r["action"] == "modify" and r["debug_info"]["metadata"].get("result") != "failed" for r in ROWS), "no success row for a failed change")
must(not any(r["action"] == "custom:operation-failed" for r in ROWS), "the Core-only action is never written from a module-callable helper")

# the rule: a failure row survives the rollback, a success row never outlives its change. A commit that fails after the success row was written:
fresh()
has_perm()
Layer.commit_fails = True
try:
    with change() as block:
        CHANGES.append("committed?")
except RuntimeError as exc:
    must(str(exc) == "commit failed", exc)
else:
    raise AssertionError("commit failure swallowed")
must(CHANGES == [], "rolled back")
must([(r["action"], r["debug_info"]["metadata"].get("result")) for r in ROWS] == [("modify", "failed")], "the success row went with its change; the failed row stayed: " + repr([r["action"] for r in ROWS]))
must(block.outcome == "failed", block.outcome)

# a caller already inside a transaction: durable is False, and the failed row can be lost with the outer one
fresh()
has_perm()
with_outer_rows = None
try:
    with _Atomic():  # the outer transaction
        try:
            with change() as block:
                CHANGES.append("inner")
                raise ValueError("inner failure")
        except ValueError:
            pass
        must(block.durable is False, "the caller is inside an outer atomic block")
        must([(r["action"], r["debug_info"]["metadata"].get("result")) for r in ROWS] == [("modify", "failed")] and CHANGES == [], "inside the outer block the failed row is there")
        raise KeyError("outer failure")
except KeyError:
    pass
must(ROWS == [] and CHANGES == [], "the outer rollback took the failed row with it: that is what durable False warns about")
fresh()
has_perm()
with _Atomic():
    with change() as block:
        CHANGES.append("inner ok")
must(block.durable is False and CHANGES == ["inner ok"] and len(ROWS) == 1, "a success inside an outer block commits with it")

# a persistence error: logged, recorded False, the change still commits; strict raises and rolls the change back
fresh()
has_perm()
Manager.fail = True
with change() as block:
    CHANGES.append("kept")
must(CHANGES == ["kept"] and block.recorded is False and block.row["error"] == "audit_write_failed", vars(block))
Manager.fail = True
try:
    with change(strict=True) as block:
        CHANGES.append("undone")
    raise AssertionError("strict did not raise")
except audit.AuditWriteError:
    pass
must(CHANGES == ["kept"], "the strict success row failed, so the change was rolled back: " + repr(CHANGES))
Manager.fail = False
# a failed row that cannot be written never hides the change's own exception, even strict
fresh()
has_perm()
Manager.fail = True
try:
    with change(strict=True):
        raise ValueError("the change's own error")
except ValueError as exc:
    must(str(exc) == "the change's own error", exc)
Manager.fail = False

# an actor the module's rules do not allow: the change still runs, no row is written, recorded False says so
fresh()
CALLER["value"] = who("premium-demo")
with change(actor=nobody, module_id="premium-demo") as block:
    CHANGES.append("premium change")
must(CHANGES == ["premium change"] and not ROWS and block.recorded is False and block.row["error"] == "actor_not_allowed", (CHANGES, ROWS, block.row))

# wrong arguments fail before the change runs
fresh()
has_perm()
for kw in ({"action": "custom:operation-failed"}, {"action": "bad action"}, {"failure_reason_code": "Bad Code"}, {"object_type": "Bad Type"}, {"metadata": "x"}):
    try:
        change(**kw)
        raise AssertionError(f"accepted {kw}")
    except audit.AuditContractError:
        pass
must(not ROWS and not CHANGES and Layer.depth == 0, "nothing written, no block left open")

# the helper is asked for the caller with audit.py's own file when the failed row is written (no contextlib frame sits between)
fresh()
CALLER["value"] = who("server-demo")
try:
    with change(actor=nobody, action="deny"):
        raise ValueError("x")
except ValueError:
    pass
must(CALLS and all(Path(c).name == "audit.py" for c in CALLS), CALLS)
must(audit.audited_change.__module__ == "tec_tac.audit" or audit.audited_change.__code__.co_filename.endswith("audit.py"), "lives in audit.py")
must(type(audit.audited_change(actor=holder, module_id="server-demo", action="modify", object_type="widget", object_id="1")).__module__ == audit.__name__, "the block class is in audit.py")

# ---- the capability, through the real capabilities.py
module_state = sys.modules["tec_tac.module_state"]
module_state.ModuleStateError, module_state.version_satisfies = RuntimeError, (lambda *a, **k: True)
import importlib.util

cap_spec = importlib.util.spec_from_file_location("tec_tac.capabilities", ROOT / "framwork" / "tec_tac" / "capabilities.py")
caps = importlib.util.module_from_spec(cap_spec)
sys.modules["tec_tac.capabilities"] = caps
cap_spec.loader.exec_module(caps)
registration = audit.register_core_audit_outcome_capability()
must(registration.id == "core.audit_outcome" and registration.version == "1.0.0" and registration.module_id == "core", registration)
must(tuple(registration.operations) == ("record_outcome", "audited_change"), registration.operations)
must(caps.has_capability("core.audit_outcome") is True and caps.has_capability("core.audit_outcome", version="1.0.0") is True, "has_capability")
must(registration.metadata["requires_framework"] == ">=1.18.65", registration.metadata)
provider = caps.get_capability("core.audit_outcome")
fresh()
has_perm()
r = provider.record_outcome(actor=holder, module_id="server-demo", outcome="success", action="modify", object_type="widget")
must(r["recorded"] is True and len(ROWS) == 1, r)
with provider.audited_change(actor=holder, module_id="server-demo", action="modify", object_type="widget", object_id="1"):
    CHANGES.append("via provider")
must(CHANGES == ["via provider"] and len(ROWS) == 2, (CHANGES, ROWS))
# the provider keeps the frame walk working: a refusal through it is judged by audit.py's own frames
fresh()
CALLER["value"] = who("server-demo")
r = provider.record_outcome(actor=nobody, module_id="server-demo", outcome="refused", action="modify", object_type="widget", reason_code="nope")
must(r["recorded"] is True and ROWS[0]["action"] == "deny", r)
# existing rows and record() are unchanged
fresh()
has_perm()
audit.record(actor=holder, module_id="server-demo", action="modify", object_type="widget", object_id="1", metadata={"k": "v"})
must(ROWS[0]["debug_info"]["metadata"] == {"k": "v"} and ROWS[0]["action"] == "modify", ROWS[0])
print("audit outcome 1.18.65: PASS")
