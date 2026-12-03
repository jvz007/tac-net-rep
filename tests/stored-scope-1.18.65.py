#!/usr/bin/env python3
# ruff: noqa: F821, E402
"""1.18.65 regression: core.stored_scope 1.0.0 (tec_tac/stored_scope.py), the scope check on a module's stored record.

The real stored_scope.py, resources.py and resources_adapter.py run on the in-memory Tactical of tests/resource-alert-template-1.17.17.py
(only Django models are faked, as the other resources tests do). Two clients share a name, and each owns a site called Head Office and an agent
with the same hostname. Covered: a site-grant user is refused the other client's site and agent and allowed its own; a client-only record is
refused for a site-only role and allowed for a whole-client grant; an unrestricted caller passes only when the record exists; a deleted record is
refused for everyone; a stored client id that disagrees with the site's real client is refused; no id, a malformed id and an ambiguous agent id
are refused; no request body value can be an input (the signature has no request parameter); a missing and an out-of-scope record raise the
same error with the same sentence; the real capabilities.py registers core.stored_scope 1.0.0 and has_capability is true. Django is dev-server only.
"""
from __future__ import annotations

import inspect
import pathlib

_here = pathlib.Path(__file__).resolve().parent
_source = (_here / "resource-alert-template-1.17.17.py").read_text(encoding="utf-8")
exec(compile(_source[: _source.index("# ---- harness end")], str(_here / "resource-alert-template-1.17.17.py"), "exec"), globals())
H = globals()

# ---- the harness needs three small things the other resources tests never used: Q with __in, Manager.filter(Q), and agent rows with a hostname
_Manager, Q = H["_Manager"], H["Q"]
_Manager.filter = lambda self, *qs, **kw: self.all().filter(*qs, **kw)


def _matches(self, row):
    def one(key, value):
        if key.endswith("__in"):
            return row.get(key[:-4]) in set(value)
        return row.get(key) == value

    return any(all(one(key, value) for key, value in alt.items()) for alt in self.alternatives)


Q.matches = _matches

# ---- the real capabilities.py (the harness stubbed register_capability), then the real stored_scope.py

mod("tec_tac.module_state", ModuleStateError=RuntimeError, is_enabled=lambda *a, **k: True, version_satisfies=lambda *a, **k: True)
mod("tec_tac.registry", RegistryError=KeyError, get_plugin=lambda *a, **k: (_ for _ in ()).throw(KeyError("none")))
caps = _load("tec_tac.capabilities", "capabilities.py")
stored_scope = _load("tec_tac.stored_scope", "stored_scope.py")

resources, adapter, Site, Client, Agent, User, Role = (H[k] for k in ("resources", "adapter", "Site", "Client", "Agent", "User", "Role"))
reset_tactical = H["reset_tactical"]


def world():
    reset_tactical()
    Client.STORE.clear(), Site.STORE.clear(), Agent.STORE.clear()
    for pk in (1, 2):
        Client.STORE[pk] = {"pk": pk, "name": "Acme", "alert_template_id": None, **H["POLICY_DEFAULTS"]}  # the same name on purpose
    for pk, client_id, name in ((11, 1, "Head Office"), (12, 1, "Warehouse"), (21, 2, "Head Office")):
        Site.STORE[pk] = {"pk": pk, "name": name, "client_id": client_id, "alert_template_id": None, **H["POLICY_DEFAULTS"]}
    Agent.STORE["a-1"] = {"pk": 1, "agent_id": "a-1", "site_id": 11, "hostname": "DESK-01"}
    Agent.STORE["a-2"] = {"pk": 2, "agent_id": "a-2", "site_id": 21, "hostname": "DESK-01"}  # same hostname, other client
    Agent.STORE["a-3"] = {"pk": 3, "agent_id": "a-3", "site_id": 12, "hostname": "DESK-03"}


def ctx(user):
    return resources.user_context(user)


NotFound, Denied = resources.ResourceNotFound, resources.ResourcePermissionDenied
req, allowed, row = stored_scope.require_stored_scope, stored_scope.stored_scope_allowed, stored_scope.require_row_in_scope
world()

site_only = User(Role(sites=[11]))        # a site grant on client A (client 1)
whole_a = User(Role(clients=[1]))         # a whole-client grant on client A
whole_b = User(Role(clients=[2]))
superuser = User(Role(superuser=True), superuser=True)
role_super = User(Role(superuser=True))
empty_role = User(Role())                 # both relations empty: Tactical's own unrestricted rule
no_role = User(None)
installer = User(Role(clients=[1]), installer=True)
service = resources.ResourceAccessContext(service_actor="governance", service_purpose="test", trusted_global=True)


def refused(**kw):
    context = kw.pop("context")
    try:
        req(context=context, **kw)
    except NotFound as exc:
        return exc
    raise AssertionError(f"accepted {kw}")


def ok(context, **kw):
    result = req(context=context, **kw)
    must(isinstance(result, stored_scope.StoredScope), result)
    must(allowed(context=context, **kw) is True, "stored_scope_allowed agrees")
    return result


# ---- a scoped user (site grant on client A): its own site and agent, never the other client's
r = ok(ctx(site_only), site_id=11)
must((r.client_id, r.site_id, r.agent_id) == (1, 11, None), r)
r = ok(ctx(site_only), agent_id="a-1")
must((r.client_id, r.site_id, r.agent_id) == (1, 11, "a-1"), "the client and site come from the database: " + repr(r))
r = ok(ctx(site_only), client_id=1, site_id=11, agent_id="a-1")
must(r == stored_scope.StoredScope(1, 11, "a-1"), r)
ok(ctx(site_only), site_id="11")  # a stored numeric text id is read like the other helpers read it
for kw in ({"site_id": 21}, {"agent_id": "a-2"}, {"site_id": 12}, {"agent_id": "a-3"}, {"site_id": 11, "agent_id": "a-2"}):
    refused(context=ctx(site_only), **kw)
    must(allowed(context=ctx(site_only), **kw) is False, kw)
# the same name and hostname never lets a person into the other client
must(Site.STORE[11]["name"] == Site.STORE[21]["name"] and Agent.STORE["a-1"]["hostname"] == Agent.STORE["a-2"]["hostname"], "the cast shares names")

# ---- a client-only record needs the whole client; a site-only role never holds it
refused(context=ctx(site_only), client_id=1)
refused(context=ctx(site_only), client_id=2)
r = ok(ctx(whole_a), client_id=1)
must((r.client_id, r.site_id, r.agent_id) == (1, None, None), r)
refused(context=ctx(whole_a), client_id=2)
# a whole-client grant holds every site and agent of the client, and none of the other
ok(ctx(whole_a), site_id=11), ok(ctx(whole_a), site_id=12), ok(ctx(whole_a), agent_id="a-1"), ok(ctx(whole_a), agent_id="a-3")
refused(context=ctx(whole_a), site_id=21)
refused(context=ctx(whole_a), agent_id="a-2")
ok(ctx(whole_b), client_id=2), ok(ctx(whole_b), site_id=21)
refused(context=ctx(whole_b), site_id=11)

# ---- unrestricted callers pass only when every named record exists
for context in (ctx(superuser), ctx(role_super), ctx(empty_role), service):
    ok(context, client_id=1), ok(context, client_id=2), ok(context, site_id=21), ok(context, agent_id="a-2")
    ok(context, client_id=1, site_id=11, agent_id="a-1")
    for kw in ({"client_id": 999}, {"site_id": 999}, {"agent_id": "ghost"}, {"client_id": 1, "site_id": 999}, {"site_id": 11, "agent_id": "ghost"}):
        refused(context=context, **kw)
# a record deleted after the row was stored is refused for everyone, the superuser included
del Site.STORE[12], Agent.STORE["a-3"]
for context in (ctx(superuser), ctx(whole_a), service):
    refused(context=context, site_id=12)
    refused(context=context, agent_id="a-3")
del Client.STORE[2]
refused(context=ctx(superuser), client_id=2)
refused(context=ctx(whole_b), client_id=2)
world()

# ---- a stored client id that disagrees with the real client of the site or the agent is refused (even for a superuser)
for context in (ctx(superuser), ctx(whole_a), ctx(site_only), service):
    refused(context=context, client_id=2, site_id=11)
    refused(context=context, client_id=1, site_id=21)
    refused(context=context, client_id=2, agent_id="a-1")
    refused(context=context, site_id=21, agent_id="a-1")  # an endpoint that is not at the stored site
ok(ctx(whole_a), client_id=1, site_id=11)

# ---- no id, a malformed id, no role, an installer user
for context in (ctx(superuser), ctx(whole_a), service):
    refused(context=context)
    refused(context=context, client_id=None, site_id=None, agent_id=None)
for bad in ("x", "", " 1", "1 ", "1;drop", "1.5", "-1", "0", 0, -1, True, False, 1.5, [], {}, 2**63, "9" * 30, "١"):
    for key in ("client_id", "site_id"):
        refused(context=ctx(superuser), **{key: bad})
        refused(context=ctx(whole_a), **{key: bad})
for bad in ("", "bad id!", "a" * 81, "a/b", 5, True, [], "../x", "a-1 "):
    refused(context=ctx(superuser), agent_id=bad)
refused(context=ctx(no_role), site_id=11), refused(context=ctx(no_role), client_id=1)
refused(context=ctx(installer), client_id=1), refused(context=ctx(installer), site_id=11)

# ---- an ambiguous endpoint id: "3" is one agent's number and another's agent_id
Agent.STORE["3"] = {"pk": 7, "agent_id": "3", "site_id": 11, "hostname": "DESK-AMBIG"}
Agent.STORE["a-3"] = {"pk": 3, "agent_id": "a-3", "site_id": 12, "hostname": "DESK-03"}
refused(context=ctx(superuser), agent_id="3")
refused(context=ctx(whole_a), agent_id="3")
ok(ctx(superuser), agent_id="a-3")  # the canonical id is never ambiguous
world()

# ---- a lookup error is a refusal, with the same sentence
good = refused(context=ctx(whole_a), site_id=21)
orig = Site.objects.filter
Site.objects.filter = lambda **kw: (_ for _ in ()).throw(RuntimeError("database is down: secret-dsn"))
try:
    broken = refused(context=ctx(superuser), site_id=11)
    must(str(broken) == str(good) and "secret-dsn" not in str(broken) and broken.__cause__ is None, "a fault leaks nothing")
    must(allowed(context=ctx(superuser), site_id=11) is False, "allowed() is False on a fault")
finally:
    Site.objects.filter = orig
ok(ctx(superuser), site_id=11)

# ---- one sentence, one error type, for a missing and for an out-of-scope record
missing, outside, malformed, none_given = (
    refused(context=ctx(site_only), site_id=999), refused(context=ctx(site_only), site_id=21),
    refused(context=ctx(site_only), site_id="zzz"), refused(context=ctx(site_only)),
)
must(type(missing) is type(outside) is NotFound, "one error type")
must(str(missing) == str(outside) == str(malformed) == str(none_given) == "That record was not found.", (missing, outside))
must(missing.code == outside.code == "resource_not_found", "one code")
a, b = refused(context=ctx(site_only), agent_id="ghost"), refused(context=ctx(site_only), agent_id="a-2")
must(str(a) == str(b) == str(missing), "the same for an endpoint")
must(str(refused(context=ctx(superuser), site_id=999)) == str(missing), "the same for an unrestricted caller")

# ---- the caller must be signed in, or a global service context
anon = User(Role(clients=[1]))
anon.is_authenticated = False
for call in (lambda: req(context=resources.ResourceAccessContext(user=anon), site_id=11),
             lambda: req(context=resources.ResourceAccessContext(service_actor="x", service_purpose="y", trusted_global=False), site_id=11),
             lambda: req(context=resources.ResourceAccessContext(), site_id=11),
             lambda: req(context=None, site_id=11), lambda: req(context=object(), site_id=11)):
    try:
        call()
    except Denied:
        pass
    else:
        raise AssertionError("a caller that is not signed in was accepted")
must(allowed(context=resources.ResourceAccessContext(user=anon), site_id=11) is False and allowed(context=None, site_id=11) is False, "allowed() is False, no raise")

# ---- a request body is never an input
for fn in (req, allowed, row):
    params = inspect.signature(fn).parameters
    must(not {"request", "body", "data", "payload"} & set(params), (fn.__name__, list(params)))
must(set(inspect.signature(req).parameters) == {"context", "client_id", "site_id", "agent_id"}, list(inspect.signature(req).parameters))
for name, p in inspect.signature(req).parameters.items():
    must(p.kind is inspect.Parameter.KEYWORD_ONLY, name)

# ---- the row form: an object or a dict, with names for the three attributes
class StoredRow:
    def __init__(self, **kw):
        self.__dict__.update(kw)


for stored in (StoredRow(client_id=1, site_id=11, agent_id=None), {"client_id": 1, "site_id": 11}, {"site_id": 11}):
    must(row(stored, context=ctx(site_only)) .site_id == 11, stored)
    refused_row = None
for stored in (StoredRow(client_id=2, site_id=11), {"client_id": 1, "site_id": 21}, StoredRow(site_id=21), {"agent_id": "a-2"}, {}, StoredRow()):
    try:
        row(stored, context=ctx(site_only))
    except NotFound:
        pass
    else:
        raise AssertionError(f"row accepted {stored!r}")
must(row({"customer": 1, "location": 11}, context=ctx(site_only), client_id_attr="customer", site_id_attr="location").site_id == 11, "custom names")
must(row({"customer": 1, "site_id": 21}, context=ctx(whole_a), client_id_attr="customer", site_id_attr=None).client_id == 1, "None skips an attribute")
must(row({"client_id": 1, "site_id": "", "agent_id": ""}, context=ctx(whole_a)).site_id is None, "an empty value counts as not named")
try:
    row({"client_id": 1, "site_id": 11}, context=resources.ResourceAccessContext(user=anon))
    raise AssertionError("anonymous row accepted")
except Denied:
    pass

# ---- the capability, through the real capabilities.py
registration = stored_scope.register_core_stored_scope_capability()
must(registration.id == "core.stored_scope" and registration.version == "1.0.0" and registration.module_id == "core", registration)
must(tuple(registration.operations) == ("require_stored_scope", "stored_scope_allowed", "require_row_in_scope"), registration.operations)
must(caps.has_capability("core.stored_scope") is True and caps.has_capability("core.stored_scope", version="1.0.0") is True, "has_capability")
provider = caps.get_capability("core.stored_scope")
must(callable(getattr(provider, "require_stored_scope", None)), provider)
must(registration.metadata["requires_framework"] == ">=1.18.65", registration.metadata)
must(resources.CONTRACT_VERSION == "1.13.0", "core.resources stays at 1.13.0")
print("stored scope 1.18.65: PASS")
