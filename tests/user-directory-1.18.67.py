#!/usr/bin/env python3
# ruff: noqa: F821, E402
"""1.18.67 regression: core.user_directory 1.0.0 (tec_tac/user_directory.py), the people directory for modules.

The real user_directory.py, resources.py and capabilities.py run on the in-memory harness of tests/resource-alert-template-1.17.17.py.
Only Django's user table, the caller-identity walk and the permission registry are faked (Django is dev-server only). The fake user table
holds fields the directory must never return (password, email, TOTP key, last login address) so a leak shows up as an extra key.
Covered: the caller rule (hadedaremote passes; another verified module and an unidentifiable caller are refused); the two authority paths
(a person who holds the caller's own registered permission, or the caller's own trusted global service context); a Core permission, another
module's permission, an unregistered string and a missing permission are refused; a non-global service context, a service actor naming
another module and an unauthenticated user are refused; inactive, installer, agent and dashboard-blocked people never appear;
paging (150 people give 100 rows and has_more, a page size of 500 is clamped, the last page has has_more false); search is case-insensitive over
username, first and last name; ids (101 ids, a text id and a bool are InvalidInput); exactly the eight row keys; one query for the people read with the role
name in it (the person path adds a few small authority reads before it, counted in the 1.18.68 test); a fault in the registry or the database refuses and returns no rows; the real capabilities.py registers core.user_directory (1.0.1 since 1.18.68, the 1.18.68 test checks the number);
contracts.py lists the three operations and says people are not client-scoped.
"""
from __future__ import annotations

import inspect
import pathlib
from types import SimpleNamespace

_here = pathlib.Path(__file__).resolve().parent
_source = (_here / "resource-alert-template-1.17.17.py").read_text(encoding="utf-8")
exec(compile(_source[: _source.index("# ---- harness end")], str(_here / "resource-alert-template-1.17.17.py"), "exec"), globals())
H = globals()
resources = H["resources"]

# ---- fakes: the user table (counts queries), Q with icontains, the caller walk, the permission registry
STATE = {"queries": 0, "caller": "hadedaremote", "registered": {"hadedaremote.manage", "hadedaremote.view", "communicator.manage", "core.users.manage"},
         "registry_boom": False, "db_boom": False}
OTHER_FIELDS = ("password", "email", "totp_key", "last_login_ip")


class FQ:
    def __init__(self, **kw):
        self.alts = [dict(kw)]

    def __or__(self, other):
        joined = FQ()
        joined.alts = self.alts + other.alts
        return joined

    def matches(self, row):
        return any(all(str(value).lower() in str(row.get(key[:-len("__icontains")]) or "").lower() for key, value in alt.items()) for alt in self.alts)


class Rows:
    def __init__(self, rows, fields=None, window=None, order=None):
        self.rows, self.fields, self.window, self.order = rows, fields, window, order

    def filter(self, *qs, **kw):
        keep = []
        for row in self.rows:
            ok = all(q.matches(row) for q in qs)
            for key, value in kw.items():
                if key == "agent__isnull":
                    ok = ok and ((row.get("agent_id") is None) == value)
                elif key == "pk__in":
                    ok = ok and row["id"] in set(value)
                elif key == "pk":
                    ok = ok and row["id"] == value
                else:
                    ok = ok and row.get(key) == value
            if ok:
                keep.append(row)
        return Rows(keep, self.fields, self.window, self.order)

    def order_by(self, *names):
        return Rows(sorted(self.rows, key=lambda r: tuple(r[n] for n in names)), self.fields, self.window, names)

    def values(self, *names):
        return Rows(self.rows, names, self.window, self.order)

    def __getitem__(self, item):
        assert isinstance(item, slice)
        return Rows(self.rows, self.fields, item, self.order)

    def __iter__(self):
        STATE["queries"] += 1
        if STATE["db_boom"]:
            raise RuntimeError("database is down: secret-dsn")
        rows = self.rows[self.window] if self.window is not None else self.rows
        for row in rows:
            yield {name: row[name.replace("role__name", "role_name")] for name in self.fields}


PEOPLE = []


def person(pk, username, first="", last="", *, role=(7, "Technician"), active=True, installer=False, agent=None, blocked=False):
    return {"id": pk, "username": username, "first_name": first, "last_name": last, "role_id": role[0], "role_name": role[1], "is_active": active,
            "is_installer_user": installer, "agent_id": agent, "block_dashboard_login": blocked, "password": "pbkdf2$secret", "email": f"{username}@example.test",
            "totp_key": "SECRETKEY", "last_login_ip": "10.0.0.9"}


def get_user_model():
    class _Model:
        class objects:
            @staticmethod
            def filter(*qs, **kw):
                return Rows(list(PEOPLE)).filter(*qs, **kw)

    return _Model


mod("django.contrib.auth", get_user_model=get_user_model)
mod("django.db.models", Q=FQ)


def _registered():
    if STATE["registry_boom"]:
        raise RuntimeError("registry is down: secret-path")
    return frozenset(STATE["registered"])


def _has(user, code):
    if STATE["registry_boom"]:
        raise RuntimeError("registry is down: secret-path")
    return bool(user.is_superuser) or code in user.perms


# 1.18.68: the person path also asks Tactical's can_list_accounts; this 1.18.67 test grants it to everyone, the 1.18.68 test covers the refusal
mod("tec_tac.rbac", registered_permissions=_registered, has_extension_permission=_has, has_tactical_permission=lambda user, flag: True)
mod("tec_tac.caller_identity", calling_module_for_core_provider=lambda **kw: SimpleNamespace(module_id=STATE["caller"]) if STATE["caller"] else None)
mod("tec_tac.module_state", ModuleStateError=RuntimeError, is_enabled=lambda *a, **k: True, version_satisfies=lambda *a, **k: True)
mod("tec_tac.registry", RegistryError=KeyError, get_plugin=lambda *a, **k: (_ for _ in ()).throw(KeyError("none")))
caps = _load("tec_tac.capabilities", "capabilities.py")
ud = _load("tec_tac.user_directory", "user_directory.py")


class Human:
    is_authenticated = True
    is_superuser = False
    is_active = True
    is_installer_user = False

    def __init__(self, *perms, superuser=False, active=True, installer=False, authenticated=True):
        self.perms, self.is_superuser, self.is_active, self.is_installer_user, self.is_authenticated = set(perms), superuser, active, installer, authenticated


def ctx(user):
    return resources.ResourceAccessContext(user=user)


def world(extra=0):
    PEOPLE.clear()
    PEOPLE.extend([
        person(1, "alice", "Alice", "Zulu"), person(2, "bob", "Bob", "Smith"), person(3, "carol", "", "", role=(8, "Admin")),
        person(4, "dormant", active=False), person(5, "setup", installer=True), person(6, "agentuser", agent=77), person(7, "blocked", blocked=True),
        person(8, "Dave_100%", "Dave", "Under_score"),
    ])
    for n in range(extra):
        PEOPLE.append(person(100 + n, f"bulk{n:03d}", "Bulk", f"Person{n}"))
    STATE.update(queries=0, caller="hadedaremote", registry_boom=False, db_boom=False)


def refused(call, error, label=""):
    try:
        call()
    except error as exc:
        must(isinstance(exc, ud.UserDirectoryError) and exc.code, label)
        return exc
    raise AssertionError(f"accepted: {label}")


holder = Human("hadedaremote.manage")
PERM = "hadedaremote.manage"
world()

# ---- an allowed person lists people; rows have exactly the eight fields
out = ud.search_people(context=ctx(holder), permission=PERM)
must(set(out) == {"data", "page", "page_size", "has_more"} and out["page"] == 1 and out["page_size"] == 100 and out["has_more"] is False, out)
names = [r["username"] for r in out["data"]]
must(names == ["alice", "bob", "carol", "Dave_100%"] or names == sorted(names), names)
for hidden in ("dormant", "setup", "agentuser", "blocked"):
    must(hidden not in names, f"{hidden} must never be listed")
for r in out["data"]:
    must(tuple(r) == ud.ROW_FIELDS and set(r) == {"id", "username", "first_name", "last_name", "display_name", "role_id", "role_name", "active"}, r)
    must(r["active"] is True and not (set(OTHER_FIELDS) & set(r)), r)
    must("pbkdf2" not in repr(r) and "SECRETKEY" not in repr(r) and "example.test" not in repr(r) and "10.0.0.9" not in repr(r), "no secret in a row")
by_name = {r["username"]: r for r in out["data"]}
must(by_name["alice"]["display_name"] == "Alice Zulu" and by_name["carol"]["display_name"] == "carol", "display name is the full name, else the username")
must((by_name["carol"]["role_id"], by_name["carol"]["role_name"]) == (8, "Admin"), by_name["carol"])
long_name = person(50, "x" * 150, "F" * 150, "L" * 150)
PEOPLE.append(long_name)
must(max(len(r["display_name"]) for r in ud.search_people(context=ctx(holder), permission=PERM)["data"]) <= 200, "display name is capped")
world()

# ---- the caller rule
for caller in ("communicator", "scoutdns", "core", "userinvite", None):
    STATE["caller"] = caller
    for call in (lambda: ud.search_people(context=ctx(holder), permission=PERM), lambda: ud.get_person(1, context=ctx(holder), permission=PERM),
                 lambda: ud.get_people([1], context=ctx(holder), permission=PERM)):
        e = refused(call, ud.CallerNotAllowed, f"caller {caller}")
        must("hadedaremote" not in str(e) and "communicator" not in str(e), "the refusal does not name the list")
STATE["caller"] = "hadedaremote"
must(ud.CALLERS == ("hadedaremote",), ud.CALLERS)

# ---- authority: the person path
refused(lambda: ud.search_people(context=ctx(Human()), permission=PERM), ud.DirectoryPermissionDenied, "person without the permission")
refused(lambda: ud.search_people(context=ctx(holder)), ud.DirectoryPermissionDenied, "no permission named")
for bad in ("communicator.manage", "core.users.manage", "hadedaremote.unregistered", "", None, 5, "hadedaremote", "Hadedaremote.manage", "hadedaremotex.manage"):
    refused(lambda bad=bad: ud.search_people(context=ctx(Human("communicator.manage", "core.users.manage", "hadedaremote.unregistered", "hadedaremote.manage")),
                                             permission=bad), ud.DirectoryPermissionDenied, f"permission {bad!r}")
must(ud.search_people(context=ctx(Human(superuser=True)), permission="hadedaremote.view")["data"], "an effective superuser passes through the permission check")
refused(lambda: ud.search_people(context=ctx(Human(superuser=True)), permission="hadedaremote.view-not-registered"), ud.DirectoryPermissionDenied, "superuser, unregistered")
refused(lambda: ud.search_people(context=ctx(Human("hadedaremote.manage", authenticated=False)), permission=PERM), ud.DirectoryPermissionDenied, "unauthenticated")
refused(lambda: ud.search_people(context=ctx(Human("hadedaremote.manage", active=False)), permission=PERM), ud.DirectoryPermissionDenied, "inactive caller")
refused(lambda: ud.search_people(context=ctx(Human("hadedaremote.manage", installer=True)), permission=PERM), ud.DirectoryPermissionDenied, "installer caller")
for bad_ctx in (None, object(), resources.ResourceAccessContext(), {"user": holder}):
    refused(lambda bad_ctx=bad_ctx: ud.search_people(context=bad_ctx, permission=PERM), ud.DirectoryPermissionDenied, f"context {bad_ctx!r}")

# ---- authority: the module's own trusted global service context, and nothing else
service = resources.ResourceAccessContext(service_actor="hadedaremote", service_purpose="schedule", trusted_global=True)
must(ud.search_people(context=service)["data"], "a trusted global service context of the caller passes without a permission")
must(ud.get_person(1, context=service)["username"] == "alice" and ud.get_people([1, 2], context=service), "service path, the other two calls")
refused(lambda: ud.search_people(context=resources.ResourceAccessContext(service_actor="hadedaremote", service_purpose="x", trusted_global=False)),
        ud.DirectoryPermissionDenied, "non-global service context")
refused(lambda: ud.search_people(context=resources.ResourceAccessContext(service_actor="communicator", service_purpose="x", trusted_global=True)),
        ud.DirectoryPermissionDenied, "service actor naming another module")
STATE["caller"] = "communicator"
refused(lambda: ud.search_people(context=service), ud.CallerNotAllowed, "a hadedaremote service context used by another caller")
STATE["caller"] = "hadedaremote"

# ---- population: inactive, installer, agent and blocked people never appear anywhere
for pk in (4, 5, 6, 7):
    refused(lambda pk=pk: ud.get_person(pk, context=ctx(holder), permission=PERM), ud.PersonNotFound, f"get_person {pk}")
refused(lambda: ud.get_person(999, context=ctx(holder), permission=PERM), ud.PersonNotFound, "missing person")
a = refused(lambda: ud.get_person(4, context=ctx(holder), permission=PERM), ud.PersonNotFound)
b = refused(lambda: ud.get_person(999, context=ctx(holder), permission=PERM), ud.PersonNotFound)
must(str(a) == str(b) == "That person was not found.", "one sentence for every not-found reason")
got = ud.get_people([1, 4, 5, 6, 7, 999, 2], context=ctx(holder), permission=PERM)
must([r["id"] for r in got] == [1, 2], got)
must(ud.get_person(1, context=ctx(holder), permission=PERM)["role_name"] == "Technician", "get_person")
must(ud.get_people([2, 2, 1, 1], context=ctx(holder), permission=PERM) == ud.get_people([1, 2], context=ctx(holder), permission=PERM), "ids are deduplicated and ordered by id")
must(ud.get_people([], context=ctx(holder), permission=PERM) == [], "no ids, no rows")

# ---- paging: 150 matching people give 100 rows and has_more; 500 is clamped; the last page ends
world(extra=150)
out = ud.search_people(context=ctx(holder), permission=PERM, search="bulk")
must(len(out["data"]) == 100 and out["has_more"] is True and out["page_size"] == 100, (len(out["data"]), out["has_more"]))
out500 = ud.search_people(context=ctx(holder), permission=PERM, search="bulk", page_size=500)
must(len(out500["data"]) == 100 and out500["page_size"] == 100 and out500["has_more"] is True, "page size 500 is clamped to 100")
page2 = ud.search_people(context=ctx(holder), permission=PERM, search="bulk", page=2)
must(len(page2["data"]) == 50 and page2["has_more"] is False and page2["page"] == 2, page2)
must({r["id"] for r in out["data"]}.isdisjoint({r["id"] for r in page2["data"]}), "pages do not overlap")
must([r["username"] for r in out["data"]] == sorted(r["username"] for r in out["data"]), "ordered by username")
small = ud.search_people(context=ctx(holder), permission=PERM, search="bulk", page_size=0)
must(small["page_size"] == 1 and len(small["data"]) == 1 and small["has_more"] is True, "page size 0 is clamped to 1")
exact = ud.search_people(context=ctx(holder), permission=PERM, search="bulk", page_size=150)
must(len(exact["data"]) == 100, "never more than 100 rows")
for bad in ({"page": 0}, {"page": -1}, {"page": True}, {"page": "1"}, {"page": 10001}, {"page_size": "10"}, {"page_size": True}, {"page_size": 1.5}):
    refused(lambda bad=bad: ud.search_people(context=ctx(holder), permission=PERM, **bad), ud.InvalidInput, f"paging {bad}")

# ---- ids
refused(lambda: ud.get_people(list(range(1, 102)), context=ctx(holder), permission=PERM), ud.InvalidInput, "101 ids")
must(ud.get_people(list(range(1, 101)), context=ctx(holder), permission=PERM) is not None, "100 ids pass")
for bad in (["1"], [True], [0], [-1], [1.5], [None], "12", {"a": 1}, 5, [2**63]):
    refused(lambda bad=bad: ud.get_people(bad, context=ctx(holder), permission=PERM), ud.InvalidInput, f"ids {bad!r}")
for bad in ("1", True, 0, -1, 1.5, None):
    refused(lambda bad=bad: ud.get_person(bad, context=ctx(holder), permission=PERM), ud.InvalidInput, f"person id {bad!r}")

# ---- search: case-insensitive over username, first and last name; % and _ are plain text
world()
for term, expect in (("ALICE", {1}), ("zulu", {1}), ("bOb", {2}), ("smith", {2}), ("  carol  ", {3}), ("dave", {8}), ("under_", {8}), ("nobody", set())):
    must({r["id"] for r in ud.search_people(context=ctx(holder), permission=PERM, search=term)["data"]} == expect, term)
for term in ("%", "_", "a%e", "d_ve"):
    got_ids = {r["id"] for r in ud.search_people(context=ctx(holder), permission=PERM, search=term)["data"]}
    must(got_ids <= {8} and (term not in ("a%e", "d_ve") or not got_ids), (term, got_ids))
must("icontains" in inspect.getsource(ud.search_people) and "regex" not in inspect.getsource(ud) and "raw(" not in inspect.getsource(ud), "ORM icontains only")
for bad in ("x" * 101, "a\nb", "a\x00b", "tab\there", "bell\x07", "del\x7f"):
    refused(lambda bad=bad: ud.search_people(context=ctx(holder), permission=PERM, search=bad), ud.InvalidInput, f"search {bad!r}")
refused(lambda: ud.search_people(context=ctx(holder), permission=PERM, search=5), ud.InvalidInput, "search not text")
must(len(ud.search_people(context=ctx(holder), permission=PERM, search="x" * 100)["data"]) == 0, "100 characters is allowed")
must(len(ud.search_people(context=ctx(holder), permission=PERM, search=None)["data"]) == 4, "no search lists everyone eligible")

# ---- one query for the people read, the role name included
for call in (lambda: ud.search_people(context=ctx(holder), permission=PERM), lambda: ud.search_people(context=ctx(holder), permission=PERM, search="a"),
             lambda: ud.get_person(1, context=ctx(holder), permission=PERM), lambda: ud.get_people([1, 2, 3], context=ctx(holder), permission=PERM),
             lambda: ud.search_people(context=service)):
    STATE["queries"] = 0
    call()
    must(STATE["queries"] == 1, f"one query, saw {STATE['queries']}")
STATE["queries"] = 0
refused(lambda: ud.get_person(999, context=ctx(holder), permission=PERM), ud.PersonNotFound)
must(STATE["queries"] == 1, "a missing person is one query too")
STATE["queries"] = 0
refused(lambda: ud.search_people(context=ctx(Human()), permission=PERM), ud.DirectoryPermissionDenied)
refused(lambda: ud.get_people(list(range(1, 150)), context=ctx(holder), permission=PERM), ud.InvalidInput)
must(STATE["queries"] == 0, "a refused call reads nothing")

# ---- a fault refuses and returns no rows, and leaks nothing
STATE["registry_boom"] = True
e = refused(lambda: ud.search_people(context=ctx(holder), permission=PERM), ud.DirectoryPermissionDenied, "registry fault")
must("secret-path" not in str(e) and e.__cause__ is None, "nothing about the fault is returned")
refused(lambda: ud.get_person(1, context=ctx(holder), permission=PERM), ud.DirectoryPermissionDenied, "registry fault, get_person")
refused(lambda: ud.get_people([1], context=ctx(holder), permission=PERM), ud.DirectoryPermissionDenied, "registry fault, get_people")
must(ud.search_people(context=service)["data"], "the service path never reads the registry")
STATE["registry_boom"] = False
STATE["db_boom"] = True
for call in (lambda: ud.search_people(context=ctx(holder), permission=PERM), lambda: ud.get_person(1, context=ctx(holder), permission=PERM),
             lambda: ud.get_people([1], context=ctx(holder), permission=PERM)):
    e = refused(call, ud.DirectoryUnavailable, "database fault")
    must("secret-dsn" not in str(e) and e.__cause__ is None, "nothing about the fault is returned")
STATE["db_boom"] = False
must(ud.search_people(context=ctx(holder), permission=PERM)["data"], "works again after the fault")

# ---- signatures: keyword-only context, no request parameter
for fn in (ud.search_people, ud.get_person, ud.get_people):
    params = inspect.signature(fn).parameters
    must(params["context"].kind is inspect.Parameter.KEYWORD_ONLY and params["permission"].kind is inspect.Parameter.KEYWORD_ONLY, fn.__name__)
    must(not {"request", "body", "caller", "caller_id", "module_id"} & set(params), "the module cannot name its own identity: " + fn.__name__)

# ---- the real capabilities.py registers core.user_directory
ud.register_core_user_directory_capability()
must(caps.has_capability("core.user_directory"), "has_capability is true")
meta = ud.user_directory_contract_metadata()
must(meta["id"] == "core.user_directory" and meta["version"] == "1.0.1" and meta["requires_framework"] == ">=1.18.67", meta)
must(meta["callers"] == ["hadedaremote"] and meta["operations"] == ["search_people", "get_person", "get_people"] and meta["row_fields"] == list(ud.ROW_FIELDS), meta)
must({"limits", "errors"} <= set(meta) and meta["limits"]["page_size"] == 100 and meta["limits"]["ids_per_call"] == 100, meta)

# ---- contracts.py, apps.py and the docs
ROOT = pathlib.Path(__file__).resolve().parents[1]
contracts_text = (PKG / "contracts.py").read_text(encoding="utf-8")
for name in ("search_people", "get_person", "get_people"):
    must(f'"import_path": "tec_tac.user_directory",\n        "name": "{name}"' in contracts_text.replace("\r\n", "\n"), name)
must(contracts_text.count('"area": "user-directory"') == 3, "three operation entries")
must("People are not client-scoped in Core today" in contracts_text, "the contract says people are not client-scoped")
must("core.user_directory 1.0.1 (tec_tac.user_directory" in contracts_text, "the shared helpers note names it")
apps_text = (PKG / "apps.py").read_text(encoding="utf-8")
must("register_core_user_directory_capability()" in apps_text and "core.user_directory capability could not be registered" in apps_text, "apps.py registers it in its own try block")
doc = (ROOT / "docs" / "user-directory.md").read_text(encoding="utf-8")
for needle in ("core.user_directory", ">=1.18.67", "not client-scoped", "hadedaremote", "search_people", "get_person", "get_people"):
    must(needle in doc, needle)
must("core.user_directory" in (ROOT / "docs" / "capabilities.md").read_text(encoding="utf-8"), "docs/capabilities.md")
print("user directory 1.18.67: PASS")
