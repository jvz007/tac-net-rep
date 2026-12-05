#!/usr/bin/env python3
# ruff: noqa: F821
"""1.18.68 regression: core.user_directory 1.0.1. The person path also needs Tactical's can_list_accounts (fail closed).

Built on the harness of tests/user-directory-1.18.67.py (real user_directory.py, resources.py and capabilities.py on the in-memory
harness; only the user table, the caller walk and the permission registry are faked). ``tec_tac.rbac.has_tactical_permission`` is faked
from FLAG_STATE["flags"], the set of Tactical flags granted to a person; an effective superuser passes it, as the real function does.
Covered: a holder of hadedaremote.manage without can_list_accounts is refused (code directory_permission_required) by search_people,
get_person and get_people and the user table is not read; with the flag the same person passes; an effective superuser passes; a person
with the flag but without the module permission, or with a Core or another module's permission plus the flag, is refused; a fault in the
Tactical lookup refuses (fail closed) and leaks nothing; the audited global service context passes without the flag and asks nothing;
another module's or a non-global service context is still refused; the flag is asked with the exact string can_list_accounts; the
capability is 1.0.1; the wording says "one query for the people read" and no longer "one query per call".
"""
from __future__ import annotations

import pathlib
import sys

_here = pathlib.Path(__file__).resolve().parent
_prefix = (_here / "user-directory-1.18.67.py").read_text(encoding="utf-8")
exec(compile(_prefix[: _prefix.index("# ---- an allowed person lists people")], str(_here / "user-directory-1.18.67.py"), "exec"), globals())

FLAG_STATE = {"flags": set(), "asked": [], "boom": False}


def _tactical(user, flag):
    FLAG_STATE["asked"].append(flag)
    if FLAG_STATE["boom"]:
        raise RuntimeError("tactical lookup is down: secret-role-table")
    return bool(user.is_superuser) or flag in FLAG_STATE["flags"]


sys.modules["tec_tac.rbac"].has_tactical_permission = _tactical


def grant(*flags):
    FLAG_STATE.update(flags=set(flags), asked=[], boom=False)


CALLS = {
    "search_people": lambda user: ud.search_people(context=ctx(user), permission=PERM),
    "get_person": lambda user: ud.get_person(1, context=ctx(user), permission=PERM),
    "get_people": lambda user: ud.get_people([1, 2], context=ctx(user), permission=PERM),
}

# ---- module permission but no can_list_accounts: refused by all three operations, nothing is read
for name, call in CALLS.items():
    grant()
    STATE["queries"] = 0
    e = refused(lambda call=call: call(holder), ud.DirectoryPermissionDenied, f"{name} without can_list_accounts")
    must(e.code == "directory_permission_required", e.code)
    must(STATE["queries"] == 0, f"{name}: a refused call reads nothing")
    must("can_list_accounts" not in str(e) and "hadedaremote" not in str(e), "the message names neither the flag nor the caller list")
    must("list accounts" in str(e), "the message says the person needs permission to list accounts")
    grant("can_manage_accounts", "can_view_core_settings")
    refused(lambda call=call: call(holder), ud.DirectoryPermissionDenied, f"{name} with other Tactical flags only")

# ---- with the flag the same person passes, and the flag is asked with its exact name
for name, call in CALLS.items():
    grant("can_list_accounts")
    STATE["queries"] = 0
    must(call(holder), f"{name} passes with can_list_accounts")
    must(FLAG_STATE["asked"] == ["can_list_accounts"], FLAG_STATE["asked"])
    must(STATE["queries"] == 1, f"{name}: one query for the people read, saw {STATE['queries']}")

# ---- an effective superuser passes
grant()
must(ud.search_people(context=ctx(Human(superuser=True)), permission="hadedaremote.view")["data"], "an effective superuser passes both checks")

# ---- the flag alone is not enough
grant("can_list_accounts")
refused(lambda: ud.search_people(context=ctx(Human()), permission=PERM), ud.DirectoryPermissionDenied, "flag without the module permission")
for bad in ("core.users.manage", "communicator.manage"):
    refused(lambda bad=bad: ud.search_people(context=ctx(Human(bad, "hadedaremote.manage")), permission=bad), ud.DirectoryPermissionDenied, f"permission {bad} plus the flag")
refused(lambda: ud.search_people(context=ctx(Human("communicator.manage")), permission=PERM), ud.DirectoryPermissionDenied, "another module's permission plus the flag")
refused(lambda: ud.search_people(context=ctx(Human("hadedaremote.manage", installer=True)), permission=PERM), ud.DirectoryPermissionDenied, "installer plus the flag")

# ---- a fault in the Tactical lookup fails closed and leaks nothing
for name, call in CALLS.items():
    grant("can_list_accounts")
    FLAG_STATE["boom"] = True
    STATE["queries"] = 0
    e = refused(lambda call=call: call(holder), ud.DirectoryPermissionDenied, f"{name} with a Tactical lookup fault")
    must("secret-role-table" not in str(e) and e.__cause__ is None and STATE["queries"] == 0, "nothing leaks and nothing is read")
FLAG_STATE["boom"] = False

# ---- the audited service context needs no flag and asks nothing; others are still refused
grant()
service = resources.ResourceAccessContext(service_actor="hadedaremote", service_purpose="schedule", trusted_global=True)
must(ud.search_people(context=service)["data"] and ud.get_person(1, context=service) and ud.get_people([1], context=service), "service path passes without the flag")
must(FLAG_STATE["asked"] == [], "the service path never asks Tactical's flag")
refused(lambda: ud.search_people(context=resources.ResourceAccessContext(service_actor="communicator", service_purpose="x", trusted_global=True)),
        ud.DirectoryPermissionDenied, "another module's service context")
refused(lambda: ud.search_people(context=resources.ResourceAccessContext(service_actor="hadedaremote", service_purpose="x", trusted_global=False)),
        ud.DirectoryPermissionDenied, "non-global service context")

# ---- capability, contract text and wording
ud.register_core_user_directory_capability()
meta = ud.user_directory_contract_metadata()
must(ud.CAPABILITY_VERSION == "1.0.1" and meta["version"] == "1.0.1" and meta["requires_framework"] == ">=1.18.67", meta)
must("can_list_accounts" in meta["notes"] and "one query for the people read" in meta["notes"], meta["notes"])
ROOT = pathlib.Path(__file__).resolve().parents[1]
contracts_text = (PKG / "contracts.py").read_text(encoding="utf-8")
doc = (ROOT / "docs" / "user-directory.md").read_text(encoding="utf-8")
source = (PKG / "user_directory.py").read_text(encoding="utf-8")
must(contracts_text.count("can_list_accounts permission (an effective superuser passes both)") == 3, "three contract entries name the new rule")
must(contracts_text.count("capability core.user_directory 1.0.1;") == 3 and "capability core.user_directory 1.0.0;" not in contracts_text, "contract versions")
for label, text in (("contracts.py", contracts_text), ("docs", doc), ("source", source), ("metadata", meta["notes"])):
    must("one query per call" not in text and "Every call is one" not in text and "Each call is one query" not in text, f"{label}: old query wording")
must("one query for the people read" in contracts_text and "one query for the people read" in meta["notes"], "new wording in contract and metadata")
must("one database query" in doc and "one database query" in source, "docs and source say the people read is one query")
must("can_list_accounts" in doc and "1.0.1" in doc, "docs name the flag and the version")
old_test = (ROOT / "tests" / "user-directory-1.18.67.py").read_text(encoding="utf-8")
must("one query per call" not in old_test, "the 1.18.67 test docstring uses the new wording")
must((PKG / "tests" / "test_user_directory_db.py").is_file(), "the Django TestCase exists")
print("user directory 1.18.68: PASS")
