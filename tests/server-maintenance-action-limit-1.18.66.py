#!/usr/bin/env python3
"""Regression: Core 1.18.66 raises the per-module cap on manifest ``server_maintenance_actions`` from 16 to 32.

The cap is enforced twice: registry.py (at install) and the root helper (it re-checks the installed manifest). Both numbers must
agree, and every other rule stays: this test keeps the bad-entry refusals next to a long manifest. Loads the stubs the 1.17.17 test uses.
"""
from __future__ import annotations

import json
import sys
import tempfile
import types
from pathlib import Path

sys.dont_write_bytecode = True
HARNESS = Path(__file__).resolve().parent / "module-replacement-helper-handback-1.17.12.py"
_source = HARNESS.read_text(encoding="utf-8")
G = {"__name__": "stubs", "__file__": str(HARNESS)}
exec(compile(_source[: _source.index("# ------------------------------------------------------------------------------------------ CQ32: enable switches the replacement off")], str(HARNESS), "exec"), G)
must, ROOT = G["must"], G["ROOT"]
sys.modules.setdefault("grp", types.ModuleType("grp"))
from tec_tac import registry

HELPER = ROOT / "scripts" / "server-maintenance-helper.py"
sm = types.ModuleType("sm_helper_limit")
sm.__file__ = str(HELPER)
exec(compile(HELPER.read_text(encoding="utf-8"), str(HELPER), "exec"), sm.__dict__)

BASE = Path(tempfile.mkdtemp(prefix="tectac-sm-limit-"))
PERMS = [f"vendor.p{i}" for i in range(4)] + ["vendor.rotate"]


def action(action_id="vendor.rotate", exe="rotate.sh", **over):
    entry = {
        "id": action_id, "description": "Rotate a certificate", "permission": "vendor.rotate",
        "executable": f"server_maintenance/actions/{exe}", "argv": ["--id", {"param": "certificate_id"}],
        "parameters": {"certificate_id": {"type": "string", "required": True, "pattern": "^[A-Za-z0-9_.-]{1,64}$", "max_length": 64}},
        "timeout_seconds": 300, "success_exit_codes": [0], "revision": "1",
    }
    entry.update(over)
    return entry


def manifest(actions, **over):
    payload = {
        "id": "vendor", "type": "extension", "version": "1.2.0", "category": "server",
        "publisher_permissions": ["server_maintenance.register"],
        "permission_groups": {"Vendor": PERMS},
        "server_maintenance_actions": actions,
    }
    payload.update(over)
    return {key: value for key, value in payload.items() if value is not None}


def many(count):
    return [action(f"vendor.a{i}") for i in range(count)]


def web(payload, kind="extension"):
    root = Path(tempfile.mkdtemp(dir=BASE, prefix="reg-"))
    folder = root / ("extensions" if kind == "extension" else "reportsets") / "vendor"
    (folder / "server_maintenance" / "actions").mkdir(parents=True)
    (folder / "server_maintenance" / "actions" / "rotate.sh").write_bytes(b"#!/bin/sh\necho rotated\n")
    (folder / "tec_tac.json").write_text(json.dumps(payload), encoding="utf-8")
    return registry._load_manifest(kind, folder)


def web_refused(payload, part, **kw):
    try:
        web(payload, **kw)
    except registry.RegistryError as exc:
        must(part in str(exc), (part, str(exc)))
        return
    raise AssertionError(f"accepted, expected {part!r}")


def root_refused(payload, part):
    try:
        sm._module_actions_from_manifest("vendor", payload)
    except RuntimeError as exc:
        must(part in str(exc), (part, str(exc)))
        return
    raise AssertionError(f"root helper accepted, expected {part!r}")


must(registry.SERVER_MAINTENANCE_ACTIONS_MAX == 32, "registry cap is 32")
must(sm.MODULE_ACTIONS_MAX == 32, "root helper cap is 32")
must(registry.SERVER_MAINTENANCE_ACTIONS_MAX == sm.MODULE_ACTIONS_MAX, "the two caps agree")

for count in (16, 17, 19, 20, 32):
    must(len(web(manifest(many(count))).server_maintenance_actions) == count, f"web accepts {count}")
    version, actions = sm._module_actions_from_manifest("vendor", manifest(many(count)))
    must(len(actions) == count, f"root helper accepts {count}")
web_refused(manifest(many(33)), "more than 32")
root_refused(manifest(many(33)), "at most 32")

# a long manifest is still checked entry by entry, on both sides
for label, bad, web_part, root_part in (
    ("wrong id prefix", action("other.x"), "must", "must start with"),
    ("undeclared permission", action("vendor.x", permission="vendor.undeclared"), "ermission", "permission"),
    ("dotdot executable", action("vendor.x", exe="../../tec_tac.json"), "path parts", "below server_maintenance/actions/"),
):
    payload = manifest(many(19) + [bad])
    must(len(payload["server_maintenance_actions"]) == 20, label)
    try:
        web(payload)
    except registry.RegistryError as exc:
        must(web_part in str(exc), (label, str(exc)))
    else:
        raise AssertionError(f"web accepted: {label}")
    root_refused(payload, root_part)
payload = manifest(many(20), publisher_permissions=["module.install"])
web_refused(payload, "server_maintenance.register")
root_refused(payload, "server_maintenance.register")

# extensions only
web_refused({"id": "vendor", "type": "reportset", "version": "1.0.0", "server_maintenance_actions": many(20)}, "may not declare server_maintenance_actions", kind="reportset")
root_refused(manifest(many(20), type="reportset"), "only an extension")

# the texts that state the number
contracts = (ROOT / "framwork" / "tec_tac" / "contracts.py").read_text(encoding="utf-8")
sentence = contracts[contracts.index("Manifest key added in 1.17.17: server_maintenance_actions"):][:120]
must("at most 32 entries" in sentence and "at most 16 entries" not in sentence, sentence)
doc = (ROOT / "docs" / "server-maintenance-capability.md").read_text(encoding="utf-8")
must("Extensions only, at most 32 entries." in doc and "Extensions only, at most 16 entries." not in doc, "doc line")
must("more than {SERVER_MAINTENANCE_ACTIONS_MAX} entries" in (ROOT / "framwork" / "tec_tac" / "registry.py").read_text(encoding="utf-8"), "message uses the constant")
print("server maintenance action limit 1.18.66: PASS")
