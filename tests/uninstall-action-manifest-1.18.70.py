#!/usr/bin/env python3
"""1.18.70 regression (AD-90): the optional manifest key ``uninstall_action``.

The real tec_tac/registry.py reads manifests from a temporary extensions folder. Covered: the key is in SUPPORTED_KEYS (so an older Core
refuses it); the module's own declared action is accepted; refused are an action not declared, another module's id, a list or a second
action, a reportset, a missing server_maintenance_actions key, a missing publisher_permissions server_maintenance.register, a required
parameter with no default, and waits_for_person; a defaulted parameter passes (the securityWAF guard-remove shape); a manifest with no key
is unchanged (empty id), and PluginSpec equality ignores the field.
"""
from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


spec = importlib.util.spec_from_file_location("reg_uninstall_under_test", APP / "registry.py")
reg = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = reg
spec.loader.exec_module(reg)

TMP = Path(tempfile.mkdtemp(prefix="tectac-uninstall-manifest-"))
COUNTER = [0]


def sm_action(action_id, **extra):
    entry = {"id": action_id, "description": "Take the guard off", "permission": "waf.manage", "executable": "server_maintenance/actions/remove.sh",
             "argv": ["--quiet"], "parameters": {}, "timeout_seconds": 300, "success_exit_codes": [0], "revision": "1"}
    entry.update(extra)
    return entry


def load(extra, *, plugin_type="extension", plugin_id="waf", actions=None, register=True):
    COUNTER[0] += 1
    root = TMP / f"run{COUNTER[0]}" / ("extensions" if plugin_type == "extension" else "reportsets")
    folder = root / plugin_id
    (folder / "server_maintenance" / "actions").mkdir(parents=True)
    (folder / "server_maintenance" / "actions" / "remove.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    manifest = {"id": plugin_id, "type": plugin_type, "version": "1.0.0", "python_paths": ["."], "django_apps": []}
    if plugin_type == "extension":
        manifest["category"] = "premium"
        manifest["permission_groups"] = {"WAF": ["waf.manage"]}
        if register:
            manifest["publisher_permissions"] = ["server_maintenance.register"]
        if actions is not False:  # False leaves the key out altogether
            manifest["server_maintenance_actions"] = actions if actions is not None else [sm_action("waf.guard-remove")]
    manifest.update(extra)
    (folder / "tec_tac.json").write_text(json.dumps(manifest), encoding="utf-8")
    return reg._load_manifest(plugin_type, folder)


def refused(extra, **kw):
    try:
        load(extra, **kw)
    except reg.RegistryError as exc:
        return str(exc)
    raise AssertionError(f"accepted {extra!r} {kw!r}")


must("uninstall_action" in reg.SUPPORTED_KEYS, "the key is supported")

# no key: unchanged
plain = load({})
must(plain.uninstall_action == "" and len(plain.server_maintenance_actions) == 1, "a manifest without the key loads as before")
no_actions = load({}, actions=[], register=False)
must(no_actions.uninstall_action == "" and no_actions.server_maintenance_actions == (), "no key and no actions: unchanged")

# accepted: the module's own declared action
good = load({"uninstall_action": "waf.guard-remove"})
must(good.uninstall_action == "waf.guard-remove", good.uninstall_action)
same_place = dataclasses.replace(good, root=plain.root, python_paths=plain.python_paths)
must(same_place == plain, "the new field is left out of equality")
# a defaulted parameter is fine (securityWAF guard-remove: keep_previous_deb defaults to yes)
defaulted = load({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", parameters={"keep_previous_deb": {"type": "boolean", "required": True, "default": True}})])
must(defaulted.uninstall_action == "waf.guard-remove")
optional = load({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", parameters={"note": {"type": "string"}})])
must(optional.uninstall_action == "waf.guard-remove", "an optional parameter with no default is fine")
# one of several actions
several = load({"uninstall_action": "waf.second"}, actions=[sm_action("waf.guard-remove"), sm_action("waf.second")])
must(several.uninstall_action == "waf.second")
print("       the module's own declared action is accepted; defaulted and optional parameters pass; a manifest with no key is unchanged")

# refused
must("not one of the module's own" in refused({"uninstall_action": "waf.unknown"}))
must("must name an action of this module" in refused({"uninstall_action": "other.guard-remove"}))
must("must name an action of this module" in refused({"uninstall_action": "waf."}))
must("must name an action of this module" in refused({"uninstall_action": "guard-remove"}))
for bad in (["waf.guard-remove"], ["waf.guard-remove", "waf.second"], {"id": "waf.guard-remove"}, 5, None, True, "", "   "):
    must("one action id as a string" in refused({"uninstall_action": bad}), bad)
must("may not declare uninstall_action" in refused({"uninstall_action": "waf.guard-remove"}, plugin_type="reportset"))
must("not one of the module's own" in refused({"uninstall_action": "waf.guard-remove"}, actions=[]))
must("not one of the module's own" in refused({"uninstall_action": "waf.guard-remove"}, actions=False, register=True))
reg_missing = refused({"uninstall_action": "waf.guard-remove"}, register=False)
must("server_maintenance.register" in reg_missing, reg_missing)
must("no parameters" in refused({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", parameters={"target": {"type": "string", "required": True}})]))
must("no parameters" in refused({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", parameters={"ok": {"type": "boolean", "default": True}, "need": {"type": "integer", "required": True}})]))
must("waits_for_person" in refused({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", waits_for_person=True, signals=["continue"], timeout_seconds=600)]))
must("secret_inputs" in refused({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", secret_inputs=[{"name": "api_key", "required": True}])]), "1.18.71: a root dispatch cannot hand secrets over")
must(load({"uninstall_action": "waf.guard-remove"}, actions=[sm_action("waf.guard-remove", secret_inputs=[])]).uninstall_action == "waf.guard-remove", "an empty list lists none")
print("       refused: undeclared, another module's id, a list or second action, a reportset, no actions key, no register permission, a required parameter without a default, waits_for_person")

# the root job helper does not validate manifest keys itself (it reads only the key it needs, from the root-owned manifest)
helper = (ROOT / "scripts" / "module-job-helper.py").read_text(encoding="utf-8")
must("SUPPORTED_KEYS" not in helper)
print("PASS uninstall action manifest 1.18.70")
