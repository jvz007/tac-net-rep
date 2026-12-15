#!/usr/bin/env python3
"""1.18.70 regression (AD-90): the contract export documents the manifest key ``uninstall_action``.

contracts.py needs Django, so its tables are read with ast and the two render functions are exec'd from the same tree (as in
tests/browser-contract-rows-1.17.37.py). Covered: the RULES entry names the key, the versions (1.18.70, framework >=1.18.70, the
unchanged core.server_maintenance 1.3.0) and every limit; the changed-HTTP note and the HTTP detail of the remove route; the export renders
to markdown and text without error and carries both; the earlier manifest-key rules are still there; the docs say the same.
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "framwork/tec_tac/contracts.py"
tree = ast.parse(PATH.read_text(encoding="utf-8"))


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


def literal(name):
    node = next(n for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
                and any(isinstance(t, ast.Name) and t.id == name for t in (n.targets if isinstance(n, ast.Assign) else [n.target])))
    return ast.literal_eval(node.value)


RULES = literal("RULES")
DETAILS = literal("HTTP_CONTRACT_DETAILS")
mine = [rule for rule in RULES if "uninstall_action" in rule and "Manifest key added in 1.18.70" in rule]
must(len(mine) == 1, "one RULES entry for the key")
rule = mine[0]
for needle in ("AD-90", "extensions only", "ONE of the module's own server_maintenance_actions", "one string", "not a list", "publisher_permissions server_maintenance.register",
               "no required parameter without a default", "waits_for_person", "no parameters", "core.privileged_operations", "not the action's own permission",
               "even when the module is disabled", "before it removes any file", "plus 120 seconds", "at most 2 hours", "cancels the job", "carries on",
               "one audit row", "action uninstall", "succeeded, failed, timeout or refused", "never a parameter or log text",
               "core.server_maintenance stays 1.3.0", "framework >=1.18.70", "older Core refuses an unknown manifest key",
               "POST /api/tfd/modules/<id>/remove/", "uninstall_action {action, server_job_id, refused_reason, result}", "warnings",
               "Since 1.18.71", "never runs when the uninstall cannot go on", "not_run", "secret_inputs", "lifecycle lock", "A manifest without the key is unchanged", "docs/server-maintenance-capability.md"):
    must(needle in rule, f"the rule names {needle!r}")
must(RULES[0] == rule, "the newest rule comes first")
must(any("Manifest key added in 1.17.17: server_maintenance_actions" in r for r in RULES), "the earlier manifest-key rules are still there")
must(any("Manifest key added in 1.17.116: sandbox_runners" in r for r in RULES))

detail = DETAILS["/api/tfd/modules/<str:plugin_id>/remove/"]["POST"]
must("core.privileged_operations" in detail["authorization"] and "202" in detail["response"], detail)
must("uninstall_action" in detail["response"]["202"] and "warnings" in detail["response"]["202"] and "additive" in detail["response"]["202"])
must(any("Added 1.18.70" in note and "uninstall" in note for note in detail["notes"]), detail["notes"])

# the real render functions
functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in {"render_markdown", "render_text", "_lines_table"}]
module = ast.Module(body=functions, type_ignores=[])
ast.fix_missing_locations(module)
ns: dict = {}
exec(compile(module, str(PATH), "exec"), ns)  # noqa: S102 - test-only: the real render functions of contracts.py
catalog = {"framework_version": "1.18.70", "generated_at": "2026-12-15T00:00:00+00:00", "rules": list(RULES), "core": [], "browser": [],
           "resource_directory": {}, "capabilities": [], "scheduler_actions": [], "permissions": [], "reporting_models": [],
           "http": [{"route": "/api/tfd/modules/<str:plugin_id>/remove/", "name": "tec-tac-module-remove", "methods": ["POST"], "kind": "http",
                     "audience": "browser/external", "contract": DETAILS["/api/tfd/modules/<str:plugin_id>/remove/"]}]}
md = ns["render_markdown"](catalog)
text = ns["render_text"](catalog)
for needle in ("uninstall_action", "Manifest key added in 1.18.70", "/api/tfd/modules/<str:plugin_id>/remove/"):
    must(needle in md, f"markdown carries {needle!r}")
    must(needle in text, f"text carries {needle!r}")

# the docs say the same
docs = (ROOT / "docs" / "server-maintenance-capability.md").read_text(encoding="utf-8")
section = docs[docs.index("## Running an action when the module is uninstalled (since 1.18.70, AD-90)"):docs.index("### Protected actions")]
for needle in ("uninstall_action", "one string", "no parameters", "waits_for_person", "core.privileged_operations", "120 seconds", "2 hours", "warnings",
               "uninstall_action.result", "audit row", "framework >=1.18.70", "1.18.71", "not_run", "secret_inputs", "lifecycle lock", "stays at 1.3.0"):
    must(needle in section, f"the docs name {needle!r}")
data = PATH.read_bytes()
must(data.count(b"\r\n") == data.count(b"\n"), "contracts.py keeps CRLF")
print("PASS uninstall action contract 1.18.70")
