#!/usr/bin/env python3
"""1.18.62 regression: the ui.authenticated.components browser contract names the forms parts of UI 0.13.11 (text only).

contracts.py needs Django, so BROWSER_CONTRACTS is read with ast. The wording is a copy of the UI's own docs/module-components.md."""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


raw = (APP / "contracts.py").read_bytes()
must(raw.count(b"\r\n") == raw.count(b"\n") and raw.count(b"\r") == raw.count(b"\r\n"), "contracts.py keeps CRLF")
tree = ast.parse(raw.decode("utf-8"))
rows = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "BROWSER_CONTRACTS")
row = next(r for r in rows if r["id"] == "ui.authenticated.components")
ops = row["operations"]
must(ops[:7] == ["SearchSelect", "TagEditor", "DataTable", "FormRow", "EditorWindow", "Stepper", "FilterEditor"] and ops[7:] == ["FormSaveBar"], ops)
details = " ".join(row["details"])
for needle in ("context.forms", "fieldErrors", "missingRequired", "required prop", "FormSaveBar", "registerPublic", "frozen", "turns its control border red",
               "non_field_errors", "disabledReason", "summary", "UI 0.13.11"):
    must(needle in details, needle)
# the earlier detail lines are all still there
for needle in ("SearchSelect props:", "TagEditor props:", "DataTable props:", "FormRow props: label, hint, help, error and forId", "FilterEditor (UI 0.12.116"):
    must(needle in details, needle)
# every prop the UI documents for FormSaveBar is named (when the UI folder is on this PC)
ui_doc = ROOT.parent / "ui" / "docs" / "module-components.md"
if ui_doc.is_file():
    doc = ui_doc.read_text(encoding="utf-8")
    start = doc.index("### FormSaveBar")
    for prop in ("label", "dirty", "saving", "canSave", "disabledReason", "summary"):
        must(f"| `{prop}` |" in doc[start:start + 1500] and prop in details, prop)
print("browser contract forms 1.18.62: PASS")
