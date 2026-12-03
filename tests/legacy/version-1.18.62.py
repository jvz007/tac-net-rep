#!/usr/bin/env python3
"""Regression: Core 1.18.62 (SSO address check, module minimums, contract text) release bookkeeping and line endings."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
assert version.split("-")[0] == "1.18.62", version
assert (ROOT / "VERSION").read_bytes() == version.encode("ascii"), "VERSION has no trailing newline"
package = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
assert package["version"] == version and package["id"] == "tec-tac" and package["type"] == "tec-tac-framework"
assert package["requires"] == {"modules": {"endpoint-agent-management": ">=0.1.9"}}, package

notes = sorted(p.name for p in ROOT.glob("RELEASE_NOTES_*.md"))
assert notes == [f"RELEASE_NOTES_{version}.md"], notes
assert (ROOT / "docs" / "releases" / "RELEASE_NOTES_1.18.61.md").is_file()
assert (ROOT / "tests" / "legacy" / "version-1.18.61.py").is_file() and not (ROOT / "tests" / "version-1.18.61.py").exists(), "version-1.18.61.py is retired to tests/legacy"

integrity = (ROOT / "tests" / "release-integrity.sh").read_text(encoding="utf-8")
for name in ("sso-origin-check-1.18.62.py", "agent-downloads-rules-1.18.62.py", "system-update-module-minimum-1.18.62.py",
             "browser-contract-forms-1.18.62.py", "version-1.18.62.py", "diagnostics-check-containment-1.18.10.py",
             "installer-address-1.18.60.py", "installer-fixed-route-removed-1.18.61.py"):
    assert (ROOT / "tests" / name).is_file() and name in integrity, name
assert "version-1.18.61.py" not in integrity, "the retired test is not run under its old name"

text = (ROOT / f"RELEASE_NOTES_{version}.md").read_text(encoding="utf-8")
assert text.startswith(f"# Tec-Tac Framework {version}\n\nDate: 2 December 2026."), text[:80]
for heading in ("## Module-facing change", "## Closes", "## What changed and why", "## Assumptions", "## New tests", "## What could not be run here",
                "## Johan dev02 checklist", "## Not in this release", "## Main stays held"):
    assert heading in text, heading
module_facing = text[text.index("## Module-facing change"):text.index("## Closes")]
for needle in ("core.agent_downloads", "1.2.0", "/api/tfd/access/sso-origin/", "core.sso.ui_origin", "core.modules.minimum", "requires.modules",
               "ignore the new key", "FormSaveBar", "context.forms"):
    assert needle in module_facing, needle
assert "0.1.2-16" in text and "separate" in text, "the installer finding is stated"
couldnt = text[text.index("## What could not be run here"):text.index("## Johan dev02 checklist")]
assert "Django is not installed" in couldnt and "ruff" in couldnt
assert "docs/contracts" in text and "1.18.58-0.13.8" in text, "the contract export reminder"
checklist = text[text.index("## Johan dev02 checklist"):text.index("## Not in this release")]
for step in ("**1.", "**2.", "**3.", "**4.", "**5.", "**6.", "**7.", "**8."):
    assert step in checklist, step
assert checklist.count("PASS") >= 8 and checklist.count("FAIL") >= 8 and checklist.count("Send back") >= 8
for forbidden in ("kindly", "don't hesitate", "ethnocentric"):
    assert forbidden not in text.lower()
assert "R 9" not in text, "no price in these notes"

contracts = (ROOT / "framwork" / "tec_tac" / "contracts.py").read_bytes()
assert contracts.count(b"\r\n") == contracts.count(b"\n") and contracts.count(b"\r") == contracts.count(b"\r\n"), "contracts.py keeps CRLF only"
for name in ("sso_origin.py", "sso_origin_views.py", "diagnostics.py", "diagnostic_views.py", "system_update.py", "urls.py"):
    assert b"\r" not in (ROOT / "framwork" / "tec_tac" / name).read_bytes(), f"{name} stays LF"
assert b"\r" not in (ROOT / "tec_tac_package.json").read_bytes()
print("version 1.18.62: PASS")
