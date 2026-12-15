#!/usr/bin/env python3
"""Regression: Core 1.18.71 (the five 1.18.70 review items on the uninstall action, AD-90) release bookkeeping and line endings."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
assert version.split("-")[0] == "1.18.71", version
assert (ROOT / "VERSION").read_bytes() == version.encode("ascii"), "VERSION has no trailing newline"
package = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
assert package["version"] == version and package["id"] == "tec-tac" and package["type"] == "tec-tac-framework"
assert package["requires"] == {"modules": {"endpoint-agent-management": ">=0.1.9"}}, package

notes = sorted(p.name for p in ROOT.glob("RELEASE_NOTES_*.md"))
assert notes == [f"RELEASE_NOTES_{version}.md"], notes
assert (ROOT / "docs" / "releases" / "RELEASE_NOTES_1.18.70.md").is_file(), "the 1.18.70 notes moved to docs/releases"
assert (ROOT / "tests" / "legacy" / "version-1.18.70.py").is_file() and not (ROOT / "tests" / "version-1.18.70.py").exists(), "version-1.18.70.py is retired to tests/legacy"

integrity = (ROOT / "tests" / "release-integrity.sh").read_text(encoding="utf-8")
assert "uninstall-action-hardening-1.18.71.py" in integrity and "version-1.18.71.py" in integrity
assert (ROOT / "tests" / "uninstall-action-hardening-1.18.71.py").is_file()
assert "version-1.18.70.py" not in integrity, "the retired test is not run under its old name"

text = (ROOT / f"RELEASE_NOTES_{version}.md").read_text(encoding="utf-8")
assert text.startswith(f"# Tec-Tac Framework {version}\n\nDate: 15 December 2026."), text[:80]
for heading in ("## Module-facing change", "## Closes", "## What changed and why", "## Assumptions", "## New tests", "## What could not be run here",
                "## Johan dev02 checklist", "## Not in this release", "## Main stays held"):
    assert heading in text, heading
module_facing = text[text.index("## Module-facing change"):text.index("## Closes")]
for needle in ("core.server_maintenance", "1.3.0", "not_run", "warnings", "secret_inputs", "securityWAF", "dispatch_failed"):
    assert needle in module_facing, needle
couldnt = text[text.index("## What could not be run here"):text.index("## Johan dev02 checklist")]
assert "Django is not installed" in couldnt
checklist = text[text.index("## Johan dev02 checklist"):text.index("## Not in this release")]
for step in ("**1.", "**2.", "**3.", "**4.", "**5."):
    assert step in checklist, step
assert checklist.count("PASS") >= 5 and checklist.count("FAIL") >= 5 and checklist.count("Send back") >= 5
for forbidden in ("kindly", "ethnocentric"):
    assert forbidden not in text.lower()
assert "R 9" not in text, "no price in these notes"

for rel in ("framwork/tec_tac/contracts.py", "framwork/tec_tac/module_replacement.py"):
    data = (ROOT / rel).read_bytes()
    assert data.count(b"\r\n") == data.count(b"\n"), f"{rel} keeps CRLF"
for rel in ("framwork/tec_tac/registry.py", "framwork/tec_tac/module_manager.py", "framwork/tec_tac/server_maintenance.py",
            "scripts/module-job-helper.py", "docs/server-maintenance-capability.md", "tec_tac_package.json"):
    assert b"\r" not in (ROOT / rel).read_bytes(), f"{rel} stays LF"
print("version 1.18.71: PASS")
