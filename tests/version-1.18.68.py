#!/usr/bin/env python3
"""Regression: Core 1.18.68 (core.user_directory 1.0.1, can_list_accounts) release bookkeeping and line endings."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
assert version.split("-")[0] == "1.18.68", version
assert (ROOT / "VERSION").read_bytes() == version.encode("ascii"), "VERSION has no trailing newline"
package = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
assert package["version"] == version and package["id"] == "tec-tac" and package["type"] == "tec-tac-framework"
assert package["requires"] == {"modules": {"endpoint-agent-management": ">=0.1.9"}}, package

notes = sorted(p.name for p in ROOT.glob("RELEASE_NOTES_*.md"))
assert notes == [f"RELEASE_NOTES_{version}.md"], notes
assert (ROOT / "docs" / "releases" / "RELEASE_NOTES_1.18.67.md").is_file()
assert (ROOT / "tests" / "legacy" / "version-1.18.67.py").is_file() and not (ROOT / "tests" / "version-1.18.67.py").exists(), "version-1.18.67.py is retired to tests/legacy"

integrity = (ROOT / "tests" / "release-integrity.sh").read_text(encoding="utf-8")
assert "user-directory-1.18.67.py" in integrity
for name in ("user-directory-1.18.68.py", "version-1.18.68.py"):
    assert (ROOT / "tests" / name).is_file(), name
    assert name in integrity, name
assert "version-1.18.67.py" not in integrity, "the retired test is not run under its old name"

text = (ROOT / f"RELEASE_NOTES_{version}.md").read_text(encoding="utf-8")
assert text.startswith(f"# Tec-Tac Framework {version}\n\nDate: 5 December 2026."), text[:80]
for heading in ("## Module-facing change", "## Closes", "## What changed and why", "## Assumptions", "## New tests", "## What could not be run here",
                "## Johan dev02 checklist", "## Not in this release", "## Main stays held"):
    assert heading in text, heading
module_facing = text[text.index("## Module-facing change"):text.index("## Closes")]
for needle in ("core.user_directory", "1.0.1", ">=1.18.67", "can_list_accounts", "hadedaremote", "service context"):
    assert needle in module_facing, needle
couldnt = text[text.index("## What could not be run here"):text.index("## Johan dev02 checklist")]
assert "Django is not installed" in couldnt and "test_user_directory_db" in couldnt
checklist = text[text.index("## Johan dev02 checklist"):text.index("## Not in this release")]
for step in ("**1.", "**2.", "**3."):
    assert step in checklist, step
assert checklist.count("PASS") >= 3 and checklist.count("FAIL") >= 3 and checklist.count("Send back") >= 3
for forbidden in ("kindly", "ethnocentric"):
    assert forbidden not in text.lower()
assert "R 9" not in text, "no price in these notes"

data = (ROOT / "framwork" / "tec_tac" / "contracts.py").read_bytes()
assert data.count(b"\r\n") == data.count(b"\n"), "contracts.py keeps CRLF"
apps = (ROOT / "framwork" / "tec_tac" / "apps.py").read_bytes()
assert apps.count(b"\r\n") == apps.count(b"\n"), "apps.py keeps CRLF"
for rel in ("framwork/tec_tac/user_directory.py", "docs/user-directory.md", "tec_tac_package.json"):
    assert b"\r" not in (ROOT / rel).read_bytes(), f"{rel} stays LF"
assert (ROOT / "framwork" / "tec_tac" / "tests" / "test_user_directory_db.py").is_file()
print("version 1.18.68: PASS")
