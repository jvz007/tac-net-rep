#!/usr/bin/env python3
"""Regression: Core 1.18.65 (shared helpers for scope, audit and job outcome) release bookkeeping and line endings."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
assert version.split("-")[0] == "1.18.65", version
assert (ROOT / "VERSION").read_bytes() == version.encode("ascii"), "VERSION has no trailing newline"
package = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
assert package["version"] == version and package["id"] == "tec-tac" and package["type"] == "tec-tac-framework"
assert package["requires"] == {"modules": {"endpoint-agent-management": ">=0.1.9"}}, package

notes = sorted(p.name for p in ROOT.glob("RELEASE_NOTES_*.md"))
assert notes == [f"RELEASE_NOTES_{version}.md"], notes
assert (ROOT / "docs" / "releases" / "RELEASE_NOTES_1.18.64.md").is_file()
assert (ROOT / "tests" / "legacy" / "version-1.18.64.py").is_file() and not (ROOT / "tests" / "version-1.18.64.py").exists(), "version-1.18.64.py is retired to tests/legacy"

integrity = (ROOT / "tests" / "release-integrity.sh").read_text(encoding="utf-8")
for name in ("stored-scope-1.18.65.py", "audit-outcome-1.18.65.py", "job-outcome-1.18.65.py", "version-1.18.65.py"):
    assert (ROOT / "tests" / name).is_file(), name
    assert name in integrity, name
assert "version-1.18.64.py" not in integrity, "the retired test is not run under its old name"

text = (ROOT / f"RELEASE_NOTES_{version}.md").read_text(encoding="utf-8")
assert text.startswith(f"# Tec-Tac Framework {version}\n\nDate: 3 December 2026."), text[:80]
for heading in ("## Module-facing change", "## Closes", "## What changed and why", "## Assumptions", "## New tests", "## What could not be run here",
                "## Johan dev02 checklist", "## Not in this release", "## Main stays held"):
    assert heading in text, heading
module_facing = text[text.index("## Module-facing change"):text.index("## Closes")]
for needle in ("core.stored_scope", "core.audit_outcome", "core.job_outcome", "has_capability", ">=1.18.65", "additive"):
    assert needle in module_facing, needle
couldnt = text[text.index("## What could not be run here"):text.index("## Johan dev02 checklist")]
assert "Django is not installed" in couldnt and "ruff" in couldnt and "docs/contracts" in couldnt
checklist = text[text.index("## Johan dev02 checklist"):text.index("## Not in this release")]
for step in ("**1.", "**2.", "**3.", "**4."):
    assert step in checklist, step
assert checklist.count("PASS") >= 4 and checklist.count("FAIL") >= 4 and checklist.count("Send back") >= 4
for forbidden in ("kindly", "ethnocentric"):
    assert forbidden not in text.lower()
assert "R 9" not in text, "no price in these notes"

for name in ("stored-scope.md", "audit-outcome.md", "job-outcome.md"):
    assert (ROOT / "docs" / name).is_file(), name
for name in ("audit.py", "resources_adapter.py", "apps.py", "contracts.py"):
    data = (ROOT / "framwork" / "tec_tac" / name).read_bytes()
    assert data.count(b"\r\n") == data.count(b"\n"), f"{name} keeps CRLF"
for name in ("tasks.py", "job_outcome.py", "stored_scope.py"):
    assert b"\r" not in (ROOT / "framwork" / "tec_tac" / name).read_bytes(), f"{name} stays LF"
for name in ("capabilities.md", "scheduler.md", "module-audit.md"):
    data = (ROOT / "docs" / name).read_bytes()
    assert data.count(b"\r\n") == data.count(b"\n"), f"docs/{name} keeps CRLF"
assert b"\r" not in (ROOT / "tec_tac_package.json").read_bytes()
print("version 1.18.65: PASS")
