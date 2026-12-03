#!/usr/bin/env python3
"""Regression: Core 1.18.63 (WebDAV rclone injection, scheduler history scope) release bookkeeping and line endings."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
assert version.split("-")[0] == "1.18.63", version
assert (ROOT / "VERSION").read_bytes() == version.encode("ascii"), "VERSION has no trailing newline"
package = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
assert package["version"] == version and package["id"] == "tec-tac" and package["type"] == "tec-tac-framework"
assert package["requires"] == {"modules": {"endpoint-agent-management": ">=0.1.9"}}, package

notes = sorted(p.name for p in ROOT.glob("RELEASE_NOTES_*.md"))
assert notes == [f"RELEASE_NOTES_{version}.md"], notes
assert (ROOT / "docs" / "releases" / "RELEASE_NOTES_1.18.62.md").is_file()
assert (ROOT / "tests" / "legacy" / "version-1.18.62.py").is_file() and not (ROOT / "tests" / "version-1.18.62.py").exists(), "version-1.18.62.py is retired to tests/legacy"

integrity = (ROOT / "tests" / "release-integrity.sh").read_text(encoding="utf-8")
for name in ("server-backup-webdav-rclone-injection-1.18.63.py", "scheduler-history-module-none-scope-1.18.63.py", "version-1.18.63.py",
             "scheduler-history-scope-snapshot.py", "sso-origin-check-1.18.62.py"):
    assert (ROOT / "tests" / name).is_file(), name
    if name != "scheduler-history-scope-snapshot.py":
        assert name in integrity, name
assert "version-1.18.62.py" not in integrity, "the retired test is not run under its old name"

text = (ROOT / f"RELEASE_NOTES_{version}.md").read_text(encoding="utf-8")
assert text.startswith(f"# Tec-Tac Framework {version}\n\nDate: 3 December 2026."), text[:80]
for heading in ("## Module-facing change", "## Closes", "## What changed and why", "## Assumptions", "## New tests", "## What could not be run here",
                "## Johan dev02 checklist", "## Not in this release", "## Main stays held"):
    assert heading in text, heading
module_facing = text[text.index("## Module-facing change"):text.index("## Closes")]
for needle in ("sharepoint-ntlm", "other", "refused at run time", "/scheduler/runs/", "Advanced Patch Management", "Windows Patching", "Maintenance", "unrestricted"):
    assert needle in module_facing, needle
couldnt = text[text.index("## What could not be run here"):text.index("## Johan dev02 checklist")]
assert "Django is not installed" in couldnt and "ruff" in couldnt
checklist = text[text.index("## Johan dev02 checklist"):text.index("## Not in this release")]
for step in ("**1.", "**2.", "**3.", "**4.", "**5."):
    assert step in checklist, step
assert checklist.count("PASS") >= 5 and checklist.count("FAIL") >= 5 and checklist.count("Send back") >= 5
for forbidden in ("kindly", "don't hesitate", "ethnocentric"):
    assert forbidden not in text.lower()
assert "R 9" not in text, "no price in these notes"

assert b"\r" not in (ROOT / "scripts" / "server-backup-helper.py").read_bytes(), "the helper stays LF"
sched = (ROOT / "framwork" / "tec_tac" / "scheduler_views.py").read_bytes()
assert sched.count(b"\r\n") == sched.count(b"\n"), "scheduler_views.py keeps CRLF"
assert b"\r" not in (ROOT / "tec_tac_package.json").read_bytes()
print("version 1.18.63: PASS")
