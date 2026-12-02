#!/usr/bin/env python3
"""1.18.62 regression: the contract rules text for the installer address no longer calls the removed fixed route 'deprecated' (text only).

contracts.py needs Django, so it is read as bytes. No behaviour is tested here: installer-address-1.18.60.py and
installer-fixed-route-removed-1.18.61.py cover that and run unchanged."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


raw = (APP / "contracts.py").read_bytes()
text = raw.decode("utf-8")
must(raw.count(b"\r\n") == raw.count(b"\n") and raw.count(b"\r") == raw.count(b"\r\n"), "contracts.py keeps CRLF and has no bare LF or CR")
entry = next(line for line in text.split("\r\n") if "First-install address of the public installer (core.agent_downloads 1.2.0" in line)
must("was removed in Core 1.18.61 and answers 404; installer_address() is the only way to the address." in entry, "the new sentence")
must("is deprecated and stays" not in text and "stays until Endpoint Agent Management" not in text, "the old sentence is gone")
must("deprecated" not in entry.lower(), "no deprecated wording left in the entry")
for name in ("agent-downloads.md", "capabilities.md"):
    doc = (ROOT / "docs" / name).read_text(encoding="utf-8")
    must(not re.search(r"installer\.msi[^.\n]*deprecated|deprecated[^.\n]*installer\.msi", doc, re.IGNORECASE), f"{name} has no stale deprecated wording")
must("Core 1.18.60" in entry and "Requires framework >=1.18.60" in entry, "the rest of the entry is intact")
print("agent downloads rules 1.18.62: PASS")
