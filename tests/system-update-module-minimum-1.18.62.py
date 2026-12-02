#!/usr/bin/env python3
"""1.18.62 regression: a Core package can name the oldest module version it works with (requires.modules), and the preview refuses below it.

Django, pwd and (on Windows) fcntl are not available on the development PC, so the real system_update.py is loaded against stubs, as
system-version-picker-1.18.43.py does. A temporary extensions folder stands in for registry.EXTENSIONS_ROOT. Nothing reaches the network."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import types
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


mods = {n: types.ModuleType(n) for n in ("tec_tac.safe_files", "tec_tac.trusted_publishers", "tec_tac.trust_policy", "tec_tac.module_job_logs")}
mods["tec_tac.safe_files"].atomic_json = lambda path, payload, **kw: Path(path).write_text(json.dumps(payload), encoding="utf-8")
mods["tec_tac.trusted_publishers"].PublisherTrustError = type("PublisherTrustError", (Exception,), {})
mods["tec_tac.trusted_publishers"].verify_release_manifest_signature = lambda *a, **k: {"verified": True}
mods["tec_tac.trusted_publishers"].verify_release_tree = lambda *a, **k: {"signed": True, "verified": True, "trusted": True, "state": "verified", "file_count": 3}
mods["tec_tac.trust_policy"].TrustPolicyError = type("TrustPolicyError", (Exception,), {})
mods["tec_tac.trust_policy"].acceptance = lambda *a, **k: {}
mods["tec_tac.trust_policy"].get_policy = lambda: {"minimum_level": "signed_development"}
mods["tec_tac.trust_policy"].require_accepted = lambda *a, **k: {"accepted": True}
if "pwd" not in sys.modules:
    try:
        import pwd  # noqa: F401
    except ImportError:
        sys.modules["pwd"] = types.ModuleType("pwd")
pkg = types.ModuleType("tec_tac")
pkg.__path__ = [str(APP)]
sys.modules.update(mods)
sys.modules["tec_tac"] = pkg
pkg.module_job_logs = mods["tec_tac.module_job_logs"]
spec = importlib.util.spec_from_file_location("tec_tac.system_update", APP / "system_update.py")
su = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = su
spec.loader.exec_module(su)
su._read_config = dict
su._annotate_trust_acceptance = lambda trust: trust

TMP = Path(tempfile.mkdtemp(prefix="module-minimum-11862-"))
EXT = TMP / "extensions"
EXT.mkdir()
INSTALLED = {"framework": "1.18.61", "ui": "0.13.14"}
su._installed_version = lambda component: INSTALLED[component]
su._applied_core_migrations = lambda: {"0001_a"}
su._extensions_root = lambda: EXT
su._component_root = lambda component: TMP / component
EAM = "endpoint-agent-management"
FLOOR = {EAM: ">=0.1.9"}


def module(module_id, version="0.1.8", raw=None, name=None):
    folder = EXT / module_id
    folder.mkdir(parents=True, exist_ok=True)
    body = {"id": module_id, "version": version}
    if name:
        body["name"] = name
    (folder / "tec_tac.json").write_text(raw if raw is not None else json.dumps(body), encoding="utf-8")


def clear():
    for child in list(EXT.glob("*")):
        for f in child.glob("*"):
            f.unlink()
        child.rmdir()


def package(version="1.18.62", requires=None, key="requires", raw_manifest=None):
    path = TMP / f"pkg-{version}.zip"
    manifest = {"id": "tec-tac", "type": "tec-tac-framework", "version": version}
    if requires is not None:
        manifest[key] = requires
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("repo/VERSION", version + "\n")
        zf.writestr("repo/install.sh", "#!/bin/bash\n")
        zf.writestr("repo/framwork/tec_tac/__init__.py", "")
        zf.writestr("repo/framwork/tec_tac/migrations/__init__.py", "")
        zf.writestr("repo/framwork/tec_tac/migrations/0001_a.py", "")
        zf.writestr("repo/tec_tac_package.json", raw_manifest if raw_manifest is not None else json.dumps(manifest))
        zf.writestr("repo/tec-tac-release.json", "{}")
        zf.writestr("repo/tec-tac-release.json.sig", "sig")
    return path


def preview(requires=None, **kw):
    return su.inspect_archive(package(requires={"modules": requires} if requires is not None else None, **kw))


# ------------------------------------------------------------------ the preview
clear()
module(EAM, "0.1.8", name="Endpoint Agent Management")
pre = preview(FLOOR)
must(pre["installable"] is False and pre["operation"] == "update", pre)
must(pre["install_block_reason"] == "Core 1.18.62 needs Endpoint Agent Management 0.1.9 or newer; this server has 0.1.8. Update that module first.", pre["install_block_reason"])
must(pre["compatibility"][f"modules.{EAM}"] == {"installed": "0.1.8", "requires": ">=0.1.9", "ok": False}, pre["compatibility"])
for good in ("0.1.9", "0.2.0", "1.0.0", "0.1.10"):
    module(EAM, good, name="Endpoint Agent Management")
    pre = preview(FLOOR)
    must(pre["installable"] is True and pre["install_block_reason"] is None, (good, pre))
    must(pre["compatibility"][f"modules.{EAM}"] == {"installed": good, "requires": ">=0.1.9", "ok": True}, pre["compatibility"])
module(EAM, "0.1.8")  # no name: the id is used
must("needs endpoint-agent-management 0.1.9 or newer" in preview(FLOOR)["install_block_reason"], "no name in tec_tac.json uses the id")
clear()
pre = preview(FLOOR)
must(pre["installable"] is True and not any(k.startswith("modules.") for k in pre["compatibility"]), "a module that is not installed never blocks")
(EXT / EAM).mkdir()
must(preview(FLOOR)["installable"] is True, "a folder with no tec_tac.json is not an installed module")
clear()
# unreadable, or no version, for an installed module: refused (fail closed)
for raw in ("{not json", "[]", json.dumps({"id": EAM}), json.dumps({"id": EAM, "version": ""}), json.dumps({"id": EAM, "version": 9})):
    module(EAM, raw=raw)
    pre = preview(FLOOR)
    must(pre["installable"] is False and "could not be read" in pre["install_block_reason"] and EAM in pre["install_block_reason"], (raw, pre["install_block_reason"]))
clear()
# a malformed requires.modules refuses
for bad in ([EAM], "x", 5, {EAM: 5}, {EAM: ""}, {"../etc": ">=1"}, {"A b": ">=1"}):
    pre = su.inspect_archive(package(requires={"modules": bad}))
    must(pre["installable"] is False and "module requirements" in pre["install_block_reason"], (bad, pre["install_block_reason"]))
must(preview({})["installable"] is True, "an empty mapping is no requirement")
# a package with no requires.modules is unchanged
module(EAM, "0.1.0")
pre = su.inspect_archive(package())
must(pre["installable"] is True and pre["compatibility"] == {}, pre)
pre = su.inspect_archive(package(requires={"tec-tac-framework": ">=1.0.0"}))
must(pre["installable"] is True and pre["compatibility"] == {"tec-tac-framework": {"installed": "1.18.62", "requires": ">=1.0.0", "ok": True}}, pre["compatibility"])
# the module floor and the framework constraint live side by side
pre = su.inspect_archive(package(requires={"tec-tac-framework": ">=1.0.0", "modules": FLOOR}))
must(pre["installable"] is False and "tec-tac-framework" in pre["compatibility"] and f"modules.{EAM}" in pre["compatibility"], pre)
pre = su.inspect_archive(package(requires={"tec-tac-framework": ">=9.0.0", "modules": FLOOR}))
must(pre["installable"] is False and pre["install_block_reason"].startswith("Requires Tec-Tac Framework"), "the framework constraint is reported first")
# a range that is not a plain floor reads as a range
module(EAM, "0.3.0")
pre = preview({EAM: ">=0.1.9,<0.3.0"})
must(pre["installable"] is False and "version >=0.1.9,<0.3.0" in pre["install_block_reason"], pre["install_block_reason"])
# the downgrade limits still apply after the module floor passes
clear()
module("governance", "1.0.0")
(EXT / "governance" / "tec_tac.json").write_text(json.dumps({"id": "governance", "version": "1.0.0", "requires": {"framework": ">=1.18.70"}}), encoding="utf-8")
INSTALLED["framework"] = "1.18.80"
pre = preview(FLOOR)
must(pre["operation"] == "downgrade" and pre["installable"] is False and "governance" in pre["install_block_reason"], pre)
INSTALLED["framework"] = "1.18.61"
# a UI package never carries this check
(TMP / "ui").mkdir(exist_ok=True)
module(EAM, "0.1.0")
ui_zip = TMP / "ui.zip"
with zipfile.ZipFile(ui_zip, "w") as zf:
    zf.writestr("repo/VERSION", "0.13.15\n")
    zf.writestr("repo/package.json", "{}")
    zf.writestr("repo/tec_tac_package.json", json.dumps({"id": "tec-tac-ui", "type": "tec-tac-ui", "version": "0.13.15", "requires": {"modules": FLOOR}}))
    zf.writestr("repo/tec-tac-release.json", "{}")
    zf.writestr("repo/tec-tac-release.json.sig", "sig")
try:
    ui_pre = su.inspect_archive(ui_zip)
except su.SystemUpdateError:
    ui_pre = None  # this stub tree is not a UI package; the source check below covers the guard
must(ui_pre is None or not any(k.startswith("modules.") for k in ui_pre["compatibility"]), "a UI package is not checked against module minimums")
print("       preview: below the floor refused with the sentence and a compatibility row; at or above passes; not installed passes; unreadable and malformed refuse")

# ------------------------------------------------------------------ the helper the diagnostics check shares
clear()
module(EAM, "0.1.8", name="Endpoint Agent Management")
must(su.module_minimum_problems(FLOOR, core_version="1.18.62") == ["Core 1.18.62 needs Endpoint Agent Management 0.1.9 or newer; this server has 0.1.8. Update that module first."], "helper sentence")
module(EAM, "0.1.9")
must(su.module_minimum_problems(FLOOR, core_version="1.18.62") == [] and su.module_minimum_rows(None) == [], "helper pass")
rows = su.module_minimum_rows(FLOOR)
must(rows == [{"id": EAM, "name": EAM, "installed": "0.1.9", "requires": ">=0.1.9", "ok": True}], rows)
print("       helper: one sentence per module below the floor, none when met")

# ------------------------------------------------------------------ source checks
src = (APP / "system_update.py").read_text(encoding="utf-8")
must('component == "framework" and isinstance(requires, dict) and "modules" in requires' in src, "only a Core package")
must(src.index("module_minimum_rows(requires[\"modules\"])") < src.index("if installable and operation == \"downgrade\""), "the module check sits before the downgrade limits")
dsrc = (APP / "diagnostics.py").read_text(encoding="utf-8")
must('"core.modules.minimum"' in dsrc and "_module_minimum_check()" in dsrc and "_could_not_run(\"core.modules.minimum\"" in dsrc, "the diagnostics check is contained")
must("[_module_check(), _capability_check(live=live_capabilities), _module_minimum_check()]" in dsrc, "in the modules section")
must('if not preview.get("installable", False):' in src, "the install path already stops on installable false (no second code path)")
package_json = json.loads((ROOT / "tec_tac_package.json").read_text(encoding="utf-8"))
must(package_json["requires"]["modules"] == {EAM: ">=0.1.9"}, package_json)
must(package_json["version"] == (ROOT / "VERSION").read_text(encoding="utf-8").strip() and package_json["type"] == "tec-tac-framework" and package_json["id"] == "tec-tac", package_json)
must(b"\r" not in (ROOT / "tec_tac_package.json").read_bytes(), "tec_tac_package.json is LF")
doc = (ROOT / "docs" / "update-source.md").read_text(encoding="utf-8")
must("requires.modules" in doc and "Update that module first" in doc, "docs/update-source.md")
print("system update module minimum 1.18.62: PASS")
