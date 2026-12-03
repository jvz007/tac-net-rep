#!/usr/bin/env python3
"""1.18.64 regression: a failed module rename puts the old module back.

install_packages deletes extensions/<old> and reportsets/<old> for a rename and raises when the install shell fails, so its
widened backup list was never returned. The rollback restored only the new id and the old module was lost. run_job now starts
its own list with the renamed-from ids. This reuses the harness of tests/module-replacement-install-order-1.17.59.py: the REAL
install_packages and run_job, a fake install shell and a temporary repo. What cannot run here: the helper as root and the real
install-extension.sh.
"""
import itertools
import json
import os
import sys
import tempfile
import types
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "framwork"))


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


for _name, _attrs in {"fcntl": dict(LOCK_EX=2, LOCK_SH=1, LOCK_UN=8, LOCK_NB=4, flock=lambda *a: None),
                      "pwd": dict(getpwnam=lambda name: types.SimpleNamespace(pw_gid=0))}.items():
    _module = types.ModuleType(_name)
    _module.__dict__.update(_attrs)
    sys.modules.setdefault(_name, _module)
for _name in ("cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives", "cryptography.hazmat.primitives.asymmetric"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
sys.modules.setdefault("cryptography.hazmat.primitives.serialization", types.ModuleType("cryptography.hazmat.primitives.serialization"))
_ed = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ed25519")
_ed.Ed25519PublicKey = object
sys.modules.setdefault("cryptography.hazmat.primitives.asymmetric.ed25519", _ed)
_exc = types.ModuleType("cryptography.exceptions")
_exc.InvalidSignature = Exception
sys.modules.setdefault("cryptography.exceptions", _exc)
for _shim in ("chown", "fchown", "fchmod"):
    if not hasattr(os, _shim):
        setattr(os, _shim, lambda *a, **k: None)
if not hasattr(os, "geteuid"):
    os.geteuid = lambda: 0

# ------------------------------------------------------------------------------------------ load the helper
HELPER = ROOT / "scripts" / "module-v2-job-helper.py"
source = HELPER.read_text(encoding="utf-8")
LOOKUP = "TRUSTED_BASH = _resolve_trusted_bash()"
must(source.count(LOOKUP) == 1, "the trusted-bash lookup line moved; update this test")
helper = types.ModuleType("module_v2_job_helper")
helper.__file__ = str(HELPER)
exec(compile(source.replace(LOOKUP, 'TRUSTED_BASH = "/bin/bash"'), str(HELPER), "exec"), helper.__dict__)
helper.development_server = lambda: True

TMP = Path(tempfile.mkdtemp(prefix="tectac-order-"))
REPO = TMP / "repo"
(REPO / "extensions").mkdir(parents=True)
(REPO / "scripts").mkdir()
(REPO / "scripts" / "install-extension.sh").write_text("#!/bin/bash\n", encoding="utf-8")
PACKAGES = TMP / "packages"
PACKAGES.mkdir()
STATE_FILE = TMP / "module-state.json"
helper.MODULE_STATE = STATE_FILE
helper.STATE_ROOT = TMP / "mm"
helper.JOBS_ROOT = helper.STATE_ROOT / "jobs"
helper.RUNNING_ROOT = helper.STATE_ROOT / "running-v2"
helper.LOGS_ROOT = helper.STATE_ROOT / "logs"
helper.BACKUP_ROOT = helper.STATE_ROOT / "bundle-backups"
for _folder in (helper.JOBS_ROOT, helper.RUNNING_ROOT, helper.LOGS_ROOT, helper.BACKUP_ROOT):
    _folder.mkdir(parents=True)


class Handle:
    def fileno(self):
        return 0

    def close(self):
        pass


helper.module_state_lock = lambda exclusive=True: Handle()
helper.atomic_json = lambda path, payload, mode=0o640, **kw: Path(path).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
helper._manifest_stat_ok = lambda info: True  # this PC has no root-owned files; the reader's rule is tested in 1.17.11
helper.require_root_owned = lambda path: None
helper.acquire_lifecycle_lock = lambda: None
helper.load_config = lambda: {"REPO_ROOT": str(REPO)}
helper._snapshot_v2_job_artifacts = lambda job_id, job, root: job
helper._verify_v2_job_trust = lambda config, job: [{}]
helper._cleanup_claimed_job_inputs = lambda job_id: None
helper.cleanup_successful_stage = lambda job, log: EVENTS.append("cleanup")
helper.sync_server_maintenance_actions = lambda *a, **k: EVENTS.append("actions")
helper.restore_server_maintenance_actions = lambda *a, **k: None

EVENTS = []
SYNC = {"fail_first": 0}
FAIL_SCRIPT = set()  # module ids whose install shell fails outright
SCRIPTS = []  # (module id, replaced module's flag at the time the script ran)

PATCHING_CAPS = {"patching.windows": "1.2.0", "patching.scan": "1.0.0"}
PM_CAPS = {"patching.windows": "1.2.0", "patching.scan": "1.1.0", "patching.extra": "1.0.0"}


def manifest(module_id, **more):
    return {"id": module_id, "type": "extension", "version": "1.0.0", **more}


def put(module_id, **more):
    folder = REPO / "extensions" / module_id
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tec_tac.json").write_text(json.dumps(manifest(module_id, **more)), encoding="utf-8")


def zip_package(module_id, payload=None, name=None):
    path = PACKAGES / f"{module_id}-{next(COUNTER)}.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name or f"extensions/{module_id}/tec_tac.json", json.dumps(payload if payload is not None else manifest(module_id)))
    return path


COUNTER = itertools.count(1)
PACKAGE_OF = {}  # module id -> package path used by the stubbed package readers


def flags():
    return {name: record.get("enabled") for name, record in json.loads(STATE_FILE.read_text(encoding="utf-8"))["modules"].items()}


def world(state, extensions):
    for folder in list((REPO / "extensions").iterdir()):
        for child in folder.iterdir():
            child.unlink()
        folder.rmdir()
    for module_id, more in extensions.items():
        put(module_id, **more)
    STATE_FILE.write_text(json.dumps({"schema": 1, "modules": {name: {"enabled": on} for name, on in state.items()}}), encoding="utf-8")


def read_flag(module_id):
    modules = json.loads(STATE_FILE.read_text(encoding="utf-8")).get("modules", {})
    return bool((modules.get(module_id) or {}).get("enabled", True))


def fake_run(command, stdout=None, stderr=None, text=None, env=None, **kw):
    """A fake of install-extension.sh: copy the manifest in, then fail the way dev02 saw it when both modules are enabled."""
    package = Path(command[2])
    with zipfile.ZipFile(package) as archive:
        name = next(n for n in archive.namelist() if n.endswith("tec_tac.json"))
        payload = json.loads(archive.read(name).decode("utf-8"))
    module_id = payload["id"]
    EVENTS.append(f"script:{module_id}")
    replaced = payload.get("replaces")
    SCRIPTS.append((module_id, read_flag(replaced) if replaced else None))
    target = REPO / "extensions" / module_id
    if "--replace" in command and target.exists():
        for child in target.iterdir():
            child.unlink()
        target.rmdir()
    target.mkdir(parents=True, exist_ok=True)
    (target / "tec_tac.json").write_text(json.dumps(payload), encoding="utf-8")
    if module_id in FAIL_SCRIPT:
        stdout.write("[TEC-TAC] the install shell broke\n")
        return types.SimpleNamespace(returncode=1)
    if replaced and read_flag(replaced) and read_flag(module_id):
        stdout.write("Traceback (most recent call last):\nModuleNotFoundError: No module named 'tec_tac_modules.%s'\n" % module_id)
        return types.SimpleNamespace(returncode=1)
    return types.SimpleNamespace(returncode=0)


helper.subprocess = types.SimpleNamespace(run=fake_run, PIPE=-1, STDOUT=-2)


def fake_sync(config, log, *, refresh_workers=False):
    EVENTS.append("sync")
    if SYNC["fail_first"]:
        SYNC["fail_first"] -= 1
        raise RuntimeError("Tactical graceful reload failed with status 1")


helper.sync_and_reload = fake_sync


def fake_packages(job, running, root_trust):
    return [{"id": item["id"], "path": str(PACKAGE_OF[item["id"]]), "source": None} for item in job["plan"]["actions"]]


helper.batch_packages = fake_packages
helper.bundle_packages = fake_packages
helper._validate_install_plan_against_signed_artifacts = lambda job, packages, root_trust: (list(job["plan"]["order"]), [dict(a) for a in job["plan"]["actions"]])

_real_backup, _real_verify, _real_remember, _real_prepare = (helper.backup_modules, helper.verify_install_disables, helper.remember_version,
                                                            helper.apply_install_prepare_disable)


def spy_backup(*a, **k):
    EVENTS.append("backup")
    return _real_backup(*a, **k)


def spy_verify(*a, **k):
    EVENTS.append("verify")
    return _real_verify(*a, **k)


def spy_remember(*a, **k):
    EVENTS.append("remember")
    return _real_remember(*a, **k)


def spy_prepare(*a, **k):
    done = _real_prepare(*a, **k)
    if done:
        EVENTS.append("pre-disable")
    return done


helper.backup_modules, helper.verify_install_disables, helper.remember_version, helper.apply_install_prepare_disable = (
    spy_backup, spy_verify, spy_remember, spy_prepare)


def run(job):
    job_id = "00000000-0000-4000-8000-%012d" % next(COUNTER)
    job = {"id": job_id, **job}
    path = helper.JOBS_ROOT / f"{job_id}.json"
    status = {"id": job_id, "action": job["action"], "status": "dispatched", "stage": "dispatched", "created_at": "2026-10-20T10:00:00"}
    path.write_text(json.dumps(status), encoding="utf-8")
    helper.load_job = lambda jid: (path, dict(status))
    helper.load_running_request = lambda jid: (None, dict(job))
    EVENTS.clear()
    SCRIPTS.clear()
    helper.run_job(job_id)
    return json.loads(path.read_text(encoding="utf-8"))


def plan(*items):
    return {"order": [i[0] for i in items], "actions": [{"id": i[0], "action": i[1], "version": "1.0.0"} for i in items]}


def stage(*ids, **manifests):
    for module_id in ids:
        PACKAGE_OF[module_id] = zip_package(module_id, manifest(module_id, **manifests.get(module_id, {})))

# ------------------------------------------------------------------------------------------ 1.18.64 rename rollback
helper.run_identity_migration = lambda *a, **k: None
RENAME = {"id": "newmod", "action": "rename", "previous_module_id": "oldmod", "version": "1.0.0"}
RENAME_PLAN = {"order": ["newmod"], "actions": [dict(RENAME)]}


def seed_old():
    world({"oldmod": True, "other": True}, {"oldmod": {}, "other": {}})
    (REPO / "extensions" / "oldmod" / "code.py").write_text("old code", encoding="utf-8")
    reports = REPO / "reportsets" / "oldmod"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "set.json").write_text("old reports", encoding="utf-8")
    stage("newmod")


def clear_reportsets():
    base = REPO / "reportsets"
    if base.exists():
        import shutil
        shutil.rmtree(base)


def states():
    return json.loads(STATE_FILE.read_text(encoding="utf-8"))["modules"]


# 1. the install shell fails after the old folders were deleted
clear_reportsets()
seed_old()
FAIL_SCRIPT.add("newmod")
result = run({"action": "batch_install", "plugin_id": "x", "disable_modules": [], "plan": RENAME_PLAN})
FAIL_SCRIPT.discard("newmod")
must(result["status"] == "failed" and result["stage"] == "rollback", ("1: the job ends failed", result))
must((REPO / "extensions" / "oldmod" / "code.py").read_text(encoding="utf-8") == "old code", "1: the old extension is back")
must((REPO / "reportsets" / "oldmod" / "set.json").read_text(encoding="utf-8") == "old reports", "1: the old reportset is back")
must("oldmod" in states() and states()["oldmod"]["enabled"] is True and "other" in states(), ("1: the old state row is back", states()))
must("newmod" not in states(), "1: no new state row")
must(not (REPO / "extensions" / "newmod").exists(), "1: no half-installed new folder")

# 2. the same failure after the install shell succeeded (the runtime sync fails)
clear_reportsets()
seed_old()
SYNC["fail_first"] = 1
result = run({"action": "batch_install", "plugin_id": "x", "disable_modules": [], "plan": RENAME_PLAN})
must(result["status"] == "failed", ("2", result))
must((REPO / "extensions" / "oldmod" / "code.py").is_file() and (REPO / "reportsets" / "oldmod" / "set.json").is_file(), "2: the old module is back")
must(not (REPO / "extensions" / "newmod").exists() and "oldmod" in states(), ("2", states()))

# 3. a successful rename still removes the old module
clear_reportsets()
seed_old()
result = run({"action": "batch_install", "plugin_id": "x", "disable_modules": [], "plan": RENAME_PLAN})
must(result["status"] == "succeeded", ("3: the job succeeds", result.get("error")))
must(not (REPO / "extensions" / "oldmod").exists() and not (REPO / "reportsets" / "oldmod").exists(), "3: the old folders are gone")
must((REPO / "extensions" / "newmod" / "tec_tac.json").is_file(), "3: the new module is installed")
must("oldmod" not in states() and "newmod" in states(), ("3: the state row moved", states()))

# 4. a plain install failure is unchanged: no widening, the other module is untouched
clear_reportsets()
world({"other": True}, {"other": {}})
stage("newmod")
FAIL_SCRIPT.add("newmod")
result = run({"action": "batch_install", "plugin_id": "x", "disable_modules": [], "plan": plan(("newmod", "install"))})
FAIL_SCRIPT.discard("newmod")
must(result["status"] == "failed" and not (REPO / "extensions" / "newmod").exists() and (REPO / "extensions" / "other").is_dir(), "4")

print("OK module rename failed rollback 1.18.64")
