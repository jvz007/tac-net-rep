#!/usr/bin/env python3
"""1.18.64: load_job reads `request` for every action, including the four registered-destination actions.

Before this release the four registered actions raised UnboundLocalError. The real load_job and claim_job run here.
Only the root-only environment calls (chown of the state folders, the Tactical identity lookup) are replaced.
The helper imports fcntl, pwd and grp, so this runs on Linux or WSL, not plain Windows.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import tempfile
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/server-backup-helper.py"
DEST = {"id": "d1", "type": "local", "path": "/tmp"}
REF = "tec-tac-backup-20260101.tgz"


def load_helper(state):
    spec = importlib.util.spec_from_file_location("server_backup_helper_req_" + uuid.uuid4().hex[:6], HELPER)
    helper = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(helper)
    helper.tactical_identity = lambda config=None: (os.getuid(), os.getgid(), "tactical", "/tmp")

    def ensure(config):
        rs = helper.roots(config)
        for key in ("state", "jobs", "logs", "staging"):
            rs[key].mkdir(parents=True, exist_ok=True)
        return rs

    helper.ensure_runtime_dirs = ensure
    return helper


def write_job(helper, config, action, request):
    job_id = str(uuid.uuid4())
    jobs = helper.roots(config)["jobs"]
    jobs.mkdir(parents=True, exist_ok=True)
    path = jobs / f"{job_id}.json"
    path.write_text(json.dumps({"id": job_id, "action": action, "status": "queued", "request": request, "context": {}}))
    os.chmod(path, 0o640)
    return job_id


def exits(fn, *args):
    try:
        fn(*args)
    except SystemExit as exc:
        return str(exc)
    return None


GOOD = {
    "list_registered_destinations": {},
    "list_registered_backups": {"destination_ids": ["d1"]},
    "validate_registered_restore": {"backup_ref": REF, "destination_id": "d1", "restore_mode": "full", "overrides": []},
    "restore_registered_backup": {"backup_ref": REF, "destination_id": "d1", "restore_mode": "full", "overrides": {}},
}
BAD = {
    "list_registered_destinations": {"x": 1},
    "list_registered_backups": {"destination_ids": []},
    "validate_registered_restore": {"backup_ref": REF},
    "restore_registered_backup": {"backup_ref": REF, "destination_id": "bad id", "restore_mode": "full", "overrides": {}},
}
BAD_TEXT = {
    "list_registered_destinations": "invalid list_registered_destinations request schema",
    "list_registered_backups": "invalid registered destination ids",
    "validate_registered_restore": "invalid validate_registered_restore request schema",
    "restore_registered_backup": "invalid registered restore destination id",
}
OTHERS = {
    "validate_destination": {"destination": DEST},
    "validate_restore": {"backup_ref": REF, "destination": DEST, "restore_mode": "full"},
    "restore_backup": {"backup_ref": REF, "destination": DEST, "restore_mode": "full"},
    "get_status": {"destinations": [DEST]},
}


def main():
    with tempfile.TemporaryDirectory() as tmp:
        config = {"TEC_TAC_SERVER_BACKUP_ROOT": tmp, "TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS": "/tmp"}
        helper = load_helper(tmp)
        for action, request in GOOD.items():
            job_id = write_job(helper, config, action, request)
            path, job = helper.load_job(job_id, config)
            assert job["action"] == action and path.exists(), action
            claim_path, claimed = helper.claim_job(job_id, config)
            assert claimed["status"] == "dispatched", action
            assert json.loads(claim_path.read_text())["status"] == "dispatched", action
        for action, request in BAD.items():
            job_id = write_job(helper, config, action, request)
            message = exits(helper.load_job, job_id, config)
            assert message == BAD_TEXT[action], (action, message)
            message = exits(helper.claim_job, job_id, config)
            assert message == BAD_TEXT[action], (action, message)
        # None is accepted for the no-argument action, as before.
        job_id = write_job(helper, config, "list_registered_destinations", {})
        for action, request in OTHERS.items():
            job_id = write_job(helper, config, action, request)
            path, job = helper.load_job(job_id, config)
            assert job["action"] == action
        # The older schema checks still refuse a wrong request.
        job_id = write_job(helper, config, "get_status", {"destinations": "x"})
        assert exits(helper.load_job, job_id, config) == "invalid get_status request schema"
        job_id = write_job(helper, config, "validate_destination", {})
        assert exits(helper.load_job, job_id, config) == "invalid validate_destination request schema"
    print("OK server-backup load_job request 1.18.64")


if __name__ == "__main__":
    main()
