#!/usr/bin/env python3
"""1.18.63: no destination field can add a line or an option to rclone.conf.

The helper imports fcntl, pwd and grp, so this runs on Linux or WSL, not plain Windows.
"""
from __future__ import annotations

import ast
import importlib.util
import pathlib
import tempfile
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/server-backup-helper.py"
CONFIG = {"TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS": "/tmp"}
BAD_CHARS = ["\n", "\r", "\r\n", "\x00", "\t", "\x0b", "\x0c", "\x7f", "\x85", "\u2028", "\u2029"]


def load_helper():
    spec = importlib.util.spec_from_file_location("server_backup_helper_inj_" + uuid.uuid4().hex[:6], HELPER)
    helper = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(helper)
    helper.register_destination = lambda config, destination: None
    return helper


class Log:
    def write(self, text):
        pass


def refused(fn, *args):
    try:
        fn(*args)
    except RuntimeError:
        return True
    return False


def webdav(**over):
    item = {"id": "w", "type": "webdav", "url": "https://dav.example.com/x", "remote_path": "/r", "username": "user@example.com"}
    item.update(over)
    return item


def build_config(helper, destination, secret=None):
    helper.load_secret = lambda config, dest: dict(secret or {})
    helper.rclone_obscure = lambda value: "OBSCURED"
    helper.shutil.which = lambda name: "/usr/bin/rclone"
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        try:
            cfg = helper.make_rclone_config(CONFIG, destination, tmp_path, Log())
        except RuntimeError:
            assert not (tmp_path / "rclone.conf").exists(), "a refused destination wrote rclone.conf"
            return None
        return cfg.read_text(encoding="utf-8")


helper = load_helper()

# validate_destination: username and vendor.
for ch in BAD_CHARS:
    assert refused(helper.validate_destination, webdav(username="user" + ch + "other"), CONFIG), repr(ch)
    assert refused(helper.validate_destination, webdav(vendor="other" + ch + "bearer_token_command = id"), CONFIG), repr(ch)
assert refused(helper.validate_destination, webdav(vendor="evil"), CONFIG)
assert refused(helper.validate_destination, webdav(vendor="other\nbearer_token_command = id"), CONFIG)

# Valid destinations still pass; vendor is normalised.
assert helper.validate_destination(webdav(), CONFIG)["vendor"] == "other"
assert helper.validate_destination(webdav(vendor=""), CONFIG)["vendor"] == "other"
assert helper.validate_destination(webdav(vendor=None), CONFIG)["vendor"] == "other"
assert helper.validate_destination(webdav(vendor="NextCloud"), CONFIG)["vendor"] == "nextcloud"
for vendor in helper.WEBDAV_VENDORS:
    assert helper.validate_destination(webdav(vendor=vendor), CONFIG)["vendor"] == vendor
assert set(helper.WEBDAV_VENDORS) == {"fastmail", "nextcloud", "owncloud", "sharepoint", "sharepoint-ntlm", "rclone", "other"}
assert helper.validate_destination(webdav(username="user@example.com"), CONFIG)["username"] == "user@example.com"
assert helper.validate_destination(webdav(username=""), CONFIG).get("username") in ("", None)
for sample in (
    {"id": "f", "type": "ftp", "host": "ftp.example.com", "port": 2121, "username": "u", "remote_path": "/x", "tls_mode": "explicit"},
    {"id": "s", "type": "scp", "host": "ssh.example.com", "port": 22, "username": "u", "remote_path": "/r"},
    {"id": "r", "type": "sftp", "host": "sftp.example.com", "port": 22, "username": "u", "remote_path": "/r"},
):
    assert helper.validate_destination(sample, CONFIG)["type"] == sample["type"]

# The writer itself.
for ch in BAD_CHARS:
    assert refused(helper.rclone_config_line, "k", "a" + ch + "b"), repr(ch)
assert helper.rclone_config_line("vendor", " other ") == "vendor = other"

# make_rclone_config called directly (a destination saved before this release).
ok = build_config(helper, webdav())
assert ok == "\n".join(["[tectac]", "type = webdav", "url = https://dav.example.com/x", "vendor = other", "user = user@example.com"]) + "\n", ok
ok = build_config(helper, webdav(vendor="nextcloud"), {"password": "p"})
assert ok.splitlines() == ["[tectac]", "type = webdav", "url = https://dav.example.com/x", "vendor = nextcloud", "user = user@example.com", "pass = OBSCURED"], ok
assert build_config(helper, webdav(vendor=""))
poison = "other\nbearer_token_command = id"
assert build_config(helper, webdav(vendor=poison)) is None
assert build_config(helper, webdav(vendor="evil")) is None
assert build_config(helper, webdav(username="u\nbearer_token_command = id")) is None
assert build_config(helper, webdav(url="https://x.example.com\nbearer_token_command = id")) is None
sftp = {"id": "r", "type": "sftp", "host": "h", "username": "u", "port": 22, "remote_path": "/r", "host_key_policy": "insecure"}
helper.ssh_known_hosts = lambda destination, temp, log: None
assert build_config(helper, dict(sftp, host="h\nbearer_token_command = id")) is None
assert build_config(helper, dict(sftp, username="u\rx")) is None
assert "host = h" in build_config(helper, sftp)
s3 = {"id": "b", "type": "s3", "bucket": "b", "remote_path": "/r"}
assert build_config(helper, dict(s3, provider="Other\nx = y")) is None
assert build_config(helper, dict(s3, endpoint="https://e\nx = y")) is None
assert build_config(helper, dict(s3, region="r x = y")) is None
assert build_config(helper, s3, {"access_key": "a\nx = y"}) is None
assert build_config(helper, s3, {"secret_key": "a\x00"}) is None
assert "provider = Other" in build_config(helper, s3)

# Source guard: every line added to lines[] in make_rclone_config goes through the writer.
tree = ast.parse(HELPER.read_text(encoding="utf-8"))
fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "make_rclone_config")


def is_writer(node):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"line", "rclone_config_line"}


added = 0
for node in ast.walk(fn):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "append" and getattr(node.func.value, "id", "") == "lines":
        assert is_writer(node.args[0]), f"lines.append without the writer at line {node.lineno}"
        added += 1
    if isinstance(node, ast.AugAssign) and getattr(node.target, "id", "") == "lines":
        assert isinstance(node.value, ast.List) and all(is_writer(e) for e in node.value.elts), f"lines += without the writer at line {node.lineno}"
        added += 1
    if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "lines" for t in node.targets):
        assert all(isinstance(e, ast.Constant) or is_writer(e) for e in node.value.elts), f"lines = without the writer at line {node.lineno}"
        added += 1
assert added >= 8, added
print("server backup webdav rclone injection 1.18.63: PASS")
