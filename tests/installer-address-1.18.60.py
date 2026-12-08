#!/usr/bin/env python3
"""1.18.60 regression: a different first-install address on every server (core.agent_downloads 1.2.0).

The route GET /api/tfd/endpoint-agent/<part>/installer.msi, installer_address(), the url on the publish result and the superuser regenerate.
No Django, no sockets, no Redis: the stubs of installer-serve-cost-1.18.40.py (copied so each file runs alone) plus a one-row runtime
configuration with the same conditional update the real model gives. The REAL agent_downloads.py, agent_download_views.py and
installer_address_views.py (source checks) run. Migration 0053 is compared with models.py by reading both."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib
import importlib.util
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("endpoint_transport_harness", HERE / "endpoint_transport_harness.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
must, CACHE, WALL, ROOT, APP = H.must, H.CACHE, H.WALL, H.ROOT, H.APP

# ------------------------------------------------------------------------------------------------ extra stubs
H.FakeCache.decr = lambda self, key: (self._check(), self.data.__setitem__(key, self.data[key] - 1), self.data[key])[2] if key in self.data else (_ for _ in ()).throw(ValueError("missing"))
SETTINGS = SimpleNamespace(ALLOWED_HOSTS=["rmm-api.example.com"])
H.stub("django")
H.stub("django.conf", settings=SETTINGS)


class FakeHttpResponse:
    def __init__(self, content=b"", status=200, **kw):
        self.content, self.status_code, self.headers = content, status, {}

    def __setitem__(self, key, value):
        self.headers[key] = value

    def __getitem__(self, key):
        return self.headers[key]

    def __contains__(self, key):
        return key in self.headers

    def close(self):
        pass


class FakeFileResponse(FakeHttpResponse):
    def __init__(self, handle, *args, content_type=None, **kw):
        super().__init__(b"", 200)
        self.handle, self.headers["Content-Type"] = handle, content_type

    def read(self):
        return self.handle.read()

    def close(self):
        self.handle.close()


H.stub("django.http", HttpResponse=FakeHttpResponse, FileResponse=FakeFileResponse)
H.stub("rest_framework.views", APIView=type("APIView", (), {}))
H.stub("rest_framework.permissions", AllowAny=type("AllowAny", (), {}))

# the one-row store and the transaction that restores it when the block raises
STORE: dict = {}
STORE_FAIL = {"read": False, "write": False}
ATOMIC_COUNT = [0]


class FakeRow:
    def __init__(self, data):
        self.__dict__.update(data)


class FakeQuerySet:
    def __init__(self, slot, path=None, sha256=None):
        self.slot, self.path, self.sha256 = slot, path, sha256

    def update(self, **kw):  # 1.18.40: the heal write, filtered on path and sha256 as the real one is
        row = STORE.get(self.slot)
        if row is None or (self.path is not None and row["path"] != self.path) or (self.sha256 is not None and row["sha256"] != self.sha256):
            return 0
        row.update(kw)
        return 1

    def first(self):
        if STORE_FAIL["read"]:
            raise RuntimeError("database down")
        return FakeRow(STORE[self.slot]) if self.slot in STORE else None

    def delete(self):
        STORE.pop(self.slot, None)


class FakeManager:
    @staticmethod
    def filter(slot, path=None, sha256=None):
        return FakeQuerySet(slot, path, sha256)

    @staticmethod
    def update_or_create(slot, defaults):
        if STORE_FAIL["write"]:
            raise RuntimeError("database write failed")
        STORE[slot] = dict(defaults, slot=slot)


class FakeInstallerModel:
    objects = FakeManager()


# the one-row runtime configuration (TecTacRuntimeConfig): CONFIG["row"] is None (no row) or {"part": str, "updated_by": user}
CONFIG: dict = {"row": None, "before_update": None}
CONFIG_FAIL = {"read": False, "write": False}
CONFIG_WRITES = [0]


class ConfigRow:
    def __init__(self, data):
        self.installer_address_part, self.updated_by, self.updated_at = data["part"], data["updated_by"], None

    def save(self, update_fields=None):
        if CONFIG_FAIL["write"]:
            raise RuntimeError("database write failed")
        CONFIG_WRITES[0] += 1
        CONFIG["row"] = {"part": self.installer_address_part, "updated_by": self.updated_by}


class ConfigQuery:
    def __init__(self, conditions):
        self.conditions = conditions

    def first(self):
        if CONFIG_FAIL["read"]:
            raise RuntimeError("database down")
        return None if CONFIG["row"] is None else ConfigRow(CONFIG["row"])

    def update(self, **kw):
        # the real UPDATE ... WHERE installer_address_part = <what was read>: it matches only where the stored value is still that one
        if CONFIG_FAIL["write"]:
            raise RuntimeError("database write failed")
        if CONFIG["before_update"] is not None:
            hook, CONFIG["before_update"] = CONFIG["before_update"], None
            hook()
        row = CONFIG["row"]
        if row is None or ("installer_address_part" in self.conditions and row["part"] != self.conditions["installer_address_part"]):
            return 0
        CONFIG_WRITES[0] += 1
        row["part"] = kw["installer_address_part"]
        return 1


class ConfigManager:
    @staticmethod
    def filter(**conditions):
        return ConfigQuery(conditions)

    @staticmethod
    def select_for_update():
        return ConfigManager

    @staticmethod
    def current():
        if CONFIG["row"] is None:
            CONFIG["row"] = {"part": "", "updated_by": None}
        return ConfigRow(CONFIG["row"])


class FakeConfigModel:
    objects = ConfigManager
    current = staticmethod(ConfigManager.current)


class FakeAtomic:
    def __enter__(self):
        ATOMIC_COUNT[0] += 1
        self.snapshot = copy.deepcopy((STORE, CONFIG["row"]))

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            STORE.clear()
            STORE.update(self.snapshot[0])
            CONFIG["row"] = self.snapshot[1]
        return False


H.stub("tec_tac.models", TecTacPublishedInstaller=FakeInstallerModel, TecTacRuntimeConfig=FakeConfigModel)
H.stub("tec_tac.rbac", is_effective_superuser=lambda user: bool(getattr(user, "superuser", False)))
sys_django_db = importlib.import_module("django.db")
sys_django_db.transaction = SimpleNamespace(atomic=lambda: FakeAtomic())

TMP = os.path.realpath(tempfile.mkdtemp(prefix="installer-"))
PLUGIN_ROOT = os.path.join(TMP, "plugins", "endpoint-agent-management")
STATE_ROOT = os.path.join(TMP, "state")
os.makedirs(os.path.join(PLUGIN_ROOT, "files"))
os.makedirs(os.path.join(STATE_ROOT, "endpoint-agent-management"))
EAM = SimpleNamespace(plugin_id="endpoint-agent-management", plugin_type="extension", legacy=False, root=Path(PLUGIN_ROOT))
HALO = SimpleNamespace(plugin_id="halopsa", plugin_type="extension", legacy=False, root=Path(os.path.join(TMP, "plugins", "halopsa")))
PLUGINS = [EAM, HALO]
registry_stub = H.stub("tec_tac.registry", discover_plugins=lambda: list(PLUGINS))
config_stub = H.stub("tec_tac.config", load_layout=lambda path=None: {"TEC_TAC_STATE_ROOT": STATE_ROOT})
H.package.registry, H.package.config = registry_stub, config_stub
# the route asks module_state whether the publisher is enabled: a settable map, a corrupt flag and a read fault
MS = {"enabled": {}, "corrupt": False, "raises": False, "calls": 0}


def ms_load_state():
    MS["calls"] += 1
    if MS["raises"]:
        raise OSError("state unreadable")
    return {"_corrupt": True} if MS["corrupt"] else {"modules": {}}


def ms_is_enabled(module_id, state=None):
    state = state or ms_load_state()
    if state.get("_corrupt"):
        return False
    return bool(MS["enabled"].get(module_id, True))


module_state_stub = H.stub("tec_tac.module_state", load_state=ms_load_state, is_enabled=ms_is_enabled)
H.package.module_state = module_state_stub

AUD: list = []
AUD_FAIL = [False]


def record_agent_installer(**kw):
    H.ORDER.append("audit:" + kw["action"])
    if AUD_FAIL[0] and kw.get("strict"):
        raise RuntimeError("audit down")
    AUD.append(kw)


def record_agent_download(**kw):
    H.ORDER.append("audit:" + kw["action"])
    AUD.append(kw)


def record_audit(**kw):
    H.ORDER.append("audit:" + kw["action"])
    if kw.get("strict") and AUD_FAIL[0]:
        raise RuntimeError("audit down")
    if not kw.get("strict") and AUD_FAIL[0] == "all":
        raise RuntimeError("audit down")
    AUD.append(kw)


H.audit_stub.record = record_audit
H.audit_stub._record_agent_installer = record_agent_installer
H.audit_stub._record_agent_download = record_agent_download
ad = importlib.import_module("tec_tac.agent_downloads")
V = importlib.import_module("tec_tac.agent_download_views")
et = H.et
ad._now = lambda: WALL[0]
MODULE = "endpoint-agent-management"
LOG_RECORDS: list = []


class Capture(logging.Handler):
    def emit(self, record):
        LOG_RECORDS.append(record)


logging.getLogger().addHandler(Capture())
logging.getLogger().setLevel(logging.DEBUG)

MSI_BYTES = b"MSI-bytes-" * 5000
MSI = os.path.join(PLUGIN_ROOT, "files", "TecTacAgent-0.1.2.msi")
STATE_MSI = os.path.join(STATE_ROOT, MODULE, "TecTacAgent-0.1.3.MSI")
SHA = hashlib.sha256(MSI_BYTES).hexdigest()
VERSION = "0.1.2"


def put_file(path=MSI, data=MSI_BYTES):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def reset():
    H.reset()
    AUD.clear()
    AUD_FAIL[0] = False
    LOG_RECORDS.clear()
    STORE.clear()
    STORE_FAIL.update(read=False, write=False)
    CONFIG.update(row=None, before_update=None)
    CONFIG_FAIL.update(read=False, write=False)
    CONFIG_WRITES[0] = 0
    SETTINGS.ALLOWED_HOSTS = ["rmm-api.example.com"]
    MS.update(enabled={}, corrupt=False, raises=False, calls=0)
    ATOMIC_COUNT[0] = 0
    PLUGINS[:] = [EAM, HALO]
    H.CALLER["module_id"] = MODULE
    ad._islink = os.path.islink
    ad._lstat = os.lstat
    ad._fstat = os.fstat
    put_file()
    if os.path.exists(STATE_MSI):
        os.remove(STATE_MSI)
    WALL[0] = 1_000_000.0


def publish(path=MSI, sha=SHA, version=VERSION, module_id=MODULE):
    return ad.publish_installer(module_id, path=path, sha256=sha, version=version)


def installer_rows():
    return [r for r in AUD if r["action"].startswith("custom:agent-installer-")]


def request(real_ip="203.0.113.9", proto=None, extra=None):
    meta = {"REMOTE_ADDR": real_ip}
    if proto:
        meta["HTTP_X_FORWARDED_PROTO"] = proto
    meta.update(extra or {})
    return SimpleNamespace(META=meta, method="GET")


def fetch(part=None, **kw):
    # 1.18.61: the view always takes a part. No part given means the stored one (or a well-formed guess when nothing is stored).
    if part is None:
        part = part_now() or "A" * 32
    return V.InstallerDownloadView().get(request(**kw), part=part)





# ================================================================================================ the tests
PART_RE = re.compile(r"^[A-Za-z0-9_-]{32}$")
SU = SimpleNamespace(username="root", superuser=True)
TECH = SimpleNamespace(username="tech", superuser=False)
SEEN_PARTS: list = []


def slots():
    return CACHE.data.get(ad.INSTALLER_INFLIGHT_KEY, 0)


def part_now():
    return None if CONFIG["row"] is None else CONFIG["row"]["part"]


def remember():
    value = part_now()
    if value and value not in SEEN_PARTS:
        SEEN_PARTS.append(value)
    return value


def nothing_published_404():
    """The reference answer: the part route with the right part and nothing published."""
    saved = dict(STORE)
    STORE.clear()
    answer = fetch()
    STORE.update(saved)
    must(answer.status_code == 404 and answer.content == b"" and slots() == 0, "reference: nothing published is an empty 404")
    return answer


def same_404(r, reference, label):
    must(r.status_code == 404 and r.content == b"" and r.headers == reference.headers and slots() == 0,
         f"{label}: the same empty 404 as nothing published, slot freed")


def good_ok(r):
    body = r.read() if r.status_code == 200 else b""
    must(r.status_code == 200 and body == MSI_BYTES, f"serves the exact bytes, got {r.status_code}")
    must(r["Content-Length"] == str(len(MSI_BYTES)) and r["X-Content-SHA256"] == SHA, "length and hash headers")
    must(r["Content-Disposition"] == 'attachment; filename="TecTacAgent-0.1.2.msi"' and r["Cache-Control"] == "no-store", "disposition and cache headers")
    r.close()
    must(slots() == 0, "the slot is free after close")


# (a) model, migration and settings list, read by AST and source
models_tree = ast.parse((APP / "models.py").read_bytes().decode("utf-8"))
runtime = next(n for n in models_tree.body if isinstance(n, ast.ClassDef) and n.name == "TecTacRuntimeConfig")
field = next(x for x in runtime.body if isinstance(x, ast.Assign) and x.targets[0].id == "installer_address_part").value
must(ast.unparse(field) == "models.CharField(max_length=64, blank=True, default='')", ast.unparse(field))
mig_path = APP / "migrations" / "0053_installer_address_part.py"
mig_source = mig_path.read_text(encoding="utf-8")
adds = [n for n in ast.walk(ast.parse(mig_source)) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "AddField"]
must(len(adds) == 1, "0053 has exactly one AddField")
kw = {k.arg: ast.unparse(k.value) for k in adds[0].keywords}
must(kw["model_name"] == "'tectacruntimeconfig'" and kw["name"] == "'installer_address_part'", kw)
must(kw["field"] == "models.CharField(blank=True, default='', max_length=64)", kw["field"])
must('("tec_tac", "0052_console_ui_url")' in mig_source and mig_source.count("dependencies = [") == 1, "0053 depends on 0052 only")
must(len(list((APP / "migrations").glob("0053_*.py"))) == 1, "0053 is the only 0053 migration")  # 1.18.64: 0054 now exists, so the old "no 0054" clause is gone
must(mig_source.startswith("from django.db import migrations, models"), "the shape of its neighbours")
rs_source = (APP / "runtime_settings.py").read_text(encoding="utf-8")
must("installer_address_part" not in rs_source, "the part is not in runtime_settings.py (no setting name, no serializer, no PATCH)")

# (b) the right part serves, with every header, and frees the slot
reset()
must(publish()["outcome"] == "ok", "published")
good = remember()
must(PART_RE.fullmatch(good or ""), f"the part is 32 URL-safe characters: {good!r}")
good_ok(fetch(part=good))
good_ok(fetch(part=good))
must(CONFIG_WRITES[0] == 1, "the part was written once and never by a serve")

# (c) wrong, short, long, empty, non-ASCII and old parts: the identical empty 404
reset()
publish()
good = remember()
reference = nothing_published_404()
for label, wrong in (("a wrong part", "A" * 32), ("a part one short", good[:-1]), ("a part one long", good + "A"), ("an empty part", ""),
                     ("a non-ASCII part", "é" * 32), ("a case-changed part", good.swapcase()), ("a leading space", " " + good[1:])):
    if wrong != good:
        same_404(fetch(part=wrong), reference, label)
old_part = good
must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "ok"}, "regenerated")
remember()
same_404(fetch(part=old_part), reference, "the old part")
good_ok(fetch(part=part_now()))

# (d) compare_digest on utf-8 bytes; the anonymous route never writes
views_src = (APP / "agent_download_views.py").read_text(encoding="utf-8")
must('hmac.compare_digest(part.encode("utf-8"), stored.encode("utf-8"))' in views_src, "compare_digest on utf-8 bytes")
part_block = views_src[views_src.index("stored = ad.get_installer_part(slot=slot)"):views_src.index("try:\n            row = ad.load_installer(slot)")]
must("create=True" not in part_block and ".update(" not in part_block and ".save(" not in part_block and "get_installer_part(slot=slot)" in part_block, "the route's part check only reads")
reset()
r = fetch(part="A" * 32)
must(r.status_code == 404 and CONFIG["row"] is None and CONFIG_WRITES[0] == 0, "an anonymous request creates no row and no part")
fetch(part="A" * 32)
must(CONFIG["row"] is None and CONFIG_WRITES[0] == 0 and not STORE, "twice: still nothing written")
publish()
must(CONFIG["row"] is not None and PART_RE.fullmatch(part_now()), "the publisher made the part")
reset()
STORE["endpoint-agent"] = {"module_id": MODULE, "path": MSI, "sha256": SHA, "size": len(MSI_BYTES), "version": VERSION, "mtime_ns": None, "slot": "endpoint-agent"}
reference = nothing_published_404()
CONFIG["row"] = {"part": "", "updated_by": None}
same_404(fetch(part="A" * 32), reference, "an empty stored part matches no guess")
same_404(fetch(part=""), reference, "an empty stored part matches an empty path part")
CONFIG["row"] = {"part": "short", "updated_by": None}
same_404(fetch(part="short"), reference, "a malformed stored part matches nothing, not even itself")

# (e) the fixed route is gone (1.18.61): the view cannot be called without a part
reset()
publish()
try:
    V.InstallerDownloadView().get(request())
    must(False, "the view must require a part")
except TypeError:
    pass
good_ok(fetch())
STORE.clear()
r = fetch()
must(r.status_code == 404 and r.content == b"", "the part route answers 404 when nothing is published")

# (f) a refusal reads nothing more; a store fault is 503; plain text is 403; busy slots are 503
reset()
publish()
calls = MS["calls"]
r = fetch(part="A" * 32)
must(r.status_code == 404 and MS["calls"] == calls, "a refused part never reaches the publisher state or the file")
CONFIG_FAIL["read"] = True
r = fetch(part=part_now() or "A" * 32)
must(r.status_code == 503 and r.headers.get("Retry-After") == "30" and slots() == 0, "a store fault is 503 with Retry-After, slot freed")
CONFIG_FAIL["read"] = False
r = fetch(part=part_now(), proto="http")
must(r.status_code == 403 and slots() == 0, "plain text is 403 before anything is read")
CACHE.data[ad.INSTALLER_INFLIGHT_KEY] = ad.INSTALLER_MAX_INFLIGHT
r = fetch(part=part_now())
must(r.status_code == 503 and r.headers.get("Retry-After") == "30", "both slots busy: 503")
CACHE.data.pop(ad.INSTALLER_INFLIGHT_KEY, None)

# (g) get_installer_part: reading never creates, creating is conditional, two creators end with one value
reset()
must(ad.get_installer_part() == "" and CONFIG["row"] is None, "read without create on an empty server: none, no row")
made = ad.get_installer_part(create=True)
remember()
must(PART_RE.fullmatch(made) and ad.get_installer_part() == made and ad.get_installer_part(create=True) == made, "created once, then stable")
reset()
CONFIG["row"] = {"part": "", "updated_by": None}
OTHER = "B" * 32
CONFIG["before_update"] = lambda: CONFIG["row"].__setitem__("part", OTHER)  # the other worker wins between our read and our write
must(ad.get_installer_part(create=True) == OTHER and part_now() == OTHER, "two creators: the one that wrote first keeps the value, the other adopts it")
reset()
CONFIG["row"] = {"part": "bad part!", "updated_by": None}
fixed = ad.get_installer_part(create=True)
remember()
must(PART_RE.fullmatch(fixed) and part_now() == fixed, "a malformed stored value is replaced by a creator")
reset()
CONFIG_FAIL["write"] = True
try:
    ad.get_installer_part(create=True)
    must(False, "a write fault raises")
except RuntimeError:
    pass

# (h) installer_address: only the publisher, exact shape, host rules
reset()
result = ad.installer_address(MODULE)
good = remember()
must(result["outcome"] == "ok" and result["reason"] is None, result)
must(result["url"] == f"https://rmm-api.example.com/api/tfd/endpoint-agent/{good}/installer.msi" and PART_RE.fullmatch(good), "exact url shape")
must(ad.installer_address(MODULE)["url"] == result["url"], "stable on a second call")
publish()
good_ok(fetch(part=good))
for who, caller, arg in (("Core itself", None, MODULE), ("an unverifiable caller", None, "halopsa"), ("a mismatch", MODULE, "halopsa"), ("another module", "halopsa", "halopsa")):
    reset()
    H.CALLER["module_id"] = caller
    must(ad.installer_address(arg) == {"outcome": "denied", "url": None, "reason": None} and CONFIG["row"] is None, f"{who} is denied, url None, nothing created")
for hosts, label in (([], "empty"), (["*"], "a wildcard"), ([".example.com"], "a leading dot"), (["bad host"], "not a host")):
    reset()
    SETTINGS.ALLOWED_HOSTS = hosts
    must(ad.installer_address(MODULE) == {"outcome": "unavailable", "url": None, "reason": "host_unavailable"} and CONFIG["row"] is None, f"ALLOWED_HOSTS {label}: host_unavailable")
reset()
SETTINGS.ALLOWED_HOSTS = ["rmm.example.com:8443"]
must(ad.installer_address(MODULE)["url"].startswith("https://rmm.example.com:8443/api/tfd/endpoint-agent/"), "a host with a port")
reset()
CONFIG_FAIL["write"] = True
must(ad.installer_address(MODULE) == {"outcome": "unavailable", "url": None, "reason": "store_unavailable"}, "a store fault is store_unavailable")

# (i) publish ok carries the same url; the other results are unchanged
reset()
result = publish()
remember()
must(result["outcome"] == "ok" and result["reason"] is None and set(result) == {"outcome", "reason", "url"}, result)
must(result["url"] == ad.installer_address(MODULE)["url"] and PART_RE.fullmatch(part_now()), "publish ok carries the installer_address url")
reset()
SETTINGS.ALLOWED_HOSTS = []
must(publish() == {"outcome": "ok", "reason": None, "url": None} and STORE, "no host: the publish still succeeds, url None")
reset()
CONFIG_FAIL["write"] = True
must(publish() == {"outcome": "ok", "reason": None, "url": None} and STORE, "a config store fault never fails the publish")
reset()
must(publish(sha="0" * 64) == {"outcome": "invalid", "reason": "hash_mismatch"}, "invalid unchanged")
must(publish(module_id="halopsa") == {"outcome": "denied", "reason": None}, "denied unchanged")
STORE_FAIL["write"] = True
must(publish() == {"outcome": "unavailable", "reason": "store_unavailable"}, "unavailable unchanged")

# (j) regenerate: superuser only, confirm required, atomic with one strict row, no part anywhere
reset()
publish()
old = remember()
reference = nothing_published_404()
AUD.clear()
must(ad.regenerate_installer_part(TECH, confirm=True) == {"outcome": "denied"} and part_now() == old, "a non-superuser is denied and nothing changes")
rows = [r for r in AUD if r["object_type"] == "agent-installer-address"]
must(len(rows) == 1 and rows[0]["action"] == "deny" and rows[0]["strict"] is False and rows[0]["object_id"] == "installer_address"
     and rows[0]["metadata"] == {"reason": "superuser_required"} and rows[0].get("before") is None and rows[0].get("after") is None, rows)
must(ad.regenerate_installer_part(TECH) == {"outcome": "denied"}, "denied before confirm is looked at (403, never 400)")
AUD.clear()
for bad in (None, False, "true", 1, "yes", {}):
    must(ad.regenerate_installer_part(SU, confirm=bad) == {"outcome": "invalid"} and part_now() == old and not AUD, f"confirm {bad!r}: invalid, nothing changes, no row")
must(ad.regenerate_installer_part(SU) == {"outcome": "invalid"}, "no confirm: invalid")
must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "ok"}, "a superuser regenerates")
new = remember()
must(PART_RE.fullmatch(new) and new != old and CONFIG["row"]["updated_by"] is SU, "a new part, updated_by set")
rows = [r for r in AUD if r["object_type"] == "agent-installer-address"]
must(len(rows) == 1 and rows[0]["strict"] is True and rows[0]["action"] == "modify" and rows[0]["module_id"] == "core" and rows[0]["object_id"] == "endpoint-agent", rows)
must("before" not in rows[0] and "after" not in rows[0] and "metadata" not in rows[0] and rows[0]["actor"] is SU, "no before, no after, no metadata")
must(ATOMIC_COUNT[0] >= 1, "inside a transaction")
same_404(fetch(part=old), reference, "the old address stops at once")
good_ok(fetch(part=new))
AUD_FAIL[0] = True
AUD.clear()
before_part = part_now()
must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "unavailable"} and part_now() == before_part, "a failed audit row keeps the old part")
good_ok(fetch(part=before_part))
AUD_FAIL[0] = False
CONFIG_FAIL["write"] = True
must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "unavailable"} and part_now() == before_part, "a store fault keeps the old part")
CONFIG_FAIL["write"] = False
good_ok(fetch(part=before_part))
AUD_FAIL[0] = "all"
must(ad.regenerate_installer_part(TECH, confirm=True) == {"outcome": "denied"}, "a failing deny row is best effort")
AUD_FAIL[0] = False
reset()
must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "ok"} and PART_RE.fullmatch(remember() or ""), "regenerate on a server with no row yet")

# (k) the view is thin and the routes are registered (source checks: DRF is not installed here)
view_src = (APP / "installer_address_views.py").read_text(encoding="utf-8")
for needle in ("SessionAuthenticated", "RuntimeSettingsWriteMinThrottle", "RuntimeSettingsWriteDayThrottle", 'http_method_names = ["post"]',
               "ad.regenerate_installer_part(request.user, confirm=confirm)", "status=400", "status=503", 'Response({"regenerated": True})', "PermissionDenied"):
    must(needle in view_src, f"view has {needle}")
must("installer_address_part" not in view_src and "get_installer_part" not in view_src, "the view never touches the part")
urls_src = (APP / "urls.py").read_text(encoding="utf-8")
must('path("endpoint-agent/<str:part>/installer.msi", InstallerDownloadView.as_view(), name="tec-tac-endpoint-agent-installer-part")' in urls_src, "part route")
must("endpoint-agent/installer.msi" not in urls_src, "the fixed route is gone (1.18.61)")
must('path("system/installer-address/regenerate/", InstallerAddressRegenerateView.as_view()' in urls_src, "regenerate route")
must(urls_src.count("installer.msi") == 1, "the part route (endpoint-agent) is the only installer route; tectac-agent was withdrawn in the 1.18.69 review")

# (l) the part is in no log record, no audit row and no source-level log line
all_logs = "\n".join(r.getMessage() + " " + str(r.exc_info) for r in LOG_RECORDS)
all_audit = json.dumps(AUD, default=str)
must(len(SEEN_PARTS) >= 6, f"several parts were made, got {len(SEEN_PARTS)}")
for value in SEEN_PARTS:
    must(value not in all_logs, "a part is in a log record")
    must(value not in all_audit, "a part is in an audit row")
ad_src = (APP / "agent_downloads.py").read_text(encoding="utf-8")
handled = ad_src[ad_src.index("def get_installer_part"):ad_src.index("def installer_address(")] + ad_src[ad_src.index("def regenerate_installer_part"):ad_src.index("def publish_installer")]
must("exc_info" not in handled, "no exception trace while the part is handled")
must("before=" not in handled and "after=" not in handled and "metadata={\"reason\"" in handled, "the regenerate rows carry no part")

# (m) contract metadata, rows, docs, line endings
meta = ad.agent_downloads_contract_metadata()
json.dumps(meta)
must(ad.CAPABILITY_VERSION == "1.3.0" and meta["version"] == "1.3.0" and meta["requires_framework"] == ">=1.18.37", "capability 1.2.0, top-level requirement unchanged")
must(meta["operations"] == ["grant_download", "revoke_download", "publish_installer", "unpublish_installer", "installer_address", "agent_api_address"], meta["operations"])
must(meta["operation_versions"]["installer_address"] == {"added_in": "1.2.0", "requires_framework": ">=1.18.60"}, "installer_address version info")
must("installer_address" in meta["operations_detail"] and "url" in meta["operations_detail"]["publish_installer"], "detail text")
must("route" not in meta["installer"] and meta["installer"]["removed_route"]["path"] == "/api/tfd/endpoint-agent/installer.msi" and "removed" in meta["installer"]["removed_route"], "the fixed route is marked removed")
must(meta["installer"]["address_route"]["path"] == "/api/tfd/endpoint-agent/<part>/installer.msi", "the address route")
for name in ("grant_download", "revoke_download"):
    must(meta["operation_versions"][name] == {"added_in": "1.0.0", "requires_framework": ">=1.18.37"}, name)
for name in ("publish_installer", "unpublish_installer"):
    must(meta["operation_versions"][name] == {"added_in": "1.1.0", "requires_framework": ">=1.18.39"}, name)
registered = []
H.stub("tec_tac.capabilities", register_capability=lambda **kw: registered.append(kw) or kw)
ad.register_core_agent_downloads_capability()
must(registered[0]["version"] == "1.3.0" and "installer_address" in registered[0]["operations"] and hasattr(registered[0]["provider"], "installer_address"), "registered with the new operation")
reset()
must(registered[0]["provider"].installer_address(module_id=MODULE)["outcome"] == "ok", "the provider forwards installer_address")
contracts_tree = ast.parse((APP / "contracts.py").read_bytes().decode("utf-8"))
values = {}
for node in contracts_tree.body:
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("CORE_CONTRACTS", "RULES", "HTTP_CONTRACT_DETAILS"):
        values[node.targets[0].id] = ast.literal_eval(node.value)
index = {(r["import_path"], r["name"]): r for r in values["CORE_CONTRACTS"]}
row = index[("tec_tac.agent_downloads", "installer_address")]
must(row["kind"] == "python" and row["audience"] == "module/backend" and callable(ad.installer_address), "installer_address row")
for needle in ("1.18.60", "core.agent_downloads 1.2.0", ">=1.18.60", "host_unavailable", "store_unavailable", "denied with url None"):
    must(needle in row["purpose"], f"row lacks {needle!r}")
must("url" in index[("tec_tac.agent_downloads", "publish_installer")]["purpose"], "publish row mentions url")
details = values["HTTP_CONTRACT_DETAILS"]
part_row = details["/api/tfd/endpoint-agent/<str:part>/installer.msi"]["GET"]
must(part_row["authorization"].startswith("none") and set(part_row["errors"]) == {"403", "404", "405", "503"} and "Added in 1.18.60" in " ".join(part_row["notes"]), "part route detail")
must("/api/tfd/endpoint-agent/installer.msi" not in details, "no contract row for the removed fixed route")
must("REMOVED in Core 1.18.61" in " ".join(part_row["notes"]), "the address row says the fixed route was removed")
regen_row = details["/api/tfd/system/installer-address/regenerate/"]["POST"]
must("superuser" in regen_row["authorization"] and "confirm" in regen_row["request"] and set(regen_row["errors"]) == {"400", "403", "429", "503"} and "never the part" in " ".join(regen_row["notes"]), "regenerate detail")
must(any(r.startswith("First-install address of the public installer (core.agent_downloads 1.2.0, Core 1.18.60") for r in values["RULES"]), "the rule sentence exists")
must(any(r.startswith("Public Endpoint Agent installer (core.agent_downloads 1.1.0, Core 1.18.39, AD-74)") for r in values["RULES"]), "the 1.1.0 rule sentence is kept")
doc = (ROOT / "docs" / "agent-downloads.md").read_text(encoding="utf-8")
for needle in ("installer_address", "/api/tfd/endpoint-agent/<part>/installer.msi", "/api/tfd/system/installer-address/regenerate/", "32 random URL-safe characters", "agent-installer-address",
               "never the part", "removed", "0.1.9", '"confirm": true', "constant time"):
    must(needle in doc, f"docs name {needle}")
caps = (ROOT / "docs" / "capabilities.md").read_text(encoding="utf-8")
must("installer_address" in caps and "1.2.0" in caps, "capabilities.md has the 1.2.0 line")
for name in ("framwork/tec_tac/migrations/0053_installer_address_part.py", "framwork/tec_tac/agent_downloads.py", "framwork/tec_tac/agent_download_views.py",
             "framwork/tec_tac/installer_address_views.py", "framwork/tec_tac/urls.py", "docs/agent-downloads.md", "tests/installer-address-1.18.60.py"):
    must(b"\r" not in (ROOT / name).read_bytes(), name + " must keep LF line endings")
for name in ("framwork/tec_tac/models.py", "framwork/tec_tac/contracts.py", "docs/capabilities.md"):
    data = (ROOT / name).read_bytes()
    must(b"\r\n" in data and data.count(b"\n") == data.count(b"\r\n"), name + " must keep CRLF line endings")

print("installer address 1.18.60 regression: PASS")
