#!/usr/bin/env python3
"""1.18.69 regression (fail-closed after review round 1): NO second anonymous installer publisher without Johan's signed AD-74 amendment.

unified-agents is denied on publish_installer, unpublish_installer, installer_address and agent_api_address; the /api/tfd/tectac-agent/<part>/installer.msi
route and the tectac-agent-address regenerate route do not exist (404). The Endpoint Agent publisher, row, address and rows are untouched.
No Django, no sockets, no Redis: the stubs of installer-serve-cost-1.18.40.py (copied so each file runs alone) plus a one-row runtime
configuration with the same conditional update the real model gives. The REAL agent_downloads.py, agent_download_views.py and
installer_address_views.py (source checks) run. Migration 0055 is compared with models.py by reading both."""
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


PART_FIELDS = ("installer_address_part", "unified_installer_address_part")


class ConfigRow:
    def __init__(self, data):
        self.installer_address_part, self.unified_installer_address_part = data["installer_address_part"], data["unified_installer_address_part"]
        self.updated_by, self.updated_at = data["updated_by"], None

    def save(self, update_fields=None):
        if CONFIG_FAIL["write"]:
            raise RuntimeError("database write failed")
        CONFIG_WRITES[0] += 1
        CONFIG["row"] = {"installer_address_part": self.installer_address_part, "unified_installer_address_part": self.unified_installer_address_part,
                         "updated_by": self.updated_by}


def blank_row():
    return {"installer_address_part": "", "unified_installer_address_part": "", "updated_by": None}


class ConfigQuery:
    def __init__(self, conditions):
        self.conditions = conditions

    def first(self):
        if CONFIG_FAIL["read"]:
            raise RuntimeError("database down")
        return None if CONFIG["row"] is None else ConfigRow(CONFIG["row"])

    def update(self, **kw):
        # the real UPDATE ... WHERE <field> = <what was read>: it matches only where the stored value is still that one
        if CONFIG_FAIL["write"]:
            raise RuntimeError("database write failed")
        row = CONFIG["row"]
        if row is None or any(row[name] != value for name, value in self.conditions.items() if name in PART_FIELDS):
            return 0
        CONFIG_WRITES[0] += 1
        row.update({k: v for k, v in kw.items() if k in PART_FIELDS})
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
            CONFIG["row"] = blank_row()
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
UA = SimpleNamespace(plugin_id="unified-agents", plugin_type="extension", legacy=False, root=Path(os.path.join(TMP, "plugins", "unified-agents")))
os.makedirs(os.path.join(UA.root, "files"))
PLUGINS = [EAM, HALO, UA]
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
    PLUGINS[:] = [EAM, HALO, UA]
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


# ================================================================================================ the tests
UMODULE = "unified-agents"
UMSI = os.path.join(UA.root, "files", "TecTacUnified-0.2.0.msi")
UBYTES = b"UNIFIED-msi-" * 4000
USHA = hashlib.sha256(UBYTES).hexdigest()
os.makedirs(os.path.join(STATE_ROOT, UMODULE), exist_ok=True)


def as_caller(module_id):
    H.CALLER["module_id"] = module_id


# (a) one publisher only, as AD-74 signed it
must(ad.INSTALLER_PUBLISHERS == ("endpoint-agent-management",), ad.INSTALLER_PUBLISHERS)
must(ad.INSTALLER_SLOTS == {"endpoint-agent-management": "endpoint-agent"}, ad.INSTALLER_SLOTS)

# (b) unified-agents is denied on every operation, as itself and as any claimed id, and nothing is written
reset()
put_file(UMSI, UBYTES)
before, rows_before = copy.deepcopy(STORE), len(AUD)
for who in (UMODULE, "halopsa", None):
    as_caller(who)
    for claimed in (UMODULE, MODULE, "core"):
        must(ad.publish_installer(claimed, path=UMSI, sha256=USHA, version="0.2.0") == {"outcome": "denied", "reason": None}, (who, claimed))
        must(ad.unpublish_installer(claimed) == {"outcome": "denied", "unpublished": False}, (who, claimed))
        must(ad.installer_address(claimed) == {"outcome": "denied", "url": None, "reason": None}, (who, claimed))
        must(ad.agent_api_address(claimed) == {"outcome": "denied", "url": None, "host": None, "reason": None}, (who, claimed))
must(STORE == before and len(AUD) == rows_before and not any("unified" in str(k) for k in STORE), "denials change nothing and write no row")

# (c) the Endpoint Agent publisher still works and can read the Tactical address
reset()
as_caller(MODULE)
r = publish()
must(r["outcome"] == "ok" and set(STORE) == {"endpoint-agent"}, r)
must(re.fullmatch(r"https://rmm-api\.example\.com/api/tfd/endpoint-agent/[A-Za-z0-9_-]{32}/installer\.msi", r["url"] or ""), r)
api = ad.agent_api_address(MODULE)
must(api == {"outcome": "ok", "url": "https://rmm-api.example.com", "host": "rmm-api.example.com", "reason": None}, api)

# (d) no second route: the views, the urls and the contract rows are gone
urls_src = (APP / "urls.py").read_text(encoding="utf-8")
views_src = (APP / "agent_download_views.py").read_text(encoding="utf-8")
addr_src = (APP / "installer_address_views.py").read_text(encoding="utf-8")
contracts_src = (APP / "contracts.py").read_text(encoding="utf-8")
must("tectac-agent" not in urls_src and "Unified" not in urls_src, "no unified route in urls.py")
must("Unified" not in views_src and "Unified" not in addr_src, "no unified view")
must(not hasattr(V, "UnifiedInstallerDownloadView"), "no unified download view")
must('"/api/tfd/tectac-agent/<str:part>/installer.msi"' not in contracts_src and "tectac-agent-address/regenerate" not in contracts_src, "no unified contract rows")
must(not (APP / "migrations" / "0055_unified_installer_address_part.py").exists() or "unified_installer_address_part" in (APP / "models.py").read_text(encoding="utf-8"), "column and migration stay together")
meta = ad.agent_downloads_contract_metadata()
must(meta["installer"]["publishers"] == ["endpoint-agent-management"] and "unified_address_route" not in meta["installer"], meta["installer"])

print("OK agent-downloads-unified-1.18.69 (fail-closed)")
