#!/usr/bin/env python3
"""1.18.61 regression: the fixed installer address is removed, and the part never reaches Django's request log on a 503.

No Django, no sockets, no Redis: the stubs of installer-address-1.18.60.py (copied so each file runs alone). The REAL agent_downloads.py and
agent_download_views.py run; urls.py and contracts.py are read as source. A stub of Django's log_response (skips a response with
_has_been_logged, else logs request.path) stands in for django.request."""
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


# ================================================================================================ 1.18.61 tests
urls_src = (APP / "urls.py").read_text(encoding="utf-8")
patterns = re.findall(r'path\("([^"]*)"', urls_src)
installer_patterns = [p for p in patterns if "installer.msi" in p]
must(installer_patterns == ["endpoint-agent/<str:part>/installer.msi"], f"the part route is the only installer route: {installer_patterns}")
must("endpoint-agent/installer.msi" not in urls_src and 'name="tec-tac-endpoint-agent-installer"' not in urls_src, "the fixed route and its name are gone from urls.py")


def route_matches(url_path):
    for p in patterns:
        rx = "^" + "/".join("[^/]+" if seg.startswith("<") else re.escape(seg) for seg in p.split("/")) + "$"
        if re.match(rx, url_path):
            return p
    return None


must(route_matches("endpoint-agent/installer.msi") is None, "the old fixed path matches no pattern: it answers 404 like any unknown path")
must(route_matches("endpoint-agent/" + "A" * 32 + "/installer.msi") == "endpoint-agent/<str:part>/installer.msi", "the part path still matches")

# (b) contract rows
tree = ast.parse((APP / "contracts.py").read_bytes().decode("utf-8"))
values = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("CORE_CONTRACTS", "RULES", "HTTP_CONTRACT_DETAILS"):
        values[node.targets[0].id] = ast.literal_eval(node.value)
details = values["HTTP_CONTRACT_DETAILS"]
must("/api/tfd/endpoint-agent/installer.msi" not in details, "no HTTP_CONTRACT_DETAILS row for the fixed path")
part_row = details["/api/tfd/endpoint-agent/<str:part>/installer.msi"]["GET"]
must(set(part_row["errors"]) == {"403", "404", "405", "503"} and "REMOVED in Core 1.18.61" in " ".join(part_row["notes"]), "the part row is intact and names the removal")
contracts_text = (APP / "contracts.py").read_bytes().decode("utf-8")
must("REMOVED in Core 1.18.61" in contracts_text, "contracts.py carries the REMOVED marker")
must("DEPRECATED since 1.18.60" not in contracts_text and "is deprecated)" not in contracts_text, "no deprecated wording about the fixed route in contracts.py")

# (c) capability metadata
meta = ad.agent_downloads_contract_metadata()
must(ad.CAPABILITY_VERSION == "1.3.0" and meta["version"] == "1.3.0", "capability is 1.3.0 since Core 1.18.69 (1.2.0 before)")
must(meta["operations"] == ["grant_download", "revoke_download", "publish_installer", "unpublish_installer", "installer_address", "agent_api_address"], "operations unchanged")
must("route" not in meta["installer"] and meta["installer"]["removed_route"]["path"] == "/api/tfd/endpoint-agent/installer.msi", "removed_route replaces route")
must("removed in 1.2.x by Core 1.18.61" in meta["installer"]["removed_route"]["removed"] and "answers 404 like any unknown path" in meta["installer"]["removed_route"]["removed"], "removed text")
must("deprecated" not in json.dumps(meta).lower(), "no deprecated text left in the capability metadata")
must("REMOVED in 1.18.61" in meta["installer"]["address_route"]["note"] and "REMOVED in Core 1.18.61" in meta["added_in"], "address row and added_in carry the removal")

# (d) the view requires a part
reset()
publish()
try:
    V.InstallerDownloadView().get(request())
    must(False, "get without a part must raise")
except TypeError:
    pass
views_src = (APP / "agent_download_views.py").read_text(encoding="utf-8")
must("part=None" not in views_src and "part is not None" not in views_src, "no part=None branch in the view")
must("keeps working" not in views_src and "is deprecated" not in views_src and "stays until" not in views_src, "no deprecated wording in the view")

# (e) a request for the old path is not served by the view: it has no route (checked above), and the last segment taken as a part is wrong
reset()
publish()
good = remember()
reference = nothing_published_404()
same_404(fetch(part="installer.msi"), reference, "the old path's last segment taken as a part")

# ------------------------------------------------------------------------------------------------ the 503 never logs the part
DJANGO_LOG: list = []


def django_log_response(req, response):
    """What django's log_response does for a status of 500 and up."""
    if getattr(response, "_has_been_logged", False):
        return
    if response.status_code >= 500:
        DJANGO_LOG.append("Service Unavailable: " + req.path)


def with_path(part):
    req = request()
    req.path = req.path_info = f"/api/tfd/endpoint-agent/{part}/installer.msi"
    return req


def assert_quiet_503(label, call):
    reset()
    publish()
    part = remember()
    DJANGO_LOG.clear()
    LOG_RECORDS.clear()
    req = with_path(part)
    response = call(req, part)
    django_log_response(req, response)
    must(response.status_code == 503 and response.content == b"" and response.headers.get("Retry-After") == "30", f"{label}: 503, empty, Retry-After 30")
    must(response.headers.get("Cache-Control") == "no-store", f"{label}: no-store kept")
    must(response._has_been_logged is True, f"{label}: _has_been_logged is set")
    must(part not in req.path and part not in req.path_info and "<part>" in req.path, f"{label}: the path no longer holds the part")
    must(DJANGO_LOG == [], f"{label}: Django's request logger wrote nothing: {DJANGO_LOG}")
    DJANGO_LOG.clear()
    response._has_been_logged = False
    django_log_response(req, response)
    must(DJANGO_LOG and all(part not in line for line in DJANGO_LOG), f"{label}: the mask alone keeps the part out of the log line")
    texts = "\n".join(r.getMessage() + " " + str(r.exc_info) for r in LOG_RECORDS)
    must(part not in texts, f"{label}: the view's own logger lines never hold the part")


def serve(req, part):
    return V.InstallerDownloadView().get(req, part=part)


def busy(req, part):
    CACHE.data[ad.INSTALLER_INFLIGHT_KEY] = ad.INSTALLER_MAX_INFLIGHT
    try:
        return serve(req, part)
    finally:
        CACHE.data.pop(ad.INSTALLER_INFLIGHT_KEY, None)


def slot_fault(req, part):
    CACHE.down = True
    try:
        return serve(req, part)
    finally:
        CACHE.down = False


def part_fault(req, part):
    CONFIG_FAIL["read"] = True
    try:
        return serve(req, part)
    finally:
        CONFIG_FAIL["read"] = False


def store_fault(req, part):
    STORE_FAIL["read"] = True
    try:
        return serve(req, part)
    finally:
        STORE_FAIL["read"] = False


def state_fault(req, part):
    MS["raises"] = True
    try:
        return serve(req, part)
    finally:
        MS["raises"] = False


def file_fault(req, part):
    original = ad.open_verified

    def boom(*a, **k):
        raise OSError("read fault")

    ad.open_verified = boom
    try:
        return serve(req, part)
    finally:
        ad.open_verified = original


def response_fault(req, part):
    original = V._SlotFileResponse

    def boom(*a, **k):
        raise RuntimeError("response fault")

    V._SlotFileResponse = boom
    try:
        return serve(req, part)
    finally:
        V._SlotFileResponse = original


for label, call in (("busy slots", busy), ("slot store fault", slot_fault), ("part store fault", part_fault), ("installer store fault", store_fault),
                    ("publisher-state fault", state_fault), ("file read fault", file_fault), ("FileResponse fault", response_fault)):
    assert_quiet_503(label, call)
    if label != "busy slots":
        must(slots() == 0, f"{label}: the slot is released on this exit")

# a wrong, short, long, non-ASCII or old part is a 404 and never takes a slot
reset()
publish()
good = remember()
acquired = [0]
original_acquire = ad.acquire_slot


def counting_acquire(*a, **k):
    acquired[0] += 1
    return original_acquire(*a, **k)


ad.acquire_slot = counting_acquire
try:
    must(ad.regenerate_installer_part(SU, confirm=True) == {"outcome": "ok"}, "regenerated")
    current = remember()
    reference = nothing_published_404()
    acquired[0] = 0
    for label, wrong in (("a wrong part", "A" * 32), ("a short part", current[:-1]), ("a long part", current + "A"), ("a non-ASCII part", "é" * 32),
                         ("an empty part", ""), ("the old part", good), ("a part with a slash", current[:-1] + "/")):
        same_404(fetch(part=wrong), reference, label)
        must(acquired[0] == 0, f"{label}: no slot taken")
    CACHE.data[ad.INSTALLER_INFLIGHT_KEY] = ad.INSTALLER_MAX_INFLIGHT
    r = fetch(part="A" * 32)
    must(r.status_code == 404 and acquired[0] == 0, "a wrong part gets 404 and never reaches the slot, even when both are busy")
    r = fetch(part=current)
    must(r.status_code == 503 and r._has_been_logged is True and acquired[0] == 1, "the right part with both slots busy gets the quiet 503")
    CACHE.data.pop(ad.INSTALLER_INFLIGHT_KEY, None)
    good_ok(fetch(part=current))
finally:
    ad.acquire_slot = original_acquire

# source order: shape check, then the read and compare, then the slot
cls = views_src[views_src.index("class InstallerDownloadView"):]
pos_shape = cls.index("ad.INSTALLER_PART_PATTERN.fullmatch(part)")
pos_read = cls.index("stored = ad.get_installer_part(slot=slot)")
pos_compare = cls.index("hmac.compare_digest(part.encode")
pos_slot = cls.index("ad.acquire_slot(ad.INSTALLER_INFLIGHT_KEY")
must(pos_shape < pos_read < pos_compare < pos_slot, "source order: shape, read, compare, slot")
must(cls.count("return _empty(503") == 0 and cls.count("_unavailable(request, self.masked_path)") >= 7, "every 503 on the route goes through _unavailable")
must(views_src.count("_has_been_logged = True") == 1, "the flag is set in one helper")

# docs
doc = (ROOT / "docs" / "agent-downloads.md").read_text(encoding="utf-8")
must("fixed route is removed (Core 1.18.61)" in doc and "keeps working" not in doc, "docs: the fixed route is removed")
must("nginx's access log still holds it" in doc and "part is checked first, then the slot" in doc, "docs: nginx remainder and the new order")
caps = (ROOT / "docs" / "capabilities.md").read_bytes().decode("utf-8")
must("removed (Core 1.18.61" in caps and "deprecated until" not in caps, "capabilities.md says removed")
for name in ("framwork/tec_tac/agent_download_views.py", "framwork/tec_tac/agent_downloads.py", "framwork/tec_tac/urls.py", "docs/agent-downloads.md",
             "tests/installer-fixed-route-removed-1.18.61.py"):
    must(b"\r" not in (ROOT / name).read_bytes(), name + " must keep LF line endings")
for name in ("framwork/tec_tac/contracts.py", "docs/capabilities.md"):
    data = (ROOT / name).read_bytes()
    must(b"\r\n" in data and data.count(b"\n") == data.count(b"\r\n"), name + " must keep CRLF line endings")

print("installer fixed route removed 1.18.61 regression: PASS")
