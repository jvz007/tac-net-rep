#!/usr/bin/env python3
"""1.18.62 regression: the single sign-on address check (no Django needed).

The real sso_origin.py runs against stubs. normal_origin and ORIGIN_DEFAULT_PORTS are cut out of the real tactical_websocket.py with ast, so the
test normalises exactly as Core does. urls.py, the view, diagnostics.py, diagnostic_views.py and contracts.py are read as source."""
from __future__ import annotations

import ast
import importlib.util
import sys
import types
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


# ------------------------------------------------------------------ load the real module on stubs
ws_tree = ast.parse((APP / "tactical_websocket.py").read_text(encoding="utf-8"))
wanted = [n for n in ws_tree.body if (isinstance(n, ast.FunctionDef) and n.name == "normal_origin")
          or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "ORIGIN_DEFAULT_PORTS")]
must(len(wanted) == 2, "normal_origin and ORIGIN_DEFAULT_PORTS found")
ws = types.ModuleType("tec_tac.tactical_websocket")
ws.urlsplit = urlsplit
exec(compile(ast.Module(body=wanted, type_ignores=[]), "tactical_websocket.py", "exec"), ws.__dict__)  # noqa: S102 - the repo's own source

pkg = types.ModuleType("tec_tac")
pkg.__path__ = [str(APP)]
console = types.ModuleType("tec_tac.console_certificates")
CONSOLE = {"url": None, "raise": False}


def console_ui_url():
    if CONSOLE["raise"]:
        raise RuntimeError("boom")
    return CONSOLE["url"]


console.console_ui_url = console_ui_url
SETTINGS = types.SimpleNamespace()
dj = types.ModuleType("django")
dj_conf = types.ModuleType("django.conf")
dj_conf.settings = SETTINGS
sys.modules.update({"tec_tac": pkg, "tec_tac.tactical_websocket": ws, "tec_tac.console_certificates": console, "django": dj, "django.conf": dj_conf})
spec = importlib.util.spec_from_file_location("tec_tac.sso_origin", APP / "sso_origin.py")
so = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = so
spec.loader.exec_module(so)
report = so.sso_origin_report

UI = "https://rmm.example.com"
APPAPI = "https://api.example.com"
OTHER = "https://app.example.com"

# ------------------------------------------------------------------ pure function
r = report(UI, [UI, APPAPI], [UI, OTHER])
must(r["status"] == "pass" and r["ui_origin"] == UI and r["trusted_origin"] == UI and r["fix"] is None, r)
r = report(UI, [OTHER, UI], [OTHER, UI])
must(r["status"] == "pass" and r["trusted_origin"] == OTHER, "second in the CSRF list still passes: CSRF_TRUSTED_ORIGINS holds it")
r = report(UI, [OTHER, APPAPI], [OTHER, UI])
must(r["status"] == "warning" and r["ui_origin"] == UI and r["trusted_origin"] == OTHER and r["trusted_origins"] == [OTHER, APPAPI], r)
must(r["summary"] == f"SSO sign-in will fail: put {UI} first in CORS_ORIGIN_WHITELIST in local_settings.py and restart Tactical.", r["summary"])
must("Tactical keeps one trusted frontend" in r["fix"] and "whichever address is first" in r["fix"] and "never edits local_settings.py" in r["fix"], r["fix"])
# a 1.5.2 server: no CSRF list, the first CORS entry only
for empty in (None, [], (), "", 5):
    r = report(UI, empty, [UI, OTHER])
    must(r["status"] == "pass" and r["trusted_origins"] == [UI], (empty, r))
    r = report(UI, empty, [OTHER, UI])
    must(r["status"] == "warning" and r["trusted_origins"] == [OTHER], (empty, r))
# nothing to compare
must(report(None, [UI], [UI])["status"] == "unknown", "no UI origin")
must(report(UI, [], [])["status"] == "unknown" and report(UI, None, None)["status"] == "unknown", "nothing trusted")
must(report(UI, [], ["*"])["status"] == "unknown" and report(UI, [], [""])["status"] == "unknown", "a first CORS entry that is not an origin trusts nothing")
must(report(UI, [], "https://rmm.example.com")["status"] == "unknown", "a string is not a list")
must(report(None, [], [])["status"] == "unknown" and report(None, [], [])["fix"] is None)
# normalising: case, default ports, trailing slash
must(report(UI, ["https://rmm.example.com/path"], [])["status"] == "unknown", "a path in a settings entry is not an origin")
r = report("HTTPS://RMM.Example.com:443", ["https://rmm.EXAMPLE.com:443"], [])
must(r["status"] == "pass" and r["ui_origin"] == UI, r)
r = report("http://rmm.example.com:80", ["http://rmm.example.com"], [])
must(r["status"] == "pass" and r["ui_origin"] == "http://rmm.example.com", r)
r = report("https://rmm.example.com:8443", ["https://rmm.example.com"], [])
must(r["status"] == "warning" and r["ui_origin"] == "https://rmm.example.com:8443", "a different port is a different origin")
# junk is ignored, the next candidate is used
for junk in ("null", "*", "https://rmm.example.com/path", "https://user@rmm.example.com", "ftp://rmm.example.com", "", "https://rmm .example.com", 7, None):
    r = report([junk, UI], [UI], [])
    must(r["status"] == "pass" and r["ui_origin"] == UI, (junk, r))
    r = report(junk, [UI], [])
    must(r["status"] == "unknown" and r["ui_origin"] is None, (junk, r))
# never raises, whatever it is given
class Bad:
    def __iter__(self):
        raise RuntimeError("no")


for args in ((Bad(), Bad(), Bad()), ([Bad()], [Bad()], [Bad()]), (UI, [object()], [object()]), ({"a": 1}, {"b": 2}, {"c": 3})):
    must(report(*args)["status"] in ("unknown", "warning", "pass"), args)
# a set is read in a fixed order
must(report(UI, {UI, OTHER}, [])["trusted_origins"] == sorted([UI, OTHER]), "set order is fixed")

# ------------------------------------------------------------------ the request and the live settings
Req = lambda **meta: types.SimpleNamespace(META=meta)
SETTINGS.CSRF_TRUSTED_ORIGINS = [UI, APPAPI]
SETTINGS.CORS_ORIGIN_WHITELIST = [UI, OTHER]
CONSOLE["url"] = f"{OTHER}/tec-tac/"
must(so.ui_origin_candidates(Req(HTTP_ORIGIN=UI, HTTP_REFERER=f"{OTHER}/x/y?z=1")) == [UI, OTHER, OTHER], "origin, then referer origin, then console address")
must(so.ui_origin_candidates(Req(HTTP_ORIGIN="null", HTTP_REFERER="https://u:p@evil.example/x")) == [OTHER], "junk Origin and a Referer with user info are ignored")
must(so.ui_origin_candidates(Req(HTTP_ORIGIN="https://a.example/path")) == [OTHER], "an Origin with a path is ignored")
must(so.ui_origin_candidates(Req(HTTP_REFERER="not a url")) == [OTHER] and so.ui_origin_candidates(None) == [OTHER], "no request uses the console address")
must(so.ui_origin_candidates(Req(HTTP_REFERER="https://" + "a" * 3000)) == [OTHER], "a very long Referer is ignored")
CONSOLE["url"] = None
must(so.ui_origin_candidates(None) == [], "no source")
CONSOLE["raise"] = True
must(so.ui_origin_candidates(Req(HTTP_ORIGIN=UI)) == [UI], "a failing console source is one candidate fewer")
CONSOLE["raise"] = False

CONSOLE["url"] = f"{UI}/tec-tac/"
s = so.sso_origin_status(Req(HTTP_ORIGIN=UI))
must(s["status"] == "pass", s)
s = so.sso_origin_status(Req(HTTP_ORIGIN=OTHER))
must(s["status"] == "warning" and s["ui_origin"] == OTHER, s)
s = so.sso_origin_status(None)
must(s["status"] == "pass" and s["ui_origin"] == UI, "no request: the console address is used")
CONSOLE["url"] = None
must(so.sso_origin_status(None)["status"] == "unknown", "no request and no console address")
del SETTINGS.CSRF_TRUSTED_ORIGINS
s = so.sso_origin_status(Req(HTTP_ORIGIN=OTHER))
must(s["status"] == "warning" and s["trusted_origins"] == [UI], "a 1.5.2 server: the first CORS entry only")
dj_conf.settings = types.SimpleNamespace()
s = so.sso_origin_status(Req(HTTP_ORIGIN=UI))
must(s["status"] == "unknown", "no settings at all")


class Exploding:
    def __getattr__(self, name):
        raise RuntimeError("settings read failed")


dj_conf.settings = Exploding()
s = so.sso_origin_status(Req(HTTP_ORIGIN=UI))
must(s["status"] == "unknown" and s["fix"] is None, "a settings read that fails gives unknown and never raises")

# ------------------------------------------------------------------ source checks
sso_src = (APP / "sso_origin.py").read_text(encoding="utf-8")
views_src = (APP / "sso_origin_views.py").read_text(encoding="utf-8")
for name, src in (("sso_origin.py", sso_src), ("sso_origin_views.py", views_src)):
    must("open(" not in src and ".write" not in src, f"{name} never opens or writes a file")
    must("write_text" not in src and "unlink" not in src and "subprocess" not in src, f"{name} changes nothing")
must("SessionAuthenticated" in views_src and '"list_accounts"' in views_src and "status=403" in views_src, "the view needs a session and list_accounts")
must("def put" not in views_src and "def post" not in views_src and "def delete" not in views_src, "the view is read only")
urls = (APP / "urls.py").read_text(encoding="utf-8")
must('path("access/sso-origin/", SsoOriginCheckView.as_view()' in urls and "from .sso_origin_views import SsoOriginCheckView" in urls, "urls.py holds the route")
dv = (APP / "diagnostic_views.py").read_text(encoding="utf-8")
must("diagnostic_report(live_capabilities=live, request=request)" in dv, "the diagnostics view passes the request")
dsrc = (APP / "diagnostics.py").read_text(encoding="utf-8")
must("def diagnostic_report(*, live_capabilities: bool = False, request=None) -> dict:" in dsrc, "optional request keyword")
must("_ui_module_sync_check(), _secret_key_access_check(), _sso_origin_check(request)]" in dsrc, "appended after _secret_key_access_check")
must("_helper_check(), _source_ownership_check(), _ui_module_sync_check()" in dsrc, "the 1.18.10 pinned substring is still there")
tree = ast.parse(dsrc)
fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_sso_origin_check")
must(any(isinstance(n, ast.ExceptHandler) and ast.unparse(n.type) == "Exception" for n in ast.walk(fn)), "contained: except Exception")
must("_could_not_run('core.sso.ui_origin'" in ast.unparse(fn) and "BaseException" not in ast.unparse(fn) and "KeyboardInterrupt" not in ast.unparse(fn.body), "contained, KeyboardInterrupt not swallowed")
must('"core.sso.ui_origin"' in dsrc, "check id")
contracts = (APP / "contracts.py").read_bytes().decode("utf-8")
must('"/api/tfd/access/sso-origin/": {' in contracts and "core.sso.ui_origin" in contracts, "the HTTP contract row")
must(contracts.count("\r\n") == contracts.count("\n"), "contracts.py keeps CRLF only")
docs = (ROOT / "docs" / "troubleshooting-diagnostics.md").read_bytes().decode("utf-8")
must("core.sso.ui_origin" in docs and "/api/tfd/access/sso-origin/" in docs and "core.modules.minimum" in docs, "diagnostics doc")
must((ROOT / "docs" / "sso-origin.md").is_file(), "docs/sso-origin.md")
print("sso origin check 1.18.62: PASS")
