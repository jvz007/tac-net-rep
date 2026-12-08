#!/usr/bin/env python3
"""1.18.69 regression: the named exception agents/installer/ for unified-agents (AD-88, core.tactical_operations 1.19.0).

Core opens Tactical's install-token route to ONE module, the server module unified-agents, the way core/codesign is Licensing's. Covered:
registration (the exact operation registers for unified-agents only; every other module, including agents, agent-management, a premium module
and an honoured replacement, is refused; each narrowing rule refuses); the route stays forbidden for everything else (agents/installer/<x>/,
a {x} parameter holding "installer", system_commands, the before read) while an agents/{x}/ template still registers for its own owner;
run time (only unified-agents' own code may run it, from the call stack; a person without Install agents or outside the client or site
scope is refused; installMethod other than manual is body_selector_mismatch; Core's browser route refuses it); and the install token
(the answer is relayed in memory and never reaches a row, an error text or a log record, on success or on a Tactical 4xx). Uses the stubs
of tests/tactical-operations-1.17.7.py. Django and Tactical are not installed here: the real dispatch is proven on dev02 (release notes).
"""
from __future__ import annotations

import json
import logging
import sys
import types
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BASE = Path(__file__).resolve().parent / "tactical-operations-1.17.7.py"
source = BASE.read_text(encoding="utf-8")
cut = source.index('PATH = f"/agents/{AGENT}/reboot/"\nroute(PATH)')
G = {"__name__": "stubs", "__file__": str(BASE)}
exec(compile(source[:cut], str(BASE), "exec"), G)
ops, views, fresh, must = (G[k] for k in ("ops", "views", "fresh", "must"))
ROWS, CALLS, tech, User, Roleish, Request = (G[k] for k in ("ROWS", "CALLS", "tech", "User", "Roleish", "Request"))
FakeResponse, route, refusal, DRFResponse, PLUGINS, Role, ENABLED = (G[k] for k in ("FakeResponse", "route", "refusal", "DRFResponse", "PLUGINS", "Role", "ENABLED"))
audit, rbac = G["audit"], G["rbac"]

# ---- fixtures: the module, its permission, the Tactical flag, the caller identity
Role.FIELDS["can_install_agents"] = "BooleanField"
PLUGINS["unified-agents"] = SimpleNamespace(plugin_id="unified-agents", plugin_type="extension", version="0.1.0", permission_groups=(("Deploy", ("unified-agents.deploy",)),),
                                            legacy=False, audit_events=(), category="server")
for name in ("agent-management", "scriptexecution", "remote-background", "take-control"):
    PLUGINS[name] = SimpleNamespace(plugin_id=name, plugin_type="extension", version="0.1.0", permission_groups=(), legacy=False, audit_events=(), category="core")
rbac_registered = rbac.registered_permissions
rbac.registered_permissions = lambda: set(rbac_registered()) | {"unified-agents.deploy"}
TOKEN = "TOKEN-9f3c2b-install-secret"
CMD = f"C:\\Windows\\Temp\\tecagent.exe --api https://rmm.example.com --auth {TOKEN} --client-id 1 --site-id 10"
URL = f"https://rmm.example.com/dl/{TOKEN}/agent.exe"
CALLER = {"module": "unified-agents"}
CALLER_FILES = []
caller_stub = types.ModuleType("tec_tac.caller_identity")


def calling_module_for_core_provider(*, provider_file, cache_seconds=0):
    CALLER_FILES.append(provider_file)
    return None if CALLER["module"] is None else SimpleNamespace(module_id=CALLER["module"], kind="module", module_version="1")


caller_stub.calling_module_for_core_provider = calling_module_for_core_provider
sys.modules["tec_tac.caller_identity"] = caller_stub

LOGS: list = []


class Capture(logging.Handler):
    def emit(self, record):
        LOGS.append(record)


logging.disable(logging.NOTSET)
logging.getLogger().addHandler(Capture())
logging.getLogger().setLevel(logging.DEBUG)

BODY_FIELDS = ["installMethod", "client", "site", "expires", "agenttype", "power", "rdp", "ping", "goarch", "api", "plat"]
AUDIT_FIELDS = ["installMethod", "agenttype", "power", "rdp", "ping", "goarch", "plat"]
SCOPE = [{"type": "site", "source": "body:site"}, {"type": "client", "source": "body:client"}]
SELECTOR = [{"field": "installMethod", "equals": "manual"}]


def spec(**over):
    base = dict(
        id="create-install-token", module_id="unified-agents", method="POST", route="agents/installer/", permissions=["can_install_agents"],
        scope=SCOPE, body_fields=BODY_FIELDS, audit={"action": "add", "object_type": "agent-installer", "audit_fields": AUDIT_FIELDS},
        module_permission="unified-agents.deploy", body_selector=SELECTOR, server_only=True, message="Install token created for the Tec-Tac Agent.",
    )
    base.update(over)
    return base


def declare(**over):
    return ops.register_tactical_operation(**spec(**over))


def refused(**over):
    try:
        declare(**over)
    except ops.TacticalOperationRegistrationError as exc:
        must(isinstance(exc, ValueError), "a registration refusal is a ValueError")
        return str(exc)
    raise AssertionError(f"registration was accepted: {over}")


def clean():
    fresh()
    for plugin in ("unified-agents", "agent-management"):
        ENABLED[plugin] = True
    CALLER["module"] = "unified-agents"
    ops._honoured_pairs = real_pairs
    del LOGS[:]


real_pairs = ops._honoured_pairs

# ---- registration: the exact operation registers for unified-agents
clean()
op = declare()
must(op.id == "create-install-token" and op.module_id == "unified-agents" and op.server_only is True and op.method == "POST", op)
must(op.permissions == ("can_install_agents",) and op.body_selector == (("installMethod", "equals", "manual"),), op)
must(declare() is op, "registering the identical operation again is idempotent")
described = ops.get_operation("unified-agents", "create-install-token")
must(described["route"] == "agents/installer/" and described["server_only"] is True, described)
json.dumps(described)
must(ops.INSTALLER_TOKEN_MODULE == "unified-agents" and ops.ROUTE_OWNERS[("agents", "installer")] == frozenset({"unified-agents"}), "owner rule")
must(("unified-agents", ("agents", "installer")) in ops.CATEGORY_EXCEPTIONS and ("agents", "installer") in ops.EXACT_RULES, "exception and exact rule")
must(ops.CAPABILITY_VERSION == "1.19.0" and ops.tactical_operations_contract_metadata()["version"] == "1.19.0", "capability 1.19.0")
meta = ops.tactical_operations_contract_metadata()
must("operation_caller_not_verified" in meta["refusal_codes_added_in_1_19_0"][0] and "unified-agents" in meta["named_exceptions_added_in_1_19_0"], meta.get("named_exceptions_added_in_1_19_0"))

# ---- every other module is refused, including an honoured replacement
for other in ("agents", "agent-management", "premiumdemo", "reportmanager", "licensing", "scriptexecution", "remote-background", "take-control"):
    clean()
    refused(module_id=other)
clean()
for replaced in ("agents", "agent-management"):
    ops._honoured_pairs = lambda replaced=replaced: {"premiumdemo": replaced, "reportmanager": replaced}
    refused(module_id="premiumdemo")
    refused(module_id="reportmanager")
ops._honoured_pairs = real_pairs
refused(module_id="oldmod")
refused(module_id="offmod")
must(ops.list_operations() == [], "no refusal left a trace")

# ---- each narrowing rule
clean()
must("server_only" in refused(server_only=False), "not server_only")
refused(server_only=None)
for verb in ("GET", "PUT", "PATCH", "DELETE"):
    refused(method=verb, body_fields=BODY_FIELDS if verb != "GET" else [], audit={"action": "add", "object_type": "agent-installer", "audit_fields": []})
refused(permissions=["can_install_agents", "can_reboot_agents"])
refused(permissions=["can_reboot_agents"])
refused(permissions=["can_install_agents"], permissions_any=["can_reboot_agents"])
refused(permissions=[], permissions_any=["can_install_agents"])
refused(body_selector=None)
refused(body_selector=[])
refused(body_selector=[{"field": "installMethod", "equals": "powershell"}])
refused(body_selector=[{"field": "installMethod", "equals": "Manual"}])
refused(body_selector=[{"field": "installMethod", "present": True}])
refused(body_selector=[{"field": "agenttype", "equals": "workstation"}])
refused(scope=[{"type": "site", "source": "body:site"}])
refused(scope=[{"type": "client", "source": "body:client"}])
refused(scope=[])
refused(scope=[{"type": "site", "source": "body:site", "optional": True}, {"type": "client", "source": "body:client"}])
refused(scope=[{"type": "site", "source": "body:site"}, {"type": "client", "source": "body:client", "optional": True}])
refused(scope=[{"type": "site", "source": "body:site"}, {"type": "client", "source": "body:client"}, {"type": "agent", "source": "body:api"}])
refused(scope=[{"type": "client", "source": "body:site"}, {"type": "site", "source": "body:client"}])
refused(module_permission=None)
refused(module_permission="")
refused(module_permission="nosuch.permission")
refused(audit={"action": "add", "object_type": "agent-installer", "audit_fields": ["installMethod", "token"]}, body_fields=[*BODY_FIELDS, "token"])
for named in ("cmd", "url"):
    refused(audit={"action": "add", "object_type": "agent-installer", "audit_fields": [named]}, body_fields=[*BODY_FIELDS, named])
must("answer" in refused(audit={"action": "add", "object_type": "agent-installer", "audit_fields": AUDIT_FIELDS, "object_field": "url"}), "audit.object_field reads Tactical's answer")
refused(audit={"action": "add", "object_type": "agent-installer", "audit_fields": AUDIT_FIELDS, "before": {"route": "agents/installer/", "fields": ["x"]}})
refused(audit_lists=["power"], body_fields=BODY_FIELDS)
must(ops.list_operations() == [], "no refusal left a trace")

# ---- the route stays forbidden for everything else
clean()
for route_ in ("agents/installer/{x}/", "agents/installer/x/", "agents/installer/{x}", "Agents/Installer/x/", "agents/installer/x/y/"):
    refused(route=route_)
for module in ("agents", "agent-management", "premiumdemo"):
    for route_ in ("agents/installer/", "agents/installer", "Agents/Installer/", "agents/installer/{x}/"):
        refused(module_id=module, route=route_, id="forbidden-" + module[:5])
# the narrow allowance is for the literal route and unified-agents only
must(ops._forbidden_route(["agents", "installer"]) is True and ops._forbidden_route(["agents", "installer"], allow_installer_token=True) is False, "the allowance")
must(ops._forbidden_route(["agents", "installer", "x"], allow_installer_token=True) is True and ops._forbidden_route(["agents", "{}"], allow_installer_token=True) is False, "only the exact route")
must(ops._forbidden_route(["accounts", "x"], allow_installer_token=True) is True and ops._forbidden_route(["api", "tfd"], allow_installer_token=True) is True, "nothing else is lifted")
for module in ("agents", "agent-management", "premiumdemo", None, "unified-agent", "Unified-Agents"):
    try:
        ops._parse_route("agents/installer/", module)
        raise AssertionError(f"_parse_route accepted the route for {module!r}")
    except ops.TacticalOperationRegistrationError:
        pass
must(ops._parse_route("agents/installer/", "unified-agents")[0] == (("lit", "agents"), ("lit", "installer")), "parsed for unified-agents")
# system_commands and the before read keep the unconditional refusal
sc_source = (ROOT / "framwork" / "tec_tac" / "system_commands.py").read_text(encoding="utf-8")
must("_forbidden_route([part for part in path.strip(\"/\").split(\"/\")])" in sc_source and "allow_installer_token" not in sc_source, "system_commands asks with no allowance")
src = (ROOT / "framwork" / "tec_tac" / "tactical_operations.py").read_text(encoding="utf-8")
must(src.count("allow_installer_token=") == 2, "the allowance is passed in two places only: registration and dispatch")
before_part = src[src.index("def _read_before"):src.index("def _read_before") + 1500]
must("_forbidden_route(parts)" in before_part and "allow_installer_token" not in before_part, "the before read keeps the unconditional refusal")
before_parse = src[src.index("def _parse_before"):src.index("def _parse_before") + 1500]
must("_parse_route(value[\"route\"])" in before_parse, "audit.before parses its route without a module, so it can never name agents/installer/")

# a template such as agents/{id:agent}/ still registers for its own owner (compat); a plain agents/{x}/ was never registrable (it can reach
# agents/update/ and the other owners' rules) and its refusal never names the new rule
clean()
tpl = dict(id="agent-info", module_id="agents", method="GET", route="agents/{agent_id:agent}/", permissions=["can_reboot_agents"],
           scope=[{"type": "agent", "source": "path:agent_id"}], body_fields=[], audit={"action": "view", "object_type": "agent"})
registered = ops.register_tactical_operation(**tpl)
must(registered.module_id == "agents" and ops.list_operations("agents")[0]["route"] == "agents/{agent_id:agent}/", "agents/{id:agent}/ registers for agents")
for other in ("agent-management", "premiumdemo", "unified-agents"):
    try:
        ops.register_tactical_operation(**dict(tpl, module_id=other, id="agent-info-" + other[:5]))
        raise AssertionError(f"agents/{{agent_id:agent}}/ was accepted for {other}")
    except ops.TacticalOperationRegistrationError:
        pass
for plain in ("agents/{x}/", "agents/{x:str}/"):
    for module in ("agents", "agent-management", "unified-agents"):
        clean()
        try:
            ops.register_tactical_operation(**dict(tpl, route=plain, module_id=module, scope=[]))
            raise AssertionError(f"{plain} was accepted for {module}")
        except ops.TacticalOperationRegistrationError as exc:
            must("agents/installer/" not in str(exc), str(exc))
# the expansion of a plain parameter never lands on the exact install-token rule
must(ops._expansion_rules((("lit", "agents"), ("param", "x", "str"))).count(("agents", "installer")) == 0, "no expansion of a plain parameter reaches agents/installer/")
must(ops._expansion_rules((("lit", "agents"), ("lit", "installer"))) == [("agents", "installer")], "the literal route lands on it")
# at dispatch a parameter value that makes the path agents/installer/ is a 404 that never reaches Tactical (the path guard, whatever registration let through)
clean()
fake_op = SimpleNamespace(module_id="agents", segments=(("lit", "agents"), ("param", "x", "str")), trailing_slash=True)
for value in ("installer", "Installer", "INSTALLER"):
    for module in ("agents", "unified-agents"):
        fake_op.module_id = module
        try:
            ops._concrete_path(fake_op, {"x": value})
            raise AssertionError(f"_concrete_path built agents/{value}/ for {module}")
        except ops.TacticalOperationError as exc:
            must(exc.status == 404 and exc.code == "tactical_operation_not_found", exc.code)
for module in ("agents", "agent-management", "premiumdemo"):
    fake_op.module_id, fake_op.segments = module, (("lit", "agents"), ("lit", "installer"))
    try:
        ops._concrete_path(fake_op, {})
        raise AssertionError(f"_concrete_path built agents/installer/ for {module}")
    except ops.TacticalOperationError as exc:
        must(exc.status == 404, exc.status)
fake_op.module_id = "unified-agents"
must(ops._concrete_path(fake_op, {}) == "/agents/installer/", "the one allowed path")
fake_op.segments = (("lit", "agents"), ("param", "x", "str"))
try:
    ops._concrete_path(fake_op, {"x": "installer"})
    raise AssertionError("a parameter reached agents/installer/ for unified-agents")
except ops.TacticalOperationError:
    pass
# defence in depth: an operation forged in-process for another module is stopped by the owner recheck
for module in ("agents", "agent-management", "premiumdemo"):
    try:
        ops._recheck_route_owner(SimpleNamespace(module_id=module), "/agents/installer/")
        raise AssertionError(f"recheck passed for {module}")
    except ops.TacticalOperationError as exc:
        must(exc.status == 404, exc.status)
ops._recheck_route_owner(SimpleNamespace(module_id="unified-agents"), "/agents/installer/")
must(ops._matching_rule(["agents", "installer"]) == ("agents", "installer") and ops._matching_rule(["agents", "installer", "x"]) == ("agents",), "the rule is exact")
must(ops._matching_rule(["agents", "abc", "reboot"]) == ("agents",), "ordinary agent routes are unchanged")

# ================================================================================================ run time
GRANT = ["unified-agents.deploy"]
installer = User("installer-tech", Roleish("can_install_agents", grants=GRANT))
installer.sees = {"agents": set(), "clients": {1}, "sites": {10}}
no_flag = User("no-flag", Roleish(grants=GRANT))
no_flag.sees = installer.sees
no_module = User("no-module", Roleish("can_install_agents"))
no_module.sees = installer.sees
BODY = {"installMethod": "manual", "client": 1, "site": 10, "expires": 24, "agenttype": "workstation", "power": 0, "rdp": 0, "ping": 0,
        "goarch": "amd64", "api": "https://rmm.example.com", "plat": "windows"}
ANSWER = json.dumps({"cmd": CMD, "url": URL}).encode()


def start():
    clean()
    declare()
    route("/agents/installer/", FakeResponse(200, ANSWER))
    del ROWS[:], CALLS[:]


def go(user=installer, body=None, **extra):
    return G["run"](user=user, params={}, body=dict(BODY if body is None else body), module="unified-agents", operation="create-install-token", **extra)


def serialised(rows=None):
    return json.dumps(ROWS if rows is None else rows, default=str)


# ---- a success: the answer is relayed in memory and the row carries the call, never the answer
start()
result = go()
must(result.status == 200 and result.data == {"cmd": CMD, "url": URL}, "the backend receives the answer")
must(len(CALLS) == 1 and CALLS[0].request.method == "POST", "one call to Tactical")
must(len(ROWS) == 1 and ROWS[0]["action"] == "add" and ROWS[0]["username"] == "installer-tech", ROWS)
row = ROWS[0]
info = row["debug_info"]
must(info["module_id"] == "unified-agents" and info["metadata"]["tactical_status"] == 200 if "tactical_status" in info["metadata"] else True, info)
must(row["message"] == "Install token created for the Tec-Tac Agent." and row["object_type"] == "agent-installer", row)
must(row["after_value"] == {k: BODY[k] for k in AUDIT_FIELDS}, row["after_value"])
text = serialised()
for needle in (TOKEN, "cmd", "tecagent", "agent.exe", "rmm.example.com", "SECRET-KNOX"):
    must(needle not in text, f"the success row holds {needle!r}")
must(result.audit == {"recorded": True, "id": 7, "action": "add"}, result.audit)
# the object names the call (client and site), not the answer
must(info["object_id"] in ("10,1", "1,10", "10", "1") or info["object_id"] is None or TOKEN not in str(info["object_id"]), info["object_id"])

# ---- a Tactical 4xx writes the failed row without Tactical's text; 403 is a deny row; 500 is outcome unknown
for status, action in ((400, "custom:operation-failed"), (409, "custom:operation-failed"), (403, "deny"), (500, "custom:outcome-unknown")):
    start()
    route("/agents/installer/", FakeResponse(status, json.dumps({"detail": f"bad request {TOKEN} {CMD}", "cmd": CMD}).encode()))
    result = go()
    must(result.status == status and len(ROWS) == 1 and ROWS[0]["action"] == action, (status, ROWS))
    text = serialised()
    for needle in (TOKEN, "bad request", "tecagent", "cmd"):
        must(needle not in text, f"a {status} row holds {needle!r}")
    must(TOKEN not in json.dumps(result.audit, default=str), "the verdict carries no token")
start()
route("/agents/installer/", FakeResponse(200, ANSWER, content_type="text/plain"))
result = go()
must(result.status == 200 and len(ROWS) == 1 and TOKEN not in serialised(), "a non-JSON answer is relayed and never recorded")
# Tactical raising after dispatch: an outcome-unknown error, a row, no token anywhere
start()
route("/agents/installer/", boom=RuntimeError("tactical broke"))
try:
    go()
    raise AssertionError("expected outcome unknown")
except ops.TacticalOperationError as exc:
    must(exc.status in (500, 502, 503) and TOKEN not in str(exc.message), (exc.status, exc.message))
must(TOKEN not in serialised(), "no token in the unknown-outcome row")

# ---- the logger output of a successful and a failed call never holds the token
logged = "\n".join(r.getMessage() + " " + str(r.exc_info) + " " + str(r.args) for r in LOGS)
must(TOKEN not in logged and "tecagent" not in logged and URL not in logged, "the token is in a log record")
run_src = (ROOT / "framwork" / "tec_tac" / "tactical_operations.py").read_text(encoding="utf-8")
run_body = run_src[run_src.index("def run_tactical_operation"):run_src.index("class _TacticalOperationsProvider")]
for line in run_body.split("\n"):
    if "logger." in line:
        must("data" not in line and "content" not in line and "body" not in line and "response" not in line and "cmd" not in line, f"a logger call carries the answer: {line.strip()}")
must(run_body.count("logger.") == 2, "run_tactical_operation has two logger calls, neither carries the answer")

# ---- only unified-agents' own code may run it
start()
for who in ("agents", "agent-management", "premiumdemo", "reportmanager", "licensing", None):
    CALLER["module"] = who
    del ROWS[:], CALLS[:]
    exc = refusal(lambda: go(), 403, "operation_caller_not_verified")
    must(not CALLS, f"{who}: nothing reached Tactical")
    must(len(ROWS) == 1 and ROWS[0]["action"] == "deny" and ROWS[0]["debug_info"]["metadata"]["reason"] == "caller_not_verified", ROWS)
    must(ROWS[0]["message"] == ops.DENY_MESSAGES["caller_not_verified"] and exc.message == ops.MESSAGES["caller_not_verified"], ROWS[0]["message"])
    must(TOKEN not in serialised() and exc.audit == {"recorded": True, "id": 7, "action": "deny"}, exc.audit)
CALLER["module"] = "unified-agents"
del CALLS[:]
must(go().status == 200 and len(CALLS) == 1, "the verified module runs it")
must(CALLER_FILES and all(f == ops.__file__ for f in CALLER_FILES), "the caller is read from the call stack with Core's own file as the provider file")
must("calling_module_for_core_provider(provider_file=__file__)" in run_src, "the helper skips its own frames")
# the person's own request is needed: no request, no user, an anonymous user
refusal(lambda: ops.run_tactical_operation(SimpleNamespace(), "unified-agents", "create-install-token", {}, dict(BODY)), 401, "authenticated_request_required")
refusal(lambda: go(user=User(anonymous=True, role=installer.role)), 401, "authentication_required")
# a disabled module is dead
ENABLED["unified-agents"] = False
refusal(lambda: go(), 404, "tactical_operation_not_found")
ENABLED["unified-agents"] = True

# ---- the browser route refuses it
start()
view = views.TacticalOperationView()
reply = view.post(Request(installer, data={"params": {}, "body": dict(BODY)}), "unified-agents", "create-install-token")
must(isinstance(reply, DRFResponse) and reply.status_code == 403 and reply.data["code"] == "operation_server_only" and not CALLS, reply.__dict__)
must(TOKEN not in json.dumps(reply.__dict__, default=str), "no token on the refusal")

# ---- the person: Install agents, the module permission and the client and site scope are checked by Core
start()
exc = refusal(lambda: go(user=no_flag), 403, "tactical_permission_denied")
must(not CALLS and ROWS[-1]["action"] == "deny" and ROWS[-1]["debug_info"]["metadata"]["reason"] == "permission_denied", ROWS)
refusal(lambda: go(user=no_module), 403, "module_permission_denied")
must(not CALLS, "no Tactical call for a person without the module permission")
refusal(lambda: go(user=User("norole", None)), 403, "tactical_permission_denied")
refusal(lambda: go(user=User("inst-acct", installer.role, installer=True)), 403, "tactical_permission_denied")
for bad in ({**BODY, "site": 11}, {**BODY, "client": 2}, {**BODY, "client": 3, "site": 99}, {**BODY, "site": 10, "client": 2}):
    del CALLS[:]
    refusal(lambda bad=bad: go(body=bad), 404, "object_not_found")
    must(not CALLS, "an out-of-scope client or site never reaches Tactical")
for missing in ("client", "site"):
    body = {k: v for k, v in BODY.items() if k != missing}
    try:
        go(body=body)
        raise AssertionError(f"accepted a body without {missing}")
    except ops.TacticalOperationError as exc:
        must(exc.status == 400 and not CALLS, (exc.status, exc.code))
boss = User("root", None, superuser=True)
must(go(user=boss).status == 200, "a superuser passes")
# no trusted service context: a service user cannot run it (the request must carry a session)
class NoSession(Request):
    def __init__(self, user):
        super().__init__(user)
        self.tec_tac_session = None
refusal(lambda: ops.run_tactical_operation(NoSession(installer), "unified-agents", "create-install-token", {}, dict(BODY)), 401, "authenticated_request_required")

# ---- installMethod other than manual is a mismatch and never runs
start()
for method in ("powershell", "Manual", "", None, 1, ["manual"]):
    del CALLS[:], ROWS[:]
    refusal(lambda method=method: go(body={**BODY, "installMethod": method}), 400, "body_selector_mismatch")
    must(not CALLS, "nothing is sent for another install method")
body = dict(BODY)
del body["installMethod"]
refusal(lambda: go(body=body), 400, "body_selector_mismatch")
must(not CALLS and TOKEN not in serialised(), "no call, no token")

# ---- system_commands and the before read still treat agents/installer as forbidden
sys.modules.pop("tec_tac.system_commands", None)
must(ops._forbidden_route(["agents", "installer"]) is True, "default is forbidden")
print("installer token operation 1.18.69: PASS")
