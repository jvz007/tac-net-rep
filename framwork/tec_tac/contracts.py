"""Live Tec-Tac public contract catalog and agent-friendly exports.

The catalog intentionally combines stable framework Python surfaces with
runtime-registered module capabilities, scheduler actions, extension
permissions and the authenticated /api/tfd/ HTTP boundary.
"""
from __future__ import annotations

from importlib import import_module
from inspect import signature
from pathlib import Path
from typing import Iterable

from django.utils import timezone

from .capabilities import list_capabilities
from .rbac import permission_catalog
from .reporting import list_reporting_models
from .registry import TEC_TAC_ROOT
from .scheduler import scheduled_actions, serialize_action
from .resources import resource_contract_metadata


CORE_RESOURCE_CONTRACTS = (
    {"area":"resources","import_path":"tec_tac.resources","name":"user_context","kind":"python","purpose":"Create a Resource Directory authority context from an authenticated Tactical user.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"trusted_service_context","kind":"python","purpose":"Create an explicit trusted non-interactive Resource Directory context; global access is never implicit. Since core.resources 1.9.0 (framework >=1.17.30, AD-34 condition 1) global_access=False is available to the module userinvite only, when the actor names that module and Core verifies the caller from the call stack: the context has no resource visibility and writes no audit row; every other caller is refused.","audience":"trusted backend/service"},
    {"area":"resources","import_path":"tec_tac.resources","name":"list_clients","kind":"python","purpose":"List Tactical clients through the stable scoped Core Resource Directory. Since core.resources 1.5.0 (framework >=1.17.22) each client record carries sites: that client's site records inside the caller's scope (same shape as list_sites records, one query per page), so List clients alone is enough to build a client and site tree, as Tactical's GET /clients/ does. The sites read still needs List sites. Since 1.7.0 (framework >=1.17.24) each record also carries workstation_policy_id, server_policy_id and block_policy_inheritance, and list_clients takes the optional filters alert_template_id and policy_id (the workstation or the server policy), each a positive integer or ResourceValidationError. Since core.resources 1.10.0 (framework >=1.17.40) each client record also carries failing_checks ({error, warning} booleans, Tactical's stored value, as of its last periodic refresh), agent_count (integer) and maintenance_mode (boolean), appended last: a client is computed only from the sites the caller may see (agent_count is the sum, maintenance_mode true when any of them is, failing_checks Tactical's stored client value only when every site is visible, otherwise the OR of the visible sites), so a role never learns of a hidden site; a client with no visible site reads 0, false and both false. Nested sites carry the keys too. They are read only, need no List agents flag (as Tactical's GET /clients/), and agent records never carry them.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"get_client","kind":"python","purpose":"Resolve one scoped Tactical client as a stable Core record. Since core.resources 1.5.0 it carries sites (the client's site records inside the caller's scope). Since core.resources 1.10.0 (framework >=1.17.40) each client record also carries failing_checks ({error, warning} booleans, Tactical's stored value, as of its last periodic refresh), agent_count (integer) and maintenance_mode (boolean), appended last: a client is computed only from the sites the caller may see (agent_count is the sum, maintenance_mode true when any of them is, failing_checks Tactical's stored client value only when every site is visible, otherwise the OR of the visible sites), so a role never learns of a hidden site; a client with no visible site reads 0, false and both false. Nested sites carry the keys too. They are read only, need no List agents flag (as Tactical's GET /clients/), and agent records never carry them.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"create_client","kind":"python","purpose":"Create a Tactical client and its first site through the Core resource write boundary. create_client(*, name, context, site_name=None, custom_fields=None) (core.resources 1.5.0, framework >=1.17.22): site_name is the first site's name (omitted, the site is named Default Site; deprecated), custom_fields is an optional list of {field_id, value} saved in the same transaction. As Tactical does, the client joins the creator's can_view_clients only when that list is not empty. Names may not contain the | character. The record returned carries sites with the first site and the 1.10.0 live keys (failing_checks, agent_count, maintenance_mode).","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"update_client","kind":"python","purpose":"Update a scoped Tactical client through the Core resource write boundary. update_client(client_id, *, name=None, alert_template_id=UNSET, context): at least one of name or alert_template_id (core.resources 1.4.0, framework >=1.17.17). alert_template_id is a positive integer to set the client's alert template or None to clear it; booleans, zero, negatives and text that is not a whole number raise ResourceValidationError, and so does an id that names no template (Tactical's own foreign key decides, Core imports no Alerts model). Core holds only the id: the template list belongs to Alerts. Same write rule as a rename (Tactical can_manage_clients, the Core resources permission, a whole-client grant); can_manage_alerts is not required, matching Tactical's client PUT. The write goes through Tactical's model save, so its own agent alert cache refresh still runs. The audit row carries before and after records (with alert_template_id) and metadata alert_template_changed. Existing calls with name only are unchanged. Since core.resources 1.7.0 (framework >=1.17.24) it also takes workstation_policy_id and server_policy_id (a positive integer to set, None to clear, UNSET to leave alone; an id that names no policy raises ResourceValidationError, Tactical's foreign key decides) and block_policy_inheritance (a real True or False only). Core holds only the ids: Automation owns the policy list. Same write rule as a rename (can_manage_automation_policies is not required, as Tactical's own PUT). The audit row carries metadata policy_changed (names of the changed fields, ids only), and a call that changes nothing writes no row. The record returned carries the 1.10.0 live keys; the audit rows never do. Since core.resources 1.11.0 (framework >=1.17.51) the optional keywords expected_workstation_policy_id, expected_server_policy_id (a positive integer, or None for 'must be unset') and expected_block_policy_inheritance (a real bool) are a compare-and-set guard, all UNSET by default: the compare runs inside the write transaction against the locked record; when a guard is given and the record holds another value nothing is written, no audit row is written and the call raises ResourceConflict whose code is record_changed (HTTP 409 {code: record_changed}), with a plain sentence that names the field and no value. A guard alone is not a change (the 'at least one of' rule stays), a bad guard value is a ResourceValidationError, a call with no guard behaves exactly as before, and there is no guard for the name or the alert template. PATCH accepts the same three keys in the body.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"delete_client","kind":"python","purpose":"Delete a scoped Tactical client after atomically relocating its agents when required.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"list_sites","kind":"python","purpose":"List Tactical sites globally or by client through the stable scoped Core Resource Directory. Since core.resources 1.5.0 (framework >=1.17.22) every site record carries client_name, the owning client's name, so a role with only List sites can group sites by client. Since 1.7.0 (framework >=1.17.24) each record also carries workstation_policy_id, server_policy_id and block_policy_inheritance, and list_sites takes the optional filters alert_template_id and policy_id, as list_clients does. Since core.resources 1.10.0 (framework >=1.17.40) each site record also carries failing_checks ({error, warning} booleans, Tactical's stored value, as of its last periodic refresh), agent_count (integer) and maintenance_mode (boolean), appended last: a site is computed from its own agents only. They are read only, need no List agents flag (as Tactical's GET /clients/), and agent records never carry them.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"get_site","kind":"python","purpose":"Resolve one scoped Tactical site as a stable Core record. Since core.resources 1.10.0 (framework >=1.17.40) it carries failing_checks, agent_count and maintenance_mode, computed from the site's own agents only.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"create_site","kind":"python","purpose":"Create a Tactical site inside the caller's client scope through Core. create_site(*, client_id, name, context, custom_fields=None) (core.resources 1.5.0, framework >=1.17.22): custom_fields is an optional list of {field_id, value} saved in the same transaction. As Tactical does, the site joins the creator's can_view_sites only when that list is not empty. Names may not contain the | character. The record returned carries the 1.10.0 live keys (failing_checks, agent_count, maintenance_mode).","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"update_site","kind":"python","purpose":"Update a scoped Tactical site through the Core resource write boundary. update_site(site_id, *, name=None, client_id=None, alert_template_id=UNSET, context) takes alert_template_id since core.resources 1.4.0 (framework >=1.17.17): a positive integer to set or None to clear, with the same checks, scope rule (a site grant or a grant of the site's client), audit metadata alert_template_changed and Tactical hook as update_client. Since 1.7.0 (framework >=1.17.24) it takes the three policy fields as update_client does. Moving a site (client_id other than the current one) is documented and tested. Since core.resources 1.8.0 (framework >=1.17.25, CQ79) it follows Tactical's Edit site: the agents follow the site, the source site needs its write scope, the destination client needs no grant (a limited role may move a site into a client it holds no grant on), a missing destination client is a 400, the last site of a client is refused, a name clash in the destination is a conflict, the same client is a no-op after the write-scope check, and the audit row carries client_changed, from_client_id, to_client_id and agents_moved (ids and a count only). The record returned carries the 1.10.0 live keys; the audit rows never do. Since core.resources 1.11.0 (framework >=1.17.51) the optional keywords expected_workstation_policy_id, expected_server_policy_id (a positive integer, or None for 'must be unset') and expected_block_policy_inheritance (a real bool) are a compare-and-set guard, all UNSET by default: the compare runs inside the write transaction against the locked record, before a move or any other change, so a stale guard moves nothing; when a guard is given and the record holds another value nothing is written, no audit row is written and the call raises ResourceConflict whose code is record_changed (HTTP 409 {code: record_changed}), with a plain sentence that names the field and no value. A guard alone is not a change (the 'at least one of' rule stays), a bad guard value is a ResourceValidationError, a call with no guard behaves exactly as before, and there is no guard for the name or the alert template. PATCH accepts the same three keys in the body.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"delete_site","kind":"python","purpose":"Delete a scoped Tactical site after atomically relocating its agents within the same client when required.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"list_custom_fields","kind":"python","purpose":"List editable Tactical custom-field definitions and values for a scoped client or site.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"list_custom_field_definitions","kind":"python","purpose":"List the non-hidden Tactical custom-field definitions for a new client or site, each with its default as value, before the object exists (core.resources 1.6.0, Core 1.17.23). list_custom_field_definitions(resource_type, *, context) returns {resource_type, fields: [{field_id, name, type, options, required, value}]} in the same order and shape as list_custom_fields. No per-client data is read, so nothing is scoped. Gate: the create's own (Tactical can_manage_clients or can_manage_sites plus the Core permission; a superuser passes; a service context is refused). resource_type must be exactly client or site, else a validation error. HTTP: GET /api/tfd/resources/custom-fields/?resource_type=client|site. Needs framework >=1.17.23.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"update_custom_fields","kind":"python","purpose":"Update scoped client/site Tactical custom-field values through Core validation and audit.","audience":"authorized backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"list_agents","kind":"python","purpose":"List Tactical agents globally or by client/site through the stable scoped Core Resource Directory. Since core.resources 1.12.0 (framework >=1.17.58) it takes the keyword-only sort_by (hostname, client, site, platform or last_seen) and sort_dir (asc, the default, or desc): lowercase and case-sensitive, anything else (an unknown key, an unknown direction, an empty value, a value that is not text) raises ResourceValidationError (HTTP 400 invalid_resource_request). The order is applied inside the caller scope and before the page is cut, always followed by the old order (client, site, host name, agent id) so paging is stable; last_seen puts an agent that never reported last in both directions. A valid sort_dir without sort_by is accepted and ignored. Without sort_by the order is exactly the 1.11.0 order. GET /api/tfd/resources/agents/ takes the same two query parameters. Since core.resources 1.13.0 (framework >=1.18.32) every agent record also carries the read-only keys status (Tactical's own word: online, offline or overdue, worked out from last_seen, offline_time and overdue_time with the rule of Tactical's Agent.status) and version (Tactical's agent version text, empty when blank), appended after last_seen. The rows are scoped like the rest: no new route, permission or global read.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"get_agent","kind":"python","purpose":"Resolve one scoped Tactical agent using its stable agent_id. Since core.resources 1.13.0 the record carries the read-only keys status (Tactical's own word: online, offline or overdue) and version (Tactical's agent version text) after last_seen.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"scope_descriptor","kind":"python","purpose":"Describe the caller's Tactical client and site scope once (core.resources 1.4.0, framework >=1.17.17): scope_descriptor(*, context) returns {mode, unrestricted, whole_client_ids, site_ids, whole_client_count, site_count}. mode is unrestricted, clients (only whole-client grants), sites (only explicit site grants), mixed or none. unrestricted is a superuser, a role superuser or a role with both can_view_clients and can_view_sites empty (Tactical's own rule). whole_client_ids are the explicit can_view_clients grants. site_ids are the explicit can_view_sites grants only, not the sites of a granted client. No role, a Tactical installer user and any lookup failure give mode none (fail closed). A trusted global service context is unrestricted; a service context that is not global is refused. A scope question only: no can_list_* flag is needed. Modules use this instead of reading Tactical's Role.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"scope_unrestricted","kind":"python","purpose":"True when the caller sees every client and site (core.resources 1.4.0, framework >=1.17.17): scope_unrestricted(context). The unrestricted flag of scope_descriptor.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"has_whole_client_access","kind":"python","purpose":"May the caller act on a whole client (core.resources 1.4.0, framework >=1.17.17): has_whole_client_access(client_id, *, context) is true only for an unrestricted caller or a role that lists the client in can_view_clients, and only when the client exists. A site-only role never holds the whole client, not even the client that owns its site. No can_list_clients is needed (a scope question only). No role, an installer user and any lookup failure give False. A malformed client_id raises ResourceValidationError. A trusted global service context has whole access to every existing client.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"ResourceAccessContext","kind":"python","purpose":"The authority context every Resource Directory call takes. Since core.resources 1.4.0 it has a read-only property scope that returns scope_descriptor(context=self), computed when read and never cached on the context.","audience":"consumer/backend"},
    {"area":"resources","import_path":"tec_tac.resources","name":"resolve_resource","kind":"python","purpose":"Resolve a client, site or agent through one generic Core operation. A client or site record carries the 1.10.0 live keys (failing_checks, agent_count, maintenance_mode); an agent record never does.","audience":"consumer/backend"},
)

CORE_CONTRACTS = (
    {
        "area": "licensing-server",
        "import_path": "tec_tac.licensing_server_url",
        "name": "get_licensing_server_url",
        "kind": "python",
        "purpose": "Read-only (added 1.17.99, AD-56, additive): the Licensing Server address as a root setting. get_licensing_server_url() returns {url, source, configured, reason}. url is the https address from the root-owned key TEC_TAC_LICENSING_SERVER_URL in tec-tac.conf, without a trailing slash; source is config or default; configured is true only when a valid value is set; reason is null, or a plain sentence when a configured value was refused. A value is valid when it is https, has a host, and holds no user info, query, fragment, space or control character; an invalid value is treated as unset (the default https://lic-service.tec-tac.techxflow.net.za applies) and the reason is logged. Nothing on the web can change it. The call reads one small file and makes no network call. Core holds no Licensing Server credential and calls that server itself never: the Licensing module is the only client. Also validate_licensing_server_url(value) -> (address or None, reason or None). Needs framework >=1.17.99.",
        "audience": "licensing module/backend",
    },
    {
        "area": "publisher-trust",
        "import_path": "tec_tac.trusted_publishers",
        "name": "list_trusted_publishers",
        "kind": "python",
        "purpose": "List root-managed trusted publisher policy metadata without exposing private signing material.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "publisher-trust",
        "import_path": "tec_tac.trusted_publishers",
        "name": "verify_release_files",
        "kind": "python",
        "purpose": "Verify exact package bytes, detached Ed25519 signature and local publisher policy before installation.",
        "audience": "framework/internal",
    },
    {
        "area": "audit",
        "import_path": "tec_tac.audit",
        "name": "record",
        "kind": "python",
        "purpose": "Record a Tec-Tac module event through Core into Tactical's unified AuditLog trail. Since 1.17.20 the action custom:operation-failed is Core-only (Core writes it when Tactical refuses a change) and gives AuditContractError. Since 1.17.20 (additive; needs framework >=1.17.20) a signed-in person who holds none of the module's own permissions is accepted as the actor when Core finds the module is the declaring owner of the action, meaning it registered at least one Tactical operation: action deny is accepted for any such module, and any other action only when it is the audit action of one of the module's operations that has no module_permission and the person holds every Tactical flag of that operation (an installer user, an unauthenticated actor, module core, a legacy or disabled module, a module with no operation, an undeclared action and an operation that needs a module permission stay refused with AuditContractError). Core marks the row debug_info.actor_authority = declared-operation-owner; a caller cannot supply it. Since 1.17.30 (AD-34 conditions 1 and 2, additive; needs framework >=1.17.30) a module whose manifest category is server (and, since 1.17.95, core: Johan's AD-34 amendment of 29 October 2026) may also write a deny row for a signed-in person who holds none of its permissions, only for the action deny and only when Core verifies from the call stack that the caller is that same module (a missing or different caller, a Core frame, any other action, any other category (premium, test, empty and module core), an installer user and a legacy or disabled module stay refused with AuditContractError). Core marks the row debug_info.actor_authority = server-module-deny; a caller cannot supply it. The verifying helper is Core-private and no module may import it. Since 1.17.95 (AD-31, AD-34 and AD-54 eighth amendment, additive; needs framework >=1.17.95) record() takes the optional keyword verified_run, and a run or deny row is also accepted for a signed-in person who holds none of the provider module's permissions when the provider opted in (a capability it registered sets metadata allowed_callers: [module ids] and audit_person_for_allowed_callers: true; allowed_callers alone does not count) and Core itself finds from the call stack that the module that called the provider is an installed, enabled, non-legacy module on that list (never from an argument), and the person is proved by a real request with a session whose user is the actor, or, with no request, by the VerifiedSchedulerRun Core returned to that calling module (verified_run), of a run that is still running and whose owner is the actor. Any other action, an unverified or unlisted caller, a stand-in request, another person, an installer user and a hand-built or copied run stay refused with AuditContractError. Core marks the row debug_info.actor_authority = verified-module-caller and debug_info.actor_via_module_id = the calling module; a caller cannot supply either. Backend record() only: the browser audit path is unchanged. Since 1.17.6 operation_context may not carry browser_provenance or core_refusal, and since 1.17.7 server_provenance: they are Core-owned and give a contract error. For a Tactical call use a registered Tactical operation (core.tactical_operations) so Core writes the row where the call happens. Core's own writers (record_browser_declared, record_core_refusal and, since 1.17.8, the private _record_tactical_operation) are Core-internal and not callable by modules. Worked example (1.17.51, no behaviour change): Checks lets a person who holds only can_list_checks export an event log by declaring the read as a Tactical operation (method GET, permissions ['can_list_checks'], no module_permission, audit action export) and writing its export row from its backend with record(action='export', ...); Core accepts it as declared-operation-owner. The same row is refused for a person without the flag, for a module with no export operation, for an operation that sets module_permission, for an installer user and for any other action. A module that adopts it needs requires.framework >=1.17.51 (see docs/module-audit.md). Since 1.18.39 (additive; needs framework >=1.18.39) record() takes the optional keyword agent_id (a Tactical agent id, ^[A-Za-z0-9._-]{1,80}$, else AuditContractError): Core looks up the hostname with one indexed query and sets Tactical's AuditLog.agent and AuditLog.agent_id, so the row shows Agent, Client and Site on the Audit page. An unknown device keeps agent_id with no hostname and a lookup fault never fails a write (strict or not); without agent_id nothing changes and no lookup runs. Rows with agent_id are filtered by the viewer's agent scope on the Audit page; rows without stay visible as before. object_id keeps its own meaning.",
        "audience": "provider/backend",
    },
    {
        "area": "audit",
        "import_path": "tec_tac.audit",
        "name": "service_audit_actor",
        "kind": "python",
        "purpose": "Create Core-owned service/system provenance for scheduled and background audit events without fake Tactical users.",
        "audience": "provider/backend",
    },
    {
        "area": "audit",
        "import_path": "tec_tac.audit",
        "name": "device_audit_actor",
        "kind": "python",
        "purpose": "Create Core-owned device/probe provenance for callback audit events without fake Tactical users.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "register_reporting_model",
        "kind": "python",
        "purpose": "Register a module-owned Django model with Tactical Report Manager through Core. 1.17.4: new optional hidden_fields (list of field or property names that Report Manager hides and refuses; Core's own bridge cannot hide columns, so such a model is served only through Report Manager). Status rows gain hidden_fields, forwarded and row_scope. This is now a shim over reportmanager.registry (AD-15): when Report Manager 0.3.0 or later is enabled, the registration is held pending (available false, state pending-report-manager, no exception) and forwarded at once, or replayed in id order after start-up, when the capability is available. A Report Manager validation state (invalid, duplicate, not-owner, native-model-clash, unknown-provider, provider-disabled, model-unavailable) removes the registration and raises ReportingRegistrationError with that state. An availability state (row-scope-unavailable, bridge-unavailable, core-bridge-active, hidden-fields-unavailable) keeps the registration, logs a warning and returns the row without raising. To switch, resolve reportmanager.registry (has_capability) and call its register_model. The shim is removed after every module in modules/ has switched; no date is set.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "unregister_reporting_model",
        "kind": "python",
        "purpose": "Remove a module reporting-model registration and resynchronize Tactical runtime state. 1.17.4: a registration that was forwarded to Report Manager is removed there too.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "list_reporting_models",
        "kind": "python",
        "purpose": "List registered report-facing models with provider and availability metadata. 1.17.4: forwarded registrations return Report Manager's live row; pending ones return Core's row. Rows gain hidden_fields, forwarded and row_scope.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "reporting_model_status",
        "kind": "python",
        "purpose": "Return live availability for one public reporting-model registration. 1.17.4: the row gains hidden_fields, forwarded and row_scope.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "reporting_bridge_status",
        "kind": "python",
        "purpose": "Return the state of Core's Tactical reporting bridge. Keys: available, installed, error (Core's bridge error or the handover error), native_models, tec_tac_models, total_models, dynamic_schema (unchanged), plus 1.17.4 owner (core, reportmanager or pending), handover (Report Manager 0.3.0 or later was enabled at start-up, so Core did not patch Tactical), fallback (Core took its bridge back because reportmanager.registry is not the owner of the bridge), forwarded_models, pending_models, row_scope_enforced and row_scope_models {enforced, unscoped} (registration ids), plus 1.17.5 bridge_error (only Core's own bridge error, or null) and handover_error (only the handover error, for example Report Manager owns the bridge but reports unhealthy, or null); error is their combination (bridge_error or handover_error). Additive: error is unchanged. During handover installed stays false and no _tec_tac_reporting_bridge marker is set; Report Manager reads installed and the marker. row_scope_enforced true means Core offers the scope hook (scoped_report_manager), not that every registered model is scoped; the per-model truth is row_scope.enforced. It never calls Report Manager.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "ReportingRegistrationError",
        "kind": "python",
        "purpose": "ValueError raised for a refused reporting-model registration. 1.17.4: carries state, one of invalid, duplicate, not-owner, native-model-clash, unknown-provider, provider-disabled or model-unavailable.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "scoped_report_manager",
        "kind": "python",
        "purpose": "Return a Django manager for a report-facing model: objects = scoped_report_manager(client='client_id', site='site_id', include_unassigned=False). Tactical's report engine calls Model.objects.filter_by_role(user) when the manager has it, before every operation, so rows are limited to the person's clients and sites: a superuser, or a role with neither can_view_clients nor can_view_sites, sees all rows; no role sees none; otherwise a row shows when its client path is in the granted client ids or its site path is in the visible site ids (granted sites plus the sites of granted clients). A row with no client or site is hidden unless include_unassigned. A model that declares neither path shows no rows to a scoped person. Since 1.17.29 (additive, opt-in, framework >=1.17.29) the keyword server_wide=True declares rows that belong to the server and carry no client or site (an invitation history, a certificate observation): it must be a bool, it is refused with client, site or include_unassigned (ReportingRegistrationError), and since 1.17.30 (AD-34 condition 3) filter_by_role shows its rows to effective superusers only (a Django superuser or a role superuser; a role with no client or site limits, a scoped role, no role, no user and any error see none; server modules will get their own role system later, AD-34 condition 4), so model_row_scope reports it enforced; a pathless manager without the flag is still not enforced. Paths are ORM lookup paths such as client_id or agent__site__client_id. Since 1.18.41 (AD-76, CQ93 option 2, additive, requires framework >=1.18.41) a server_wide model also guards Tactical's user-less scheduled path: outside tec_tac.reporting.schedule_run its using() raises ScheduledReportRefused, and inside schedule_run the person who last saved the schedule alone decides (an effective superuser at run time, else the same plain message in the report history, never an empty report). A client or site scoped model is unchanged: a report run with no signed-in user (Tactical's scheduled report runner) is unscoped by Tactical itself for those models, and Core cannot scope it. A visible row still exposes its own columns; hidden_fields is a separate control. It works whichever bridge serves the model.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "schedule_run",
        "kind": "python",
        "purpose": "Context manager schedule_run(owner_username), since 1.18.41 (additive, requires framework >=1.18.41; AD-76, CQ93 option 2). Marks the code inside the with block as one scheduled report run and yields owner_ok. owner_username is the person who last saved the schedule (Tactical's modified_by, else created_by). Core looks the user up by exact username and checks is_effective_superuser at that moment; an empty, None or unknown name and any lookup error mean not OK. It never raises by itself, so a report with no server-wide model still runs for a demoted owner. Inside the block a server_wide model (scoped_report_manager(server_wide=True)) decides by the owner alone: an effective superuser gets the rows, anyone else gets ScheduledReportRefused (a PermissionError subclass) with the plain text 'A scheduled report may show server-wide data only when the person who last saved the schedule is a superuser.', which Tactical's run_report stores as the error of the report history. The person who clicked Run now is ignored inside the block. Outside the block a server_wide model's using() raises the same error. Client and site scoped models and on-screen runs are unchanged. The state is reset on exit, also after an exception, and a nested block restores the outer state. Only Report Manager is expected to call it, around Tactical's run_scheduled_report.",
        "audience": "provider/backend",
    },
    {
        "area": "reporting",
        "import_path": "tec_tac.reporting",
        "name": "model_row_scope",
        "kind": "python",
        "purpose": "model_row_scope(app_label, model) returns {enforced, source, client_field, site_field, include_unassigned, server_wide} (server_wide added in 1.17.29, additive: true when the model declared scoped_report_manager(server_wide=True), false otherwise). enforced is true only when Model.objects.filter_by_role is Core's scoped_report_manager implementation (not overridden) and the declared paths resolve on the model, or the model declared server_wide and no path (its rows are visible to effective superusers only since 1.17.30). source is core, model (a manager with its own filter_by_role, which Core cannot vouch for) or null. Every reporting status row carries it as row_scope.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "SchedulerPermanentError",
        "kind": "python",
        "purpose": "Signal a scheduled-action failure that should not consume configured retries.",
        "audience": "provider",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "SchedulerTransientError",
        "kind": "python",
        "purpose": "Signal a scheduled-action failure that may use configured retries.",
        "audience": "provider",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "register_scheduled_action",
        "kind": "python",
        "purpose": (
            "Register a stable business action with the shared Tec-Tac Scheduler. permission is a Tec-Tac permission code, None (managers only), "
            "a Tactical role flag written 'tactical:can_manage_winupdates', or a list or tuple of those (any-of, at most 8, no duplicates; "
            "since 1.17.17, requires framework >=1.17.17 for the tactical: form and the list). The shape is checked at registration and a bad "
            "shape raises SchedulerError. A flag or code that does not exist fails closed when used (nobody but a scheduler manager passes) "
            "and is logged. The same check is repeated just before a one-off run, so a run whose owner lost the flag is skipped. Since 1.17.65 a scheduled run of a user-owned schedule is not re-checked (see below). "
            "serialize_action and the exported scheduler_actions rows carry permission (the single entry, or the entries joined with ' | ') "
            "and permission_any (the list, empty for a single entry). "
            "Since 1.17.63 (requires framework >=1.17.63) an optional last keyword unattended=False is accepted (CQ179 b). Module-facing change in 1.17.65 (signed by Johan on 20 October 2026, AD-13 condition 2 amended, CQ184 b, CQ186, CQ189): every SCHEDULED run of a user-owned schedule is not re-checked against its creator's current rights, for every registered action, flagged or not, because the right was checked when the person created or edited the schedule and Core stores and audits who that was. "
            "A manual or one-off run is always re-checked. unattended= is still accepted, keeps its validation (a bool; True only for an action id listed in the module's signed manifest system_actions, else SchedulerError) and has no effect (CQ188). A module-owned schedule with a stored creator name is exempt only for an action still listed in the signed manifest system_actions and registered with core.system_actions. "
            "Core still checks the caller, that the module is enabled and honoured, that the action is declared in the signed manifest, the snapshotted targets, the 2000 cap, at-most-once and the audit row. "
            "Cost, stated plainly: a person who is demoted or deactivated later keeps their unattended schedules running until someone removes or edits them, as in Tactical. "
            "ScheduledAction gains the last field unattended (default False); serialize_action is unchanged. "
            "Since 1.17.111 (framework >=1.17.111, additive) an optional last keyword delegable_to=() (a list of up to five other module ids) may be given for an action listed in the module's signed manifest under scheduler_person_actions, so a workflow module can start it unattended for a person who confirmed once (describe_delegation, register_delegation_grant, issue_delegation_ticket, start_delegated_run). It is refused with SchedulerError unless the id is listed in the manifest (an unreadable manifest refuses), the id is not also a system action and every module named is one Core's allow-list names for this action (today only maintenance for wapm.profile-install, AD-43). Identical re-registration is idempotent; a different delegable_to under the same id is refused like any changed definition. ScheduledAction gains the last field delegable_to (default (), so equality of every earlier action holds)."
        ),
        "audience": "provider",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "reconcile_schedule",
        "kind": "python",
        "purpose": "Idempotently create/update a backend-module-owned schedule using owner_module + owner_key. Since 1.17.17 an owner_key that starts with one-off: raises SchedulerError: that prefix is reserved to Core, and only start_one_off_run makes such a schedule. Since 1.17.63 (CQ176, requires framework >=1.17.63) an optional keyword-only confirmed_by_request=None names the person behind the schedule: it must be a real Django or DRF request that passed Core's session check (the proof run_tactical_operation asks for), never a user id or a stand-in object (SchedulerNotAllowed). Core checks that person's permission for the action and Tactical scope of the targets, stores the creator and the confirmer by name, writes one audit row for the creation and one for every change, and the module stays the owner and the executor. WITHOUT a request, a schedule that has a stored creator can only be switched off or left as it is: any change to its action, targets, parameters, timing or policies, and switching it back on, raises SchedulerError. A call without the keyword on a schedule with no stored creator behaves as in 1.17.62. Since 1.17.66 (framework >=1.17.66) an optional keyword-only confirmation_id=None: for a declared system action (listed in the signed manifest system_actions and registered with core.system_actions), an enabled schedule and a confirmed_by_request, Core checks at this creation or edit the owning module's permission, the Tactical flags of the table row, the person's Tactical scope over every target, that the targets read as endpoints within the ceiling, the parameters, the module enabled and a replacement honoured, and refuses without a valid id issued for that person, action, targets, parameters and timing (SystemActionCreationRefused, a SchedulerNotAllowed; one deny row). An allowed creation or change writes its strict audit row with total_agents, groups and when. Any other action behaves exactly as before. Since 1.17.68 (module-facing, framework >=1.17.68; Johan, 21 October 2026, Q-APM12 option b): a call with confirmed_by_request IS an edit by that person. Core stores that person's Tactical client and site scope and role flags at that moment on the schedule (creation_scope), so an unattended run reads what the person could reach when they saved it and never their live row (see VerifiedSchedulerRun). When the person is not the stored owner, Core moves the ownership to them (created_by, created_by_username, confirmed_by_username, updated_by) after the unchanged permission and scope checks, stores their scope, and writes one strict modify audit row with owner_changed_from, owner_changed_to and previous_confirmed_by. Ownership never widens a schedule: the person's own Tactical scope must cover every target, with no bypass for a scheduler manager, or the call raises TakeoverRefused (a SchedulerNotAllowed, reason takeover_out_of_scope, the plain text 'You cannot take over this schedule: some of its targets are outside your Tactical scope.') and nothing changes; one deny row is written after the rollback. A call that only switches the schedule off moves nothing. A module-owned target type that the module registered a resolver for (register_target_resolver) is judged by the endpoints that resolver names. The signature is unchanged, and a module call with no request still cannot change a person's schedule. Since 1.17.88 (module-facing, additive, framework >=1.17.88) two optional keywords month_week=None and month_weekday=None give a monthly schedule the nth weekday of the month: month_week is 1, 2, 3, 4 (the first to the fourth) or -1 (the last), month_weekday is 0 (Monday) to 6 (Sunday). A monthly schedule uses day_of_month or the pair, never both, and the pair is both or neither (SchedulerError with a plain message otherwise). Core finds the day in the schedule's own zone and runs it at run_time. Weeks 1-4 exist in every month, so no month is skipped. The schedule API (GET, POST and PATCH /api/tfd/scheduler/schedules/) accepts and returns month_week and month_weekday (null for every other schedule), and the system-action confirmation text and key include them. A call that does not pass them behaves as before. Since 1.17.97 (module-facing, additive, framework >=1.17.97; Johan, 30 October 2026) a key an administrator removed from the Scheduler page (Remove on a schedule whose owner module is not installed) is remembered: a call WITHOUT confirmed_by_request for that (owner_module, owner_key) creates nothing, logs once and returns None, the answer the call already gave for enabled=False when none exists, so a module that reconciles on every start is not broken and does not bring the schedule back. A call WITH confirmed_by_request (a person saving it in the module) creates the schedule normally and clears the marker. disable_owned_schedule and remove_owned_schedule called by the module itself clear the marker. Read it with removed_owned_schedule. A key nobody removed behaves exactly as before. The signature is unchanged.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "disable_owned_schedule",
        "kind": "python",
        "purpose": "Disable a backend-module-owned schedule without direct model access.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "remove_owned_schedule",
        "kind": "python",
        "purpose": "Remove an idle backend-module-owned schedule without direct model access.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "get_scheduled_action",
        "kind": "python",
        "purpose": "Resolve one registered scheduler action in the current backend process.",
        "audience": "framework/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "scheduled_actions",
        "kind": "python",
        "purpose": "Enumerate registered scheduler actions in the current backend process.",
        "audience": "framework/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "get_effective_policy",
        "kind": "python",
        "purpose": "Return the Core-owned effective Tec-Tac session security policy.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "list_sessions",
        "kind": "python",
        "purpose": "List safe server-side Tec-Tac session records without exposing token fingerprints.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "list_audit_events",
        "kind": "python",
        "purpose": "Read sanitized Core session-security audit events for administration/reporting modules.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "page_audit_events",
        "kind": "python",
        "purpose": "Read one bounded page of sanitized Core session-security audit events with total-count metadata.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "revoke_session",
        "kind": "python",
        "purpose": "Revoke one Core Tec-Tac session independently of Tactical token validity.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "revoke_user_sessions",
        "kind": "python",
        "purpose": "Revoke a user's Core sessions, optionally preserving one current session.",
        "audience": "provider/backend",
    },
    {
        "area": "session-security",
        "import_path": "tec_tac.session_security",
        "name": "SessionAuthenticated",
        "kind": "python",
        "purpose": "DRF permission enforcing Tactical authentication plus Core Tec-Tac session trust.",
        "audience": "provider/backend",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "register_capability",
        "kind": "python",
        "purpose": "Register a stable, versioned public cross-module backend contract. Since 1.17.9 (AD-20) the id must still begin with the provider module id and a dot, except that the honoured replacement of a core or server module may register that module's capability ids, and only the ids it declares in its manifest capabilities. Since 1.17.11 a refused registration also removes an earlier registration of the same id by the same module, so the name stays capability-unavailable.",
        "audience": "provider",
    },
    {
        "area": "module-replacement",
        "import_path": "tec_tac.module_replacement",
        "name": "honoured_replacement",
        "kind": "python",
        "purpose": "honoured_replacement(module_id) -> the core or server module id that module replaces right now, or None (1.17.9, AD-20; server modules since 1.17.11). Worked out from manifests and module state on every call, so disabling the replacement ends it at once. Never raises.",
        "audience": "core module/backend",
    },
    {
        "area": "module-replacement",
        "import_path": "tec_tac.module_replacement",
        "name": "replaced_by",
        "kind": "python",
        "purpose": "replaced_by(module_id) -> the module that honourably replaces that core or server module right now, or None (1.17.9, AD-20).",
        "audience": "core module/backend",
    },
    {
        "area": "module-replacement",
        "import_path": "tec_tac.module_replacement",
        "name": "replacement_status",
        "kind": "python",
        "purpose": "replacement_status(module_id=None) -> {module_id, replaces, enabled, honoured, reason, message, capabilities, conflict, degraded, unregistered, registered_mismatch} for one module that declares replaces (None when it declares none), or a list for every such module (1.17.9, AD-20). reason is one of replacement-disabled, target-missing, target-not-core (the module it names is not a core or server module), target-enabled, competing-replacement, capabilities-undeclared, capability-missing, capability-major-mismatch, capability-version-lower. conflict (1.17.11) is true when the replacement and the module it replaces are both enabled: Core does not load the replacement and queues a job that disables it. degraded is informational: it is true when a declared capability is not registered at run time, and also when registered_mismatch is not empty. registered_mismatch (1.17.10) lists {capability, declared, registered, reason} for each capability the replacement tried to register outside its declared major version or below its declared minor.patch; Core refused it, so the name stays unavailable. It lives in the running process and clears on restart or when a correct registration follows. A core module's undeclared-id refusal is logged once and is not listed here.",
        "audience": "core module/backend/browser",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "get_capability",
        "kind": "python",
        "purpose": "Resolve another module's public backend contract without importing provider internals.",
        "audience": "consumer",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "has_capability",
        "kind": "python",
        "purpose": "Boolean runtime availability check for a public capability.",
        "audience": "consumer",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "capability_status",
        "kind": "python",
        "purpose": "Return structured missing/disabled/unhealthy/version-incompatible capability state. Since Core 1.17.58 a state can also be health-reentrant (additive): a provider health callback that, directly or through another capability, asked for the status of a capability whose health check was already running on the same thread (A -> B -> A), or nested more than 8 deep. Core answers available false at once, with a reason that names only the capability ids in the chain, instead of recursing. get_capability raises CapabilityUnhealthy for it (its state attribute stays unhealthy), so callers that handle unhealthy need no change; a caller that compares the status dict state against a list of names should treat any state other than available as not available. check_health=False is unchanged. The returned dict has these keys (documented since Core 1.17.111; every key existed earlier, so this is additive): id (the capability id asked for); module_id (the module that provides the capability: the registering module, or for an unregistered capability the module the id or the module_id argument names; Automation Manager reads it for its Managed by message); available (True only when state is available); state (available, missing, disabled, capability-unavailable, version-incompatible, unhealthy, health-reentrant or health-unchecked); required_version (the version range asked for, or None); installed_version (the provider module's installed version, or None); capability_version (the registered capability's own version, or None when not registered); description (the registered description, or an empty text); operations (a list of the registered operation names); metadata (a copy of the registered metadata dict); reason (plain text for a state other than available, otherwise None); health (the provider health details, {} when none, or {checked: false} for check_health=False); health_checked (the check_health argument as a bool); replaces (the core module a replacement registered this capability for, or None). A new key is added only with a new row here.",
        "audience": "consumer/diagnostics",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "list_capabilities",
        "kind": "python",
        "purpose": "Enumerate registered capability metadata with live runtime state.",
        "audience": "diagnostics",
    },
    {
        "area": "capabilities",
        "import_path": "tec_tac.capabilities",
        "name": "build_operation_context",
        "kind": "python",
        "purpose": "Build common cross-module audit/source context for provider calls.",
        "audience": "consumer",
    },
    {
        "area": "registry",
        "import_path": "tec_tac.registry",
        "name": "get_plugin",
        "kind": "python",
        "purpose": "Inspect installed plugin identity and package version metadata.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "registry",
        "import_path": "tec_tac.registry",
        "name": "get_plugins",
        "kind": "python",
        "purpose": "Enumerate registered extensions/reportsets and compatibility plugins.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "module-state",
        "import_path": "tec_tac.module_state",
        "name": "is_enabled",
        "kind": "python",
        "purpose": "Check persisted module runtime enablement.",
        "audience": "backend",
    },
    {
        "area": "module-state",
        "import_path": "tec_tac.module_state",
        "name": "is_visible",
        "kind": "python",
        "purpose": "Check module navigation visibility; visibility is not service health.",
        "audience": "backend/UI plumbing",
    },
    {
        "area": "module-state",
        "import_path": "tec_tac.module_state",
        "name": "module_record",
        "kind": "python",
        "purpose": "Read persisted module state metadata.",
        "audience": "backend/diagnostics",
    },
    {
        "area": "module-state",
        "import_path": "tec_tac.module_state",
        "name": "version_satisfies",
        "kind": "python",
        "purpose": "Evaluate Tec-Tac semantic-version constraints.",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "has_extension_permission",
        "kind": "python",
        "purpose": "Authoritative backend check for a declared Tec-Tac extension permission.",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "is_effective_superuser",
        "kind": "python",
        "purpose": "is_effective_superuser(user) -> bool (public since 1.17.115, additive, requires framework >=1.17.115): is this an active, signed-in superuser? True only for an authenticated user who is not explicitly inactive and whose is_superuser is exactly True, or whose Tactical role has is_superuser exactly True (Tactical's own rule). Fails closed and never raises: an inactive user, a failing role read or an odd object answers False.",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "effective_permissions",
        "kind": "python",
        "purpose": "Return the authenticated user's effective Tec-Tac extension permissions.",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "registered_permissions",
        "kind": "python",
        "purpose": "Enumerate extension permission codenames registered by loaded modules.",
        "audience": "diagnostics",
    },
    {
        "area": "saved-views",
        "import_path": "tec_tac.saved_views",
        "name": "list_views",
        "kind": "python",
        "purpose": "List the saved views a user can read for one module (and optionally one view_key). Same rules as the HTTP contract.",
        "audience": "consumer/backend",
    },
    {
        "area": "saved-views",
        "import_path": "tec_tac.saved_views",
        "name": "get_view",
        "kind": "python",
        "purpose": "Read one saved view the user can read; a private view they cannot read raises SavedViewNotFound.",
        "audience": "consumer/backend",
    },
    {
        "area": "saved-views",
        "import_path": "tec_tac.saved_views",
        "name": "create_view",
        "kind": "python",
        "purpose": "Create a saved view owned by the user. Writes a strict Core audit row in the same transaction.",
        "audience": "consumer/backend",
    },
    {
        "area": "saved-views",
        "import_path": "tec_tac.saved_views",
        "name": "update_view",
        "kind": "python",
        "purpose": "Change the name, payload or readers of a saved view. Owner only.",
        "audience": "consumer/backend",
    },
    {
        "area": "saved-views",
        "import_path": "tec_tac.saved_views",
        "name": "delete_view",
        "kind": "python",
        "purpose": "Delete a saved view. Owner only. Failures raise a SavedViewError subclass (SavedViewValidationError, SavedViewNotFound, SavedViewPermissionDenied, SavedViewConflict, SavedViewAuditError).",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "operators_for",
        "kind": "python",
        "purpose": "The operators a field of one kind offers, each {id, label} (core.filter_sets 1.1.0, framework >=1.17.50; date and number since 1.17.52). The six ids and labels are Core's one vocabulary (equals, not_equals, contains, not_contains, starts_with, ends_with; the same as Groups' STRING_OPERATORS). kind 'text' gets all six, 'bool' equals only, 'id' (client, site) equals and not_equals on the ID plus the four text operators matched on the display name when the field declares a name (has_name=True). Since 1.17.52 (additive) kind 'date' gets equals ('Is'), not_equals ('Is not'), before, after, on_or_before, on_or_after, between, in_the_last and not_in_the_last, and kind 'number' gets equals, not_equals ('Does not equal'), greater_than, less_than, at_least, at_most and between. The new ids live in their own tables, so the six-id OPERATORS table and the 'operators' key of the fields route and of the capability metadata stay the six; the full vocabulary is in the metadata keys all_operators, date_operators and number_operators. An unknown kind still raises FilterSetValidationError.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "validate_filter_set",
        "kind": "python",
        "purpose": "Check a filter {version, match 'all'|'any', rules [{kind 'rule', field, operator, value} | {kind 'group', match, rules}]} against the fields a person may use; return the normalized tree. Refuses, never drops: a field not in the list (FilterSetFieldUnavailable), an operator the field's kind does not offer, a value of the wrong type, a control character, a value over 200 characters, more than 50 rules or 20 groups, groups nested more than 3 deep. Empty rules match nothing, as in Groups. Fields are the declarations {id, label, kind text|id|bool, lookup or row_key, name_lookup or name_key for kind id, scope_kind 'client'|'site' for kind id (optional, since 1.17.51, never shown to the browser; Core uses it to keep an out-of-scope id out of a shared set), values {source distinct|static|none, options}} a module returns; Core validates each and drops a bad one with a log line. Since 1.17.52 (additive, core.filter_sets 1.1.0) a field of kind 'date' or 'number' is accepted. A date value is a strict ASCII YYYY-MM-DD string, a real date from 1970-01-01 to 2100-12-31 (whole days only, UTC days); between is {from, to} with both ends inclusive and from <= to; in_the_last and not_in_the_last are {amount, unit} with unit minutes, hours or days and amount a whole number from 1 to 525600 minutes, 8760 hours or 3650 days (a bool, decimal, text or other unit is refused). A number is a JSON int or a finite float (a bool, NaN, infinity, numeric text and a magnitude above 10**15 are refused); number between is {from, to} with from <= to; a number outside the field's minimum or maximum, or a decimal on an integer field, is refused. A dict with any other key is refused, and so is an operator the kind does not offer. The tree keeps the relative form, so a saved 'last 7 days' stays live. No new rule keys: the value is held in the rule's single value.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "build_q",
        "kind": "python",
        "purpose": "A Django Q for a filter, built from the module's declared lookups only. The tree is validated again first. Values go to Django as data (iexact, icontains, istartswith, iendswith escape %, _ and backslash): no raw SQL, no regular expression and no field name from the browser. not_* operators negate with ~Q, so an empty value still matches not_equals, as Groups does. The module ANDs it onto its own role-scoped list, so a filter can only narrow. Since 1.17.52: build_q(normalized, fields, *, now=None). now (keyword only, default the real clock, a naive value counts as UTC) is read once per call. A date or number rule emits only plain equality, __gte, __lt, __lte and __gt on the declared lookup, so a module may point lookup at an annotation it added to its queryset (Agents' count of pending actions) as long as it applies the annotation before it filters. Days are UTC days: equals is [D, D+1), before is < D 00:00, on_or_before is < D+1, after is >= D+1, on_or_after is >= D, between is [from, to+1), in_the_last is now-N .. now inclusive and not_in_the_last is its exact negation. A date on a datetime column uses aware UTC datetimes; with stored_as 'date' it uses plain dates. A NULL never satisfies a positive operator and does satisfy not_equals and not_in_the_last (Django's ~Q keeps NULL rows).",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "matches",
        "kind": "python",
        "purpose": "The in-memory twin of build_q for lists that are not model-backed: matches(normalized, row, fields) -> bool on a plain dict, read through each field's declared row_key (and name_key for the text operators of an id field). Casefolded compare; None counts as empty text; an empty group matches nothing. Since 1.17.52: matches(normalized, row, fields, *, now=None) follows build_q exactly for date and number fields, including the NULL rule and the UTC day. A date row value may be a datetime (naive counts as UTC), a date (its UTC midnight), an ISO string, or an int, float or Decimal (Unix seconds); a number row value may be an int, float, Decimal or numeric text; a bool is no value.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "from_legacy_formula",
        "kind": "python",
        "purpose": "Convert Groups' membership formula {version 1, items [{kind condition|group, join and|or, field, operator, value, items}]} into the filter tree above with identical results. The formula is read strictly left to right with no precedence, and the tree nests the same way. Values are kept as they are for validate_filter_set to check. A formula too complex for a filter set (more than 50 rules, more than 3 levels of groups after conversion) raises FilterSetValidationError. Groups' own validator and resolver are not used or changed.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "list_filter_sets",
        "kind": "python",
        "purpose": "List the saved filter sets a person can read for one module and view key (list_filter_sets(user, module_id, view_key)). Stored on the saved views table under the reserved view key 'fs-' + key, so a module's saved views never list them. Same sharing rules as saved views. Since 1.17.51: list_filter_sets(user, module_id, view_key, *, fields=None) takes the module's own field declarations (Core calls no provider from Python); the owner gets the full definition and every other reader gets the withheld form. Since 1.17.51 (additive, core.filter_sets stays 1.0.0) a reader who is not the owner never sees a rule value outside their scope: the full definition is the owner's only, and for anyone else each value that is not proven visible comes back as the rule {kind, field, operator, value: null, withheld: true}, with a top-level values_withheld count (0 when none), so the definition keeps its shape. For a field of kind id with the optional declaration key scope_kind ('client' or 'site') Equals and Does not equal show the id only when the reader is unrestricted, or holds it in whole_client_ids (client) or site_ids (site), or the Resource Directory finds that client or site in their scope; the four name operators show the text only when a client or site the reader may see has a name that contains it; any failure withholds. An id field with no scope_kind is always withheld from non-owners. text and bool values are shown; a rule on an unknown field or a value that is not text, a whole number or a bool is withheld. At most 200 lookups a call; past that, values are withheld. The set's name is an owner-typed label and stays visible. A row under 'fs-' whose payload is not a filter set (a saved view from before 1.17.50) is not listed.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "get_filter_set",
        "kind": "python",
        "purpose": "Read one filter set the person can read; a private set they cannot read raises FilterSetNotFound. Reader ids are returned to the owner only. Since 1.17.51: get_filter_set(user, set_id, *, fields=None) withholds out-of-scope rule values from a reader who is not the owner, exactly as list_filter_sets does (value null, withheld true, values_withheld); without fields every value of a set the person does not own is withheld.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "create_filter_set",
        "kind": "python",
        "purpose": "create_filter_set(user, module_id, view_key, name, definition, readers=None, *, fields) saves a named set owned by the user. fields are the module's own declarations for this person; the definition is validated against them. readers empty shares the set with everyone who can use the module. Writes a strict Core audit row (module core, object_type filter_set, action add) in the same transaction, with counts and never a rule value or a reader id. At most 100 sets per owner, module and view key. Failures raise a FilterSetError subclass.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "update_filter_set",
        "kind": "python",
        "purpose": "Change the name, definition or readers of a filter set (update_filter_set(user, id, *, name, definition, readers, fields)). Owner only, no administrator override. fields is needed when a definition is given. Writes a modify row for a name or definition change and custom:filter-set-share when the sharing changes, in the same transaction.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "delete_filter_set",
        "kind": "python",
        "purpose": "Delete a filter set. Owner only. Writes a delete audit row in the same transaction. Failures raise a FilterSetError subclass (FilterSetValidationError, FilterSetFieldUnavailable, FilterSetNotFound, FilterSetPermissionDenied, FilterSetConflict, FilterSetAuditError).",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "resolve_filter_set",
        "kind": "python",
        "purpose": "resolve_filter_set(user, module_id, filter_set_id, fields) -> normalized tree, for a module's list endpoint to evaluate with build_q or matches. fields are the module's own declarations for this person. The stored definition is validated again against them: a rule on a field the person may no longer use, or one the module no longer declares, raises FilterSetFieldUnavailable ('This filter set uses a field you cannot use.'): fail closed, never dropped, never widened. Core calls no provider here.",
        "audience": "consumer/backend",
    },
    {
        "area": "filter-sets",
        "import_path": "tec_tac.filter_sets",
        "name": "PROVIDER_CAPABILITY_SUFFIX",
        "kind": "python",
        "purpose": "The provider shape a module implements to offer filters: register the capability '<module id>.filter_fields' 1.0.0 (a core or server module also lists it in its manifest capabilities; the module requires framework >=1.17.50) with describe_fields(*, context) -> list of field declarations the person may use (the provider decides per permission), and distinct_values(field_id, *, context, search, page, page_size) -> {values: [{value, label}], has_more} for a field whose values.source is 'distinct'. context is tec_tac.resources.user_context(user). The provider MUST filter at the source inside context.scope (never a value from a client or site the person cannot see) with one indexed, bounded query of at most page_size + 1 rows. Core calls a provider only from GET /api/tfd/filter-sets/fields/ and GET /api/tfd/filter-values/, for the signed-in person, and publishes no Python function that calls a provider for another module. Since 1.17.52 (additive; the provider capability stays 1.0.0, a module that declares these requires framework >=1.17.52) a declaration may use kind 'date' or 'number' and the optional keys stored_as (kind date only: 'datetime' default, or 'date'), integer (kind number only, a bool, refuses a decimal), and minimum and maximum (kind number only, finite numbers, minimum <= maximum). A date or number field takes values.source 'none' only and may not declare name_lookup, name_key or scope_kind; each new key is refused on the wrong kind. A provider on a Core older than 1.17.52 drops a date or number declaration with a log line. This row names the constant that holds the suffix 'filter_fields'.",
        "audience": "provider module/backend",
    },
    {
        "area": "runtime-settings",
        "import_path": "tec_tac.runtime_settings",
        "name": "get_module_register_timeout_seconds",
        "kind": "python",
        "purpose": "Return the configured module register() time limit in seconds (default 30, range 5 to 300). Never raises. Informational: the UI applies the limit, modules do not.",
        "audience": "diagnostics",
    },
    {
        "area": "runtime-settings",
        "import_path": "tec_tac.runtime_settings",
        "name": "get_tactical_upload_max_bytes",
        "kind": "python",
        "purpose": "Return the largest file one Tactical operation may forward, in bytes (1.17.14, CQ40): the system setting tactical_operation_upload_max_mib, 1 to 25 MiB, default 10 MiB. Never raises: any failure, or a stored value out of range, reads as 10 MiB. Informational: Core's executor and HTTP route apply it, modules do not.",
        "audience": "diagnostics",
    },
    {
        "area": "runtime-settings",
        "import_path": "tec_tac.runtime_settings",
        "name": "get_update_source",
        "kind": "python",
        "purpose": "Return the remembered update source {type: release|branch, ref} for framework or ui (1.17.2). Default {type: release, ref: None}. A missing or invalid value reads as the default. Never raises. Informational: the System Updates page and the default stage use it.",
        "audience": "diagnostics",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "can_manage_runtime_settings",
        "kind": "python",
        "purpose": "True when the user may change Core runtime settings: an effective superuser, a holder of core.runtime_settings.manage (1.17.2) or a holder of core.privileged_operations. Never raises; any error reads as False.",
        "audience": "backend/administration",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "permission_groups",
        "kind": "python",
        "purpose": "Return declared permission groups for one extension.",
        "audience": "backend/administration",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "has_tactical_permission",
        "kind": "python",
        "purpose": "True when the user holds one Tactical Role flag, evaluated the way Tactical's own _has_perm does (1.17.6): a Django superuser or role superuser passes, a user with no role is denied, an installer user is denied, otherwise the role's boolean. The flag must be a boolean can_* field on Tactical's Role, or ValueError. A lookup failure fails closed (False). It adds no Tec-Tac permission and does not change has_extension_permission. Requires framework >=1.17.6.",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "tactical_permission_flags",
        "kind": "python",
        "purpose": "Evaluate several Tactical Role flags at once: returns {flag: bool}. Same rules as has_tactical_permission; every flag is validated first (ValueError), and a lookup failure returns every flag False (1.17.6).",
        "audience": "backend",
    },
    {
        "area": "rbac",
        "import_path": "tec_tac.rbac",
        "name": "tactical_permission_catalog",
        "kind": "python",
        "purpose": "Every boolean can_* field on Tactical's Role mapped to True or False for one user (1.17.7): tactical_permission_catalog(user) -> {flag: bool}. One role lookup, same rules as has_tactical_permission (a superuser or role superuser has every flag; an installer user, no role and any lookup failure have none). Non-boolean fields are excluded and the order follows the Role model. It adds no Tec-Tac permission. GET /api/tfd/ui/context/ publishes the same map as tactical_permissions. Requires framework >=1.17.7.",
        "audience": "backend",
    },
    {
        "area": "tactical-operations",
        "import_path": "tec_tac.tactical_operations",
        "name": "register_tactical_operation",
        "kind": "python",
        "purpose": "Declare one typed Tactical operation from the owning core module's AppConfig.ready() (1.17.7): (id, module_id, method, route, permissions, scope, body_fields, audit, module_permission=None, message=None, query_params=None, upload=None, ...; the keywords added since are described in the notes of the HTTP route row, the newest being file_response in 1.17.41). route is a Tactical route template such as agents/{agent_id:agent}/reboot/. permissions are Tactical Role flags, all required. scope lists {type agent|client|site, source path:<name>|body:<field>}. body_fields is the whitelist of JSON body keys. audit is {action, object_type, audit_fields}. Since 1.17.8 only the core module that owns the route may declare it: Core's route owner table (docs/tactical-operations.md, Who may declare where) decides by the longest matching route prefix, so clients/ is Core's (AD-11), core/codesign/ is Licensing's alone (AD-16), agents/{id}/cmd/ is Remote Background's and agents/{id}/{port}/webvnc/ is Take Control's (AD-18), and Endpoints declares none. Refuses routes Core owns, a second caller for the same (method, route), an unknown flag, and a legacy, unknown or disabled module (TacticalOperationRegistrationError, a ValueError). The registry is empty until a module declares an operation. Requires framework >=1.17.7. Since 1.17.9: a route parameter whose kind is agent or int can never hold a route word, but an untyped (str) parameter can, so a route such as agents/{x}/{p}/create-key/ is judged by every route it can reach and is refused to a module that does not own them all (declare {agent_id:agent}). Core also re-checks route ownership at dispatch and answers 404 tactical_operation_not_found for an operation whose module no longer owns the concrete path. Since 1.17.9 (AD-20) a module that declares replaces and is honoured joins the owners of the replaced core module's rules and of no other; see module_replacement. Since 1.17.13 every addition below is optional, so an operation declared the 1.17.12 way registers and runs unchanged (capability core.tactical_operations 1.1.0). audit may also carry object_param (a path parameter of the route: its value is the audit row's object_id, also on deny and outcome-unknown rows) and before = {route, fields} (a Tactical GET route of the same module whose parameters are a subset of the operation's own, with the same names and kinds; Core runs it in-process through Tactical's own view as the signed-in user before the change and writes at most 16 whitelisted top-level scalar fields, strings cut to 256 characters, as the row's before value; a failed read never blocks the change and the row metadata says before unavailable). A scope entry may use a body-selected type (the before:<field> source of 1.17.13 was removed in 1.17.14, see below), {type: body:<field>, source, type_map: {value: client|site}}, with the resolved type written to the row metadata as scope_type. query_params is a whitelist of up to 16 query names (for a GET operation until 1.17.41; any method since). upload = {field, max_bytes, extensions} lets a POST, PUT or PATCH operation forward exactly one file part as multipart/form-data (non-empty extension allow-list; the ceiling is the system setting tactical_operation_upload_max_mib, 10 MiB by default and at most 25 MiB since 1.17.14, and max_bytes may not exceed 25 MiB; field may be the value {file_name} to name the part after the cleaned file name, which Tactical's report asset upload needs). A module that uses them requires framework >=1.17.13. Since 1.17.13 (AD-21) the declaring module's effective category decides: a missing category counts as test, and a premium, server (bar Licensing for core/codesign/) or test module is refused every route even where the owner table lists its id; an honoured AD-20 replacement keeps its rights. Since 1.17.14 (Johan CQ37, capability core.tactical_operations 1.2.0, still major 1): the scope source before:<field> and the fail-closed 404 that came from a before-read that did not answer 200 are gone, and registering a before: source is refused with a plain message. An operation that has only an object id (an Agents note edit or delete: route agents/notes/{pk:int}/, audit.object_param pk, scope []) registers and runs with Tactical's own check deciding, as cancel-pending-action already did; the audit row still names the pk. audit.before stays as a non-blocking audit before-value. Nothing in modules/ declared before: or audit.before when it was removed. Since 1.17.18 (capability core.tactical_operations 1.4.0, still major 1; every addition is optional, so an operation declared the 1.17.17 way registers and runs unchanged): (1) caller_scope='unrestricted' (default None): only a caller with no client or site limits (core.resources.scope_unrestricted, the unrestricted flag of tactical_scope in the UI context) may run the operation. A limited caller, a caller with no role, an installer user and a failed lookup are refused 403 scope_unrestricted_required with a deny row (reason scope_unrestricted_required) and Tactical is never called; it is checked after the Tactical flags and the module permission and before the body is cleaned. It applies to every call of the operation, including a call whose body names no agent (the CQ57 'no agent' rule belongs to a row_lookup scope entry, not to caller_scope). Any other value is refused at registration. (2) A scope entry may carry optional: true (a body source only): Core resolves it only when the body field is present and not null, an empty list is allowed and checks nothing, and an absent entry adds no object id. A scope entry may have the type agent_pk for Tactical agent numbers (whole positive integers, one or a list of at most 1000, from a body field or an int path parameter), checked against the role's client and site limits by a separate helper (agent canonical ids and pk aliases are not mixed). A client or site entry may be a list of ids. (3) A scope entry {type: 'agent', source: 'path:<int param>', row_lookup: '<lookup id>'} names a row lookup that the owning core module registers with register_tactical_row_lookup: for a route whose path id loads a row (a task, a policy check, a patch policy). Core calls the lookup in-process before dispatch. A missing lookup, a lookup that raises, answers None or answers the wrong shape is refused 404 object_not_found (no detail). A row that belongs to an agent is held to the caller's role scope; a row with no agent (agent_id None, a policy-level row) is allowed to anyone who holds the Tactical flag and Tactical decides the rest (CQ57). The row records object id from the path id and metadata scope_source row_lookup and agentless true or false. row_lookup is refused on a body source, on a non-int path parameter and together with a second row_lookup entry. Core never reads Tactical models itself; the small race between the lookup and Tactical's own load is accepted. (4) audit.before may carry count_fields (list fields whose length only is recorded as <field>_count) and select = {param, field='id'} for a list GET: Core reads the list in-process as the signed-in user and selects the row whose field equals the cleaned PATH parameter (never anything the browser sends), a bare list or a paginated {results: [...]} answer, first 1000 rows scanned; no match or a non-list answer records before unavailable and never blocks the call. A declared before field whose value is a list of whole numbers or short strings (256 characters each, control characters dropped) is now recorded as a list, capped at 1000 entries with <field>_count and <field>_truncated, and lists of objects are never recorded. At most 32 fields may be declared (16 before 1.17.18). A caller can still never supply a before over HTTP; the Python-only audit_before keyword is unchanged. (5) body_selector: a list of at most 3 conditions {field, present: true|false} or {field, equals: text|whole number|boolean} on body_fields, all of which must hold. A second operation on the same (method, route) is accepted only when both belong to the same module, every operation on the route declares a body_selector, and every pair is provably exclusive (one field with contradicting conditions: present true against false, two different equals values, or equals against present false); a second module stays refused (AD-6 reading of CQ60). At run time a body that does not satisfy the operation's own selector is refused 400 body_selector_mismatch with a refusal row and no Tactical call. (6) audit.params: a list of at most 8 path parameter names of the route; their cleaned values are copied into the row's after value next to the declared body and query fields. (7) Route owner table: agents/{id}/tasks/ belongs to tasks and agents/{id}/checks/ belongs to checks (Johan, 10 October 2026; the longest prefix beats Agents' agents/ rule). (8) Added in 1.17.19 (capability 1.5.0, additive): server_only (a strict true or false, default false) keeps the operation off Core's browser route: POST /api/tfd/tactical-operations/<module_id>/<operation_id>/ refuses it 403 operation_server_only with one Core deny row (reason server_only, refused_action the declared action) before any body is parsed or file read, after the signed-in check and before the Tactical flag check, and never calls Tactical. A module backend calling run_tactical_operation runs it unchanged. It stops the browser path only and is not a verified caller identity; module code must never pass the private _via_http_route keyword (a call that carries it only makes Core stricter). (9) Added in 1.17.20 (capability core.tactical_operations 1.6.0, additive; AD-19 condition 4 as amended 11 October 2026, CQ63 b): when Tactical answers a call that is not GET with a 4xx other than 401 and 403 (400, 404, 409, 422, 429 ...), Core writes exactly one row with the Core-only action custom:operation-failed, the declared object type and object id, the correlation id, and metadata declared_action (the operation's own audit action), result failed, failure tactical_refused, tactical_status, operation, method and route. The text is fixed ('Tactical refused this change (HTTP <status>); nothing was changed.'). The row has no before or after value and none of Tactical's own text, so a filter on the declared action never matches it. A 4xx on a GET writes nothing; 401 and 403 still write deny; 5xx or an error after dispatch on a non-GET still writes custom:outcome-unknown. result.audit and X-Tec-Tac-Audit are now a verdict for these answers. A module that wrote its own failed row for a Tactical 4xx should stop, so one refused attempt gives one row. Needs framework >=1.17.20; feature-detect with capability version >= 1.6.0. (10) The 403 tactical_permission_denied detail names the missing Tactical flag. (11) A body_selector field must also be listed in body_fields; present false still lists the field. Audit actions written by Core only, refused at registration: deny, custom:outcome-unknown and (1.17.20) custom:operation-failed. Needs framework >=1.17.19 for server_only. Since 1.17.21 (additive, capability core.tactical_operations 1.7.0, framework >=1.17.21): audit may carry object_field, the name of a top-level scalar field of Tactical's JSON success answer (for example id or pk), and object_body_field, the name of a cleaned body field that must be one of body_fields (for example name). Either gives the success row's object id (metadata.object_source answer or body) when no audit.object_param and no scope object does; object_field is tried first, and a bool, float, list, object or null value is ignored. Registration refuses either key on a GET operation, a name that is not a plain field name, a name that looks like a secret, and an object_body_field that is not in body_fields. A deny row, a failed row (Tactical's or Core's own) and an outcome-unknown row never carry the id, because they must not carry request body values or Tactical's text. An operation declared the 1.17.20 way registers and runs unchanged. Statement (1.17.68, patchmanagement 0.11.0 and 0.11.2; no behaviour changed): while a replacement of a core module is honoured (the one source is _honoured_pairs, AD-20), the replacement registers under its OWN module id (for Advanced Patch Management, patchmanagement, on winupdate/ and automation/patchpolicy/), and so does its row lookup. Core re-reads the honoured state on every call and at every dispatch. Registration happens in each process's ready(), and enabling the replacement reloads the web workers and restarts Celery, so no extra restart by hand is needed. The moment it stops being honoured its operations answer 404 tactical_operation_not_found, before any restart. See docs/module-replacement.md, 'The statement for operations and row lookups'.",
        "audience": "core module/backend",
    },
    {
        "area": "tactical-operations",
        "import_path": "tec_tac.tactical_operations",
        "name": "register_tactical_row_lookup",
        "kind": "python",
        "purpose": "register_tactical_row_lookup(module_id, lookup_id, fn) (1.17.18, capability core.tactical_operations 1.4.0, CQ56 a): the owning core module registers, from AppConfig.ready(), a function fn(pk: str) that answers None when the row does not exist, or a dict {'agent_id': '<canonical agent id>' or None} (None for a row that belongs to no agent, such as a policy task, a policy check or a policy-level patch policy). An operation names it with a scope entry {type: 'agent', source: 'path:<int param>', row_lookup: '<lookup id>'}; see register_tactical_operation (3) for what Core does with the answer. The same module and category rules as register_tactical_operation apply (TacticalOperationRegistrationError, a ValueError, for a module that is not a core module, a slug-shaped id, or a different function under the same id); a module may name only its own lookups, so another module's lookup id is simply missing and the call is refused 404 object_not_found. The lookup reads the module's own data; Core never reads Tactical models itself. Registering the same function again is idempotent. Requires framework >=1.17.18. Statement (1.17.68; no behaviour changed): the honoured replacement of a core module registers its row lookup under its own module id, exactly as it registers its operations (decided by _honoured_pairs on every call); when it stops being honoured the operations that name the lookup answer 404 tactical_operation_not_found, so the lookup is no longer reached.",
        "audience": "core module/backend",
    },
    {
        "area": "tactical-operations",
        "import_path": "tec_tac.tactical_operations",
        "name": "run_tactical_operation",
        "kind": "python",
        "purpose": "Run a declared operation for the signed-in user of an authenticated request and audit it where the call happens (1.17.7): run_tactical_operation(request, module_id, operation_id, params=None, body=None, query=None, upload=None) returns TacticalOperationResult(status, data, content_type, headers, audit, content). Since 1.17.13 query is a flat object of the operation's whitelisted query names (each value a string or whole number of at most 512 characters, or 4096 for a name the operation lists in path_query_params since 1.18.30, no control characters, no '..' path segment; a name outside the whitelist gives 400 query_field_not_allowed) and upload is {name, content_type, content} (bytes) for an operation that declares a file part (refusals upload_not_allowed, upload_too_large, upload_type_not_allowed, invalid_upload; the audit row records the file name, size and content type, never the content). Core re-checks the Tactical flags, the optional module permission and the role's client and site limits, then dispatches in-process to Tactical's own view. Core's refusals raise TacticalOperationError(status, code, message, audit). It needs a request, so a Celery task cannot call it. Also available as capability core.tactical_operations 1.1.0 (1.0.0 until 1.17.12; ask for >=1,<2) operation run. Since 1.17.16 (capability core.tactical_operations 1.3.0, still major 1, additive) run takes two server-set keywords and is stricter about the request. correlation_id=None: 1 to 128 characters of letters, digits and . _ : -, written on every Core row of the call (success, deny and outcome-unknown) as audit.record(correlation_id=) does; a bad value is refused 400 invalid_correlation_id. audit_before=None: a flat dict of at most 16 fields (text up to 256 characters, whole numbers, true/false, null, and since 1.17.23 a list of whole numbers or texts) the caller asserts as the row's before value, for a route with no single-row GET to read; a list is kept to its first 1000 entries and the row carries <field>_count (the full length) and, when cut, <field>_truncated: true; a caller field named <list>_count or <list>_truncated next to a list is refused; a field name that looks like a secret, a nested value, a list holding an object, float, boolean, null or another list, a float or an oversize value is refused 400 invalid_audit_before. It is used only when the operation declares no audit.before read (Tactical's own read wins when both exist), is written only on the success row, and the row metadata says before recorded and before_source caller (before_source tactical for a read), so a reviewer can tell an asserted value from a read one. Neither keyword is available over HTTP: the route still accepts only params, body and query, and a browser can never send a correlation id (the audit endpoints refuse one). The request must now be a real Django HttpRequest, or a DRF Request wrapping one, whose user is authenticated and which carries tec_tac_session (left by Core's SessionAuthenticated guard); any other object is refused 401 authenticated_request_required with no audit row, because there is no trustworthy actor to write. Real callers (views that use SessionAuthenticated) are unaffected; a module's own stub tests that pass a fake request must now pass one that carries tec_tac_session. Requires framework >=1.17.16 for any of these. Since 1.17.21 (additive, capability core.tactical_operations 1.7.0): when Core refuses a call that is not GET before Tactical is called, with body_field_not_allowed, invalid_body, invalid_params, scope_field_required, invalid_correlation_id or invalid_audit_before, it writes one Core-only custom:operation-failed row (failure core_refused, metadata code and declared_action, a fixed Core text, no before or after value, no body, query or upload value) and sets TacticalOperationError.audit to the verdict {recorded, id, action}; X-Tec-Tac-Audit says the same over HTTP. A GET refusal writes no row and keeps audit None. body_too_large, invalid_query, the upload codes and tactical_route_changed still write no row. correlation_id and audit_before are now cleaned at the validation step, after the operation lookup and the permission checks, so an unknown operation or a caller who fails the permission checks is refused for that reason first, and no deny row carries an invalid correlation id. A module writes its own failed row for these six codes only when error.audit is None.",
        "audience": "core module/backend",
    },
    {
        "area": "tactical-operations",
        "import_path": "tec_tac.tactical_operations",
        "name": "list_operations",
        "kind": "python",
        "purpose": "List the declared Tactical operations (optionally for one module) as plain metadata rows (1.17.7). Capability core.tactical_operations operation list_operations.",
        "audience": "consumer/backend",
    },
    {
        "area": "tactical-operations",
        "import_path": "tec_tac.tactical_operations",
        "name": "get_operation",
        "kind": "python",
        "purpose": "Return one declared Tactical operation's metadata row, or None (1.17.7). Capability core.tactical_operations operation get_operation.",
        "audience": "consumer/backend",
    },
    {
        "area": "caller-identity",
        "import_path": "tec_tac.caller_identity",
        "name": "calling_module",
        "kind": "python",
        "purpose": (
            "calling_module(*, provider_module_id) -> CallerIdentity(module_id, kind, module_version) or None (1.17.21, Johan CQ65 a, AD-26, capability core.caller_identity 1.0.0, "
            "framework >=1.17.21). A provider module calls it inside a function to learn which module's code is calling it. Nothing is passed in by the caller. The identity "
            "names signed modules only: kind is always module, and Core is never a caller. Core walks the Python stack upward from the provider's frame and decides by each "
            "frame's code file (real path): the frame that called calling_module must be the provider's own, and the provider's frames that follow one another directly are "
            "skipped; the first frame after them is the caller, and only that frame. It gives that module only when it is inside an installed module that is an extension, not "
            "legacy and enabled right now (read on every call, never cached). Anything else in that position gives None and the walk stops: a disabled, legacy or unreadable "
            "module, any frame inside the tec_tac framework (the Scheduler, a row lookup, signal dispatch, send_p1_email), a frame with a generated file name (<...>), and the "
            "standard library, Django, DRF, Celery or other third-party code. No gap is skipped between the provider and the module. A provider must treat None as refuse. Any "
            "registry or state error gives None (fail closed). Limits, in plain words: Core is never seen as Core or as any caller; a module's callable that Core runs (a "
            "Scheduler handler, a row lookup, a signal receiver, a functools.partial of a provider function) is that module only when its own frame calls the provider directly, "
            "else None; a module that calls another module's code is seen as the module whose code makes the call, so an allow-list of modules is only as strong as every "
            "allowed module's callback surface; code that forges its own file name (compile() with another module's path) is hostile code, and signed-module review stays the "
            "defence; identity says which module's code is calling, not which person, so a provider still checks the person or the service purpose itself. Core's own Priority 1 "
            "notice email does not go through caller identity in this release. It changes nothing in ResourceAccessContext, trusted_service_context, build_operation_context or "
            "notices.publish. Feature-detect with has_capability('core.caller_identity') and requires.framework >=1.17.21. See docs/caller-identity.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "event-jobs",
        "import_path": "tec_tac.event_jobs",
        "name": "register_event_job",
        "kind": "python",
        "purpose": (
            "register_event_job(*, id, module_id, label, handler, soft_time_limit_seconds=None, max_attempts=None, backoff_seconds=None, max_backoff_seconds=None, "
            "expires_seconds=None, max_backlog=None, dedupe_seconds=None, audit_success=False) -> EventJobPublisher (1.17.45, capability core.event_jobs 1.1.0 since 1.17.47, framework >=1.17.47 for the caller check, "
            "Johan 16 October 2026). The one sanctioned way for a module to do small background work because something happened (a Tactical alert was saved, a webhook arrived): "
            "no private thread, timer or event-started Celery task. Call it from AppConfig.ready(); it touches memory only and returns the one handle that can publish this job. "
            "id is '<module_id>.<job>' (the module part is the module's own id, exactly as spelled, since 1.17.63; lowercase letters, digits, - _ and . in the job part) and must start with the module's own id. handler(context) gets an EventJobContext "
            "(a dict with job_id, module_id, key, payload, attempt, max_attempts, final_attempt, enqueued_at and run_id, and no user fields) and returns None or a small JSON-safe "
            "dict. Registration is bound to the module: module_id must be an installed, enabled extension read from the registry and handler's code file must lie inside that module's "
            "own folder (real-path check); a partial, a built-in or generated code is refused. Refusals raise EventJobRegistrationError, a ValueError; a module wraps the call and logs, so "
            "Tactical always starts. Registering the identical definition again returns the same handle; a different one under the same id is refused. Core owns every ceiling: "
            "soft_time_limit_seconds 5-600 (default 30; the hard limit is 15 seconds more), max_attempts 1-10 (3), backoff_seconds 5-3600 (60, doubling, capped by max_backoff_seconds "
            "up to 3600, plus up to 20 percent jitter), expires_seconds 60-86400 (1800: a job not started by then ends expired), max_backlog 1-5000 (500 pending rows per job), "
            "dedupe_seconds 0-3600 (0: a succeeded run with the same key inside the window counts as a duplicate) and audit_success (False). A handler runs at least once and must be "
            "safe to run twice. Failures: SchedulerPermanentError, ValueError and TypeError give up at once; SchedulerTransientError, SoftTimeLimitExceeded and any other exception retry "
            "with Core's back-off until the attempts are used up, then the row ends failed with one Core audit row. The job runs as the module, not as a person: a handler cannot call "
            "run_tactical_operation, so an event job cannot make a Tactical change (the AD-13 system-action contract is still open). Feature-detect with has_capability('core.event_jobs') "
            "and set requires.framework >=1.17.47 (1.17.47 verifies the caller of every publish, AD-36; see EventJobPublisher). Needs migration 0032_event_jobs. See docs/event-jobs.md."
        ),
        "audience": "module/backend",
    },
    {
        "area": "event-jobs",
        "import_path": "tec_tac.event_jobs",
        "name": "EventJobPublisher",
        "kind": "python",
        "purpose": (
            "EventJobPublisher.publish(key, payload=None) -> PublishResult(outcome, reason) and EventJobPublisher.status() -> dict (1.17.45, core.event_jobs 1.1.0 since 1.17.47). The handle "
            "register_event_job returns; it cannot be built, copied or pickled, and only the registering module holds it. Since 1.17.47 (AD-36) every publish verifies its caller: the first frame above publish must be the code of the enabled, non-legacy module that owns the job (Core's private caller check, 5 second snapshot), else the answer is error with 'the caller is not the module that owns this job' and nothing is stored; call publish from your own module code, not through a Core callback. Since 1.17.48 Core counts each such refusal of a foreign caller and writes one Core audit row (custom:event-job-refused, with the count) per module and job once the clock hour ends; since 1.17.49 the refusal is counted in memory and sent to Core's worker in bulk (at most one bounded broker message a minute per process, no Redis call in publish), and the worker keeps the count in the shared cache (the limits: counts wait in the web process's memory until that process's next publish or refusal sends them and are lost if it restarts first; a count that reaches the worker after its hour has already been reported is not reported; a cache flush or fault loses a count; an audit write that is not confirmed is retried by the next tick); when the module list or state cannot be read the answer is error with 'the caller could not be verified', nothing is stored (the publish is lost, nothing is kept to retry), no tally and no row, and the next publish after about 1 second is checked again. The outcomes list is unchanged. publish never raises and never touches the network but one bounded "
            "broker publish (2 second timeout, retry off, a 30 second circuit breaker after one failure). outcome is queued, duplicate, dropped, disabled or error. It answers from memory "
            "first (the registry, a 5 second module-enabled cache, a 3 second in-process (job, key) duplicate check, a per-process cap of 600 publishes a minute per job, a cached backlog gauge; "
            "an absent gauge means open) and drops without a database query when any says no. Otherwise, after the caller's transaction commits (at once when none is open), it stores one row "
            "(PostgreSQL: statement timeout 1000 ms) and sends one Celery message. A failed broker publish is logged and the row stays pending: the Scheduler tick enqueues it. key is "
            "1-128 characters of letters, digits and . _ : @ / - ; payload is a JSON object of at most 2 KiB with scalar, list and dict values only (ids, never secrets or text bodies), checked "
            "before anything is stored, never logged, audited, listed or returned. Idempotency: one key can be pending or running once per job (a second publish is duplicate). Inside an open "
            "transaction the answer is queued before the row exists, so a duplicate found at commit is counted in the stats and not reported to the caller. status() returns this job's counts, "
            "backlog, oldest pending age and last failure, never a key or a payload."
        ),
        "audience": "module/backend",
    },
    {
        "area": "event-jobs",
        "import_path": "tec_tac.event_jobs",
        "name": "verify_event_job_context",
        "kind": "python",
        "purpose": (
            "verify_event_job_context(context, *, expected_module_id, expected_job_id) -> VerifiedEventJob(run_id, module_id, job_id, key, attempt, final_attempt) (1.17.45, "
            "core.event_jobs 1.1.0 since 1.17.47). A handler passes its own module id and job id; Core refuses with EventJobContextInvalid a plain dict, a copy of the context, a context issued for "
            "another module's or job's run, a run that is no longer running and an expected id that is missing or not text. The same shape as scheduler.verify_run_context, with no owner "
            "because an event job has no person behind it."
        ),
        "audience": "module/backend",
    },
    {
        "area": "accounts",
        "import_path": "tec_tac.accounts",
        "name": "create_user",
        "kind": "python",
        "purpose": (
            "create_user(*, username, email, first_name, last_name, role_id, password, invited_by_id) -> CreatedUser(user_id, username, role_id) "
            "(1.17.27, binding entry accounts contracts for User Invite, capability core.accounts 1.0.0, framework >=1.17.27). Creates a Tactical user "
            "for an accepted invite the way Tactical's own add-user does, and never through the User model of a module. Callable only by a verified "
            "caller: Core identifies the calling module from the call stack (AD-26, CQ87), the allow-list is CALLERS (userinvite), and nothing is passed "
            "in for the caller, so there is no caller argument. The purpose is fixed to accept-invite. Core checks: the username is valid and free, "
            "ignoring case; the email is valid and free, ignoring case; the password passes Django's validators with Tactical's AUTH_PASSWORD_VALIDATORS "
            "(weak_password, with no password in the message); the role exists (role_not_found), is not a superuser role (role_not_grantable, while CQ86 "
            "is open) and bool or non-integer ids are refused (invalid_input). The inviter (invited_by_id) is re-read at acceptance: it must exist, be "
            "active, not be an installer user and still hold Tactical's can_manage_accounts (inviter_not_allowed, and nothing is created). Core never "
            "sets a TOTP key, so Core's first-sign-in two-factor set-up (1.17.22) applies. The user, the role lookup and one strict Core audit row are "
            "in one transaction; a failed audit write rolls the user back (audit_failed). Tactical's Mesh permission sync runs once, after the commit. "
            "Typed errors, all AccountsError subclasses with a stable code: invalid_input, username_taken, email_taken, weak_password, role_not_found, "
            "role_not_grantable, inviter_not_allowed, caller_not_allowed, audit_failed (check_available adds rate_limited and rate_check_unavailable since 1.17.30). The module still checks the invite token and the emailed code "
            "itself. See docs/accounts-contract.md."
        ),
        "audience": "authorized backend",
    },
    {
        "area": "accounts",
        "import_path": "tec_tac.accounts",
        "name": "check_available",
        "kind": "python",
        "purpose": (
            "check_available(username, email, invited_by_id) -> Availability(status, username_taken, email_taken) (1.17.29; invited_by_id required since "
            "1.17.30, capability core.accounts 1.2.0, framework >=1.17.30, AD-31 and AD-34 condition 4). Says whether a username or an email is already used, ignoring case, so the create step of an invitation can tell the "
            "inviter before the invite is sent. status is exactly username_taken, email_taken or free; when both clash it is username_taken (the order "
            "create_user uses) and both flags are true. Same verified caller rule as create_user (caller_not_allowed, no query runs for any other "
            "caller); inputs are cleaned as in create_user (invalid_input), and invited_by_id must be a whole number above zero (a bool or a non-positive "
            "number is invalid_input). Since 1.17.30 Core re-checks the inviter as create_user does (the person exists, is active, is not an installer user and "
            "still holds can_manage_accounts, else inviter_not_allowed, with no lookup run and nothing counted) and limits each inviter to 30 answered calls per "
            "10 minutes and 300 per day (rate_limited; rate_check_unavailable, failing closed, when the counter cannot be read). A limit hit logs a warning and "
            "writes no audit row. A read: no audit row, no write. It returns no user id, name or other field. "
            "Core cannot see whether a person is signed in, so the module still calls it only from the signed-in create step and keeps its own limit. "
            "The stricter form was chosen by the main session on 14 October 2026 (AD-34 condition 4); Johan may relax it. "
            "Core does not verify the invite token (AD-31 condition 5, an accepted limit). See docs/accounts-contract.md."
        ),
        "audience": "authorized backend",
    },
    {
        "area": "accounts",
        "import_path": "tec_tac.accounts",
        "name": "list_grantable_roles",
        "kind": "python",
        "purpose": (
            "list_grantable_roles(inviter) -> [{id, name, is_superuser}] ordered by name then id (1.17.27, capability core.accounts 1.0.0, framework "
            ">=1.17.27). The roles the signed-in inviter may grant: an effective superuser sees every role, anyone else sees the roles that are not "
            "superuser roles. Each row carries id, name and is_superuser only, never permission flags or scope lists. Denied with accounts_permission_required "
            "unless the inviter is authenticated, not an installer user and holds Tactical's can_manage_accounts (AD-12: nothing is returned). Same verified "
            "caller rule as create_user (caller_not_allowed). A server module uses this instead of Tactical's /accounts/roles/ (AD-6)."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "module-routes",
        "import_path": "tec_tac.route_mounting",
        "name": "mounted_routes",
        "kind": "python",
        "purpose": "mounted_routes() -> [{prefix, module, state, reason}] (1.17.16, read only): what Core did with each loaded module's manifest routes key. A module may declare \"routes\": {\"prefix\": \"windows-patching\", \"urlconf\": \"tec_tac_patching.urls\"} in tec_tac.json (extensions only). Core then serves the module's urlconf at /api/tfd/<prefix>/ and the module no longer appends to tacticalrmm.urls or tec_tac.urls from its AppConfig.ready(). prefix is one lowercase slug (a-z, 0-9, _ and -, up to 64 characters) and defaults to the module id; it may differ from the id. urlconf is required and must sit inside one of the module's own django_apps packages, never tacticalrmm, tec_tac or another module's. Core mounts after every AppConfig.ready() has run, only modules whose app is loaded (a disabled module, and an AD-20 replacement Core dropped, are not mounted), and appends after Core's own routes, so a Core route always wins on an overlap. Each module is mounted on its own: a urlconf that cannot be imported is logged and skipped and never stops Tactical starting. Two loaded modules asking for the same prefix: the first by sorted module id is mounted, the second is refused (state refused). Compatibility path, no end date: a module that still appends to tec_tac.urls or tacticalrmm.urls is untouched and shows state compat, so adding routes and forgetting to drop the append is harmless. state is mounted, compat or refused. A bad routes key is refused when the package is inspected for install, not at start-up. Requires framework >=1.17.16.",
        "audience": "framework/diagnostics",
    },
    {
        "area": "notices",
        "import_path": "tec_tac.notices",
        "name": "publish",
        "kind": "python",
        "purpose": "publish(user, client_id, level, message, action=None, *, module_id) -> {created, notice} (1.17.16, CQ49): store one notice for a user from a module backend route or a Scheduler handler (no request needed). user is a user object or a username of an active interactive user (active, not an installer user, no agent link, not blocked from the dashboard); anything else raises NoticeError. module_id must be an installed, enabled extension and never core or tec-tac; it becomes the notice source. It is a CLAIMED id: Core does not yet verify which module is calling, so a module can name another enabled module until the verified caller identity request ships. level is info, success, warning or error. message is up to 1000 characters. action is None or {label, route}; route must be an internal Tec-Tac route starting with '/' (never javascript: or a URL), and a label needs a route. client_id is required and is the dedupe key, stored as <module_id>:<client_id> (the pair must fit 64 characters of letters, digits and . _ : -). A notice is stored once per user and key and a notice the person has read is never reset. Not exposed over HTTP. Requires framework >=1.17.16.",
        "audience": "provider/backend",
    },
    {
        "area": "audit",
        "import_path": "tec_tac.audit",
        "name": "request_correlation_id",
        "kind": "python",
        "purpose": "request_correlation_id(request) -> str (1.17.16): the correlation id every Core audit row of this request carries. Core has no middleware entry of its own, so the first row written for a request (or the first call here) mints the id and keeps it on the underlying Django request as tec_tac_request_id; every later row of the same request shares it, so a module backend can stamp its own parent audit.record row with it (correlation_id=) and the Tactical operation rows it triggers carry the same id. The attribute is set by Core only and a browser header (X-Request-ID, X-Correlation-ID) is never read. An explicit correlation_id on audit.record or run_tactical_operation wins over the request id and does not replace it. Requires framework >=1.17.16.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "start_one_off_run",
        "kind": "python",
        "purpose": "start_one_off_run(*, user, owner_module, action_id, targets=None, parameters=None, name=None, retry_count=0, retry_delay_seconds=60, confirmation_id=None) -> TecTacScheduleRun (1.17.16, AD-13 condition 2, CQ50): start one run of a registered Scheduler action on behalf of a user and track it. A module starts only its own actions (action.module_id == owner_module). The user must be active and not an installer user, hold the action now (an action with no permission is startable only by native scheduler managers, as in the browser) and hold the targets' Tactical scope; otherwise SchedulerNotAllowed (a SchedulerError). Core creates one disabled ONCE schedule owned by the module with owner_key one-off:<uuid> and created_by the user, so the ticker never dispatches it, the Scheduler page shows it as managed by the module, and the existing once-retention cleanup removes it (48 hours by default); the run history stays. It then queues the run like a manual run and writes one best-effort Core audit row (action add, object_type scheduler_run). Just before the handler runs, Core re-checks that the user is still active and still holds the action and the scope; if not the run ends skipped with a plain reason and an audit row, and the handler never runs. The handler context gains owner_type, owner_module, owner_key, owner_user_id, owner_username (the user fields only for a one-off run and a user-owned schedule, otherwise None) and one_off (see the scheduler docs). This is the start-and-track call, not the system-action contract (registered Tactical actions run in-process as the owner, still open). Call it outside an uncommitted database transaction. Requires framework >=1.17.16. Since 1.17.17 the action's permission may be a Tactical role flag or an any-of list (see register_scheduled_action), the flag is read again just before the handler runs, and the run cannot be repeated from the browser: POST /api/tfd/scheduler/schedules/<id>/run/ refuses every one-off schedule with 403, for any caller, so a second user cannot queue a run under the first user's identity. Since 1.17.18 the keyword-only retry_count (whole number 0 to 10, default 0) and retry_delay_seconds (whole number 1 to 86400, default 60) are stored on the one-off schedule and snapshotted onto the run; when the handler raises SchedulerTransientError the worker re-queues the run with that countdown until the attempts are used up, and the owner re-check (AD-13 condition 2) runs again on every attempt, so a permission lost between attempts ends the run skipped. A bool, text or float, or a value out of range, raises SchedulerError before anything is created. The defaults equal the behaviour before 1.17.18, so a call without the keywords is unchanged. The keywords need framework >=1.17.18. Since 1.17.66 (framework >=1.17.66) the optional keyword-only confirmation_id=None: for a declared system action Core checks the user's permission, Tactical flags and scope now and refuses without a valid id (SystemActionCreationRefused, a SchedulerNotAllowed); ask for the id with timing {schedule_type: once, run_at: now}. For any other action the argument is ignored.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "get_one_off_run",
        "kind": "python",
        "purpose": "get_one_off_run(run_id, *, owner_module) -> dict (1.17.16): the state of a run start_one_off_run started, in the serialize_run shape (id, status, result, error, started_at, finished_at ...). A module reads only its own: an unknown run, a run of another module and a run that is not a one-off raise SchedulerError. The run stays readable after its one-off schedule is cleaned up. Requires framework >=1.17.16.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "get_owned_schedule",
        "kind": "python",
        "purpose": "get_owned_schedule(owner_module, owner_key) -> dict | None (1.17.16): read one module-owned schedule without the model: {enabled, schedule_type, next_run_at, last_run_at, last_run_status, last_run_finished_at}, or None when no schedule has that tuple. next_run_at is None for a disabled schedule. Read only, no permission input: a module reads only its own tuple, the same trust as reconcile_schedule. Requires framework >=1.17.16. Since 1.17.63 the answer also carries created_by_username (the stored creator name, or None; additive).",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "next_run_for_action",
        "kind": "python",
        "purpose": "next_run_for_action(module_id, action_id) -> {next_run_at: ISO-8601 UTC string | None, enabled_schedules: int} (1.17.115, additive, requires framework >=1.17.115): when does one scheduled action next run? The earliest next due time over every live schedule of the action, whether the module owns the schedule or a person made it on the Scheduler page. Time and a count only: never a schedule id, name, owner, target, parameter or run history. A schedule counts only when it is enabled, not paused, its owner and action modules are installed and enabled (an unreadable module state counts as none) and it has a next time (a finished 'once' schedule has none). module_id must be the module of the registered action (else SchedulerError, as for an unknown action, an empty id or one over 100 characters): the same caller-asserted trust as get_owned_schedule. Read only, at most 500 rows; one row that fails to compute is logged and skipped. See docs/module-scheduling.md.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "removed_owned_schedule",
        "kind": "python",
        "purpose": "removed_owned_schedule(owner_module, owner_key) -> dict | None (1.17.97, additive, requires framework >=1.17.97): was this module-owned schedule removed by an administrator? Answers {removed_by_administrator: True, removed_at, removed_by_username} or None when it was not. Read only, no permission input: a module reads only its own tuple, the same trust as get_owned_schedule. While the answer is not None, reconcile_schedule called without confirmed_by_request creates nothing and returns None; a person's own save in the module (reconcile_schedule with confirmed_by_request) creates the schedule again and clears the marker, and disable_owned_schedule and remove_owned_schedule called by the module itself clear it. A module that shows its own schedule status should say 'removed by an administrator' until a person saves the schedule again. A schedule the module builds that no person ever saves stays removed until a person saves it. Also since 1.17.97 (additive, no new call): the schedule API and get_owned_schedule are unchanged; the schedule list answers module_state_unreadable and, for a schedule whose owner module is not installed, orphaned, owner_module_installed and orphan_label; the schedules of a disabled module are left out of the API (docs/module-scheduling.md).",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "SchedulerNotAllowed",
        "kind": "python",
        "purpose": "SchedulerNotAllowed (1.17.16): raised by start_one_off_run when the user may not run the action or touch the targets. A subclass of SchedulerError.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "verify_run_context",
        "kind": "python",
        "purpose": "verify_run_context(context, *, expected_module_id, expected_action_id, require_owner=True) -> VerifiedSchedulerRun (1.17.19, CQ64 a; the two expected ids are required since 1.17.20): a Scheduler handler passes the context object it was given and its own module id and action id, and Core confirms it issued that exact object for a run that is still running, then reads the owner from the database (the schedule's created_by for a one-off or user-owned run), never from the dict, and checks again that the owner is active and still holds the action and the target scope. It raises SchedulerRunContextInvalid (a SchedulerError) for a plain dict, a copy ({**context}, dict(context), copy.copy), a JSON, pickle or Celery round-trip, a context a module builds, a finished or deleted run, a run with no person behind it (unless require_owner=False, which verifies with user None) and any lookup error. VerifiedSchedulerRun is frozen: run_id, schedule_id, module_id, action_id, owner_module, owner_key, one_off, user, owner_user_id, owner_username; has_tactical_permission(flag) reads the owner again on every call and answers False on any error or a name that is not a can_* flag; resource_context() gives the owner's Resource Directory context so a scope-bound read runs as the person. The handler context is a dict subclass with every key it had, so handlers that ignore it are unchanged. Modules run in the same Python process as Core: this stops a module naming a run or an owner Core did not issue, and cannot stop deliberately hostile signed module code (signed-module review stays the defence). There is no per-run signed token. Since 1.17.20 (module-facing, breaking only for a caller of the 1.17.19 form, of which modules/ has none) expected_module_id and expected_action_id are required keywords: Core compares them, exactly, with the module and action of the run it loaded and raises SchedulerRunContextInvalid ('This run belongs to another module or action.', no ids echoed) when either differs or is missing, empty or not a string, so a context issued for module A's action cannot verify inside module B's handler. Calling it without them raises TypeError. It is not the AD-13 system-action contract, which is still open. Needs framework >=1.17.19; the ids need >=1.17.20. Since 1.17.65 (module-facing, framework >=1.17.65; signed 20 October 2026) a SCHEDULED run of a user-owned schedule verifies without the owner re-check, for every action (the creator was checked when the schedule was made; a manual run and a one-off run keep every re-check); VerifiedSchedulerRun.unattended is True for such a run. A module that wants its own live check calls has_tactical_permission or resource_context, which still read the owner fresh. VerifiedSchedulerRun gains the last fields creator_username, confirmed_by_username (the stored names, which survive a deleted user row) and unattended. user may then be None when the creator's user row is gone and require_owner=False. has_tactical_permission and resource_context stay fresh reads. A manual run and a one-off run keep every re-check. Since 1.17.68 (module-facing, framework >=1.17.68) the answer also reads the scope the schedule was created with (has_creation_scope, creation_scope_info, held_at_creation, resolved_endpoints; see VerifiedSchedulerRun), and a one-off run that delegation.start made for a grant a person confirmed verifies as unattended while its signed marker holds and its grant is unchanged (see start_delegated_run). Every other one-off keeps every re-check. Since 1.17.80 (module-facing, additive, framework >=1.17.80; fail closed) a module whose own Scheduler action is NOT a Tactical function can have the person it needs: the module lists the action id in its signed manifest key `scheduler_person_actions` (a JSON list of '<module id>.<name>', at most 20, extensions only; a manifest with the key needs requires.framework >=1.17.80), registers the action with register_scheduled_action, and creates the schedule with reconcile_schedule(confirmed_by_request=...) so a stored creator and the creation-time permission and scope checks and audit row exist. A SCHEDULED run of that schedule (never a manual run, never a one-off) then verifies with user = the creator, unattended False, and the full re-check on every run: the creator must be active and still hold the action permission and the target scope, or the tick skips the run (AuthorizationRevoked) and verify_run_context raises SchedulerRunContextInvalid (owner_refused). A schedule with no stored creator, an action not listed, or one registered by another module gets no person (no_owner), as before. Core writes one audit row (action run, run_as creator) for every such run. The id is still compared exactly with expected_module_id and expected_action_id. This does not make the action a system action and the AD-13 exemption does not apply to it. Since 1.17.85 (module-facing, additive, framework >=1.17.85; fail closed) a MANUAL run (Run now) of such a declared action also has a person: the signed-in person who pressed the button. Core stores them on the run (started_by), requires them to hold the action permission and the target scope before it queues the run (a refusal is audit-logged as a deny row and tells the person what is missing), and checks them again, live, when the handler calls verify_run_context. user, owner_user_id and owner_username are then the clicker (not the schedule creator), unattended is False, and the new field started_by_username names them (None for every other run); creator_username still names the schedule creator. If the clicker is inactive or has lost the permission or scope, verify_run_context raises SchedulerRunContextInvalid ('The person who pressed Run now may no longer run this action.'). The handler context also carries started_by_username (display only, never trusted). One audit row (action run, run_as clicker) is written per such run. A manual run of any other action, and a manual run with no clicker, has no person, as before. Nothing a handler already does changes: a scheduled run still uses the creator.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "VerifiedSchedulerRun",
        "kind": "python",
        "purpose": (
            "VerifiedSchedulerRun (1.17.19): the frozen answer of verify_run_context. Fields run_id, schedule_id, module_id, action_id, owner_module, owner_key, one_off, user, owner_user_id, owner_username and, since 1.17.63, creator_username, confirmed_by_username, unattended (defaults None, None, False); methods has_tactical_permission(flag) and resource_context(). Built only by verify_run_context. "
            "Since 1.17.68 (module-facing, additive, framework >=1.17.68; Johan, 21 October 2026, Q-APM12 option b: 'the work that he has done shouldn't be undone'): two private appended fields hold the scope the schedule was created with and the run's targets, and four public reads use them. "
            "has_creation_scope (property): True when the schedule carries the Tactical client and site scope and the role flags its person had when they created or last edited it; False for a schedule made before Core 1.17.68 that nobody has edited since. "
            "creation_scope_info() -> {v, captured_for, captured_at, scope: {unrestricted, whole_client_ids, site_ids}, flags} or None: a copy; changing it changes nothing. "
            "held_at_creation(flag) -> bool: for an unattended run, whether the person held the Tactical role flag (a boolean can_* field of Tactical's Role) when they saved the schedule; the owner's live row is never read, so a disabled or demoted owner changes nothing. A run a person started answers has_tactical_permission(flag), as before. A name that is not a can_* flag answers False. "
            "resolved_endpoints(*, whole_scope=False, limit=MAX_AGENTS) -> list of {pk, agent_id, hostname, platform, client_id, site_id}: the endpoints of the run's targets that lie inside the stored scope (unattended) or the person's live scope (a person-started run). Native targets (client, site, endpoint, dynamic) resolve as Core reads them; a module-owned type resolves through the module's resolver (register_target_resolver); none returns [] unless whole_scope=True, which returns the whole scope. The result is never wider than the targets AND the scope. More than limit (at most 40000) raises SchedulerPermanentError and nothing is truncated; a target that cannot be read as endpoints raises SchedulerPermanentError; a read fault raises SchedulerTransientError. "
            "For an unattended run with no stored scope, held_at_creation and resolved_endpoints raise CreationScopeUnavailable (a SchedulerPermanentError; plain text: edit it and save it once). Core never invents a scope. has_tactical_permission and resource_context are unchanged and still read the owner fresh and fail closed, so a module that keeps calling them for an unattended run keeps the old behaviour until it adopts these reads."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "SchedulerRunContextInvalid",
        "kind": "python",
        "purpose": "SchedulerRunContextInvalid (1.17.19): raised by verify_run_context with a plain message when the context is not one Core issued for a run that is still going, or its owner may no longer run it. A subclass of SchedulerError.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "PendingCompletion",
        "kind": "python",
        "purpose": (
            "PendingCompletion(kind, external_job_id, note=None) (1.17.61, R-21): what a Scheduler handler returns for 'started, finished later'. A frozen Core class, not a dict with magic keys, so no existing handler "
            "can park a run by accident; only an exact PendingCompletion counts (a subclass, or a dict with the same keys, is an ordinary result). kind is 'module' (the module completes the run with complete_pending_run) or "
            "'server_maintenance_job' (Core settles the run when the job file is terminal; external_job_id is the job's lowercase UUID). external_job_id is 1 to 128 characters of letters, digits and . _ : -. note is optional "
            "printable text up to 200 characters. A bad value raises SchedulerError when the object is built. Core keeps the run 'running' (the status values do not change, so the concurrency skip, once-cleanup and "
            "remove_owned_schedule keep protecting it), stores completion_state 'pending' and the reference, does not set schedule.last_run_at and never retries it. A run that waits longer than its action's timeout_seconds "
            "(7 days at most) fails with error type CompletionTimeout. For kind server_maintenance_job Core reads the job when the handler returns and fails the run with PendingRefused unless the job exists and its "
            "context names this module (source_module) and this run (source_run_id); the binding stops mistakes and an honest module, not hostile signed code. Requires framework >=1.17.61."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "pending_completion",
        "kind": "python",
        "purpose": "pending_completion(kind, external_job_id, note=None) -> PendingCompletion (1.17.61, R-21): the way a handler builds the value above. Raises SchedulerError for a kind, id or note that is not valid. Requires framework >=1.17.61.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "complete_pending_run",
        "kind": "python",
        "purpose": (
            "complete_pending_run(run_id, *, external_job_id, outcome, result=None, error=None, warnings=None) -> {run_id, status, duplicate} (1.17.61, R-21): the only way a module finishes a run whose handler returned a "
            "PendingCompletion of kind 'module'. outcome is succeeded, failed, cancelled or timed_out (anything else raises SchedulerError). Every rule fails closed. (1) Core verifies the caller from the call stack "
            "(the verified calling-module identity of core.caller_identity, AD-26): it must be the enabled module that owns the run's action, called from that module's own code; Core, library, generated, disabled and legacy frames are refused. The function "
            "is a plain re-export with no wrapper frame, so do not wrap it in a decorator or call it through a library. (2) Under a row lock the run must still be running with completion_state 'pending' and external_job_id must "
            "equal the one the handler returned; call it after the handler has returned (an earlier call is refused as not_pending). (3) The same completion twice is an idempotent no-op (no second audit row, finished_at "
            "unchanged); a different second outcome (conflict), a completion after stale recovery (late), a wrong job id (wrong_job) and a completion by the wrong module (wrong_module, caller_unverified) are refused with "
            "SchedulerCompletionRefused (a SchedulerError with .reason and a plain message) and at most one best-effort audit row custom:scheduler-completion-refused (reason code only, throttled to one per run and reason "
            "per five minutes). (4) succeeded ends the run succeeded; failed, cancelled and timed_out end it failed with error type ExternalFailed, ExternalCancelled or ExternalTimedOut. A job created, or an "
            "acknowledgement, is never success. (5) result is JSON up to 16 KiB (a non-object value is wrapped as {'value': ...}); error is printable text up to 500 characters; warnings (succeeded only) are up to 10 "
            "printable texts of up to 200 characters, kept in result['warnings']. A bad payload raises SchedulerError and changes nothing. A completion writes one best-effort audit row custom:scheduler-completion (no result "
            "text). Requires framework >=1.17.61."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "SchedulerCompletionRefused",
        "kind": "python",
        "purpose": "SchedulerCompletionRefused (1.17.61): raised by complete_pending_run when it refuses a completion. A subclass of SchedulerError with .reason (caller_unverified, wrong_module, action_unavailable, unknown_run, not_pending, wrong_job, conflict, late, and since 1.17.62 wrong_kind: the run is parked as server_maintenance_job, which only Core settles, so a module cannot complete it and the run is left unchanged) and a plain message that names no ids.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "serialize_run",
        "kind": "python",
        "purpose": (
            "serialize_run(run) -> dict (1.17.61, additive): gains the key 'completion': null for a run that never returned a PendingCompletion, otherwise {state, kind, since} where state is 'pending' (the run is waiting for its "
            "result; status is still 'running'), 'completed' or 'expired' (failed with CompletionTimeout), kind is 'module' or 'server_maintenance_job' and since is the ISO time the wait began. Every earlier key and every "
            "status value is unchanged, so a module that reads only the keys it read before is unaffected. New run error types: CompletionTimeout, ExternalFailed, ExternalCancelled, ExternalTimedOut, PendingRefused and "
            "SystemActionRefused (plus OutcomeUnknown from a system action). The built-in diagnostic action tec-tac.scheduler-test-pending (managers only, harmless, timeout 120 s) parks a run that no module can complete, "
            "so the run stays Running with a waiting label and then fails with CompletionTimeout; it is listed with the other scheduler actions in this export. Requires framework >=1.17.61."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "register_system_action",
        "kind": "python",
        "purpose": (
            "register_system_action(id, module_id, label, function, permissions, scope_kind='agents', dangerous=False, username_param=None) -> SystemActionDefinition | None (1.17.61, R-20, AD-13, capability "
            "core.system_actions 1.1.0 since 1.17.66): declare a typed Tactical function that Core may run unattended for a named owner. Call it from AppConfig.ready(); it touches memory only. Deny by default. (1) function is a key of "
            "Core's fixed table SYSTEM_FUNCTIONS (winupdate.scan and winupdate.install; since 1.17.66 also scripts.run; since 1.17.70 also winupdate.set_action, a write), never a dotted path: a module cannot name its own callable. (2) Only the module the table names (patching; scriptexecution for scripts.run) or the premium module "
            "that is its honoured replacement right now (AD-20) may register it; the owner must be a core module. A replacement that is not honoured is logged and nothing is registered (returns None, no exception). (3) "
            "permissions must contain every minimum flag of the table row (for scan and install: can_manage_winupdates and can_run_bulk, stricter than either Tactical route alone; for scripts.run since 1.17.66: can_run_bulk and can_run_scripts, stricter than Tactical's bulk route, which needs only can_run_bulk); a module may add flags, never remove one. "
            "(4) id is '<module_id>.<name>' and must be listed in the module's signed manifest key system_actions (a list of at most 20 ids; requires.framework >=1.17.61, an older Core refuses the unknown manifest "
            "key). (5) Identical re-registration is idempotent; a different definition under the same id is refused. Since 1.17.66 (CQ173, Johan: yes) winupdate.install may also be registered by the honoured replacement: Tactical's bulk install task re-approves updates by patch policy, so Core shows the fixed warning 'Tactical installs what its own patch policy approves, including updates set to Ignore elsewhere.' in the confirmation and in the audit row. Since 1.17.68 (Johan, 21 October 2026) Core's patch lockdown (capability core.patch_lockdown) makes Tactical's own approve inert while that replacement is honoured, so for the replacement's install the warning is dropped from the confirmation, the audit row (which then carries patch_lockdown: active) and list_actions only while the guard is installed in the process; Windows Patching's own install and every other case keep it. Since 1.17.68 an optional keyword delegable_to=() lists up to five other module ids that may start this action for someone else under a delegation grant (describe_delegation, register_delegation_grant, start_delegated_run). username_param is allowed only for a function that takes a username (scripts.run does; Core always passes the creator's stored name, never a name from the caller). A refusal raises SystemActionRegistrationError (a ValueError): "
            "wrap the call, log and go on. Requires framework >=1.17.61. "
            "Since 1.17.70 (module-facing, framework >=1.17.70; CQ203, AD-45) a row of the table has a kind, task (every row before) or write, and a flag replacement_only. The one write row, winupdate.set_action, is registered ONLY by the module that is the honoured replacement of patching right now: Windows Patching itself is refused (it uses a person's own request), a premium module that replaces nothing, replaces another group or is not honoured is refused or, for a replacement that is not honoured, not registered (None). It must be registered with dangerous=True and an empty delegable_to, with permissions that include can_manage_winupdates, and its parameters are {allowed_actions: a subset of approve, ignore, nothing}. A module names only the key, never a callable. "
            "See docs/system-actions.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "run_system_action",
        "kind": "python",
        "purpose": (
            "run_system_action(context, *, action_id, agent_ids, parameters=None) -> {outcome: 'queued', agents, message, groups: {total, sent, failed, not_started}, summary} (1.17.61, R-20, AD-13; groups and summary since 1.17.66): call it from the module's own Scheduler handler with the context object the "
            "handler received. The work is queued in Tactical, not done: the message says 'Queued in Tactical; the result shows in each endpoint's update list.' At every run Core checks, in order: the context is the object "
            "Core issued and a person is behind the run (a user-owned schedule or a one-off run; a module-owned run has no owner and is refused); the verified caller is the run's module and the action's module; the action is "
            "registered, its module is enabled right now and a replacement is honoured right now; the owner is re-read from the database (active, not an installer user) and holds every Tactical flag now; the count is 1 "
            "to 40000 (since 1.17.66, 2000 before; refused above, never truncated); every endpoint number exists and lies inside the owner's Tactical role scope (one endpoint outside refuses the whole call, nothing is narrowed, and a scheduler manager "
            "gets no bypass); since 1.17.62 every endpoint is also one of the run's snapshotted schedule targets (client, site, endpoint or the scope of a dynamic target; a run never widens the set: outside_targets, or targets_unresolved when Core cannot read the "
            "snapshot as endpoints, as for a module-owned target type; none names no endpoint and refuses as outside_targets; and a vanished target is counted in the refusal text); the Tactical function can be imported (else function_unavailable, so a Tactical upgrade can never make Core call something else). A refusal ends the run skipped with error type "
            "SystemActionRefused (not for caller_unverified and wrong_module, which fail the caller's own handler instead), writes one deny audit row (reason code, the owner as actor, requested_by scheduler, no ids) and "
            "raises SystemActionRefused (a SchedulerPermanentError, never retried) with .reason. Then Core commits an at-most-once mark on the run, writes one STRICT audit row (action run, object system_action, actor the owner, "
            "metadata requested_by scheduler, run_id, schedule_id, owner_module, function, agent_count, targets_digest; no endpoint ids or hostnames) and only then calls Tactical's own Celery task with .delay, the way "
            "Tactical's bulk view does. No HTTP, no API key, no service account, no model write. If the audit row cannot be written nothing is sent. A retry or duplicate delivery that finds a sent mark sends nothing "
            "again and returns the same result with duplicate true; a mark stuck at 'claiming', or a send that raised, fails the run with error type OutcomeUnknown and is never sent again (at most once: a missed scan is "
            "possible, a double install is not). Tactical's own tasks for the first two rows take no username, so only Core's audit row names the owner. Requires framework >=1.17.61. "
            "Since 1.17.65 (module-facing, framework >=1.17.65; AD-13 condition 2 amended and signed 20 October 2026): a SCHEDULED run of a user-owned schedule skips only owner_inactive, permission_lost and out_of_scope (the person's right was checked when they made the schedule); the unattended= flag is no longer needed and has no effect; "
            "every other check stays, and a manual or one-off run keeps all of them. The action id must still be listed in the module's signed manifest system_actions at run time (else action_not_declared). Every run, deny and unknown-outcome audit row carries run_kind (scheduled or person), creator and confirmed_by; "
            "the actor is the creator's user row when it still exists, otherwise a Core service actor with the stored name in the metadata. When some snapshotted targets no longer exist but the rest still run, the result gains vanished_targets (a count) and the run row carries it. Since 1.17.66 (module-facing, framework >=1.17.66; Johan CQ178, 20 October 2026): more than 2000 endpoints are split, not refused. The whole snapshotted set is judged first (shape, count against the ceiling of 20 groups, scope for a person-started run, outside_targets, targets_unresolved, parameters, declared, enabled, honoured) and one failure refuses the whole call with nothing sent. The sorted ids are cut into groups of at most 2000. Each group has its own mark, its own STRICT audit row written before its own send (metadata group, groups, total_agents, agent_count, targets_digest; counts only, no endpoint ids) and is sent at most once; a failed audit write sends nothing for that group (a retry sends it once, and a group already sent is skipped). A group whose mark is stuck at claiming, or whose send raised, ends the run failed as OutcomeUnknown, is never sent again, and every later group stays not started. The result keeps outcome, agents (the total) and message, and gains groups {total, sent, failed, not_started} and one plain summary line; the failure text carries the same summary. Parameters (since 1.17.66): a row with a parameter schema (scripts.run: script_pk, args, env_vars, timeout, run_as_user, collector_all_output, save_to_agent_note) reads them only from what the person confirmed at creation (the run's parameters under system_action_parameters). The parameters argument must be None, {} or equal to that record, else parameters_changed; a bad shape is bad_parameters. scripts.run passes the creator's stored name (first 50 characters) as the username, never a name from the caller, and its audit rows carry script_pk and counts only, never an argument or an environment value. Rows with no schema (scan, install) still refuse any parameter. "
            "Since 1.17.67 (module-facing, framework >=1.17.67; held Medium of the 1.17.66 review): the group plan is fixed on the first attempt of a call and kept in one plan mark on the run (a mark with kind plan: the endpoint numbers as ranges and the digest of every group; no audit row, no send). A call is identified by its full sorted id set. A retry with the same set cuts its groups from the stored plan, as before. A set with no endpoint in common with an earlier plan of the run is a new call (two disjoint calls in one handler stay legal). A different set that overlaps a plan after any group of that plan was claimed, sent or left unknown ends the run failed as OutcomeUnknown (plain text: the endpoint list changed after part of this run was sent, Core did not send again; one custom:outcome-unknown row, counts only) and sends nothing, so an endpoint is never sent twice. When nothing was sent yet the plan is replaced and the call goes on. MAX_MARKS_PER_RUN is 105 (five full calls of 20 groups and five plan marks). A caller that sends the same endpoint list on a retry sees no change; a handler that sends a changed, overlapping list in one run now gets OutcomeUnknown. No module calls run_system_action yet."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "run_system_write",
        "kind": "python",
        "purpose": (
            "run_system_write(context, *, action_id, changes) -> {outcome: 'written', changes, written, unchanged, changed_meanwhile, groups: {total, sent, failed, not_started}, message, summary} (1.17.70, CQ203, AD-45; capability core.system_actions 1.3.0, operation run_write; framework >=1.17.70). "
            "The second kind of Tactical work Core does for an honoured premium replacement: a fixed write of one column in Tactical's own table, made in Core's process through Tactical's own serializer, because Tactical has no task for it. The first and only row is winupdate.set_action (the approve, ignore or do-nothing decision of one Windows update, Tactical's PUT winupdate/<update_id>/). "
            "Call it from the honoured replacement's own Scheduler handler with the context object the handler received. changes is a list of {update_id: whole number, action: 'approve' | 'ignore' | 'nothing'}: exactly those two keys (a write can touch only the action column, never installed, kb or result), each update once, 1 to 40000 items, every action one of the allowed_actions the person confirmed (inherit is refused). "
            "Core applies the same checks as run_system_action in the same order: a context Core issued for a run that is still going, the verified caller is the run's module and owns the action, the action is declared in the signed manifest now, the module is enabled now, the replacement is honoured now, the parameters come from the confirmed record only, and the owner, count and scope checks. "
            "Core reads each update's endpoint itself (one fixed read of Tactical's WinUpdate id and agent) and requires every update to exist; the resulting endpoint set is judged exactly like agent_ids (inside the run's snapshotted targets, never widened; inside the owner's role scope for a person-started run; inside the stored creation-time scope for an unattended run on a module-owned target type). One miss refuses the whole call and nothing is written; no id is named in the message. "
            "Per group of at most 2000 updates (up to 20 groups): Core marks the group, reads the current decision of every update, writes one STRICT audit row per chunk of at most 500 changes BEFORE the write carrying [update_id, before, after] and the run, schedule, creator, confirmer, action and group digest, then writes inside one transaction with row locks through WinUpdateSerializer(partial=True) with {action: value}. "
            "A row whose decision changed after the before was read is not overwritten (a person's later decision wins) and is counted as changed_meanwhile; a change equal to the current decision is counted as unchanged and not written. One closing audit row per group carries the counts and the decisions actually saved. A failed audit row writes nothing and aborts the mark (retried); a failed write is outcome-unknown, the group is never written again (at most once). "
            "A task row refuses here as wrong_kind and a write row refuses in run_system_action the same way. Refusals are those of run_system_action plus bad_changes (shape, count, duplicate update), unknown_update, action_not_allowed and, since 1.17.71, decisions_changed (a retry of the same run brings the same updates with other decisions: nothing is written, the run ends skipped, and a retry after part was started ends outcome-unknown; the run key now covers the decisions). Delegation refuses a write row (not_delegable). Plain limit: Tactical's own audit log does not show this write, because Core writes it in-process and not through Tactical's route; Core's strict audit rows are the record. See docs/system-actions.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "run_system_command",
        "kind": "python",
        "purpose": (
            "run_system_command(context, *, action_id, command) -> {outcome: 'ran' | 'unreachable' | 'failed', agent_id, command_id, output, truncated, message} (1.17.75, AD-45, CQ175; capability core.system_actions 1.5.0, operation run_command; framework >=1.17.75). "
            "The third kind: one command on ONE endpoint through Tactical (Tactical's own send_raw_cmd view, POST agents/{agent_id}/cmd/ with the string agent id; Core copies none of its steps; since 1.17.76 the view runs in process as Core's least-privilege Tactical service user tectac-communicator (can_send_cmd only, no sign-in), Johan's signed call of 23 October 2026, AD-50: the person's module rights are checked when the schedule is made and the command runs as the calling module (softwarerepository; communicator on a legacy path); the service user and its role are made by Core migration 0038 at install or upgrade, never on the first send, and a missing or deviant one refuses function_unavailable; only endpoints in the owner's creation-time scope; at most 2000 commands per run, then too_many_commands; Tactical's can_send_cmd is NOT required of the owner, a known issue to fix next week), for the schedule owner. The row agent.command is registered by remote-background (the owner of that piece, dangerous=True, never delegated); only a verified Scheduler run of a module on the row's callers list may call it: callers ['softwarerepository'] (Core 1.18.36, ORDER of 21 November 2026, CQ175 / AD-46, AD-60 J2 and J3) and legacy_callers ['communicator'] (retired 29 October 2026, AD-54; kept so the installed 0.6.17 keeps working until Johan lifts it). "
            "command is exactly {agent_id: whole number, command_id: text of 1 to 128 letters, digits, . _ : -, template_id: text, params: dict} (AD-49, Johan, 23 October 2026: Core never accepts a command text; a free command field is bad_command). Core renders the command itself from a FIXED TEMPLATE that the signed code of the calling module registered at AppConfig.ready() with tec_tac.system_actions.register_command_template(module_id, template_id, *, shell, text=None, file=None, slots=None, timeout=30, right=None) -> {id, hash} (module_id on the row's allow-list only and equal to the verified calling module; a file must lie inside that module's install directory, symlinks refused; template_id is '<module_id>.<name>'; text uses {slot} placeholders; a file is an absolute path whose content is the template and is read and hashed again at every run; slots are {type: int, min, max} | {type: text, max, chars, spaces?} (printable ASCII without quotes or shell metacharacters; one token: a space needs spaces: true, and a value never starts with - or /) | {type: enum, values}; a template is immutable: the same content again is accepted, different content under the same id is refused and logged). Core hashes each template (shell, fixed text or file content, slot schema, timeout); tec_tac.system_actions.command_template_hashes(ids) returns the current hashes. The person confirmed parameters {allowed_templates: [ids], template_hashes: {id: hash}, max_timeout: 1 to 60, rights: [the module's base right: softwarerepository.deploy | communicator.send] plus communicator.reboot when an allowed Communicator template was registered with right='communicator.reboot'} when making the schedule (1.17.76, AD-50: Core cannot read a module permission, so the module attests the rights the person held when the schedule was made; 1.18.36: rights are per module, register_command_template takes right=None (the module's base right) or the module's own right, and all allowed templates of one schedule belong to ONE module, the scheduling one, checked when the schedule is made and again at every run, where a template of another module than the verified caller is action_not_allowed; parameters without rights, or rights that do not cover every allowed template, are refused when the schedule is made, and a run whose rights do not hold a template's right is refused permission_lost); a template outside them is action_not_allowed, and a template whose current hash differs from the confirmed or the registered one (the module was updated, or the file changed) is template_changed: the person must confirm again. Params that do not fit the slots (a quote or shell metacharacter in a text slot, a number out of range, an unknown enum value) are bad_command. "
            "Core applies every check of run_system_action in the same order, then the module rights attested at creation (permission_lost without them) and that the owner still exists and is active, the flags the registering module listed as held at creation, and the owner's stored scope (for an unattended run too). Tactical's can_send_cmd is not checked (AD-50). A repeated command_id for the same endpoint is refused (duplicate_command): the claim is an atomic cache.add of 24 hours, shared by the workers, backed since 1.17.76 by the durable strict audit row, and an unreachable cache or a failed lookup refuses the call. "
            "A refusal of this call does not end the run, because it is one endpoint of a batch. A strict audit row is written before the send and a closing row after; they hold the run, schedule, endpoint, command_id, shell, timeout and lengths, never the command or the output; since 1.17.75 they also hold the template id and hash. The output is cut at 1 MiB (truncated=true). A failed send is never repeated under the same command_id. See docs/system-actions.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "SystemActionRefused",
        "kind": "python",
        "purpose": "SystemActionRefused (1.17.61): raised by run_system_action for a refusal. A SchedulerPermanentError with .reason (context_invalid, owner_refused, no_owner, caller_unverified, wrong_module, unknown_action, module_disabled, replacement_not_honoured, function_unavailable, owner_inactive, permission_lost, bad_parameters, bad_agents, agent_count, out_of_scope, reapproves_by_policy (no longer returned since 1.17.66), mark_limit, since 1.17.66 parameters_changed (the parameters passed differ from what the person confirmed) and, at creation, not_permitted, confirmation_required, confirmation_invalid and, since 1.17.67, declaration_unreadable (raised as SystemActionCreationRefused), since 1.17.62 outside_targets and targets_unresolved, since 1.17.68 creation_scope_unavailable (an unattended run on a module-owned target type has no stored creation-time scope; the module's resolver answer is cut to that scope, and an endpoint outside it is out_of_scope): the endpoints must be among the run's snapshotted schedule targets, and since 1.17.63 action_not_declared: the action id is no longer listed in the module's signed manifest system_actions, and since 1.17.70 wrong_kind (a write row run by run_system_action, or a task row by run_system_write), bad_changes, unknown_update and action_not_allowed from run_system_write, and since 1.17.71 decisions_changed, and since 1.17.75 bad_command and duplicate_command, since 1.17.75 template_changed) and a plain message that names no agent. SystemActionRegistrationError (a ValueError) is raised by register_system_action.",
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_action_confirmation",
        "name": "describe_confirmation",
        "kind": "python",
        "purpose": (
            "describe_confirmation(user, action_id, targets, parameters=None, when=None) -> {required, text, confirmation_id, total, groups, expires_in} (1.17.66, AD-13 as amended by Johan on 20 October 2026; "
            "capability core.system_actions 1.1.0, operation describe_confirmation(request, *, action_id, targets, parameters=None, when=None), which takes the person's own signed-in request instead of a user). "
            "The one plain Yes or No for a schedule of a declared system action. It first runs every creation-time check (the owning module's permission, the Tactical flags of the table row and the definition with no bypass for a "
            "scheduler manager, the person's Tactical scope over every target, targets that read as endpoints within the ceiling, the parameters, the module enabled, a replacement honoured) and refuses with SystemActionCreationRefused "
            "(a SchedulerNotAllowed with .reason) and one deny audit row, so a person who may not create the schedule never gets a text. Otherwise it answers a plain text naming what will happen, the total, the number of groups, the timing and any fixed warning, "
            "and a confirmation id signed for that person, action, targets, parameters and timing, valid for 600 seconds. The id proves the text was produced for that request; it does not prove the person pressed Yes, because Core cannot see the button. "
            "For an action that is not a declared system action it answers required false and issues nothing. The id is read by POST /api/tfd/scheduler/system-actions/confirmation/ (the browser), reconcile_schedule(confirmation_id=) and start_one_off_run(confirmation_id=). "
            "Requires framework >=1.17.66. See docs/system-actions.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_action_confirmation",
        "name": "SystemActionCreationRefused",
        "kind": "python",
        "purpose": "SystemActionCreationRefused (1.17.66): raised when a creation, an edit or a one-off start of a declared system action is refused. A SchedulerNotAllowed (so a SchedulerError) with .reason, one of unknown_action, function_unavailable, owner_inactive, module_disabled, replacement_not_honoured, not_permitted, bad_parameters, targets_unresolved, out_of_scope, agent_count, confirmation_required, confirmation_invalid and, since 1.17.67, declaration_unreadable (Core could not read the signed manifest or the registry, so it cannot tell whether the action is a system action: nothing is saved, queued or issued; try again later; an action that either source already shows is not a system action is never refused for it), and a plain message that names no endpoint. Core writes one deny audit row per refusal. Requires framework >=1.17.66.",
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "describe_delegation",
        "kind": "python",
        "purpose": (
            "describe_delegation(request, *, owner_module, provider_module, action_id, targets, parameters=None) -> {required, text, confirmation_id, total, groups, expires_in} (1.17.68, S4; capability core.system_actions 1.2.0, operation of the same name; framework >=1.17.68). "
            "The one plain Yes or No for a delegation grant: the person who saves a Maintenance profile confirms once that Maintenance may later start Advanced Patch Management's scheduled install for them. The caller is verified from the call stack and must be owner_module; request must be the person's own real, session-checked request (a user, a stand-in or a user id is refused). "
            "The provider must have registered the system action with delegable_to naming owner_module, the action must be a scheduled action of the provider, still listed in its signed manifest, both modules enabled, and a replacement honoured. Core then runs every creation-time check for the person (the action's permission, every Tactical flag of the table row with no bypass for a scheduler manager, the person's scope over every resolved endpoint, targets that read as endpoints within the ceiling of 40000 (a module-owned type reads through the resolver of owner_module), the parameters) and refuses with SystemActionCreationRefused or DelegationRefused and one deny row, so a person who may not create the grant never gets a text. "
            "The text names the endpoints and groups, who will start it and that it runs with nobody signed in, what Core still checks at run time (the confirmation is unchanged, the modules are on, the replacement is still honoured, every endpoint is inside the confirmed targets and the person's stored scope), that Core does not look at the person's account again so the run goes on if the account is later disabled, and that editing or removing the profile stops it. It also carries the re-approve warning where it still applies. The confirmation id is signed with its own prefix (a schedule's confirmation id cannot be reused), binds the person, owner, provider, action, targets and parameters, is valid for 600 seconds, is not stored and does not prove a button was pressed. See docs/system-actions.md, Delegation. "
            "Since 1.17.111 (framework >=1.17.111, core.system_actions 1.6.0, additive) action_id may also be a module's own Scheduler person action: it must be registered by provider_module with register_scheduled_action(..., delegable_to=(owner_module,)), listed in the provider's signed manifest under scheduler_person_actions, not also a system action, and the pair must be in Core's allow-list (owner_module maintenance, action wapm.profile-install, nothing wider; AD-43). Core then checks the person (active, not the installer user), the action's own permission (no bypass for a scheduler manager; an action with no permission entry refuses), the parameters (None, {} or a flat dict of at most 10 keys named [a-z][a-z0-9_]{0,39} with bool, int or text of at most 200 characters, never the marker key, under system_action_parameters, else bad_parameters) and the targets (the owner module's resolver, 1 to 40000 endpoints, every one inside the person's live Tactical scope, else out_of_scope, targets_unresolved or agent_count). The text says what will start, that nobody is signed in, that Core does not look at the account again and that editing or removing the profile stops it. The answer gains the additive key kind ('person_action' or 'system_action'); groups is None for a person action."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "register_delegation_grant",
        "kind": "python",
        "purpose": (
            "register_delegation_grant(request, *, owner_module, grant_key, provider_module, action_id, targets, parameters=None, confirmation_id) -> {grant_key, created, owner_changed} (1.17.68, S4; framework >=1.17.68). "
            "Stores or replaces the grant a person confirmed, under (owner_module, grant_key). The caller must be owner_module and request the person's own real request. Core repeats every creation-time check, requires a valid confirmation id from describe_delegation for exactly these arguments, stores the grant (the provider, action, canonical targets, the confirmed parameters, the person by row and by stored name, and the person's scope and role flags at that moment) and writes one strict audit row. grant_key is 1 to 120 characters of lowercase letters, digits and : _ . -. At most 20 grants per owner module (DelegationRefused grant_limit). A second person who registers the same grant takes it over: it is refused (takeover_out_of_scope, nothing changes) unless that person's own Tactical scope covers every target, otherwise the owner, the names and the scope move to them and the strict audit row carries owner_changed_from, owner_changed_to and previous_confirmed_by. Every save changes the grant's digest, so every ticket made before it stops working. "
            "Since 1.17.111 (framework >=1.17.111, core.system_actions 1.6.0, additive) the grant may name a module's own Scheduler person action (see describe_delegation). Core then also requires the person to hold the action's own permission with no bypass for a scheduler manager, and stores only the confirmed parameters (a flat dict under system_action_parameters) so the run parameters are that record plus the signed marker. A takeover still needs the new editor's own scope to cover every target."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "remove_delegation_grant",
        "kind": "python",
        "purpose": "remove_delegation_grant(*, owner_module, grant_key) -> bool (1.17.68, S4; framework >=1.17.68). Removes the grant and writes one strict audit row. The caller must be owner_module. Every ticket made for the grant stops working. Call it when the profile is deleted or no longer has the patch step. True when there was a grant. Since 1.17.111 (framework >=1.17.111) it removes a grant for a person action in the same way.",
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "issue_delegation_ticket",
        "kind": "python",
        "purpose": "issue_delegation_ticket(context, *, grant_key) -> str (1.17.68, S4; framework >=1.17.68). Called by the owner module inside its own LIVE Scheduler run, with the context object the handler received (a context Core did not issue, a finished run and a caller that is not the run's module are refused). The grant must exist for that module and be enabled. The ticket is signed with the server's secret, bound to that run, the grant and the grant's digest as it is now, and valid for 24 hours. The owner module passes it to the provider's step; the provider presents it to start_delegated_run. Editing or removing the grant makes every ticket for it fail with grant_changed or grant_missing. Since 1.17.111 (framework >=1.17.111) the grant may name a module's person action (see start_delegated_run); the ticket, its 24 hour life, its binding to the run and the grant and its revocation are unchanged.",
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "start_delegated_run",
        "kind": "python",
        "purpose": (
            "start_delegated_run(ticket, *, action_id, agent_ids, name=None) -> TecTacScheduleRun, queued (1.17.68, S4; framework >=1.17.68). Called by the provider module named in the grant, from its own code. Core verifies the caller, the ticket (signature, expiry), the grant (still there, enabled, same digest, provider and action as the ticket says), that the action is still registered by the caller with delegable_to naming the grant's owner module, still listed in its signed manifest, both modules enabled and a replacement honoured. "
            "It resolves the grant's targets (a module-owned type through the owner module's resolver) and reads the endpoints inside the person's stored scope; agent_ids (endpoint numbers, 1 to 40000) must be inside both or the call is refused as outside_grant and nothing starts. "
            "Core then creates the provider's own one-off schedule and run (owner_key one-off:<uuid>, created_by the person who confirmed, or the stored name when the user row is gone; targets exactly the endpoints passed; parameters exactly what was confirmed plus a marker Core signed for that schedule) and queues it. The provider's handler runs and calls the unchanged run_system_action, which keeps its groups, its at-most-once marks and its strict audit row. The same ticket and the same endpoints always name the same run, so a retry returns that run and never starts a second install. "
            "The run is exempt from the owner re-check only while its marker verifies and its grant is unchanged; every other one-off keeps every re-check. Audit: one strict add row naming the owner module, provider, creator, confirmer, grant key, total and groups (no endpoint ids); one deny row for each refusal with a reason code. Refusals raise DelegationRefused (a SchedulerNotAllowed and SchedulerPermanentError) with reason: caller_unverified, wrong_module, ticket_invalid, ticket_expired, ticket_used, grant_missing, grant_disabled, grant_changed, unknown_action, not_delegable, action_not_declared, module_disabled, replacement_not_honoured, bad_agents, agent_count, creation_scope_unavailable, targets_unresolved, outside_grant. The provider reads the run with get_one_off_run(run_id, owner_module=provider). "
            "Since 1.17.111 (framework >=1.17.111, core.system_actions 1.6.0, additive) the action may be a module's own Scheduler person action instead of a Tactical function: the provider registered it with register_scheduled_action(..., delegable_to=(owner module,)), its id is still listed in its signed manifest under scheduler_person_actions, the pair is in Core's allow-list (maintenance and wapm.profile-install only), both modules are enabled. There is no honoured-replacement check. The one-off run, its marker, its owner and its audit row are exactly as for a system action; the run's parameters are the record the person confirmed (a flat dict under system_action_parameters) plus the marker, and the run is treated as unattended only while the grant, the action id, delegable_to and the manifest entry all still hold. Every refusal reason is unchanged."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.system_actions",
        "name": "resolve_delegated_targets",
        "kind": "python",
        "purpose": (
            "resolve_delegated_targets(ticket, *, action_id, endpoint_ids) -> {agents: [{agent_id, pk}], covered, not_covered} (1.17.74, Q-APM21 b; capability core.system_actions 1.4.0, operation resolve_delegated_targets; framework >=1.17.74). "
            "Called by the provider module named in the grant, from its own code, BEFORE start_delegated_run, to learn which of the endpoints it holds are covered by the ticket. endpoint_ids is a list of 1 to 40000 whole endpoint numbers or agent id texts. "
            "Core opens the ticket and applies exactly the checks start_delegated_run applies before it makes a run (signature and expiry, grant present and enabled, grant unchanged, the caller is the grant's provider, the action matches, the provider's action may be delegated and is declared, "
            "the modules are enabled, the replacement is honoured), then reads the grant's targets and the person's stored creation-time scope and returns only the endpoints inside both. An endpoint the ticket does not cover is only counted in not_covered, never named. "
            "Any ticket problem gives one generic refusal, DelegationRefused with reason ticket_invalid and one deny audit row, so a module cannot probe the grant. The call creates no run and no schedule. The provider then passes the covered endpoint numbers to start_delegated_run. "
            "The caller is read from the call stack, never from an argument. A list that is not 1 to 40000 whole numbers or texts is refused as bad_agents or agent_count. "
            "Since 1.17.111 (framework >=1.17.111) the same call serves a grant whose action is a module's person action: the checks are the person-action ones named under start_delegated_run, and the answer lists only the endpoints inside the grant's targets and the stored scope."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "system-actions",
        "import_path": "tec_tac.delegation",
        "name": "DelegationRefused",
        "kind": "python",
        "purpose": "DelegationRefused (1.17.68): raised by the five delegation functions when a call is refused. A SchedulerNotAllowed and a SchedulerPermanentError (never retried) with .reason (see start_delegated_run, and for describe and register also no_person, bad_grant_key, bad_module, confirmation_required, confirmation_invalid, grant_limit and takeover_out_of_scope) and a plain message that names no endpoint and no id. A refusal found by the shared creation-time checks is a SystemActionCreationRefused instead.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler_target_resolvers",
        "name": "register_target_resolver",
        "kind": "python",
        "purpose": (
            "register_target_resolver(module_id, target_type, resolver) -> None (1.17.68, the target-resolver contract; framework >=1.17.68). The module that owns a target type (a Maintenance or Advanced Patch Management profile) tells Core, from AppConfig.ready() and in memory only, how the type reads as Tactical endpoints: resolver(targets: dict) -> iterable of Tactical agent numbers (whole numbers) or agent ids (text), read-only, fast, run in the caller's process on a copy of the targets. "
            "The caller is verified from the call stack and must be module_id; the type may not be none, client, site, endpoint, agent or dynamic (or their plurals), must be a plain lowercase word, and must be listed in target_types of one of the module's registered scheduled actions (checked at registration once the module has one, and again at every use). A different resolver under the same key raises TargetResolverRegistrationError (a ValueError); the same one again is accepted. "
            "Core canonicalises every returned id to a Tactical agent number and checks it exists. A bad token, an id that names no endpoint, an ambiguous id, more than 40000 ids, a result that is not a list and any exception all mean unresolved (nothing is guessed, narrowed or truncated), and the caller refuses as before (targets_unresolved). "
            "What it changes: a system action on a schedule with such a type is no longer refused as targets_unresolved at creation or run; a scoped person may create a schedule with such a type when every resolved endpoint is inside their own Tactical scope (before, a module-owned type needed unrestricted scope); an unattended run reads the endpoints inside the stored creation-time scope. A type with no resolver keeps the old rule. The resolver decides no right: it only names endpoints, and the person's or the stored scope still bounds them."
        ),
        "audience": "core module/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "CreationScopeUnavailable",
        "kind": "python",
        "purpose": "CreationScopeUnavailable (1.17.68): raised by VerifiedSchedulerRun.held_at_creation and resolved_endpoints for an unattended run whose schedule has no stored creation-time scope (made before Core 1.17.68 and not edited since). A SchedulerPermanentError with .reason creation_scope_unavailable and the plain text 'This schedule was made before Core kept its scope. Edit it and save it once.' Core never invents a scope.",
        "audience": "provider/backend",
    },
    {
        "area": "scheduler",
        "import_path": "tec_tac.scheduler",
        "name": "TakeoverRefused",
        "kind": "python",
        "purpose": "TakeoverRefused (1.17.68): raised by reconcile_schedule (and answered as 403 with reason takeover_out_of_scope by PATCH /api/tfd/scheduler/schedules/<id>/) when a person other than the owner edits a schedule whose targets are wider than that person's own Tactical scope. A SchedulerNotAllowed with the plain text 'You cannot take over this schedule: some of its targets are outside your Tactical scope.' The owner, the stored scope and every field stay as they were. Johan, 21 October 2026: ownership never widens a schedule.",
        "audience": "provider/backend",
    },
    {
        "area": "patch-lockdown",
        "import_path": "tec_tac.patch_lockdown",
        "name": "status",
        "kind": "python",
        "purpose": (
            "status() -> {active, honoured_module, tasks_off, approve_guard_installed} (1.17.68; capability core.patch_lockdown 1.0.0, operation status; framework >=1.17.68; Johan, 21 October 2026, the former R-36: 'the tactical patch policy must be disabled when APM is installed'). "
            "active is True only while a replacement of the core module patching (Advanced Patch Management) is honoured right now (AD-20), read at most every 30 seconds; an unreadable module state answers False, so a read fault never switches Tactical's patching off. honoured_module is that module's id or None. "
            "While active, Core does three things and writes no Tactical data: it sets Tactical's own documented switches TRMM_DISABLE_APPROVE_UPDATES_TASK and TRMM_DISABLE_WINUPDATES_INSTALL_TASK to True at start-up in every process (never to False, never over a value the administrator set), it makes Agent.approve_updates return without approving (so an update the replacement set to Ignore is not flipped back by Tactical's install call), and it answers this status. tasks_off says both switches are True in this process; approve_guard_installed says the guard is installed in this process. "
            "The declared operations a replacement registers (scan, install, set-update-action, reset, add, edit and delete patch policy) and the system actions are not blocked and still send only what is already approved. When the replacement is no longer honoured, Tactical's own approve works again at once and the switches go back with the restart a module enable or disable already causes. A guard that cannot be installed fails open. The Scheduler tick writes one audit row custom:tactical-patch-lockdown (state on, held or off, honoured_module; on and held also say which parts are in effect, tasks_off and approve_guard) when the state changes. "
            "A premium replacement drops its own 'does not apply decisions' warning when active and approve_guard_installed are both True. Not built: refusing Tactical's own native winupdate/ and automation/patchpolicy/ mutating routes. See docs/patch-lockdown.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "module-dependants",
        "import_path": "tec_tac.module_dependants",
        "name": "dependants",
        "kind": "python",
        "purpose": (
            "dependants(*, context=None) -> {module, dependants: [{id, name, version, relation, constraint, enabled, capabilities: [{id, version}]}], complete} (1.17.71; capability core.module_dependants 1.0.0, operation dependants; framework >=1.17.71; Johan, 21 October 2026: Groups must not delete a group that is in use). "
            "It lists the installed, non-legacy modules whose signed manifest dependencies or optional_dependencies name the CALLING module (relation required or optional, with the constraint they declared), sorted by id, at most 200 (complete is False above that). enabled is the dependant's current state: a disabled module is still listed, because its saved configuration still points at the caller. capabilities are the {id, version} pairs its signed manifest declares, so the caller can then ask only those. Nothing else is returned: no routes, permissions, settings, paths, audit events or data of the dependant. "
            "Caller rule (rule 1.10, AD-26): the caller is the verified, enabled, non-legacy module whose code called the function. Core itself, an unverified caller, a disabled module or a legacy module is refused with DependantsRefused (plain text, no module ids). The answer is about the calling module's own id only, so a module cannot list the dependants of another. "
            "Fail closed: an unreadable module list or module state raises DependantsUnavailable and never answers an empty list; a caller that treats complete False or DependantsUnavailable as 'could not check, do not delete' is correct. Groups declares core.module_dependants under its manifest requires. Core calls no provider on behalf of a module: the dependant's own capability (for example <id>.groups_usage) is asked by the caller through get_capability. Also new in 1.17.71: PluginSpec.dependencies and PluginSpec.optional_dependencies (sorted (module id, constraint) pairs, empty when absent or malformed). See docs/module-dependants.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "server-maintenance",
        "import_path": "tec_tac.server_maintenance",
        "name": "get_server_maintenance_provider",
        "kind": "python",
        "purpose": (
            "The provider behind capability core.server_maintenance, now 1.3.0 (1.2.0 since 1.17.112, 1.1.0 since 1.17.17, 1.0.0 before; still major 1, additive; ask for >=1.1,<2 and framework >=1.17.17, >=1.2,<2 and framework >=1.17.112 for send_signal, or >=1.3,<2 and framework >=1.17.113 for secret_inputs). "
            "start(*, action, parameters=None, context, user=None) and cancel(*, job_id, context, user=None) take a user. An action manifest may carry permission "
            "(a Tec-Tac extension permission code) and owner_module (the module that owns it). When an action declares a permission, start() needs a user who holds it "
            "(a superuser passes, AD-10); no user, a failed lookup, an unknown code or a missing grant raises ServerMaintenancePermissionDenied (classification "
            "permission_denied), writes a best-effort Core audit row (action deny, object_type server_maintenance_action; it never carries the parameters) and creates "
            "no job file. cancel() applies the same check against the permission the job's action had when it started (jobs written before 1.17.17 use the registry's "
            "permission now). A permissioned action whose owner_module is not enabled is refused with classification action_disabled. An action with no permission, and "
            "a caller that passes no user, behave as in 1.17.16. start(parameters=None) now means no parameters (before 1.17.17 it was refused as 'parameters must be "
            "an object'). list_actions rows add permission and owner_module (null when absent); job rows add permission. POST /api/tfd/system/maintenance/jobs/ and the "
            "cancel route keep requiring core.privileged_operations and, for a permissioned action, its permission as well (403 naming the permission); the action list "
            "and the job list and detail routes hide permissioned actions and their jobs from a caller who lacks it. "
            "A signed module registers its own actions from its manifest key server_maintenance_actions (see the manifest-key rule for 1.17.17). "
            "Requires framework >=1.17.17. "
            "Since 1.17.112 (module-facing, additive, capability 1.2.0, framework >=1.17.112): send_signal(*, job_id, name, context, user=None) -> job sends a fixed-name signal to a RUNNING job. "
            "name is 'continue' or 'abort' (anything else is validation_failed). An action accepts a name only when its manifest key signals lists it; the root helper takes the accepted names from the root registry, never from the job file. "
            "The permission is checked as cancel checks it (a refusal writes the usual deny row and raises ServerMaintenancePermissionDenied). A job that is not running is refused with classification job_not_running, a name the action does not list with signal_not_accepted. "
            "Core writes a request file, the root helper (--signal) creates one root-only file per name below the job's signals folder with O_EXCL (at most 512 bytes), and a second send of the same name does nothing. Core writes one audit row (module core, action run, object_type server_maintenance_job, object id the job id, metadata job_id, action, name, owner_module; never the parameters). "
            "The action program polls the folder named by the environment variable TEC_TAC_SERVER_MAINTENANCE_SIGNAL_DIR (the job id is in TEC_TAC_SERVER_MAINTENANCE_JOB_ID); both are set only for an action that lists signals. Core never reads a signal, and abort does not stop the job: cancel does. "
            "Job rows and list_actions rows add waits_for_person; job rows add signals ([{name, sent_at}]) and accepts_signals; list_actions rows add signals. "
            "A manifest action may declare waits_for_person: true (signed module registration only, timeout_seconds at most 14400). Core then does not hold the global lock for the job: the job is running at once with lock state program_managed, and the action program must take flock on the file named by TEC_TAC_SERVER_MAINTENANCE_LOCK itself for the part that changes the server. Core cannot enforce that it does. Without the key nothing changes. "
        ),
        "audience": "provider/backend",
    },
    {
        "area": "server-maintenance",
        "import_path": "tec_tac.server_maintenance",
        "name": "ServerMaintenancePermissionDenied",
        "kind": "python",
        "purpose": "ServerMaintenancePermissionDenied (1.17.17): raised by start() and cancel() when the caller does not hold the permission the action declares. A subclass of ServerMaintenanceError with classification permission_denied and a permission attribute naming the code to ask an administrator for.",
        "audience": "consumer/backend",
    },
    {
        "area": "server-maintenance",
        "import_path": "tec_tac.server_maintenance",
        "name": "holds_action_permission",
        "kind": "python",
        "purpose": "holds_action_permission(user, permission) -> bool (1.17.17): may this user use an action that declares permission? No permission means yes; otherwise the user must hold it through the Tec-Tac role grants (a superuser passes). No user, a failed lookup and an unknown code are False. The same test start() and cancel() apply, for a module that wants to hide an action it lists.",
        "audience": "consumer/backend",
    },
    {
        "area": "server-maintenance",
        "import_path": "tec_tac.server_job_hooks",
        "name": "hook_job_id",
        "kind": "python",
        "purpose": (
            "hook_job_id(module_id) -> '<module_id>.server_job_finished' (1.17.62, R-22 part 2, requires framework >=1.17.62, needs migration 0035_server_job_hook): the id of the core.event_jobs job through which Core hands a FINISHED "
            "core.server_maintenance job to the module that owns it, with no page open. A module opts in by registering that event job from AppConfig.ready() with register_event_job(id=hook_job_id(<module id>), module_id=<module id>, "
            "label=..., handler=...); no new manifest key. Core ties a job to a module through the owner_module Core wrote in the job file when the job started (the action's owner_module, since 1.17.17). A module that registers no "
            "such job is left alone. The scheduler tick step deliver_finished_server_jobs() reads at most 50 job files a tick (only files changed in the last six hours), stores ONE event job per finished job through Core's own "
            "publish path (event_jobs.publish_for_core; no module code runs in the tick) and records a durable unique row per job id before it stores the event, so a job is handed over at most once per Core. The handler gets "
            "context['payload'] = {job_id, action_id, status (succeeded, failed, cancelled or dispatch_failed), exit_code (int or null), classification (only when the job file has one)}: never output text, never parameters. It "
            "runs as the module with no user and cannot make a Tactical change. The event job's own limits, retries, back-off and expiry apply, so the handler MUST be idempotent; it can also run for a job a browser poll of "
            "get_job already recorded. A job whose module is disabled, removed or not the honoured replacement when it finishes is marked skipped with one audit row (custom:server-job-hook-skipped), never retried for ever; an event "
            "that could not be stored after three ticks is abandoned with one audit row (custom:server-job-hook-abandoned). start, get_job, cancel and list_jobs are unchanged. Since 1.17.63 (CQ183, requires framework >=1.17.63) the module part of an event job id keeps the module id's own spelling, so a module with capital letters such as securityWAF "
            "registers securityWAF.server_job_finished; the job part after the dot stays lowercase, and Core never case-folds a module id. A tick reads at most 200 job files and hands over at most 50 finished jobs; a file read as not finished is not read again until its file changes. "
            "See docs/server-maintenance-capability.md and docs/event-jobs.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "server-maintenance",
        "import_path": "tec_tac.server_job_hooks",
        "name": "deliver_finished_server_jobs",
        "kind": "python",
        "purpose": (
            "deliver_finished_server_jobs(now=None, limit=50) -> counts (1.17.62, R-22 part 2): Core's own step in the Scheduler tick (a module never calls it). Never raises, runs no module code, hands over at most 50 finished jobs and reads at most 200 job files a tick (1.17.63), "
            "and leaves the tick's own output line unchanged. See hook_job_id for what a module receives. Requires framework >=1.17.62."
        ),
        "audience": "framework/internal",
    },
    {
        "area": "tactical-websocket",
        "import_path": "tec_tac.tactical_websocket",
        "name": "issue_ticket",
        "kind": "python",
        "purpose": "Issue one single-use, 30 second ticket for a Tactical terminal socket (1.17.31, C4, capability core.tactical_websocket 1.0.0; 1.1.0 in Core 1.17.34 adds the kind server-terminal). issue_ticket(request, module_id, kind, agent_id) runs Core's checks for the signed-in user of the request: the module owns the kind (its route owner rule, agents/{agent_id}/terminal-defaults/ for kind agent-terminal), the Tactical flag can_use_terminal, and the agent inside the caller's role scope. For kind server-terminal (AD-35) agent_id is None, only the module globalsettings may ask, only an effective superuser may have it (403 superuser_required), and only where Tactical's server web terminal is on and the caller holds can_use_webterm (403 server_terminal_disabled). It answers {ticket, path, session_id, expires_in, kind} or raises TicketRefusal (status, code, message, audit). The capability's operation issue_ticket is the same, and accepts a call only from the module it names (verified caller). The browser route is POST /api/tfd/tactical-websocket/<module_id>/<kind>/tickets/. The socket is /ws/tfd/agent-terminal/<ticket>/, or /ws/tfd/server-terminal/<ticket>/ for the server terminal. Since 1.17.34 terminal input and resize frames count as session activity (output does not), and the idle limit and absolute maximum close the socket 4401. See docs/tactical-websocket.md.",
        "audience": "backend/browser",
    },
    {
        "area": "endpoint-transport",
        "import_path": "tec_tac.endpoint_transport",
        "name": "register_owner",
        "kind": "python",
        "purpose": "register_owner(module_id, event_task_path) -> {outcome: ok|denied|invalid} (1.17.90, capability core.endpoint_transport 1.0.0, framework >=1.17.90). Registers the one Celery task, defined in the owner's own folder, that receives every agent event as (agent_id, frame). Only the module endpoint-comms (nats-comms is accepted until the dev server has moved to endpoint-comms), verified by Core from the call stack, may call it; a second owner id is refused; anything else gets denied. An identical re-registration is accepted, a different path is refused. See docs/endpoint-transport.md.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "endpoint-transport",
        "import_path": "tec_tac.endpoint_transport",
        "name": "request",
        "kind": "python",
        "purpose": 'request(module_id, agent_id, frame, timeout=10) -> {outcome: ok|timeout|offline|denied|invalid, reply} (1.17.90, core.endpoint_transport 1.0.0, framework >=1.17.90). Sends a request frame to one connected endpoint agent and waits for its reply; timeout is clamped to 1 to 30 seconds and the call returns within timeout + 1. offline is decided at once from presence. Sync: call it from a Celery task or a request thread. Only endpoint-comms (nats-comms is accepted until the dev server has moved to endpoint-comms), verified by Core, may call it. Core checks nothing about people: the owner checks scope first.',
        "audience": "backend/premium-owner",
    },
    {
        "area": "endpoint-transport",
        "import_path": "tec_tac.endpoint_transport",
        "name": "send_many",
        "kind": "python",
        "purpose": 'send_many(module_id, agent_ids, frame) -> {outcome, queued, offline} (1.17.90, core.endpoint_transport 1.0.0, framework >=1.17.90). Fire and forget: one event frame to up to 2000 de-duplicated agent ids; offline agents are listed and not sent; more than 2000 is invalid and nothing is sent. Only endpoint-comms (nats-comms is accepted until the dev server has moved to endpoint-comms), verified by Core, may call it.',
        "audience": "backend/premium-owner",
    },
    {
        "area": "endpoint-transport",
        "import_path": "tec_tac.endpoint_transport",
        "name": "presence",
        "kind": "python",
        "purpose": 'presence(module_id, agent_ids) -> {outcome, presence: {agent_id: {connected, since}}} (1.17.90, core.endpoint_transport 1.0.0, framework >=1.17.90). Reads the cache only, up to 2000 ids. Only endpoint-comms (nats-comms is accepted until the dev server has moved to endpoint-comms), verified by Core, may call it.',
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "register_owner",
        "kind": "python",
        "purpose": "register_owner(module_id, authenticator_path, event_task_path) -> {outcome: ok|denied|invalid}. Registers the plain function authenticate(probe_id, key) that checks a probe, and the one Celery task that receives every probe event as (probe_id, frame); both must be defined in the owner's own folder. Only the module networkprobe, verified by Core from the call stack, may call it; a second owner id is refused; anything else gets denied. An identical re-registration is accepted, different paths are refused. Until it is called the route closes every connection 4503. See docs/probe-transport.md. (added 1.18.46, core.probe_transport 1.0.0, framework >=1.18.46).",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "request",
        "kind": "python",
        "purpose": "request(module_id, probe_id, frame, timeout=10) -> {outcome: ok|timeout|offline|denied|invalid, reply}. Sends a request frame to one connected probe and waits for its reply; timeout is clamped to 1 to 30 seconds and the call returns within timeout + 1. offline is decided at once from presence. Sync: call it from a Celery task or a request thread. Only networkprobe, verified by Core, may call it. Core checks nothing about people: the owner checks scope first. (added 1.18.46, core.probe_transport 1.0.0, framework >=1.18.46).",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "send",
        "kind": "python",
        "purpose": "send(module_id, probe_id, frame) -> {outcome: ok|offline|denied|invalid}. Fire and forget: one event or reply frame to one connected probe (so the owner can answer probe.hello with probe.welcome, a reply carrying the hello's id). No ack. Only networkprobe, verified by Core, may call it. (added 1.18.46, core.probe_transport 1.0.0, framework >=1.18.46).",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "presence",
        "kind": "python",
        "purpose": "presence(module_id, probe_ids) -> {outcome, presence: {probe_id: {connected, since, client_id, site_id}}}. Reads the cache only, up to 2000 ids. Only networkprobe, verified by Core, may call it. (added 1.18.46, core.probe_transport 1.0.0, framework >=1.18.46).",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "disconnect",
        "kind": "python",
        "purpose": "disconnect(module_id, probe_id, reason) -> {outcome: ok|offline|denied|invalid}. reason is one of disabled, revoked, key_rotated, module_disabled. Closes that probe's socket with 4401, so the probe stops the channel and keeps its 5-minute HTTPS check. Only networkprobe, verified by Core, may call it. (added 1.18.46, core.probe_transport 1.0.0, framework >=1.18.46).",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "issue_tunnel_ticket",
        "kind": "python",
        "purpose": "issue_tunnel_ticket(request, module_id, spec) -> {outcome: ok, ticket, launch_url, expires_in: 60, session_id} or {outcome: denied|invalid|rate_limited|limit_reached|probe_offline|session_exists|unavailable, code, message}. Mints one single-use Console ticket for one tunnel session. request is the engineer's signed-in Tec-Tac request. spec is {session_id (uuid4), probe_id, permission (a networkprobe. permission) and/or permissions (a list of 1 to 4 distinct networkprobe. permissions that must all hold; since core.probe_transport 1.4.0, Core 1.18.58; at least one of the two keys is required and a given permission must be in the list; any other shape is invalid, code invalid_spec), target_label, idle_s (60 to 900, default 900), cap_s (60 to 14400, default 14400), site_id (optional, a positive int, the probe's site; since core.probe_transport 1.2.0, Core 1.18.50: Core refuses a person who cannot see it with outcome denied and code out_of_scope, refuses their Console connect and ends their session ended_by_core with detail scope_lost when they lose it; without site_id Core checks no scope)}. Core re-checks the account and the permission, refuses an offline probe, allows 10 tickets a minute per engineer and 50 sessions in all, 5 per probe and 3 per engineer, and writes one deny row for every refusal. The owner checks the port rules before it calls (and the person's scope until it sends site_id). Only networkprobe, verified by Core, may call it; module_id must be the verified caller. (added 1.18.47, core.probe_transport 1.1.0, framework >=1.18.47; site_id added 1.18.50, core.probe_transport 1.2.0, framework >=1.18.50; the denied code console_certificate_required added 1.18.53, core.probe_transport 1.3.0, framework >=1.18.53: a person with no valid Engineer Console certificate is refused after the permission and scope checks and before the probe's presence, so no slot or rate budget is spent). Additive: the five 1.0.0 operations did not change. Since Core 1.18.56 a ticket asked for from an Engineer Console session (a request that ConsoleSessionAuthentication accepted) is tied to that session's certificate: the connect must use that serial, else certificate_engineer_mismatch (already in the list of connect reasons). A browser-asked ticket is unchanged. No answer of this call changed. permissions added 1.18.58, core.probe_transport 1.4.0, framework >=1.18.58: Core checks every permission at the ticket (denied, code permission_missing), at the Console connect (4401 permission_missing) and at every re-check (the 5-minute one, the 5-second access-marker tick, set_tunnel_site), and ends a live session ended_by_core with detail permission_missing when any one is lost. The audit row carries permission (the first code) and permission_count, never the list. Compatibility path: the single permission form behaves exactly as in 1.3.0, and a session record written before the upgrade keeps working.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "end_tunnel",
        "kind": "python",
        "purpose": "end_tunnel(module_id, session_id, ended_by) -> {outcome: ok|invalid|denied|unavailable, already_ended}. ended_by is engineer, admin or core. Ends one tunnel session: both data sockets close at once, the probe is sent tunnel.close, one audit row is written and one tunnel.closed event reaches the owner's event task. The first end wins. Only networkprobe, verified by Core, may call it; module_id must be the verified caller. (added 1.18.47, core.probe_transport 1.1.0, framework >=1.18.47). Additive: the five 1.0.0 operations did not change.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "end_tunnels_for_probe",
        "kind": "python",
        "purpose": "end_tunnels_for_probe(module_id, probe_id, reason) -> {outcome: ok|invalid|denied|unavailable, ended: [session ids]}. Ends every live tunnel session of that probe and no other. reason is ended_by_core, probe_offline, server_restart, or a disconnect reason (disabled, revoked, key_rotated, module_disabled), which is kept in the audit row. Call it when a probe is disabled or revoked. Only networkprobe, verified by Core, may call it; module_id must be the verified caller. (added 1.18.47, core.probe_transport 1.1.0, framework >=1.18.47). Additive: the five 1.0.0 operations did not change.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "tunnel_status",
        "kind": "python",
        "purpose": "tunnel_status(module_id, session_ids=None, probe_id=None) -> {outcome, sessions: {session_id: {state: pending|open|ended|unknown, probe_id, site_id, started, last_data, console_connected, probe_connected, bytes_up, bytes_down, reason, ended_by}}}. Name up to 200 session ids, or one probe id for its live sessions. Reads the cache only. Only networkprobe, verified by Core, may call it; module_id must be the verified caller. (added 1.18.47, core.probe_transport 1.1.0, framework >=1.18.47; site_id in each row added 1.18.50, core.probe_transport 1.2.0). Additive: the five 1.0.0 operations did not change.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "probe-transport",
        "import_path": "tec_tac.probe_transport",
        "name": "set_tunnel_site",
        "kind": "python",
        "purpose": "set_tunnel_site(module_id, probe_id, site_id) -> {outcome: ok|invalid|denied|unavailable, updated: [session ids]}. Call it after a probe moves to another site. Core writes the new site into every live tunnel session of that probe that the caller opened and has each opener's Console re-check within about 5 seconds; a person with no access to the new site is ended (ended_by_core, detail scope_lost). site_id is a positive int. Only networkprobe, verified by Core, may call it; module_id must be the verified caller. (added 1.18.50, core.probe_transport 1.2.0, framework >=1.18.50). Additive: the 1.0.0 and 1.1.0 operations did not change.",
        "audience": "backend/premium-owner",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "grant_download",
        "kind": "python",
        "purpose": "grant_download(module_id, *, agent_id, path, sha256, ttl_seconds=600) -> {outcome: ok|denied|invalid|unavailable, url, path, expires, expires_in, reason} (1.18.37, capability core.agent_downloads 1.0.0, framework >=1.18.37). Grants ONE device ONE short HTTPS link to ONE file the calling module owns, for example an agent installer. Core does not know the file's meaning. The caller is verified by Core from the call stack (core.caller_identity) and must equal module_id: any enabled, non-legacy extension may call it for its own files only; Core itself, an unverifiable caller and a mismatch get denied. The file must lie inside the module's installed folder or /var/lib/tec-tac/<module id>/, as given, with no symlink anywhere below that folder (symlink_refused), be a regular file of 1 to 100 000 000 bytes, and hash to the given SHA-256 (hash_mismatch). ttl_seconds is clamped to 30..900 (15 minutes). A second grant for the same device and file replaces the first. A strict audit row (custom:agent-download-granted) is written before the link is returned; a cache fault, an unusable host or a failed audit write gives unavailable and stores nothing. Sync: call it from a Celery task or a request thread. See docs/agent-downloads.md.",
        "audience": "module/backend",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "revoke_download",
        "kind": "python",
        "purpose": "revoke_download(module_id, *, agent_id, path) -> {outcome: ok|denied|invalid|unavailable, revoked} (1.18.37, core.agent_downloads 1.0.0, framework >=1.18.37). Withdraws the calling module's own grant for one device and file; the caller is verified as for grant_download and no module can revoke another module's grant. A row (custom:agent-download-revoked) is written only when something was revoked.",
        "audience": "module/backend",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "publish_installer",
        "kind": "python",
        "purpose": "publish_installer(module_id, *, path, sha256, version) -> {outcome: ok|denied|invalid|unavailable, reason, url} (1.18.39, capability core.agent_downloads 1.1.0, framework >=1.18.39, AD-74; since 1.2.0 / Core 1.18.60 an ok result also carries url, the first-install address, None when the host or store is unavailable, and it never fails the publish). Makes ONE .msi file of the calling module the public Endpoint Agent installer, served without sign-in at GET /api/tfd/endpoint-agent/<part>/installer.msi (the old fixed GET /api/tfd/endpoint-agent/installer.msi was REMOVED in Core 1.18.61 and answers 404). Only endpoint-agent-management may call it: Core verifies the caller from the call stack (core.caller_identity), it must equal module_id and be on Core's short publisher list; Core itself, an unverifiable caller, a mismatch and any other module get denied. The file must lie inside the module's installed folder or /var/lib/tec-tac/<module id>/ (no symlink below it), be a regular file of 1 to 100 000 000 bytes whose name ends in .msi (not_msi) and hash to the given SHA-256 (hash_mismatch). version is a plain version such as 0.1.2 (bad_version). Only one installer exists: a new publish replaces the old one. A strict audit row (custom:agent-installer-published, with the file name, size, SHA-256, version and the replaced version, never a full path) is written in the same transaction as the store; a failed row rolls the publish back (unavailable, audit_unavailable). Sync: call it from a Celery task or a request thread. See docs/agent-downloads.md.",
        "audience": "module/backend",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "unpublish_installer",
        "kind": "python",
        "purpose": "unpublish_installer(module_id) -> {outcome: ok|denied|unavailable, unpublished} (1.18.39, core.agent_downloads 1.1.0, framework >=1.18.39). Withdraws the public installer when it is the calling module's own; the caller is verified as for publish_installer. Nothing to remove is ok with unpublished False and no row. A strict row (custom:agent-installer-unpublished) is written in the same transaction as the removal.",
        "audience": "module/backend",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "installer_address",
        "kind": "python",
        "purpose": "installer_address(module_id) -> {outcome: ok|denied|unavailable, url, reason} (1.18.60, capability core.agent_downloads 1.2.0, framework >=1.18.60, additive). Returns the first-install address of the public Endpoint Agent installer on this server: https://<host>/api/tfd/endpoint-agent/<part>/installer.msi. <part> is 32 random URL-safe characters that differ on every server; Core makes it on first use and keeps it in its own runtime configuration. The host is the first Django ALLOWED_HOSTS entry (the host Tactical gives agents). Only endpoint-agent-management may call it: the caller is verified from the call stack as for publish_installer; Core itself, an unverifiable caller, a mismatch and any other module get denied with url None. unavailable reasons: host_unavailable (ALLOWED_HOSTS is empty or a wildcard), store_unavailable. The part is never logged or audited by Core. A superuser can make a new part (POST /api/tfd/system/installer-address/regenerate/); the old address then stops at once, so call this again to show the new one. Sync: call it from a Celery task or a request thread. See docs/agent-downloads.md.",
        "audience": "module/backend",
    },
    {
        "area": "agent-downloads",
        "import_path": "tec_tac.agent_downloads",
        "name": "agent_api_address",
        "kind": "python",
        "purpose": "agent_api_address(module_id) -> {outcome: ok|denied|unavailable, url, host, reason} (1.18.69, capability core.agent_downloads 1.3.0, framework >=1.18.69, additive). Returns the address agents register at on this server: url https://<host> (no path, no trailing slash) and host, the first Django ALLOWED_HOSTS entry (the host Tactical gives agents). Only endpoint-agent-management may call it: the caller is verified from the call stack as for installer_address and must equal module_id; Core itself, an unverifiable caller, a mismatch and any other module get denied with url and host None. unavailable reason: host_unavailable (ALLOWED_HOSTS is empty, a wildcard or not a host). Read only: no store write, no audit row, nothing logged, never a part or a path. See docs/agent-downloads.md.",
        "audience": "module/backend",
    },
    {
        "area": "module-preferences",
        "import_path": "tec_tac.module_preferences",
        "name": "get",
        "kind": "python",
        "purpose": "get(user, name, *, module_id, default=None) -> the stored value of one preference of the signed-in person for an installed, enabled module (1.17.35, capability core.module_preferences 1.2.0 from 1.17.38). Only that person's row is read; a missing row gives default. name matches [a-z0-9][a-z0-9._-]{0,63}. The calling module is verified by Core (1.17.37, AD-26): a module may use it only for its own id, and any other caller, Core included, gets ModulePreferenceError caller_not_allowed (403) before any read. Core refuses core and tec-tac, and an unknown or disabled module raises ModulePreferenceError module_not_found (404). Since 1.17.38 a person who may not use the module gets module_not_allowed (403) before any read. A read is not audited. Requires framework >=1.17.38. See docs/module-preferences.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "module-preferences",
        "import_path": "tec_tac.module_preferences",
        "name": "set",
        "kind": "python",
        "purpose": "set(user, name, value, *, module_id) -> the stored value (1.17.35; capability core.module_preferences 1.2.0 from 1.17.38). The calling module is verified by Core (1.17.37): a module may use it only for its own id, and any other caller gets caller_not_allowed (403) before anything is read or written. Since 1.17.38 a person who may not use the module gets module_not_allowed (403). value is plain JSON (a scalar, a list or an object) of at most 4 KiB stored and 5 levels deep. A 51st name for one module raises preference_limit (400). invalid_name and invalid_value are raised before anything is written. Writes by one person are serialised. Since 1.17.38 each real add or modify writes one strict Core audit row (object_type module_preference, object_id <module_id>/<name>, the person as actor, the size of the value and never the value). A write that changes nothing writes no row. If that row cannot be written the change is rolled back and ModulePreferenceError audit_failed (503) is raised. No secret, token or personal data may be stored. Requires framework >=1.17.38.",
        "audience": "consumer/backend",
    },
    {
        "area": "module-preferences",
        "import_path": "tec_tac.module_preferences",
        "name": "delete",
        "kind": "python",
        "purpose": "delete(user, name, *, module_id) -> True when one of the signed-in person's rows was removed, else False (1.17.35; capability core.module_preferences 1.2.0 from 1.17.38). Only that person's row is touched. The calling module is verified by Core (1.17.37): a module may use it only for its own id; any other caller gets caller_not_allowed (403). Since 1.17.38 a person who may not use the module gets module_not_allowed (403). Since 1.17.38 a removal writes one strict Core audit row (action delete, object_id <module_id>/<name>, never the value); deleting a name that does not exist writes none. If that row cannot be written the removal is rolled back and ModulePreferenceError audit_failed (503) is raised. Requires framework >=1.17.38.",
        "audience": "consumer/backend",
    },
    {
        "area": "module-preferences",
        "import_path": "tec_tac.module_preferences",
        "name": "list_for",
        "kind": "python",
        "purpose": "list_for(user, *, module_id) -> {name: value} of every preference of the signed-in person for the module, sorted by name (1.17.35; capability core.module_preferences 1.2.0 from 1.17.38). The calling module is verified by Core (1.17.37): a module may use it only for its own id; any other caller gets caller_not_allowed (403). Since 1.17.38 a person who may not use the module gets module_not_allowed (403). A read is not audited. Requires framework >=1.17.38.",
        "audience": "consumer/backend",
    },
    {
        "area": "secret-store",
        "import_path": "tec_tac.secret_store",
        "name": "put",
        "kind": "python",
        "purpose": "put(name, value) -> 'created' or 'replaced'. Stores one secret of the calling module, encrypted (AES-256-GCM, a random nonce per write, owner and name as authenticated data). value is text or bytes, 1 byte to 16 KiB (else invalid_value, 400); a module may keep 100 names (secret_limit, 400). The write is audited first, in the same transaction: one strict Core audit row (action add or modify, object_type core_secret, object_id <owner>/<name>, size, value type and key id, never the value); if it cannot be written nothing is changed (audit_failed, 503). (1.17.100, AD-57, additive; capability core.secrets 1.0.0; needs framework >=1.17.100). The owner is the module whose code makes the call, found by Core from the call stack (AD-26); nothing is passed in, so a module cannot name another module's secrets. Core, a library, a generated frame, a disabled or legacy module and any other caller get SecretStoreError caller_not_allowed (403) before any name or value is looked at, with one deny audit row. name matches [a-z0-9][a-z0-9._-]{0,63} (else invalid_name, 400). If the master key (/etc/tec-tac/secrets/master.key, made by install.sh only) is missing or unsafe the call raises master_key_unavailable (503) and nothing is read or written; Core never makes a new key. No value appears in a log, an error, an audit row or an HTTP answer, and no HTTP route returns a value. Feature-detect with has_capability('core.secrets'). See docs/secret-store.md. When a module is uninstalled Core keeps its secret rows (nothing in the remove job touches them): they cannot be read while the module is not installed and enabled, a module with the same id installed later reads them again, and a module removes its own values with delete(name) before uninstall (offer a 'remove connection' action). See docs/secret-store.md. Since 1.17.101 (hardening, no signature change): two first writes of one name at once are retried once as a replace, and a second collision is secret_conflict (409, try again); the 100-name limit is a soft limit under a race.",
        "audience": "consumer/backend",
    },
    {
        "area": "secret-store",
        "import_path": "tec_tac.secret_store",
        "name": "get",
        "kind": "python",
        "purpose": "get(name) -> the value (str or bytes, as stored) or None when the module has none. Owner only, server-side only: never return it to a browser. A secret that cannot be decrypted with the current key raises secret_unreadable (503) and writes one decrypt-failed audit row; the module asks for the value again. A successful read writes no audit row; the row keeps a read count and a last-read time. (1.17.100, AD-57, additive; capability core.secrets 1.0.0; needs framework >=1.17.100). The owner is the module whose code makes the call, found by Core from the call stack (AD-26); nothing is passed in, so a module cannot name another module's secrets. Core, a library, a generated frame, a disabled or legacy module and any other caller get SecretStoreError caller_not_allowed (403) before any name or value is looked at, with one deny audit row. name matches [a-z0-9][a-z0-9._-]{0,63} (else invalid_name, 400). If the master key (/etc/tec-tac/secrets/master.key, made by install.sh only) is missing or unsafe the call raises master_key_unavailable (503) and nothing is read or written; Core never makes a new key. No value appears in a log, an error, an audit row or an HTTP answer, and no HTTP route returns a value. Feature-detect with has_capability('core.secrets'). See docs/secret-store.md. When a module is uninstalled Core keeps its secret rows (nothing in the remove job touches them): they cannot be read while the module is not installed and enabled, a module with the same id installed later reads them again, and a module removes its own values with delete(name) before uninstall (offer a 'remove connection' action). See docs/secret-store.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "secret-store",
        "import_path": "tec_tac.secret_store",
        "name": "delete",
        "kind": "python",
        "purpose": "delete(name) -> True when the module's secret was removed, else False. A removal is audited first like a put (action delete); deleting a name that does not exist writes no row. (1.17.100, AD-57, additive; capability core.secrets 1.0.0; needs framework >=1.17.100). The owner is the module whose code makes the call, found by Core from the call stack (AD-26); nothing is passed in, so a module cannot name another module's secrets. Core, a library, a generated frame, a disabled or legacy module and any other caller get SecretStoreError caller_not_allowed (403) before any name or value is looked at, with one deny audit row. name matches [a-z0-9][a-z0-9._-]{0,63} (else invalid_name, 400). If the master key (/etc/tec-tac/secrets/master.key, made by install.sh only) is missing or unsafe the call raises master_key_unavailable (503) and nothing is read or written; Core never makes a new key. No value appears in a log, an error, an audit row or an HTTP answer, and no HTTP route returns a value. Feature-detect with has_capability('core.secrets'). See docs/secret-store.md. When a module is uninstalled Core keeps its secret rows (nothing in the remove job touches them): they cannot be read while the module is not installed and enabled, a module with the same id installed later reads them again, and a module removes its own values with delete(name) before uninstall (offer a 'remove connection' action). See docs/secret-store.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "secret-store",
        "import_path": "tec_tac.secret_store",
        "name": "configured",
        "kind": "python",
        "purpose": "configured(name) -> True or False. Never the value. Needs no master key and writes nothing. (1.17.100, AD-57, additive; capability core.secrets 1.0.0; needs framework >=1.17.100). The owner is the module whose code makes the call, found by Core from the call stack (AD-26); nothing is passed in, so a module cannot name another module's secrets. Core, a library, a generated frame, a disabled or legacy module and any other caller get SecretStoreError caller_not_allowed (403) before any name or value is looked at, with one deny audit row. name matches [a-z0-9][a-z0-9._-]{0,63} (else invalid_name, 400). If the master key (/etc/tec-tac/secrets/master.key, made by install.sh only) is missing or unsafe the call raises master_key_unavailable (503) and nothing is read or written; Core never makes a new key. No value appears in a log, an error, an audit row or an HTTP answer, and no HTTP route returns a value. Feature-detect with has_capability('core.secrets'). See docs/secret-store.md. When a module is uninstalled Core keeps its secret rows (nothing in the remove job touches them): they cannot be read while the module is not installed and enabled, a module with the same id installed later reads them again, and a module removes its own values with delete(name) before uninstall (offer a 'remove connection' action). See docs/secret-store.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "secret-store",
        "import_path": "tec_tac.secret_store",
        "name": "list_names",
        "kind": "python",
        "purpose": "list_names() -> the names the calling module owns, sorted. No values. Needs no master key and writes nothing. (1.17.100, AD-57, additive; capability core.secrets 1.0.0; needs framework >=1.17.100). The owner is the module whose code makes the call, found by Core from the call stack (AD-26); nothing is passed in, so a module cannot name another module's secrets. Core, a library, a generated frame, a disabled or legacy module and any other caller get SecretStoreError caller_not_allowed (403) before any name or value is looked at, with one deny audit row. name matches [a-z0-9][a-z0-9._-]{0,63} (else invalid_name, 400). If the master key (/etc/tec-tac/secrets/master.key, made by install.sh only) is missing or unsafe the call raises master_key_unavailable (503) and nothing is read or written; Core never makes a new key. No value appears in a log, an error, an audit row or an HTTP answer, and no HTTP route returns a value. Feature-detect with has_capability('core.secrets'). See docs/secret-store.md. When a module is uninstalled Core keeps its secret rows (nothing in the remove job touches them): they cannot be read while the module is not installed and enabled, a module with the same id installed later reads them again, and a module removes its own values with delete(name) before uninstall (offer a 'remove connection' action). See docs/secret-store.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "client-address",
        "import_path": "tec_tac.client_address",
        "name": "client_address",
        "kind": "python",
        "purpose": "client_address(request) -> str. The person's address for a Django or DRF request, as Core itself resolves it: it calls session_security.effective_client_ip with no policy argument, so the stored trusted_proxies (default loopback only) and the same header parsing apply (X-Forwarded-For, then Forwarded, then X-Real-IP, every hop walked right to left and trusted before the address to its left is accepted). Read-only: no route, no table, no audit row. '' means unknown (a request without META, a non-request object, no peer address or any internal error): the caller must treat '' as unknown and refuse (fail closed). It never raises. There is deliberately no policy argument: a module that passed its own proxy list would widen trust. Behind Nginx the answer is the real address only if Nginx forwards X-Forwarded-For or X-Real-IP from the loopback peer; otherwise it is 127.0.0.1, so a consumer must also refuse to treat a loopback or private-proxy answer as the person's address. (1.18.6, additive; capability core.client_address 1.0.0; needs framework >=1.18.6). Feature-detect with has_capability('core.client_address') and list it under dependencies. See docs/client-address.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "status",
        "kind": "python",
        "purpose": "status(live=False) -> {enabled, ready, active, reason, systemd_version, address_filter_ok, dns_ok, selftest_at, slots_total, slots_used, canary_ok, canary_at, runners: [{id, owner, version, runtime_verified}]}. Whether this server can host the sandbox, read from the root-owned status.json that the root selftest writes, and the runners that signed modules registered. enabled is the kill-switch constant: True since Core 1.18.28 (AD-65 amendment, Johan, 20 November 2026; there is no admin toggle, and it is False only if the constant is forced off). active is enabled, ready and canary_ok: True means a run can start now, so it is False while ready or canary_ok is False. ready is True only when the selftest proved every wall on this server; otherwise reason says why in plain words. A status file that is missing gives ready false with reason selftest_not_run; one that is not root-owned, is writable by others, is a link, is too big or is not JSON gives ready false with reason status_unreadable. The answer holds no secret, no path and no environment value. Never raises. Any server-side caller may read it. A caller reads the keys it knows and ignores the rest. slots_total is the number of runs the server can hold at once (None when unknown); slots_used is None unless live is True, which makes one sudo --status call of at most 3 seconds; canary_ok is True only when the last full canary passed for this Core build (its core_version equals the installed Core VERSION text) and this selftest run (its selftest_at equals the selftest's), so any later selftest, such as the one every install or update runs, makes it False until a full canary has run again; canary_at says when (None when it never ran). Since 1.17.116, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.116). The keys slots_total, slots_used, canary_ok and canary_at and the live argument were added in 1.17.118, additive. The key active was added in 1.18.27, additive; reason stays the selftest's plain reason (selftest_not_run, status_unreadable or the failing check).",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "describe",
        "kind": "python",
        "purpose": "describe(runner_id) -> {id, owner, version, revision, description, limits, executable_sha256, credential_files, credential_return, runtime_verified, runtime_reason}. The declared limits, the SHA-256 of the copied program, the version and the runtime state of one registered runner. runtime_reason is a string of fixed codes and sentences, one per runtime root, with no path or file name (runtime_missing, unreadable, unsafe_path, unsafe_entry, extra_file, missing_file, hash_mismatch, too_many_files, listing_empty, listing_unreadable, listing_changed, listing_not_recorded; since 1.17.117). Only the module that owns the runner may ask: Core finds the caller from the call stack (AD-26) and nothing is passed in. Core, a library, a generated frame, a disabled or legacy module and any other module get SandboxError not_owner; an id that does not begin with the caller's own module id is not_owner too, so a module cannot tell another module's runner from a missing one; an unknown id with the caller's own prefix is runner_unknown; an id that is not text of the runner-id shape is invalid_input. Since 1.17.116, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.116).",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "start",
        "kind": "python",
        "purpose": "start(runner_id=None, *, input=None, parameters=None, credentials=None, requested_by=None, user=None). Returns a RunHandle (run_id, events(timeout=None), wait(), cancel(), close()). The kill switch is on since Core 1.18.28, so sandbox_not_ready applies as described here, and it also applies when no canary has passed for this Core build and selftest run (sandbox_disabled is raised before anything is read only if the constant is forced off). Only the module that owns the runner may call it (found by Core from the call stack, AD-26; Core, a library, another module get not_owner). It checks the runner (runner_unknown), then that the server is ready (the root selftest's status.json, read fresh on every call; sandbox_not_ready, with one sandbox.run.refused audit row and no helper started), then the runner's runtime (runtime_unverified; sandbox_unavailable is the helper's own refusal at run time), the input size (input_too_large; input is text or bytes), the parameters (invalid_input) and the credential names and sizes (credential_invalid; at most 16 KiB each, only names the runner declares). One strict audit row sandbox.run.started is written before the launch, so a run that cannot be audited does not start. Credentials travel to the root helper on stdin only, never argv, environment or audit. The call returns when the run has started, after waiting in the queue for at most the runner's queue_seconds, and raises busy or person_busy (with retry_after) when no slot came free. user is the signed-in Django user and is the person for the per-person limit (2 at once); without it requested_by (plain text) is used, which Core cannot verify, so it is used for the limit and the audit row only, never for access. SandboxError carries code, a plain message and retry_after (set only for busy and person_busy); the codes are sandbox_disabled, sandbox_unavailable, sandbox_not_ready, runner_unknown, runner_disabled, runtime_unverified, not_owner, invalid_input, input_too_large, credential_invalid, busy, person_busy, start_failed, timeout, output_limit, oom and cancelled. A returned credential is untrusted: credentials_out comes from a program that ran in the sandbox, so before you store it, check that it is for the same account as the credential you handed in. Since 1.17.116, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.116); the credential sentence is wording only, since 1.18.26. The code sandbox_not_ready was added in 1.18.27, additive; the kill switch has been on since 1.18.28 (AD-65 amendment) and a start also needs a passed canary for this Core build and selftest run.",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "run",
        "kind": "python",
        "purpose": "run(runner_id=None, *, input=None, parameters=None, credentials=None, requested_by=None, user=None). The blocking form of start: it returns {run_id, exit_code, stdout, stderr, reason, duration_ms, peak_mb, credentials_out, stdout_truncated, stderr_truncated}, where reason is exited, timeout, output_limit, oom, cancelled or start_failed and the partial output is kept for every reason (RunHandle.wait(raise_on_failure=True) raises SandboxError with that code instead). credentials_out holds the refreshed credential when the runner declares credential_return. The checks are start()'s, including sandbox_not_ready (1.18.27) when this server's selftest is not ready. Since 1.17.116, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.116). The result shape was added in 1.17.118. A returned credential is untrusted: credentials_out comes from a program that ran in the sandbox, so before you store it, check that it is for the same account as the credential you handed in. (Wording only, since 1.18.26.)",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "cancel",
        "kind": "python",
        "purpose": "cancel(run_id=None). Stops a run that this process started. Only the module that owns the run may cancel it (found by Core from the call stack); a run id this process does not know, or another module's, gives not_owner. Readiness never gates cancel (1.18.27): a live run can always be stopped; only the kill-switch constant does (sandbox_disabled only if it is forced off; it is on since 1.18.28). The root helper stops only a unit it started. An administrator with core.sandbox.manage can cancel any run by id through POST /api/tfd/system/sandbox/runs/<run_id>/cancel/. Since 1.17.116, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.116). The behaviour was added in 1.17.118.",
        "audience": "consumer/backend",
    },
    {
        "area": "sandbox",
        "import_path": "tec_tac.sandbox",
        "name": "RunHandle",
        "kind": "python",
        "purpose": "RunHandle: what start() returns. run_id; events(timeout=None) yields {t: started} then {t: out|err, data: bytes, truncated: bool} as the program prints, then {t: end, exit_code, reason, duration_ms, peak_mb, credentials_out, bytes_out, bytes_err} (reason is exited, timeout, output_limit, oom, cancelled or start_failed); timeout is the longest wait for the next event and raises the built-in TimeoutError while the run goes on; wait(raise_on_failure=False) reads to the end and returns the run() result; cancel() stops the run; close() closes the pipes to the root helper, which stops the unit (the dead-man switch), and is safe to call twice. Always call wait() or close(): a handle that is dropped keeps its run until the helper sees the pipe close. Stdout is capped at the runner's stdout_kib and stderr at stderr_kib; past the cap the run is stopped with reason output_limit and the last event of that stream has truncated true. A run ends in one end event and one audit row sandbox.run.ended (exit code, reason, duration, bytes, peak memory; never the output). Since 1.17.118, additive (AD-63; capability core.sandbox 1.1.0; needs framework >=1.17.118). The class itself is not a separate import: use the object start() returns.",
        "audience": "consumer/backend",
    },
    {
        "area": "module-updates",
        "import_path": "tec_tac.module_updates",
        "name": "updates_for_module",
        "kind": "python",
        "purpose": "updates_for_module() -> the same payload as GET /api/tfd/modules/updates/: {schema, contract, updates[], count, installable_count, levels {major, minor, patch, other}, availability {state, message}, last_detection, generated_at}. Each updates[] row is {module_id, name, installed_version, available_version, level (patch, minor or major from plain X.Y.Z; a pre-release, a -N rebuild or any other version is other), repository_id, repository_name, channel, release_notes_url (https or null), installable, blocked_reasons[] {code, message}, blocked_reason (the first message or null), source_current}. Codes: core_required, ui_required, runtime_unknown, dependency_missing, dependency_update, source_changed. Read-only: nothing is written and no network call is made; the list is the cached Online catalog, so a licensed repository lists only entitled releases and a refused licence lists none. (1.17.104, additive; capability core.module_updates 1.0.0; needs framework >=1.17.104). The caller must be an installed, enabled module of catalog category server, its own server-side code, verified by Core from the call stack (AD-26); any other caller (a core, premium or test module, Core, a library) gets ModuleUpdatesError caller_not_allowed (403) and one deny audit row (object_type module_update, at most one per caller and reason every 5 minutes per process). Feature-detect with has_capability('core.module_updates'). See docs/module-updates.md.",
        "audience": "consumer/backend",
    },
    {
        "area": "result-checks",
        "import_path": "tec_tac.result_checks",
        "name": "register_reader",
        "kind": "python",
        "purpose": (
            "register_reader(*, id, module_id, reader) -> id (1.18.44; capability core.result_checks 1.0.0, operation register_reader; framework >=1.18.44; Johan, 22 November 2026: a bulk run must still tell the person its result after the page is closed). "
            "Call it from the module's AppConfig.ready(); it touches memory only. id is '<module_id>.<name>' (for example scriptexecution.bulk-script). The module must be an installed, enabled, non-legacy extension and the reader's code must lie inside the module's own folder (the same checks as event jobs). "
            "Registering the identical definition again returns without error; a different one raises ResultCheckRegistrationError (a ValueError). Wrap the call, log and go on, so Tactical always starts. "
            "reader(job_ref, endpoint_ids, user) -> {endpoint_id: {state, exit_code, hostname}}: job_ref is a copy of the JSON object the module gave to start, endpoint_ids is a list of at most 500 ids, user is the person who started the check. state is done, failed, offline or running; exit_code is an int or None; hostname is text. "
            "Core calls the reader once a minute, in a Celery worker, as that person: there is no trusted global read, so the reader sees only what the person may see. "
            "The handler must be idempotent and read-only: it can run again for the same ids, it must change nothing, and it must never return output text (Core stores none). "
            "Fail closed: a reader that raises, answers a non-dict, or leaves out an id, an unknown state, a non-int exit code or a non-text hostname leaves that item running; the check is asked again next minute and still closes at its deadline, the items still running becoming no_result. Unknown ids in the answer are ignored. "
            "Feature-detect with has_capability('core.result_checks') and set requires.framework >=1.18.44. Needs migration 0048_result_checks. See docs/result-checks.md."
        ),
        "audience": "provider/backend",
    },
    {
        "area": "result-checks",
        "import_path": "tec_tac.result_checks",
        "name": "start",
        "kind": "python",
        "purpose": (
            "start(user, *, reader_id, label, endpoint_ids, job_ref, deadline_seconds) -> check id text (1.18.44; capability core.result_checks 1.0.0, operation start; framework >=1.18.44). "
            "Starts the follow-up of one bulk run for user, the person who started it. label is 1 to 80 printable characters (it names the run in the notice); endpoint_ids is 1 to 1000 unique ids of at most 200 characters; job_ref is a JSON object of at most 2 KiB that only the module's own reader reads; deadline_seconds is a whole number from 60 to 86400. "
            "Caller rule (rule 1.10, AD-26): only the module that owns the reader may call start, from its own code (the frame walk). Core, an unverified caller and another module are refused with ResultCheckRefused. "
            "The person must be active, not an installer or agent account and not blocked from the dashboard, and may have 20 open checks at most (counted under a row lock, so two parallel starts cannot pass the cap). An argument outside a limit raises ResultCheckInvalid (a ValueError). Nothing is stored on a refusal. "
            "Core stores one check and one row per endpoint (endpoint id, hostname, state, exit code, check time) and never output text. The first check is due 60 seconds after start. "
            "It closes when no item is running or at the deadline. Then Core sends the person ONE notice, '<label>: N done, M failed, K offline[, L no result]', that links to /results/<id>, and writes one Core audit row custom:result-check-closed (counts only). A closed check is deleted after 30 days. "
            "Read the result with GET /api/tfd/ui/result-checks/<id>/ (the person who started the check only). See docs/result-checks.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "result-checks",
        "import_path": "tec_tac.result_checks",
        "name": "ResultCheckRefused",
        "kind": "python",
        "purpose": (
            "ResultCheckRefused (1.18.44; framework >=1.18.44): what start raises when it will not start a check. code is one of caller (Core or an unverified caller), unknown_reader, not_owner (the reader belongs to another module), user (not a person who can receive a notice) and too_many_open (20 open checks). "
            "The text is a plain sentence that names no module; show it to the person. A refusal for a wrong caller writes at most one Core audit row custom:result-check-refused per module and reason per 5 minutes (the reason code only). "
            "ResultCheckInvalid (a ValueError) is the other error of start: an argument outside its limit. ResultCheckRegistrationError (a ValueError) is the error of register_reader."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "console-sessions",
        "import_path": "tec_tac.console_sessions",
        "name": "ConsoleSessionAuthentication",
        "kind": "python",
        "purpose": (
            "ConsoleSessionAuthentication (1.18.56; capability core.console_session 1.0.0; framework >=1.18.56). A DRF authentication class for a module route that the Engineer Console calls. "
            "It reads Authorization: TecTacConsole <43 characters> and X-Tectac-Console-Proof (v1.<time>.<nonce>.<signature>), looks the token up by its hash, re-reads the PC's certificate (revoked, expired or retired CA: the session ends and the request is refused), "
            "checks the signature of this exact request (method, path with query, body hash, token hash, time within 120 seconds) with the certificate's key and keeps the nonce for 5 minutes per certificate (a repeat is refused; a cache fault is refused with 503). "
            "Any other Authorization scheme returns None so the other classes decide. request.auth is a ConsoleAuth with digest, serial, short_serial and pc_label; request.user is the engineer. It never holds a token or a key. "
            "List it alone: authentication_classes = [ConsoleSessionAuthentication]. Feature-detect with has_capability('core.console_session'). See docs/console-sessions.md. "
            "Since 1.18.57 the class itself refuses an inactive, blocked or installer account (401 account_inactive, the Console session ends), so a route that pairs it with SessionAuthenticated or IsAuthenticated cannot accept a deactivated account's still-valid session; ConsoleSessionAuthenticated keeps its own check. Since 1.18.59 the proof is checked once per HTTP request: a second pass over the same request object (Tactical's own middleware authenticates a request before the view does) returns the same answer, the same user or the same refusal, while a re-sent request is refused proof_replayed. Nothing about the route, the proof bytes or core.console_session 1.0.0 changed."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "console-sessions",
        "import_path": "tec_tac.console_sessions",
        "name": "ConsoleSessionAuthenticated",
        "kind": "python",
        "purpose": (
            "ConsoleSessionAuthenticated (1.18.56; capability core.console_session 1.0.0; framework >=1.18.56). The DRF permission to use with ConsoleSessionAuthentication, the way SessionAuthenticated goes with the browser. "
            "It requires that ConsoleSessionAuthentication accepted the request, the account is active, not blocked from the dashboard and not an installer user, and the Knox token behind the session still exists and has not expired. "
            "Then the Tec-Tac session policy applies exactly as for the browser (idle limit, absolute lifetime, IP-change policy): request.tec_tac_session is set and a refusal has the same codes. A refused account ends the Console session. "
            "permission_classes = [ConsoleSessionAuthenticated]. A module checks its own permission afterwards, as for any request. See docs/console-sessions.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "console-sessions",
        "import_path": "tec_tac.console_sessions",
        "name": "console_info",
        "kind": "python",
        "purpose": (
            "console_info(request) -> {serial, short_serial, pc_label} or None (1.18.56; capability core.console_session 1.0.0, operation console_info; framework >=1.18.56). "
            "For a request that ConsoleSessionAuthentication accepted it names the PC: serial (32 hex), short_serial (its first 8 characters, as the certificate rows show) and the PC label. "
            "For a browser, an API key or an anonymous request it returns None. It never raises and never returns a token, a digest or a key. "
            "A module may use it to record which PC an action came from (for example the Console label of a tunnel session). It decides no right."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "stored-scope",
        "import_path": "tec_tac.stored_scope",
        "name": "require_stored_scope",
        "kind": "python",
        "purpose": (
            "require_stored_scope(*, context, client_id=None, site_id=None, agent_id=None) -> StoredScope(client_id, site_id, agent_id) (1.18.65; capability core.stored_scope 1.0.0; framework >=1.18.65). "
            "Checks that the person in context may still use the client, site or endpoint a module's own stored row names. The ids are the values the module read from its own row, never a request body: there is no request parameter. "
            "Core loads the real records from Tactical and works out the client of a site or endpoint from the database, so a stored client id that disagrees with the site's real client is refused. "
            "A site (or endpoint) is allowed on a site grant or a whole-client grant of its real client; a client-only record needs the whole client (a site-only role never holds it); an unrestricted caller passes only when every named record exists. "
            "A missing record, one out of scope, a malformed id, no id, an ambiguous endpoint id and any lookup error all raise the same ResourceNotFound with the same sentence (no existence leak). A caller that is not signed in, or a service context that is not global, raises ResourcePermissionDenied. See docs/stored-scope.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "stored-scope",
        "import_path": "tec_tac.stored_scope",
        "name": "stored_scope_allowed",
        "kind": "python",
        "purpose": (
            "stored_scope_allowed(*, context, client_id=None, site_id=None, agent_id=None) -> bool (1.18.65; capability core.stored_scope 1.0.0). The same decision as require_stored_scope as a yes or no. It never raises for a refusal; a caller that is not signed in reads as False. Use it to hide a row; use require_stored_scope before acting on one."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "stored-scope",
        "import_path": "tec_tac.stored_scope",
        "name": "require_row_in_scope",
        "kind": "python",
        "purpose": (
            "require_row_in_scope(row, *, context, client_id_attr='client_id', site_id_attr='site_id', agent_id_attr='agent_id') -> StoredScope (1.18.65; capability core.stored_scope 1.0.0). require_stored_scope for a module-owned row, an object or a dict: the three names say where the ids live (None for one the row does not have). A missing or empty attribute counts as not named."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "audit-outcome",
        "import_path": "tec_tac.audit",
        "name": "record_outcome",
        "kind": "python",
        "purpose": (
            "record_outcome(*, actor, module_id, outcome, action, object_type, object_id=None, reason_code=None, message=None, before=None, after=None, metadata=None, request=None, correlation_id=None, strict=False, agent_id=None, verified_run=None) -> dict (1.18.65; capability core.audit_outcome 1.0.0; framework >=1.18.65). "
            "outcome is success, refused or failed; action is the action the module declares. success writes that action. refused writes deny with metadata.reason_code and metadata.declared_action (the existing deny-row rules decide who may have it written). failed writes the declared action with metadata.result failed and the same two keys (reason_code, declared_action); the Core-only custom:operation-failed is never written from here, and a module cannot pass it to record(). "
            "reason_code is required for refused and failed and must match ^[a-z][a-z0-9_-]{0,63}$ (AuditContractError otherwise). Message and metadata are scrubbed of secrets and size-limited. An actor the module's rules do not allow (for example a premium module) writes nothing and gets recorded False, error actor_not_allowed, never an exception. Persistence errors follow record(): recorded False, AuditWriteError only with strict=True. See docs/audit-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "audit-outcome",
        "import_path": "tec_tac.audit",
        "name": "audited_change",
        "kind": "python",
        "purpose": (
            "audited_change(*, actor, module_id, action, object_type, object_id, request=None, message=None, before=None, after=None, metadata=None, correlation_id=None, strict=False, agent_id=None, verified_run=None, failure_reason_code='operation_failed') -> context manager (1.18.65; capability core.audit_outcome 1.0.0). "
            "Runs the module's change in its own transaction.atomic() (a savepoint inside another). On normal exit the success row is written inside the same block, so it commits or rolls back with the change. On an exception the change is rolled back, the failed row (the declared action, metadata.result failed) is written after the block is left, and the exception is raised again unchanged. "
            "The rule: a refusal or failure row survives the rollback of the change it describes; a success row never outlives its change. The block's value has durable (False when the caller is itself inside an outer transaction that may still roll back, so the failed row can be lost with it), after, metadata, message, outcome and row. See docs/audit-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "job-outcome",
        "import_path": "tec_tac.job_outcome",
        "name": "done",
        "kind": "python",
        "purpose": (
            "done(message) -> JobOutcome(state 'done'). The job worked. (1.18.65; capability core.job_outcome 1.0.0; framework >=1.18.65). A JobOutcome has state (done, failed, unknown), a plain message of up to 500 printable characters in sentence case, an optional code slug, is_success (True only for done) and as_dict() -> {state, message, code}. A Scheduler handler that returns a JobOutcome ends its run succeeded (done) or failed (failed with error_type JobFailed, unknown with error_type OutcomeUnknown), with no retry. See docs/job-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "job-outcome",
        "import_path": "tec_tac.job_outcome",
        "name": "failed",
        "kind": "python",
        "purpose": (
            "failed(message, code=None) -> JobOutcome(state 'failed'). The job did not work. (1.18.65; capability core.job_outcome 1.0.0; framework >=1.18.65). A JobOutcome has state (done, failed, unknown), a plain message of up to 500 printable characters in sentence case, an optional code slug, is_success (True only for done) and as_dict() -> {state, message, code}. A Scheduler handler that returns a JobOutcome ends its run succeeded (done) or failed (failed with error_type JobFailed, unknown with error_type OutcomeUnknown), with no retry. See docs/job-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "job-outcome",
        "import_path": "tec_tac.job_outcome",
        "name": "unknown",
        "kind": "python",
        "purpose": (
            "unknown(message, code=None) -> JobOutcome(state 'unknown'). The request went out and Core cannot tell whether it was acted on; never shown as success and never retried by the Scheduler. (1.18.65; capability core.job_outcome 1.0.0; framework >=1.18.65). A JobOutcome has state (done, failed, unknown), a plain message of up to 500 printable characters in sentence case, an optional code slug, is_success (True only for done) and as_dict() -> {state, message, code}. A Scheduler handler that returns a JobOutcome ends its run succeeded (done) or failed (failed with error_type JobFailed, unknown with error_type OutcomeUnknown), with no retry. See docs/job-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "job-outcome",
        "import_path": "tec_tac.job_outcome",
        "name": "from_exception",
        "kind": "python",
        "purpose": (
            "from_exception(exc, *, unknown_types=()) -> JobOutcome. An exception in unknown_types, a timeout, or a connection reset, aborted or broken after it was made gives unknown; any other exception gives failed. The message is a fixed sentence, never str(exc), so no secret or path leaks. (1.18.65; capability core.job_outcome 1.0.0; framework >=1.18.65). A JobOutcome has state (done, failed, unknown), a plain message of up to 500 printable characters in sentence case, an optional code slug, is_success (True only for done) and as_dict() -> {state, message, code}. A Scheduler handler that returns a JobOutcome ends its run succeeded (done) or failed (failed with error_type JobFailed, unknown with error_type OutcomeUnknown), with no retry. See docs/job-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "job-outcome",
        "import_path": "tec_tac.job_outcome",
        "name": "settle",
        "kind": "python",
        "purpose": (
            "settle(fn, *, unknown_types=()) -> JobOutcome. Runs fn and returns exactly one JobOutcome: a JobOutcome return passes through, None or a truthy return is done, a falsy return is failed, an exception maps as from_exception. KeyboardInterrupt and SystemExit are never swallowed. (1.18.65; capability core.job_outcome 1.0.0; framework >=1.18.65). A JobOutcome has state (done, failed, unknown), a plain message of up to 500 printable characters in sentence case, an optional code slug, is_success (True only for done) and as_dict() -> {state, message, code}. A Scheduler handler that returns a JobOutcome ends its run succeeded (done) or failed (failed with error_type JobFailed, unknown with error_type OutcomeUnknown), with no retry. See docs/job-outcome.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "user-directory",
        "import_path": "tec_tac.user_directory",
        "name": "search_people",
        "kind": "python",
        "purpose": (
            "search_people(*, context, permission=None, search='', page=1, page_size=100) -> {data, page, page_size, has_more} (1.18.67; capability core.user_directory 1.0.1; framework >=1.18.67). One page of active people ordered by username then id. page_size is clamped to 1 to 100. search is trimmed, at most 100 characters, no control characters, and matches username, first name and last name ignoring case. The people read is one query for the people read of page_size plus 1 rows, so has_more needs no COUNT; the person path adds a few small authority reads before it. "
            "A module needs framework >=1.18.67 and feature-detects it with has_capability('core.user_directory'). Read-only; a read writes no audit row. Only a module on Core's own list may call it (today hadedaremote); a module cannot add itself, and a refusal does not name the list. Authority is one of two: a signed-in, active person who holds `permission`, which must be a permission the calling module itself registers (it starts with the module id and a dot; a Core permission or another module's is refused) and, since core.user_directory 1.0.1 (framework 1.18.68), who also holds Tactical's can_list_accounts permission (an effective superuser passes both), or the module's own audited global service context (resources.trusted_service_context(global_access=True)) whose actor is that module. People listed are active interactive people: no installer or agent account and nobody blocked from the dashboard. A row has id, username, first_name, last_name, display_name, role_id, role_name and active, and nothing else (no password, email, two-factor data, token or sign-in address). People are not client-scoped in Core today: a row is visible to every holder of the permission whatever client or site the person works for, and the module checks client and site scope itself for what it does with the row. Any error reading the registry or the database refuses the call and returns no rows. See docs/user-directory.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "user-directory",
        "import_path": "tec_tac.user_directory",
        "name": "get_person",
        "kind": "python",
        "purpose": (
            "get_person(person_id, *, context, permission=None) -> row (1.18.67; capability core.user_directory 1.0.1; framework >=1.18.67). One person, or PersonNotFound with one sentence for a missing, inactive, installer, agent or blocked person. "
            "A module needs framework >=1.18.67 and feature-detects it with has_capability('core.user_directory'). Read-only; a read writes no audit row. Only a module on Core's own list may call it (today hadedaremote); a module cannot add itself, and a refusal does not name the list. Authority is one of two: a signed-in, active person who holds `permission`, which must be a permission the calling module itself registers (it starts with the module id and a dot; a Core permission or another module's is refused) and, since core.user_directory 1.0.1 (framework 1.18.68), who also holds Tactical's can_list_accounts permission (an effective superuser passes both), or the module's own audited global service context (resources.trusted_service_context(global_access=True)) whose actor is that module. People listed are active interactive people: no installer or agent account and nobody blocked from the dashboard. A row has id, username, first_name, last_name, display_name, role_id, role_name and active, and nothing else (no password, email, two-factor data, token or sign-in address). People are not client-scoped in Core today: a row is visible to every holder of the permission whatever client or site the person works for, and the module checks client and site scope itself for what it does with the row. Any error reading the registry or the database refuses the call and returns no rows. See docs/user-directory.md."
        ),
        "audience": "consumer/backend",
    },
    {
        "area": "user-directory",
        "import_path": "tec_tac.user_directory",
        "name": "get_people",
        "kind": "python",
        "purpose": (
            "get_people(person_ids, *, context, permission=None) -> [row] (1.18.67; capability core.user_directory 1.0.1; framework >=1.18.67). At most 100 positive whole-number ids (duplicates dropped; more than 100 or a malformed id is InvalidInput). One query for the people read. Returns only the active people found, ordered by id; an id that is missing from the answer means 'not an active person' and the answer never says which reason. "
            "A module needs framework >=1.18.67 and feature-detects it with has_capability('core.user_directory'). Read-only; a read writes no audit row. Only a module on Core's own list may call it (today hadedaremote); a module cannot add itself, and a refusal does not name the list. Authority is one of two: a signed-in, active person who holds `permission`, which must be a permission the calling module itself registers (it starts with the module id and a dot; a Core permission or another module's is refused) and, since core.user_directory 1.0.1 (framework 1.18.68), who also holds Tactical's can_list_accounts permission (an effective superuser passes both), or the module's own audited global service context (resources.trusted_service_context(global_access=True)) whose actor is that module. People listed are active interactive people: no installer or agent account and nobody blocked from the dashboard. A row has id, username, first_name, last_name, display_name, role_id, role_name and active, and nothing else (no password, email, two-factor data, token or sign-in address). People are not client-scoped in Core today: a row is visible to every holder of the permission whatever client or site the person works for, and the module checks client and site scope itself for what it does with the row. Any error reading the registry or the database refuses the call and returns no rows. See docs/user-directory.md."
        ),
        "audience": "consumer/backend",
    },
)

HTTP_CONTRACT_DETAILS = {
    "/api/tfd/console-certificates/mine/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; any signed-in person (own data only)",
            "response": "{certificates: [row], enrolment: {id, engineer_id, username, authorised_by, authorised_by_username, authorised_at, expires_at, state, code_active} or null, host: this server's host name as the Console link uses it (null when it cannot be used), server_id: the CA's id (32 hex characters) or null before the first issue, validity_days}. A certificate row is {serial, short_serial, pc_label, username, engineer_id, issued_at, not_after, state (active, expired or revoked), expiring (active and 30 days or less left), revoked_at, revoked_reason, last_used_at}. last_used_at is the last time the certificate opened a tunnel (written at most once an hour; null until it is first used; Core 1.18.53).",
            "errors": {"401": "not signed in"},
            "notes": ["Added in 1.18.52 (framework >=1.18.52). Core-internal: a module has no use for this route. No key material is ever in an answer."],
        },
    },
    "/api/tfd/console-certificates/mine/enrolment-code/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session; the person's own open, unexpired enrolment only",
            "request": "no body, or {code_challenge: 43 base64url characters, optional (1.18.57): the PKCE S256 challenge base64url(SHA-256(verifier)) without padding; the Console keeps the verifier and sends it to enrol/}. Any other key is 400 unknown_field; a challenge of another shape is 400 invalid_request.",
            "response": "{code, code_expires_at, expires_in_seconds: 600, host, server_id, enrolment_id} (the same keys with or without a challenge). Cache-Control: no-store. The code is shown once and Core keeps only its SHA-256. A new code voids the old one.",
            "errors": {"400": "host_unusable (other ports and odd host names)", "403": "interactive_session_required (1.18.53: a Tactical API key or a plain Django session; one deny row, no code stored)", "409": "enrolment_required: Ask your administrator to issue you a Console certificate.", "429": "5 a minute or 20 a day per person and address", "503": "master_key_unavailable"},
            "audit": "custom:console-cert-enrol-code (not strict; pkce: true|false; never the code or the challenge).",
            "notes": ["code_challenge added in 1.18.57 (additive, optional, Core-internal; no capability version changed). A new code replaces the earlier challenge, so a code asked for without one has none. ", "Added in 1.18.52. The browser must not keep the code in storage. Since 1.18.53 the route needs an interactive signed-in session (a Knox token, no X-API-KEY header): an API key gets 403 interactive_session_required before anything else is looked at."],
        },
    },
    "/api/tfd/console-certificates/enrol/": {
        "POST": {
            "authorization": "none (no sign-in, no cookie, so no CSRF). The credential is the one-time code in the header Authorization: Enrol <43 characters of A-Z a-z 0-9 _ ->. https only: a request the proxy reports as http is refused 403.",
            "request": "JSON of at most 4 KiB with exactly {v: 1, public_key: base64url (no padding) of the P-256 public key as SPKI DER, pc_label: 1 to 64 characters, proof: base64url (no padding) of 64 bytes r||s (IEEE P1363) ECDSA P-256 / SHA-256 over the bytes 'tectac-console-enrol-v1\\nhost=<host>\\ncode=<sha256 of the code, lower-case hex>\\nkey=<sha256 of the SPKI DER, lower-case hex>' (no trailing newline; host is Core's host, lower case, without a port)}, and optionally code_verifier (1.18.57): 43 base64url characters whose SHA-256 (base64url, no padding) equals the code_challenge the code was asked for with. The proof message did not change. Unknown keys are refused.",
            "response": "201 {v: 1, host, server_id, ca_public_key, ca_cert, cert, serial, not_after, engineer: {id, username}, ui_url}. ca_public_key, ca_cert and cert are base64url (no padding) DER. ui_url (added 1.18.58, additive, Core-internal) is the https address of the Tec-Tac web page, always ending /tec-tac/, or null when Core cannot name one (enrolment never fails because of it). Cache-Control: no-store.",
            "errors": {"400": "invalid_request, key_invalid, proof_invalid, host_unusable", "401": "code_invalid (one body for an unknown, used, expired or badly shaped code); verifier_invalid (1.18.57: the code was asked for with a challenge and the verifier is missing or wrong, or a verifier was sent for a code asked for without one; the code is burnt, the enrolment stays open)", "403": "account_inactive, tls_required", "409": "certificate_limit (3 active certificates)", "413": "body_too_large", "429": "10 failed attempts a minute from one address (an IPv6 address counts by its /64); Retry-After", "503": "ca_unavailable, ca_expired, master_key_unavailable, audit_failed"},
            "audit": "custom:console-cert-issued (strict, under the engineer, with the revoked-as-replaced rows of an older certificate for the same PC); custom:console-cert-enrol-refused (not strict, under the engineer once the code was matched, otherwise under the service actor; at most one per address and kind per minute; never the code, key or proof).",
            "notes": ["ui_url added to the answer in 1.18.58 (additive; every earlier key is unchanged; where it comes from: GET /api/tfd/console-sessions/sign-in-info/). code_verifier and verifier_invalid added in 1.18.57 (additive, optional, Core-internal; a code asked for without a challenge and an enrol body without code_verifier behave exactly as before). Added in 1.18.52. The code works once: any later refusal burns the code but leaves the 7-day enrolment open for a new code. Since Core 1.18.53 the certificate is the tunnel credential (core.probe_transport 1.3.0)."],
        },
    },
    "/api/tfd/console-certificates/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session. A holder of core.console_certificates.view or .manage (or an effective superuser) sees every row; anyone else sees only their own rows (another engineer's id gives an empty page)",
            "query": {"engineer": "optional user id", "state": "optional active | expired | revoked", "page": "optional, from 1", "page_size": "optional, default 50, at most 100"},
            "response": "{count, page, page_size, results: [certificate row as in mine/], enrolments: [open, unexpired enrolments, at most 200; own only for a person without view]}",
            "errors": {"400": "invalid_request"},
            "notes": ["Added in 1.18.52."],
        },
    },
    "/api/tfd/console-certificates/issue/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.console_certificates.manage (an effective superuser passes)",
            "request": "{user_id: whole number}",
            "response": "201 {id, engineer_id, username, authorised_at, expires_at}. The administrator never sees a code. One open enrolment per engineer, valid 7 days; issuing again cancels the earlier one. The first issue creates the certificate authority.",
            "errors": {"400": "invalid_request, unknown_field", "403": "interactive_session_required (1.18.53: an API key or a plain Django session; one deny row) or no core.console_certificates.manage (one deny row)", "404": "user_not_found", "409": "account_inactive (inactive, blocked or installer account), enrolment_conflict", "503": "master_key_unavailable, audit_failed"},
            "audit": "custom:console-cert-issue-authorised (strict); custom:console-ca-created (strict, first issue only).",
            "notes": ["Added in 1.18.52. Since 1.18.53 an interactive signed-in session is required (an API key gets 403 interactive_session_required)."],
        },
    },
    "/api/tfd/console-certificates/enrolments/<uuid:enrolment_id>/cancel/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.console_certificates.manage (an effective superuser passes)",
            "response": "{id, engineer_id, state: cancelled}",
            "errors": {"403": "no core.console_certificates.manage (one deny row)", "404": "enrolment_not_found", "409": "enrolment_not_open", "503": "audit_failed"},
            "audit": "custom:console-cert-enrolment-cancelled (strict).",
            "notes": ["Added in 1.18.52."],
        },
    },
    "/api/tfd/console-certificates/<str:serial>/revoke/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session. core.console_certificates.manage (or an effective superuser) may revoke any certificate; any other person may revoke only their own",
            "request": "{reason: lost | left | admin | other}",
            "response": "{serial, state, revoked_reason, changed}. Revoking a certificate that is already revoked answers 200 with changed false and writes no new row.",
            "errors": {"400": "invalid_request (the serial must be 32 lower-case hexadecimal characters)", "403": "someone else's certificate without manage (one deny row, the same answer for an unknown serial)", "404": "certificate_not_found (for a manager)", "503": "audit_failed"},
            "audit": "custom:console-cert-revoked (strict).",
            "notes": ["Added in 1.18.52. Since 1.18.53 a revoke also ends every live tunnel session of that certificate within seconds (ended_by_core, detail certificate_revoked) and a new connect with it closes 4401 certificate_revoked. Revoking with an API key stays allowed: it is the safe direction."],
        },
    },
    "/api/tfd/console-certificates/ca/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.console_certificates.view or .manage (an effective superuser passes)",
            "response": "{exists, server_id, not_before, not_after, expires_in_days, expiring (365 days or less), active_certificates, retired_cas, master_key_available}. Never key material.",
            "errors": {"403": "no permission (one deny row)"},
            "notes": ["Added in 1.18.52."],
        },
    },
    "/api/tfd/console-certificates/ca/replace/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session; an effective superuser only",
            "request": "{confirm: true}",
            "response": "{server_id, old_server_id, not_after, revoked_certificates, cancelled_enrolments}. The old authority is retired (kept), every active certificate of it is revoked (reason ca_replaced), every open enrolment is cancelled and its code voided.",
            "errors": {"400": "confirmation_required", "403": "interactive_session_required (1.18.53: an API key or a plain Django session; one deny row) or not an effective superuser (one deny row)", "409": "ca_not_created", "503": "master_key_unavailable, audit_failed"},
            "audit": "custom:console-ca-replaced (strict, with the counts).",
            "notes": ["Added in 1.18.52. Since 1.18.53 every live tunnel session ends within seconds (ended_by_core, detail ca_replaced) and an old-CA certificate answers certificate_invalid on a connect. An interactive signed-in session is required (an API key gets 403 interactive_session_required)."],
        },
    },
    "/api/tfd/console-sessions/authorise/": {
        "POST": {
            "authorization": "authenticated, interactive Tec-Tac session (a Knox token; a Tactical API key or a plain Django session is refused). Any signed-in person, for their own certificate only",
            "request": "JSON with exactly {serial: 32 lower-case hex of one of the person's active, unexpired certificates of the active CA, code_challenge: 43 base64url characters (S256 of the verifier), redirect_port: a whole number from 1024 to 65535}. Unknown keys are refused.",
            "response": "{code, expires_in: 60, host, server_id}. Cache-Control: no-store. The code works once. Core keeps only its SHA-256. The browser hands the code to the Console over a loopback address on redirect_port.",
            "errors": {"400": "invalid_request, unknown_field, host_unusable", "403": "interactive_session_required (an API key or a plain Django session; one deny row), serial_not_allowed (one body whether or not the serial exists)", "429": "throttled (10 a minute and 100 a day per person)", "503": "master_key_unavailable"},
            "audit": "deny (not strict) for a refused API key. No row for a granted code; the sign-in itself is custom:console-signin.",
            "notes": ["Added in 1.18.56 (framework >=1.18.56). Core-internal: a module has no use for this route. Expired and used sign-in rows older than an hour are deleted on each call (at most 200)."],
        },
    },
    "/api/tfd/console-sessions/token/": {
        "POST": {
            "authorization": "none (no sign-in, no cookie, so no CSRF). The credential is the one-time code, its PKCE verifier, the certificate in X-Tectac-Console-Cert (base64url DER) and the proof in X-Tectac-Console-Proof (v1.<time>.<nonce>.<signature>, ECDSA P-256 over the exact bytes in docs/console-sessions.md). https only: a request the proxy says was plain text is refused 403 tls_required",
            "request": "JSON of at most 4 KiB with exactly {v: 1, code, code_verifier: 43 base64url characters, serial} and optionally client_version (for example 0.1.1). Unknown keys are refused.",
            "response": "201 {v: 1, token, idle_minutes, absolute_expires_at, heartbeat_seconds, console_min_version, engineer: {id, username}, serial, pc_label, server_id, server_proof}. Cache-Control: no-store. server_proof is v1. and base64url of the CA key's signature over the message in docs/console-sessions.md, which covers the Console's own nonce and the SHA-256 of the token.",
            "errors": {"400": "invalid_request, host_unusable", "401": "code_invalid (one body for an unknown, used, expired or badly shaped code), host_mismatch, verifier_invalid, certificate_required, certificate_invalid, certificate_expired, certificate_revoked, certificate_engineer_mismatch, proof_invalid, proof_stale", "403": "tls_required, account_inactive", "413": "body_too_large", "426": "console_update_required (client_version is below console_min_version; the code is not touched)", "429": "rate_limited (10 failures a minute per address, its own counter)", "503": "master_key_unavailable, audit_failed"},
            "audit": "custom:console-signin (strict, under the engineer, in the same transaction as the Knox token, the Tec-Tac session and the Console session: no row, no session); custom:console-signin-refused (not strict, at most one per address per minute; under the engineer once the code matched, otherwise under the console-sessions service actor; reason, address and a serial that parsed to 32 hex only).",
            "notes": ["Added in 1.18.56. The code is burnt the moment it is taken, whatever follows. A second sign-in on the same PC ends the first (reason replaced). The Knox token Core mints is never returned, logged or stored: only its digest is kept."],
        },
    },
    "/api/tfd/console-sessions/sign-in-info/": {
        "GET": {
            "authorization": "none (no sign-in, no cookie). The answer holds no user data. https only: a request the proxy says was plain text is refused 403 tls_required",
            "response": "200 {ui_url} where ui_url is the https address of the Tec-Tac web page, always ending /tec-tac/. Cache-Control: no-store on every answer. It comes from the runtime setting console_ui_url when an administrator set it, otherwise from the single https origin in Tactical's CORS settings; never from the request's Origin, Referer, Host or query string.",
            "errors": {"403": "tls_required", "429": "rate_limited (30 requests a minute per address, an IPv6 address by its /64; Retry-After 60)", "503": "ui_url_unavailable (no address can be named: none or several https origins in the CORS settings and no valid setting, or a stored setting that does not validate; there is no fall-back from a bad setting to the CORS origin)"},
            "audit": "none (read-only, nothing about any user).",
            "notes": ["Added in 1.18.58 (Core-internal, no capability changed). The Engineer Console calls it for a PC that enrolled before the enrol answer carried ui_url, and opens <ui_url>#/console/sign-in."],
        },
    },
    "/api/tfd/console-sessions/current/": {
        "GET": {
            "authorization": "the Engineer Console only: Authorization: TecTacConsole <token> and X-Tectac-Console-Proof for this request (ConsoleSessionAuthentication). Nothing else is accepted",
            "response": "{engineer: {id, username}, serial, short_serial, pc_label, created_at, last_activity_at, idle_expires_at, absolute_expires_at, console_min_version, heartbeat_seconds}. Cache-Control: no-store. Never a token, digest or key.",
            "errors": {"401": "token_invalid, session_revoked, certificate_revoked, certificate_expired, account_inactive, proof_invalid, proof_stale, proof_replayed, or the session guard's codes (session_idle_timeout, session_absolute_timeout, session_ip_change, session_revoked)", "413": "body_too_large", "503": "proof_unavailable (the nonce store is down)"},
            "notes": ["Added in 1.18.56. Every Console request carries a proof of its own bytes; a replayed request is refused."],
        },
    },
    "/api/tfd/console-sessions/activity/": {
        "POST": {
            "authorization": "the Engineer Console only (ConsoleSessionAuthentication), 30 a minute per person",
            "request": "no body",
            "response": "{last_activity_at, idle_expires_at, absolute_expires_at}. Extends the idle limit like the browser's activity heartbeat.",
            "errors": {"401": "as current/", "429": "throttled"},
            "notes": ["Added in 1.18.56. The Console sends it every heartbeat_seconds while the engineer works."],
        },
    },
    "/api/tfd/console-sessions/sign-out/": {
        "POST": {
            "authorization": "the Engineer Console only (ConsoleSessionAuthentication)",
            "request": "no body",
            "response": "{revoked: true}. The Tec-Tac session is revoked, its Knox token is deleted, the Console session ends and the live tunnels opened from it end within about 10 seconds.",
            "errors": {"401": "as current/"},
            "audit": "custom:console-signout (not strict, reason engineer).",
            "notes": ["Added in 1.18.56. Every other way a Console session can end writes the same row with its own reason: idle, absolute, certificate_revoked, certificate_expired, ca_replaced, account_inactive, admin, ip_change, replaced."],
        },
    },
    "/api/tfd/audit/record/": {
        "POST": {
            "deprecated": (
                "Deprecated since 1.17.7 for events a permissionless module declares in audit_events (path 2). The path still behaves exactly as in 1.17.6, "
                "keeps its browser_provenance marker, adds the response header Deprecation: true and logs one warning per module per process. "
                "Replacement: an event for a Tactical call moves to a registered Tactical operation (POST /api/tfd/tactical-operations/<module_id>/<operation_id>/); "
                "an event for the module's own backend action moves to tec_tac.audit.record from the backend route; a browser-only event with no server action has no replacement and stays declared until the module drops it. "
                "The end date is not set. The permissioned-module path (path 1) is not deprecated."
            ),
            "authorization": (
                "authenticated Tec-Tac session. Path 1: an explicitly permissioned module with one of its grants. "
                "Path 2 (1.16.0): a permissionless, enabled, non-legacy module that declares this exact object_type and action "
                "in its manifest audit_events. For client, site and agent objects Core also checks the caller's Tactical scope; "
                "since 1.17.0 any other lowercase object_type slug may be declared and has no scope check. "
                "Core provenance (module_id core) is never available"
            ),
            "request": {
                "module_id": "required string; module that owns the event",
                "action": "required; standard Tec-Tac audit action or custom:<slug>",
                "object_type": "required lowercase slug; path 2 accepts any object_type the module declared (client, site and agent are scope-checked)",
                "object_id": "optional on path 1; required on path 2 for client, site and agent (checked against the caller's scope); optional on path 2 for any other declared type (at most 255 characters)",
                "message": "optional string up to 4096 bytes",
                "before": "optional JSON value",
                "after": "optional JSON value",
                "metadata": "optional object; stored nested under debug_info.metadata",
            },
            "response": {
                "recorded": "true when Tactical's AuditLog row was written",
                "id": "AuditLog row id",
                "username": "signed-in user (Core-owned)",
                "module_id": "module id (Core-verified)",
                "module_version": "installed module version (Core-owned)",
                "correlation_id": "Core-owned correlation id",
            },
            "notes": [
                "Actor, module version, source and correlation id are Core-owned; supplying username, actor, user, module_version, source, correlation_id or request_id gives 400.",
                "Path 2 rows carry debug_info.operation_context.browser_provenance = module-declared-event. Core cannot prove the module's code sent the event, so the marker is set on every row on this path, including Core deny rows and rows whose metadata or operation_context was too large to store.",
                "Path 2 refusals (404 or 403 from the scope check) are not recorded as the module's event. Core writes one Core-owned deny row instead: action deny, one of two fixed Core messages (object missing or out of scope; role lacks Tactical's can_list_* permission) with no module text, metadata refused_action, reason and status, and debug_info.operation_context.core_refusal = true. Only Core sets core_refusal.",
                "Since 1.17.0 a module may declare 'deny' in audit_events (for example for a 403 Tactical itself returned). That row is recorded like any declared event, with the browser_provenance marker and without core_refusal, so it can be told apart from Core's own deny row.",
                "Other declared object types (1.17.0) have no scope check and no Core deny row. An event or object type the module did not declare gives 403 and writes nothing.",
                "Rate limit: 60/min and 1000/day per user and IP, counting accepted and refused requests (deny rows count too).",
                "A module that declares permission_groups and audit_events keeps path 1; audit_events is ignored for it.",
                "Deprecated since 1.17.7 (path 2 only): responses on path 2 carry Deprecation: true. See the deprecated key.",
                "operation_context.browser_provenance, server_provenance and core_refusal are Core-owned. A backend record() call that supplies any of them is a contract error (browser_provenance since 1.17.6, server_provenance since 1.17.7; before 1.17.6 only core_refusal).",
            ],
            "errors": {
                "400": "not a JSON object; actor/provenance field supplied; unknown field; invalid action or object_type; path 2 without object_id or with an invalid object_id",
                "403": "module_id core; module not permissioned for this account and event not declared (message contains 'not permitted'); module disabled, unknown or legacy; path 2: role lacks Tactical's can_list_* permission for the object type",
                "404": "path 2: object not found or outside the caller's client/site scope (same message, so existence is not leaked)",
                "429": "audit write rate limit reached",
            },
            "success": {"201": "recorded", "202": "accepted but Tactical's AuditLog write failed (recorded false)"},
        },
    },
    "/api/tfd/module-preferences/<str:module_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session (SessionAuthenticated); self only, never another person's row (added 1.17.35)",
            "response": {"module_id": "the path id", "preferences": "{name: value} of every preference of this person for the module, sorted by name"},
            "module_id": "a claim: Core cannot prove that the request came from that module's page, so the path id is a claim. Core checks that it is an installed, enabled extension (core and tec-tac are refused) and that the person may use it (since 1.17.38). See What Core can and cannot prove about the module id in docs/module-preferences.md.",
            "errors": {
                "401": "not signed in",
                "403": "module_not_allowed (since 1.17.38): the person may not use this module (no permission it declares, and not a superuser)",
                "404": "module_not_found: an unknown or disabled module, or core or tec-tac",
            },
        },
    },
    "/api/tfd/module-preferences/<str:module_id>/<str:name>/": {
        "PUT": {
            "authorization": "authenticated Tec-Tac session; self only; changes are throttled at 120 a minute (reads are not throttled)",
            "request": {
                "body": "exactly {\"value\": ...}: a JSON scalar, list or object of at most 4 KiB stored and 5 levels deep",
                "name": "path: [a-z0-9][a-z0-9._-]{0,63}",
            },
            "response": {"module_id": "the path id", "name": "the path name", "value": "the stored value"},
            "errors": {
                "400": "invalid_name, or invalid_value (a body that is not exactly {value}, a value too large or too deep, or not plain JSON), or preference_limit (a 51st name for the module: at most 50)",
                "401": "not signed in",
                "403": "module_not_allowed (since 1.17.38): the person may not use this module",
                "404": "module_not_found",
                "429": "throttle: more than 120 changes a minute",
                "503": "audit_failed (since 1.17.38): the change could not be audited, so it was not saved (rolled back)",
            },
            "audit": "since 1.17.38, one strict Core audit row for a real add or modify (action add or modify, object_type module_preference, object_id <module_id>/<name>, source browser, module_verified false, and size_bytes, never the value). A write that changes nothing writes no row.",
        },
        "DELETE": {
            "authorization": "authenticated Tec-Tac session; self only; throttled as PUT",
            "response": {"module_id": "the path id", "name": "the path name", "deleted": "true when one row was removed, else false"},
            "errors": {
                "400": "invalid_name",
                "401": "not signed in",
                "403": "module_not_allowed (since 1.17.38)",
                "404": "module_not_found",
                "429": "throttle",
                "503": "audit_failed (since 1.17.38): the removal was rolled back",
            },
            "audit": "since 1.17.38, one strict Core audit row when a row is removed (action delete, source browser, never the value). Nothing is written when no row was there.",
        },
    },
    "/api/tfd/tactical-websocket/<str:module_id>/<str:kind>/tickets/": {
        "POST": {
            "authorization": (
                "authenticated Tec-Tac session (SessionAuthenticated). Core then requires the module to own the kind (its route owner rule; the terminal kind is owned by whoever owns agents/{agent_id}/terminal-defaults/, remote-background in 1.17.31), the Tactical flag can_use_terminal, and the agent inside the caller's client and site limits"
            ),
            "request": {
                "body": "kind agent-terminal: a JSON object with exactly one key, agent_id (the canonical Tactical agent id). Kind server-terminal (1.17.34): exactly {}. Any other key, or a missing agent_id, gives 400 invalid_ticket_request",
                "module_id": "path: the owning core module id (globalsettings for kind server-terminal; any other module gets 403 websocket_owner_required)",
                "kind": "path: the socket kind, agent-terminal or server-terminal (1.17.34, capability core.tactical_websocket 1.1.0). Another value gives 404 websocket_kind_not_found",
            },
            "response": "201 {ticket, path, session_id, expires_in, kind}. ticket is 43 URL-safe characters, single use, valid for 30 seconds. path is /ws/tfd/agent-terminal/<ticket>/, or /ws/tfd/server-terminal/<ticket>/ for the server terminal. session_id is a new uuid4 for the terminal session. Core's refusals are JSON {detail, code}.",
            "errors": {
                "400": "invalid_ticket_request (body keys) or invalid_agent_id",
                "401": "authenticated_request_required, or tactical_session_required (the session is not linked to a Tactical token; sign in again)",
                "403": "websocket_owner_required (the module does not own the kind), tactical_permission_denied (names can_use_terminal), superuser_required (server-terminal: the caller is not an effective superuser, 1.17.34), server_terminal_disabled (server-terminal: Tactical's server web terminal is off, or the caller lacks can_use_webterm, 1.17.34)",
                "404": "websocket_kind_not_found, or object_not_found (the agent is outside the caller's limits or does not exist; the same text for both)",
                "503": "websocket_unavailable: the ticket store (Django cache) did not hold the ticket, so nothing was issued. Fail closed",
            },
            "notes": [
                "Added in 1.17.31 (module-facing, additive, capability core.tactical_websocket 1.0.0). Needs framework >=1.17.31. Nothing existing changed.",
                "Kind server-terminal, added in 1.17.34 (module-facing, additive, capability core.tactical_websocket 1.1.0, AD-35): a shell on the server itself, run by Tactical's own consumer as the Tactical service user. The socket accepts the ticket once, checks Origin, the sign-in, superuser standing, Tactical's switch and can_use_webterm, then writes ONE strict row custom:server-terminal-start (object type server, module globalsettings) before the shell starts: no row means close 4502 and no shell. The watcher re-checks superuser standing every 30 seconds and kills the shell on loss (close 4003). Close codes: 4401, 4003, 4502, 4503. The agent-terminal body, codes and audit action are unchanged.",
                "A 403 and an out-of-scope 404 write one Core deny row (reason, status and kind; no body values). A successful mint writes no audit row: the audit row is written once per session start by the relayed socket (custom:terminal-start).",
                "Throttles: 30 requests per minute and 500 per day for each signed-in user and address.",
            ],
        },
    },
    "/api/tfd/agent-downloads/<str:token>/": {
        "GET": {
            "authorization": (
                "the device's own agent token, not a Tec-Tac session: Authorization: Token <Tactical agent token> and X-Agent-Id, checked exactly as the endpoint websocket checks them (AD-54 E5: the token is a Tactical agent token, its user is linked to that agent and is active). The link token in the path must be a live grant made for that same device. The route takes no Tec-Tac or Tactical authenticator."
            ),
            "request": {
                "token": "path: the 43-character link token from grant_download. Never put it in a log.",
                "headers": "Authorization: Token <key> and X-Agent-Id: <agent id>, each exactly once",
            },
            "response": "200 the raw file (application/octet-stream) with Content-Length, Content-Disposition attachment, Cache-Control no-store and X-Content-Type-Options nosniff. Never a redirect.",
            "errors": {
                "401": "identity refused, or a missing, repeated or malformed header (empty body, counted against the address and the agent id)",
                "403": "the proxy reports a plain-text connection (empty body)",
                "404": "unknown, expired or malformed link, a link granted to another device, or a file that changed since the grant (empty body; the grant is withdrawn when the file changed)",
                "405": "any method other than GET",
                "429": "more than 10 failed checks a minute from one address or for one agent id (Retry-After 60)",
                "503": "all 8 download slots are busy, a server fault, or the audit row could not be written, so no byte was sent (Retry-After 30)",
            },
            "notes": [
                "Added in 1.18.37 (module-facing, additive, capability core.agent_downloads 1.0.0). Needs framework >=1.18.37. Nothing existing changed.",
                "The file is limited to 100 000 000 bytes. Core re-hashes it at every serve and sends the same descriptor it hashed, so it cannot change between the check and the send.",
                "The link stays valid until it expires (at most 15 minutes), is revoked or is replaced, so a download that broke can be retried. It serves only the device it was granted to.",
                "The link token is never logged. One strict row custom:agent-download-served is written before the first byte; it says the download started, not that it finished. Identity refusals write one non-strict custom:agent-download-refused row.",
            ],
        },
    },
    "/api/tfd/endpoint-agent/<str:part>/installer.msi": {
        "GET": {
            "authorization": "none. No sign-in and no expiry: the file carries no secret, because the agent it installs cannot connect without its own token. The random <part> in the path is this server's first-install address, not a credential. The route takes no Tec-Tac or Tactical authenticator.",
            "request": {"params": {"part": "the 32 URL-safe characters installer_address() returned in the address"}, "headers": "none needed"},
            "response": "200 the raw file (application/octet-stream) with Content-Length, Content-Disposition attachment (the safe file name), X-Content-SHA256 (the published SHA-256), Cache-Control no-store and X-Content-Type-Options nosniff. Never a redirect.",
            "errors": {
                "403": "the proxy reports a plain-text connection (empty body)",
                "404": "a wrong, short, long or old part, or nothing is published, or the file no longer matches, or the publisher module is disabled or no longer installed. All the same empty body: nothing says which",
                "405": "any method other than GET",
                "503": "both installer slots are busy, or a server fault (Retry-After 30). Since 1.18.61 Core does not write the path of a 503 to its request log",
            },
            "notes": [
                "Added in 1.18.60 (module-facing, additive, capability core.agent_downloads 1.2.0). Needs framework >=1.18.60. The old fixed route GET /api/tfd/endpoint-agent/installer.msi was REMOVED in Core 1.18.61 (capability core.agent_downloads stays 1.2.0, because installer_address() was already the only way to the address) and answers 404 like any unknown path. 1.18.61 also checks the part before it takes an installer slot, so a wrong or malformed part never takes a slot and a 503 is only ever answered to a request that holds the right part.",
                "The part is compared in constant time with the one stored on this server. The anonymous route never writes: until the first publish_installer or installer_address call on a server makes a part, this route answers 404.",
                "The part is in the URL path, so a web server's access log (nginx) still holds it; since 1.18.61 Core's own request log does not on a 503. The part is an address, not a credential. The file is the public signed MSI, which carries no secret. A superuser regenerates the part (POST /api/tfd/system/installer-address/regenerate/) and the old address stops at once.",
            ],
        },
    },
    "/api/tfd/system/installer-address/regenerate/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session (SessionAuthenticated); effective superuser only. Anyone else gets 403 and one best-effort deny row (module core, object type agent-installer-address, object id installer_address, reason superuser_required, never a value).",
            "request": {"confirm": "the JSON value true, exactly (the UI's plain Yes/No). Anything else, or no body, gives 400 and changes nothing"},
            "response": "200 {\"regenerated\": true}. The new part is never returned: Endpoint Agent Management shows the new address through installer_address().",
            "errors": {
                "400": "confirm is not true",
                "403": "not an effective superuser (one deny row)",
                "429": "the runtime-settings write throttles",
                "503": "the new part or its audit row could not be written; the old address still works",
            },
            "notes": [
                "Added in 1.18.60 (module-facing, additive, capability core.agent_downloads 1.2.0). The old address stops at once, because the public route reads the stored part on every request. Install commands already copied stop working.",
                "One strict audit row is written in the same transaction as the change (action modify, module core, object type agent-installer-address, object id endpoint-agent; no before, no after, never the part). A failed row rolls the new part back.",
            ],
        },
    },
    "/api/tfd/tactical-operations/<str:module_id>/<str:operation_id>/": {
        "POST": {
            "authorization": (
                "authenticated Tec-Tac session (SessionAuthenticated). Core then requires every Tactical Role flag the operation declares "
                "(a superuser and a role superuser pass; an installer user or a missing role is denied), the optional Tec-Tac module_permission, "
                "and every declared scope object inside the role's client and site limits. Tactical's own permission and scope classes run again on the call"
            ),
            "request": {
                "params": "object: one value for each {param} of the operation's route. Anything else gives 400",
                "body": "optional object: only the operation's body_fields. Any other key gives 400. At most 256 KiB",
                "query": "optional object, added in 1.17.13: only the query names the operation declares (query_params; a GET operation until 1.17.41, any method since), each a string or whole number of at most 512 characters (4096 for a name in path_query_params since 1.18.30). Any other name gives 400 query_field_not_allowed",
                "multipart": "added in 1.17.13: multipart/form-data with the text parts params, body and query (each a JSON object) and exactly one file part named as the operation declares it (upload.field). The size is checked before the file is read: the operation's own cap, never more than 10 MiB. The JSON form is unchanged",
            },
            "response": "Tactical's own status and body, relayed unchanged. A file answer keeps Content-Type and Content-Disposition (up to 25 MiB). Core's own refusals are JSON {detail, code}.",
            "notes": [
                "Added in 1.17.7. Additive. An operation exists only when an owning core module declares it with tec_tac.tactical_operations.register_tactical_operation; until then every call gives 404 tactical_operation_not_found.",
                "Core writes the audit row after the call, from Tactical's real answer, with the signed-in user as actor and the declaring module as module_id. Every row carries operation_context.server_provenance = tactical-operation, operation and tactical_status.",
                "2xx: the declared action. 401 or 403 from Tactical: a Core deny row (core_refusal, reason tactical_denied). Core's own refusals: the same deny row with a fixed Core text. 5xx, or an error after dispatch, on a call that is not GET: custom:outcome-unknown. Since 1.17.20 any other 4xx on a call that is not GET: one custom:operation-failed row (declared_action in metadata, no before or after value). A 4xx on a GET: no row. Since 1.17.21 a refusal Core makes itself before Tactical is called (body_field_not_allowed, invalid_body, invalid_params, scope_field_required, invalid_correlation_id, invalid_audit_before) on a call that is not GET writes one custom:operation-failed row (failure core_refused).",
                "Response header X-Tec-Tac-Audit: recorded or not-recorded, present when a row was due. A failed audit write is logged and does not undo Tactical's change.",
                "A missing object and an object outside the caller's scope give the same 404 text. Tactical renaming a route gives 502 tactical_route_changed; Core never falls back to another path. A streaming answer is refused unless the operation declares file_response (1.17.41).",
                "Rate limit: 120/min and 5000/day per user and IP.",
                "Added in 1.17.21 (module-facing, additive, capability core.tactical_operations 1.7.0): Core's own refusal of a change before Tactical is called (body_field_not_allowed, invalid_body, invalid_params, scope_field_required, invalid_correlation_id, invalid_audit_before) writes one custom:operation-failed row (failure core_refused) and sets error.audit and X-Tec-Tac-Audit; audit.object_field and audit.object_body_field name the success row's object id for a create. Needs framework >=1.17.21. See docs/tactical-operations.md.",
                "Added in 1.17.23 (module-facing, additive, capability core.tactical_operations 1.8.0): the Python-only audit_before keyword also accepts a list of whole numbers or texts per field, recorded as <field> with <field>_count and, when cut at 1000 entries, <field>_truncated. Feature-detect with core.tactical_operations >= 1.8.0; needs framework >=1.17.23. Scalar-only callers are unchanged. See docs/tactical-operations.md.",
                "Added in 1.17.26 (module-facing, additive and opt-in, capability core.tactical_operations 1.9.0; a declaration that passes neither key behaves exactly as before): register_tactical_operation takes two optional keywords at the end. permissions_any is a list of Tactical role flags of which the caller needs at least one, on top of every flag of permissions (Tactical's report generation is view OR manage); permissions may be empty only when permissions_any is given; a flag may not be in both lists; the 403 tactical_permission_denied names the flags ('It needs one of can_view_reports, can_manage_reports.'); the deny row carries needs_one_of; list_operations and get_operation show permissions_any (an empty list for an old declaration). body_max_bytes is a whole number of bytes from the 256 KiB default (limits.body_bytes) up to the Core ceiling of 8 MiB (limits.body_bytes_max, a Core constant); body_too_large (413) names the cap that applied; list_operations and get_operation show the effective cap as body_max_bytes; a value below the default, above the ceiling, a bool or a non-integer is refused at registration. A web-server body limit (nginx) or Tactical's own limit still applies and was not verified. Feature-detect with core.tactical_operations >= 1.9.0; needs framework >=1.17.26. See docs/tactical-operations.md.",
                "Added in 1.17.41 (module-facing, additive and opt-in, capability core.tactical_operations 1.11.0; a declaration that uses none of the three behaves exactly as before; needs framework >=1.17.41, feature-detect with core.tactical_operations >= 1.11.0): (1) register_tactical_operation(file_response=True), a strict bool for a GET or POST operation, lets Core relay a streamed Tactical file answer (FileResponse): Core reads it chunk by chunk up to limits.response_bytes (25 MiB), closes it and carries on as for a normal answer, with the same status handling and audit rows (success, deny for 401 and 403, failed for another 4xx on a change, outcome-unknown for 5xx); Content-Type and Content-Disposition are relayed with the bytes; a stream over the cap is cut, closed and refused as tactical_response_refused; the row never carries the file name or bytes; without file_response a stream is refused as before; list_operations shows file_response. (2) query_params may be declared on any method (a DELETE reads request.query_params): the name whitelist, the flat 512-character values, the control-character and '..' rules and the secret-name refusal are unchanged. (3) The route parameter kind {name:service} takes a Windows service name (first character a letter, digit or underscore, then letters, digits, space and $ # ( ) . , _ -, at most 256 characters, no slash, no '..'), built into the path unquoted so Tactical's own <str:svcname> pattern resolves it; the owner table is unchanged (services/ is Remote Background's). See docs/tactical-operations.md.",
                "Added in 1.18.33 (module-facing, additive and opt-in, capability core.tactical_operations 1.18.0, still major 1; a declaration made the 1.18.32 way registers and runs unchanged; needs framework >=1.18.33, feature-detect with core.tactical_operations >= 1.18.0): (1) register_tactical_operation(binary_body=True) for a PUT or POST whose whole body is one binary chunk (not with upload, body_fields, file_response or body_selector). A module route reads it with tec_tac.tactical_operations.read_binary_body(request, module_id, operation_id) (Content-Length is checked before any read: 411 length_required, 413 body_too_large over limits.binary_body_bytes, 4 MiB and 64 KiB; it reads the stream, never request.body; 400 content_length_mismatch) and passes it as run_tactical_operation(..., binary_body={content, content_range}), a Python keyword that is never available over HTTP. Core checks Content-Range itself (exactly bytes <start>-<end>/<total>, start <= end < total, end - start + 1 equal to the chunk size; 400 invalid_content_range) and sends Tactical the exact bytes as application/octet-stream with HTTP_CONTENT_RANGE set from the validated value; an inbound Content-Range never reaches an operation. A binary operation called without binary_body is 400 binary_body_required; binary_body given to another operation is 400 binary_body_not_allowed. Since 1.18.34 these refusals write one limited core_refused row (see the 1.18.34 text below). (2) register_tactical_operation(binary_response=True) for a GET or POST (not with file_response): Core also relays Content-Range, X-Chunk-Start and X-Chunk-End, each only when it is digits (a header that fails is dropped). (3) audit={..., 'transfer': {'role', 'direction'}} (AD-69): roles init, chunk, ack, status, complete, cancel, fail; directions upload, download, archive, extract. One start row (init, 2xx, no session_id in the body) and one end row (complete, cancel or fail, 2xx, once per session through a once-only key in Tactical's shared cache) carry transfer_stage, transfer_role, transfer_direction, transfer_session and the correlation id transfer:<session id>; a correlation_id passed by the caller to a transfer operation is replaced. Chunk, ack and status write no row on success. Tactical's 408 and a 204 chunk are relayed with no row for an operation that declares a transfer role; every other operation is audited exactly as before. See docs/tactical-operations.md.",
            "Changed in 1.18.34 (module-facing, additive, capability core.tactical_operations stays 1.18.0, no new declaration key; a declaration made the 1.18.33 way registers and runs unchanged; needs framework >=1.18.34 only for the new keyword): (1) the refusals of a binary chunk (invalid_content_range, binary_body_required, binary_body_not_allowed, body_too_large of a chunk, length_required, content_length_mismatch) write one limited core_refused row (custom:operation-failed with failure core_refused, the code, transfer_role, transfer_direction, transfer_session, correlation id transfer:<session id>; no bytes, no Content-Range text, no caller text), at most one per session and code through a once-only key tectac:transfer-refusal:<session>:<code> in Tactical's shared cache (kept two hours, failing open; without a session id per user and operation); a repeat writes no row and leaves the error's audit None. A JSON body_too_large still writes no row, and refusal_row_codes stays the six AD-19 codes. (2) A complete, cancel or fail that Tactical answers 400 to 599, except 401 and 403 (deny rows), 408 (relayed, no row) and 429 (retry), writes its failure row (custom:operation-failed for 4xx, custom:outcome-unknown for 5xx) with transfer_stage end and transfer_outcome failed under the same once-only key as the success end row; a later success for that session writes no second end row. (3) read_binary_body(request, module_id, operation_id, *, params=None) first requires an authenticated request and runs the Tactical flag, module permission and caller_scope checks, and with params the role-scope check, before it reads the stream, with the same deny rows as run_tactical_operation; request.read() is never called on a refusal. (4) A row written before the path parameters are cleaned (server_only, a permission, module-permission or caller-scope refusal, an invalid correlation id, invalid_params) carries transfer_session null and no transfer correlation id; every row written after the cleaning carries both. See docs/tactical-operations.md.",
                "Added in 1.18.30 (module-facing, additive and opt-in, capability core.tactical_operations 1.17.0, still major 1; a declaration that uses none of these behaves exactly as before; needs framework >=1.18.30, feature-detect with core.tactical_operations >= 1.17.0): (1) route owners: agents/{}/files/ and agents/{}/file-browser-defaults/ belong to remote-background (and an honoured AD-20 replacement); agents, agent-management, take-control, endpoints, scriptexecution and every premium or server module are refused with the usual owner message; no other owner rule changes. (2) route parameter kind {name:uuid}: a lowercase canonical uuid (8-4-4-4-12 hex with hyphens, as Django's uuid converter in Tactical matches), no '..', built into the path unquoted; an uppercase, short, long, blank or slash-bearing value gives 400 invalid_params; it is never an agent, client, site or agent_pk scope source (refused at registration); audit.params and audit.object_param may name it. (3) register_tactical_operation(path_query_params=[...]): at most 4 query names that are also in query_params (no repeat, no secret-looking name) may hold up to 4096 characters (limits.path_query_value_chars); every other query value stays at 512; control characters, a '..' segment and a blank value are refused on both; list_operations and get_operation show path_query_params; no audit change (a declared audit field is stored by the existing row rules). See docs/tactical-operations.md.",
                "Added in 1.17.58 (module-facing, additive, capability core.tactical_operations 1.16.0; no new declaration key, an operation without audit_list_masks writes exactly the rows it wrote before; needs framework >=1.17.58, feature-detect with core.tactical_operations >= 1.16.0): (1) for each list named in audit_list_masks the success row records <list>_changed (for example actions_changed) on the after side, true or false, a bool and never a value. Core compares the canonical-JSON digest of the raw list in Tactical's before read with the digest of the body's raw list; the digests are held in memory for that comparison only and are never stored, logged or returned. true: the sent list differs in any way (a masked value, a command text, an item added, removed or reordered; key order inside an item does not count); false: identical. The marker is omitted when the before read did not return the list, when the caller supplied its own audit_before, or when the body sent no list, so a change is never claimed as unchanged on no evidence; it never appears on a failed, denied or outcome-unknown row. (2) metadata.object_count is counted over the scope entries that name the row's object, so a scope entry marked names_object false is no longer counted on the success, failed, tactical-denied and outcome-unknown rows; the scope's own refusal rows keep the full-scope count. See docs/tactical-operations.md.",
                "Added in 1.17.52 (module-facing, additive and opt-in, capability core.tactical_operations 1.15.0; a declaration that uses neither addition behaves exactly as before; needs framework >=1.17.52, feature-detect with core.tactical_operations >= 1.15.0): (1) register_tactical_operation(audit_list_masks={list: {key: 'names'|'mask'}}), a Python-only keyword for lists already named in audit_lists, keeps a key's value out of the row (AD-39: names first, *** second). names records only the name of each text item (KEY=VALUE gives KEY, --flag=value gives --flag, -Name value gives -Name; an item with no name, such as a positional argument, an empty value or base64 padding, and any non-text item is ***); mask records the name and *** for the value (KEY=***, -Name ***) and *** for a scalar text key such as a cmd action's command; names on a scalar key is ***; a masked key whose value is not text or a list of scalars is ***; null stays null. It covers the after side (cleaned body) and the before side (Tactical's own answer), and the audit_lists bounds apply after masking. Registration refuses a list not in audit_lists, more than 8 keys per list, a key that is not a field name, a mode other than names or mask and a non-dict mapping. audit_lists without it is still recorded in clear. list_operations and get_operation show audit.list_masks (an empty object when none). (2) A scope entry may carry names_object: false (a strict bool, default true): it is checked exactly as before and its deny rows are unchanged, but it does not name the object of the success, failed, tactical-denied and outcome-unknown rows, so audit.object_field or audit.object_body_field can name a created record. Registration refuses a non-bool and a scope whose entries are all names_object false unless the declaration has audit.object_param, audit.object_field, audit.object_body_field or audit.object_id. describe() shows names_object: false only when false. See docs/tactical-operations.md.",
                "Added in 1.17.45 (module-facing, additive and opt-in, capability core.tactical_operations 1.14.0; a declaration that uses none of it behaves exactly as before; needs framework >=1.17.45, feature-detect with core.tactical_operations >= 1.14.0): (1) audit.action_by_body = {field, map} chooses the success row's audit action from the cleaned value of one body field (for example {field: 'action', map: {approve: 'approve', ignore: 'modify'}}); a missing or unmatched value keeps audit.action; at most 8 entries, keys text of at most 40 characters, the field must be one of body_fields and not a secret field, and deny, custom:outcome-unknown and custom:operation-failed are refused because Core writes them only; failed and outcome-unknown rows carry the chosen action in metadata.declared_action. (2) A scope entry may name a nested body source, body:<field>.<key>, one level deep (for example body:dependencies.client): the field must be one of body_fields and hold an object (400 scope_field_required otherwise), optional entries, list values and the 1000 id cap behave as for a top-level source, and the nested path is refused with row_lookup, audit.object_body_field and audit.secret_fields; Core checks the scope before Tactical runs and forwards the body it checked. (3) A core_refused row for invalid_correlation_id, invalid_audit_before or invalid_params now carries the declared audit.object_id. list_operations and get_operation show audit.action_by_body. See docs/tactical-operations.md.",
                "Added in 1.17.44 (module-facing, additive and opt-in, capability core.tactical_operations 1.13.0; a declaration that does not use the key behaves exactly as before; needs framework >=1.17.44, feature-detect with core.tactical_operations >= 1.13.0): audit.object_id is a fixed text (letters, digits and . _ : -, 1 to 64 characters, not secret-looking) for an operation with no path parameter that names the object, such as a settings save. It is the last fallback after audit.object_param and the first scope object, and it is refused on a GET operation and together with audit.object_param, audit.object_field or audit.object_body_field. Because it is declared text and never caller or body input, it names the object on every row of that operation: success, deny, failed, outcome-unknown and core_refused. list_operations and get_operation now show audit.object_id and audit.secret_fields. audit.secret_fields may no longer name the same field as audit.object_field. See docs/tactical-operations.md.",
                "Added in 1.17.43 (module-facing, additive and opt-in, capability core.tactical_operations 1.12.0; a declaration that uses neither key behaves exactly as before; needs framework >=1.17.43, feature-detect with core.tactical_operations >= 1.12.0): audit.secret_fields names up to eight body fields whose value Core never records. The success row writes changed, or present before and changed or unchanged after when audit.before holds the field (an in-memory comparison). metadata.object_count gives the number of ids the first scope entry names, when it names more than one. See docs/tactical-operations.md.",
                "Added in 1.17.28 (module-facing, additive and opt-in, capability core.tactical_operations 1.10.0; a declaration without it behaves exactly as before): register_tactical_operation takes one optional keyword, audit_lists, a list of up to two body or before field names that hold a list of flat objects (such as a task's actions). Each is recorded IN CLEAR, with no masking (script arguments and environment values appear as Tactical stores them; this is the signed exception AD-32 to module standard section 3, for audit_lists only, and audit-view holders can read these values), in the success row: the after value from the cleaned body and, when the operation has a before read, the before value from Tactical's GET answer. Bounds (limits_added_in_1_10_0): 50 entries per list, 24 keys per entry, a text value cut at 4096 characters with control characters other than tab and newline removed, one level of up to 100 scalars, 64 KiB of text per list field, two list fields per operation. The row carries <field>_count (the full length) and <field>_truncated when anything was cut or dropped. A malformed list is recorded as its count only. Failed, denied and outcome-unknown rows carry no list. describe() shows audit.lists. Feature-detect with core.tactical_operations >= 1.10.0; needs framework >=1.17.28. See docs/tactical-operations.md.",
                "Added in 1.17.20 (module-facing, additive, capability core.tactical_operations 1.6.0): the Core-only audit action custom:operation-failed for a non-GET call that Tactical refuses with a 4xx other than 401 and 403 (metadata declared_action, result failed, no before or after value; result.audit and X-Tec-Tac-Audit are now a verdict, not {} and absent). tec_tac.audit.record also refuses that action with AuditContractError. Needs framework >=1.17.20.",
                "Added in 1.17.19 (module-facing, additive, capability core.tactical_operations 1.5.0): server_only (the browser route refuses the operation 403 operation_server_only with a Core deny row; a module backend runs it unchanged; it stops the browser path only and is not a verified caller identity), and a 403 detail that names the missing Tactical flag. Needs framework >=1.17.19 for server_only.",
                "Added in 1.17.18 (module-facing, additive, capability core.tactical_operations 1.4.0): caller_scope, optional and agent_pk scope entries, row_lookup scope entries and register_tactical_row_lookup, list-valued audit.before fields, count_fields and select, body_selector (several operations on one route inside the owning module) and audit.params. Two new refusal codes: 403 scope_unrestricted_required and 400 body_selector_mismatch. See docs/tactical-operations.md.",
                "Added in 1.17.13 (module-facing, additive): audit.object_param, audit.before, body-selected scope types, query for GET operations and one multipart file part. The browser helper sends query and the file part from UI 0.12.91. (The scope source before:<field>, also added in 1.17.13, was removed in 1.17.14.)",
                "Changed in 1.17.14 (module-facing): capability core.tactical_operations is 1.2.0. The scope source before:<field> is removed (CQ37): an operation with only an object id declares scope [] and Tactical's own check decides, and a failed audit.before read never refuses a call. The upload ceiling is a system setting, tactical_operation_upload_max_mib (whole MiB, 1 to 25, default 10, changed by a superuser through PATCH /api/tfd/system/runtime-settings/); an operation's declared max_bytes may be at most 25 MiB, and a file is held to the smaller of that and the setting at the time of the call (CQ40). The capability's limits report upload_bytes (the effective ceiling), upload_bytes_default and upload_bytes_max. A body-size limit in the web server (nginx) or Tactical still applies and was not verified.",
            ],
            "errors": {
                "400": "unknown field, params or body invalid, body key not in the whitelist, scope field missing (code invalid_operation_request, invalid_params, invalid_body, body_field_not_allowed or scope_field_required); since 1.17.18 also body_selector_mismatch (the body does not fit the operation that was named); since 1.17.13 also invalid_query, query_field_not_allowed, upload_not_allowed, upload_type_not_allowed and invalid_upload",
                "401": "not authenticated (authentication_required)",
                "403": "a Tactical flag or the module permission is missing (tactical_permission_denied or module_permission_denied), since 1.17.18 an operation declared for callers with no client or site limits was called by a limited caller (scope_unrestricted_required), since 1.17.19 the operation is server-only and was called from the browser route (operation_server_only), or Tactical itself answered 403",
                "404": "unknown operation or disabled module (tactical_operation_not_found), or object missing or outside scope (object_not_found)",
                "413": "body larger than 256 KiB (body_too_large), or an uploaded file larger than the operation's cap (upload_too_large, since 1.17.13)",
                "429": "rate limit reached",
                "502": "tactical_route_changed, tactical_call_failed or tactical_response_refused",
            },
        },
    },
    "/api/tfd/saved-views/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the module must be core or an installed, enabled module the user may use",
            "query": {
                "module": "required module id",
                "view_key": "optional; narrow to one view_key",
            },
            "response": {
                "views": "views the caller can read: own views, shared views (readers empty) and private views that list the caller",
                "count": "number of views",
            },
            "notes": ["Each view: id, module_id, view_key, name, payload, shared, mine, can_edit, owner {id, username}, created_at, updated_at. readers (user ids) is returned to the owner only."],
            "errors": {"400": "module missing, unknown, disabled or invalid view_key", "403": "caller may not use the module"},
        },
        "POST": {
            "authorization": "authenticated Tec-Tac session; the module must be core or an installed, enabled module the user may use",
            "request": {
                "module_id": "required",
                "view_key": "required lowercase slug up to 64 characters; a key starting with fs- is reserved for Core filter sets (1.17.50) and is refused",
                "name": "required, 1 to 160 characters, unique per owner, module and view_key",
                "payload": "required JSON object up to 64 KiB: filters and layout only, never data, secrets or tokens",
                "readers": "optional list of up to 100 active user ids. Empty (default) shares the view with everyone. Not empty makes it private to the owner and those ids. [own id] means only me",
            },
            "notes": [
                "At most 100 views per owner, module and view_key.",
                "Each create writes a Core audit row (module_id core, object_type saved_view, action add) without the payload, in the same transaction. A failed audit write rolls the create back.",
                "Write rate limit: 60/min and 2000/day per user and IP. Reads are not counted.",
            ],
            "errors": {"400": "invalid field, unknown field, payload too large, unknown reader, quota reached", "403": "caller may not use the module", "409": "name already used by this owner for this module and view_key", "429": "write rate limit reached", "500": "audit row could not be written; nothing was saved"},
            "success": {"201": "created"},
        },
    },
    "/api/tfd/saved-views/<uuid:view_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the caller must be able to read the view",
            "errors": {"404": "no such view, or a private view the caller cannot read (same answer, so it does not leak)"},
        },
        "PUT": {
            "authorization": "authenticated Tec-Tac session; owner only",
            "request": {"name": "optional", "payload": "optional", "readers": "optional; omitted keeps the current readers", "module_id": "optional; must equal the current value", "view_key": "optional; must equal the current value"},
            "notes": ["Writes a Core audit row (action modify) without the payload; a failed audit write rolls the change back."],
            "errors": {"400": "invalid field", "403": "caller can read the view but is not the owner", "404": "view not found or not readable", "409": "name already used", "429": "write rate limit reached"},
        },
        "DELETE": {
            "authorization": "authenticated Tec-Tac session; owner only. The owner may delete a view whose module was removed",
            "notes": ["Writes a Core audit row (action delete). Deleting a user deletes their saved views."],
            "errors": {"403": "caller is not the owner", "404": "view not found or not readable", "429": "write rate limit reached"},
            "success": {"204": "deleted"},
        },
    },
    "/api/tfd/filter-sets/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the module must be core or an installed, enabled module the user may use",
            "query": {"module": "required module id", "view_key": "required lowercase slug up to 61 characters (Core stores it as 'fs-' + view_key)"},
            "response": {"filter_sets": "sets the caller can read: own sets, shared sets (readers empty) and private sets that list the caller", "count": "number of sets"},
            "notes": ["Added in 1.17.50 (core.filter_sets 1.0.0; 1.1.0 since 1.17.52). Each set: id, module_id, view_key, name, definition {version, match, rules}, shared, mine, can_edit, owner {id, username}, created_at, updated_at. readers (user ids) is returned to the owner only. Since 1.17.51 a reader who is not the owner sees a rule value only when it is inside their scope: otherwise the rule comes back as {kind, field, operator, value: null, withheld: true} and the set carries values_withheld (a count, 0 for the owner). The module's fields are read for the signed-in person only when a readable set that person does not own has rules; if the provider is missing or fails the GET still answers with those values withheld. The set's name is a label its owner typed and stays visible. A set can only narrow the reader's own scoped list and reveals no rows."],
            "errors": {"400": "module missing, unknown or disabled, or invalid view_key", "403": "caller may not use the module"},
        },
        "POST": {
            "authorization": "authenticated Tec-Tac session; the module must be core or an installed, enabled module the user may use",
            "request": {
                "module_id": "required; the module must offer '<module id>.filter_fields'",
                "view_key": "required lowercase slug up to 61 characters",
                "name": "required, 1 to 160 characters, unique per owner, module and view_key",
                "definition": "required {match: 'all'|'any', rules: [{kind: 'rule', field, operator, value} | {kind: 'group', match, rules}]}. At most 50 rules and 20 groups, groups nested 3 deep, values up to 200 characters with no control characters. Every field must be one the caller may use in the module",
                "readers": "optional list of up to 100 active user ids. Empty (default) shares the set with everyone who can use the module. Not empty makes it private to the owner and those ids",
            },
            "notes": [
                "At most 100 sets per owner, module and view_key.",
                "Each create writes a Core audit row (module_id core, object_type filter_set, action add) with counts, never a rule value or a reader id, in the same transaction. A failed audit write rolls the create back.",
                "Write rate limit: 60/min and 2000/day per user and IP. Reads are not counted.",
            ],
            "errors": {"400": "invalid field, unknown field, invalid rule, too many rules or levels, unknown reader, quota reached", "403": "caller may not use the module", "404": "the module offers no filters", "409": "name already used by this owner for this module and view_key", "422": "a rule uses a field the caller may not use (code field_unavailable)", "429": "write rate limit reached", "500": "audit row could not be written; nothing was saved", "502": "the module's filter fields could not be read"},
            "success": {"201": "created"},
        },
    },
    "/api/tfd/filter-sets/<uuid:set_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the caller must be able to read the set",
            "errors": {"404": "no such set, or a private set the caller cannot read (same answer, so it does not leak)"},
        },
        "PUT": {
            "authorization": "authenticated Tec-Tac session; owner only. There is no administrator override",
            "request": {"name": "optional", "definition": "optional; validated against the caller's fields", "readers": "optional; omitted keeps the current readers", "module_id": "optional; must equal the current value", "view_key": "optional; must equal the current value"},
            "notes": ["Writes a modify audit row for a name or definition change, and custom:filter-set-share when the sharing changes (counts only), in the same transaction; a failed audit write rolls the change back."],
            "errors": {"400": "invalid field", "403": "caller can read the set but is not the owner (answered before the module's provider is called, with or without a definition, since 1.17.51)", "404": "set not found or not readable", "409": "name already used", "422": "a rule uses a field the caller may not use", "429": "write rate limit reached", "502": "the module's filter fields could not be read"},
        },
        "DELETE": {
            "authorization": "authenticated Tec-Tac session; owner only. The owner may delete a set whose module was removed",
            "notes": ["Writes a Core audit row (action delete). Deleting a user deletes their filter sets."],
            "errors": {"403": "caller is not the owner", "404": "set not found or not readable", "429": "write rate limit reached"},
            "success": {"204": "deleted"},
        },
    },
    "/api/tfd/filter-sets/fields/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the module must be core or an installed, enabled module the user may use",
            "query": {"module": "required module id"},
            "response": {
                "module": "the module id",
                "available": "boolean; false when the module offers no filters (fields is then empty)",
                "fields": "the fields the caller may filter on: {id, label, kind text|id|bool|date|number, operators [{id, label}], values {source distinct|static|none, options (static only)}, constraints (date and number fields only, added in 1.17.52: {stored_as} for a date, {integer, minimum, maximum} for a number)}. Never a lookup, a row key or a name path",
                "operators": "the six base operators [{id, label}] (unchanged since 1.17.50; the date and number operators are in the keys below)",
                "date_operators": "[{id, label}], added in 1.17.52: the operators a date field offers",
                "number_operators": "[{id, label}], added in 1.17.52: the operators a number field offers",
                "relative_units": "[{id, max_amount}], added in 1.17.52: minutes 525600, hours 8760, days 3650, for in_the_last and not_in_the_last",
                "limits": "rules, groups, depth, value_length, page_size and the other limits",
            },
            "notes": ["Added in 1.17.50. Read limit 240/min per user and IP.", "Since 1.17.52 (core.filter_sets 1.1.0, additive) the answer also carries date_operators, number_operators and relative_units, and a date or number field carries constraints. A date value is a UTC day written YYYY-MM-DD; between is {from, to}; in_the_last and not_in_the_last are {amount, unit}; a number between is {from, to}. Labels come from this answer, so the browser hard-codes none."],
            "errors": {"400": "module missing, unknown or disabled", "403": "caller may not use the module", "429": "read rate limit reached", "502": "the module's filter fields could not be read"},
        },
    },
    "/api/tfd/filter-values/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; the module must be an installed, enabled module the user may use",
            "query": {
                "module": "required module id; only that module's own '<module id>.filter_fields' provider answers",
                "field": "required field id; it must be a field of that module with values.source 'distinct' that the caller was offered",
                "search": "optional text, at most 100 characters, no control characters",
                "page": "optional whole number 1 to 200 (default 1); the page size is fixed at 25",
            },
            "response": {"values": "[{value, label}]: value is text (up to 200 characters) or a whole number, label up to 300 characters; no repeats", "has_more": "boolean", "page": "the page", "page_size": "25"},
            "notes": [
                "Added in 1.17.50 for the Equals and Does not equal pickers. The module's provider filters at the source inside the caller's Tactical client and site scope (context.scope), so a value that exists only on a client the caller cannot see is never offered.",
                "Core answers an empty list without calling the provider when the caller's scope mode is none or cannot be read (fail closed).",
                "Core cuts the provider's answer to the page size, keeps only text or whole-number values, drops repeats and over-long values, and caches an answer for 30 seconds in the web process (at most 256 entries) keyed by the person, a hash of their scope, module, field, search and page. A role change takes effect at once.",
                "There is no fallback: when the provider fails Core answers 502 values_unavailable with no stack text and no value from any other source.",
                "Read limit 240/min per user and IP.",
            ],
            "errors": {"400": "module missing or unknown, search too long or with control characters, page out of range", "403": "caller may not use the module", "404": "the module offers no filters, or no such distinct-value field for the caller", "429": "read rate limit reached", "502": "values_unavailable: the module's provider failed"},
        },
    },
    "/api/tfd/ui/context/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session",
            "response": {
                "module_register_timeout_seconds": "integer, added in 1.17.1. Seconds the UI lets a module's register() run before it marks the module failed and loads the next. Default 30, range 5 to 300. Additive: older UI builds ignore it.",
                "session_theme": "string|null, added in 1.17.24 (CO9). The theme chosen in the dropdown for this sign-in only: null, dark, light or high-contrast. It is held on the session, never written to the saved preference, and dies with the session, so the next person to sign in on the same browser starts without it. The UI applies it at startup before the saved preference. Additive: older UI builds ignore it. Set it with PUT /api/tfd/session/theme/.",
                "system_name": "string, added in 1.17.23. The name an authenticator app shows for this system (Core setting, default Tec-Tac, 1 to 60 characters, no colon). Read only here. The authenticator set-up answer carries the same name as issuer. Additive: older UI builds ignore it.",
                "tactical_scope": "object, added in 1.17.17: the signed-in user's Tactical client and site scope as {mode, unrestricted, whole_client_count, site_count}. mode is unrestricted, clients, sites, mixed or none. It carries counts only, never id lists, so the startup payload stays small; the ids stay in the Python contract (core.resources scope_descriptor). It is built from the same descriptor as core.resources 1.4.0. An installer user, a user with no role and any lookup failure give mode none and unrestricted false. It is a hint for the UI: Tactical still decides every call. Additive: older UI builds ignore it. The UI exposes it in register(context).context in a later UI release.",
                "tactical_permissions": "object, added in 1.17.7: every boolean can_* field on Tactical's Role mapped to true or false for the signed-in user, for example {\"can_reboot_agents\": true}. A superuser or role superuser has every flag true. An installer user, a user with no role and any lookup failure have every flag false. It uses only the user's own role and adds no Tec-Tac permission. It is a hint for the UI: Tactical still decides every call. Additive: older UI builds ignore it.",
                "module_status[].replaces": "string|null, added in 1.17.11: the core or server module id the module's manifest declares it replaces (AD-20), null for a module that declares none and for a legacy plugin. The declared value, not the honoured one. A replacement enabled next to the module it replaces is reported with enabled false and active false. Additive: older UI builds ignore it.",
                "module_status[].description": "string|null, added in 1.17.16: the plain-text description the module's manifest declares (1 to 500 characters), null when it declares none and for a legacy plugin. Additive: older UI builds ignore it.",
                "module_status[].category": "string|null, added in 1.17.13 (AD-21): the category the manifest declares (core, server, premium or test), null when it states none and for a legacy plugin. Additive.",
                "module_status[].effective_category": "string|null, added in 1.17.13: the category Core acts on. A missing category is test. Null for a legacy plugin.",
                "module_status[].category_missing": "boolean, added in 1.17.13: true when the manifest states no category.",
                "module_status[].category_refused": "boolean, added in 1.17.13: true when the effective category is test and this server is not a development server (root config TEC_TAC_ENVIRONMENT). Core then refuses to install the module (install only since 1.17.14, Johan CQ38: a module that is already installed keeps loading and can be enabled).",
                "module_status[].category_warning": "string|null, added in 1.17.13: plain English for the badge or hint, null when there is nothing to say.",
            },
            "notes": ["Only the fields added in 1.17.1, 1.17.7, 1.17.11 and 1.17.13 are listed here. The rest of the context (user, permissions, extensions, capabilities, module_status, preferences, locale, tactical_ui) is documented with the runtime-context browser contract."],
        },
    },
    "/api/tfd/system/update-source/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; any signed-in user",
            "response": {
                "update_sources": "object with framework and ui, each {type: release|branch, ref: branch name or null}. Default {type: release, ref: null}",
                "licensing_enforcement_mode": "object (added 1.17.58, additive): value (off, log-only or enforce), source (default when no choice was made, set when a superuser chose a value), choices, default (log-only). The mode decides what the module stage and install licence gate does: enforce refuses a module whose licence check fails (as before 1.17.58), log-only lets it through and writes one audit row (custom:licence-would-block), off skips the check. Licensing never blocks sign-in, Tactical operations, module rollback or security updates, in any mode",
                "updated_at": "ISO time of the last change",
                "updated_by": "username of the last editor, or null",
            },
        },
        "PATCH": {
            "authorization": "authenticated Tec-Tac session; effective superuser only (Django is_superuser or a role with is_superuser). Tightened in 1.17.5: holders of core.runtime_settings.manage or core.privileged_operations who are not superusers were allowed in 1.17.2 to 1.17.4",
            "request": {
                "component": "required: framework or ui",
                "type": "required: release or branch",
                "ref": "branch name. Required for type branch: at most 200 characters, only letters, digits and . _ / -, no '..', no leading '-' or '/', no trailing '/', '.' or '.lock'. Ignored (stored as null) for type release",
            },
            "notes": [
                "Added in 1.17.2. Additive: no existing endpoint changes its meaning.",
                "The branch is not checked against GitHub on save, so saving works offline. A wrong name shows up as branch_error on the next online check.",
                "Writes a strict Core audit row (module_id core, object_type update_source, object_id the component, action modify) with the before and after {type, ref}, in the same transaction. A failed audit write rolls the change back. Setting the same value writes nothing.",
                "Changing the remembered source does not stage or install anything. Staging and installing still need core.privileged_operations and every signed-release and trust-policy check still applies.",
                "Write rate limit: 10/min and 200/day per user and IP (shared with runtime-settings). Reads are not counted.",
            ],
            "response": "same as GET",
            "errors": {"400": "unknown field, unknown component, invalid type or invalid branch name", "403": "caller is not an effective superuser: 'Only a Tec-Tac superuser may change the update source.' Checked before the body, so a non-superuser never sees 400", "429": "write rate limit reached"},
        },
    },
    "/api/tfd/system/updates/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with privileged lifecycle authority",
            "response": {
                "update_sources": "added in 1.17.2: {framework, ui}, each {type: release|branch, ref}. The remembered update source, so the UI needs no extra call. Additive: older UI builds ignore it.",
                "github_rate_limit": "added in 1.17.98: the saved GitHub rate-limit telemetry {limit, remaining, used, reset, reset_at, resource, authenticated, observed_at, limited} or null. Read from the cache only; this route never calls GitHub",
                "release_cache": "{framework, ui}, each the persisted stable-release row (read only, no GitHub call). Added in 1.17.4: when that component's saved update source is a branch, its row has latest_release null, stable_release (the cached stable release, same shape as latest_release, or null when none is cached) and source {type: branch, ref}. For a release source, or none, the row is unchanged and has no stable_release key.",
            },
            "notes": ["Only the keys added in 1.17.2 and 1.17.4 are listed here."],
        },
    },
    "/api/tfd/system/updates/online/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with privileged lifecycle authority",
            "query": {"component": "framework or ui", "force": "1 bypassed the caches before 1.17.98. Kept as an alias since 1.17.98: for a branch source it means refresh=branch (the stable release is not refreshed), for a release source refresh=release, never all", "refresh": "added in 1.17.98: none (default, saved answers; an empty value is none), branch, release or all. An invalid value returns 400. A branch refresh sends one request (GET /branches/<ref>, conditional) and never refreshes the stable release; the release is refreshed only by refresh=release or all"},
            "response": {
                "latest_release": "null for a branch source (1.17.3). A release source, or none, is unchanged. 1.17.4: the stable release for a branch source is in stable_release, never here",
                "stable_release": "added in 1.17.4, only for a branch source: the latest stable GitHub release as secondary information, {tag, name, published_at, html_url, commit, release_trust, operation}, the same shape as latest_release, or null when none is saved. 1.17.98: read from the saved copy only; cache.stale says when it is older than 24 hours. It is refreshed only by refresh=release or refresh=all. force=1 under a branch source means refresh=branch and no longer refreshes it. A release source, or none, has no stable_release key",
                "checked_at": "for a branch source (1.17.4) the time of the stable-release check; null when there is none",
                "cache": "for a branch source (1.17.4) the stable-release cache state {hit, stale, ttl_hours}",
                "release_error": "text when the stable release could not be fetched (1.17.4: this can now be non-null for a branch source; before 1.17.4 it was always null there), else null. It never sets branch_error. 1.17.98: when GitHub cannot be reached the saved release is shown with its old checked_at, cache.stale true and this text set",
                "source": "added in 1.17.2, only when the remembered source is a branch: {type: branch, ref}. For a release source the response is unchanged",
                "branch": "added in 1.17.2, only for a branch source: {ref, head_commit, head_short, head_date, installed_commit, installed_short, installed_source {type, ref}, state same|differs|unknown, differs true|false|null, basis commit|version|null, head_version, installed_version}. basis, head_version and installed_version were added in 1.17.3. basis commit: the installed commit is the GitHub commit recorded when the component was last installed, and it wins when present. basis version: no install recorded a commit (offline upload, another repository, or an install before 1.17.2), so the VERSION file at the branch head is compared with the installed VERSION. A version match is weaker than a commit match: a branch can gain commits without a VERSION bump, so basis version can read same while commits differ. State stays unknown (differs null, basis null) when either VERSION cannot be read or is not a plausible version. Added in 1.17.106: head_checked_at (when the saved head was last confirmed with GitHub, ISO time or null) and head_stale (true when that is 5 minutes or more ago, so the head is not current; the UI must not offer it as the update and should refresh with refresh=branch first)",
                "branch_error": "added in 1.17.2, only for a branch source: text when the branch could not be read, else null. Failing to read the branch VERSION never sets it. A branch failure never hides stable_release. 1.17.98: when GitHub cannot be reached the saved head is shown, its check time is not renewed and this text is set. 1.17.106: also set when the update-check lock could not be taken and the saved head is shown",
                "refresh": "added in 1.17.98: {network_request true|false, reason refreshed|cache_stale|cache_fresh|recently_refreshed|rate_limited|refreshed_by_another_request, requested none|branch|release|all}. recently_refreshed: a forced branch refresh inside 20 seconds, or a forced release refresh inside 45 seconds, of the last network check returned the saved answer. Added in 1.17.106: reason not_refreshed (the primary answer, the branch head for a branch source or the release otherwise, is a saved one past its limit and could not be refreshed; cache_fresh is now only sent when it is inside its limit) and stale, a list naming every saved part past its limit: branch_head, stable_release (branch source) or latest_release (release source). Clients that do not know not_refreshed treat it as a saved answer",
                "github_rate_limit": "added in 1.17.98: the last GitHub rate-limit telemetry seen {limit, remaining, used, reset, reset_at, resource, authenticated, observed_at, limited}, or null. Read from the saved cache; the token is never part of it",
                "github_rate_limit_error": "added in 1.17.98, only when GitHub's API limit is exhausted and a saved answer is shown: {code github_rate_limit_exceeded, detail, reset_at, cached_data_available true}. HTTP 200 with the saved (stale) answer. While reset_at is in the future Core sends no request",
            },
            "errors": {"400": "unknown component or invalid refresh value", "429": "added in 1.17.98: GitHub's API limit is exhausted and nothing is saved to show: {code github_rate_limit_exceeded, detail, reset_at, cached_data_available false}"},
            "notes": ["The branch head is cached for 5 minutes in the release cache file; the VERSION file at a commit is saved by commit and reused. Every earlier key stays present. 1.17.3: the value of latest_release is null for a branch source. 1.17.4: stable_release carries the stable release for a branch source. 1.17.98: a branch source's stable_release is read from the saved copy (cache.stale says whether it is old) and is refreshed only by refresh=release or all; saved answers are revalidated with ETags; a page load with a fresh cache makes no request."],
        },
    },
    "/api/tfd/system/updates/online/stage/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations",
            "request": {
                "component": "required: framework or ui",
                "source_type": "optional: release or branch. The default is the remembered source from /api/tfd/system/update-source/, release when none is saved; an explicit value wins (default changed in 1.17.2). Added in 1.18.43, additive: version stages one build from GET /api/tfd/system/updates/versions/ (see version and commit); the source is always the server's saved one, never taken from the request",
                "version": "added in 1.18.43, only with source_type version: required, a string. The exact version of a row of the versions list that Core reads now (cached 5 minutes, ETag-revalidated). Core downloads that row's commit and stages it only when the tree carries a verified signed release file",
                "ref": "branch name. With source_type branch and no ref, the saved branch ref is used only when source_type was omitted; an explicit branch with no ref returns 400 'A branch name is required'",
                "commit": "optional, added in 1.17.98: 40 hex characters, the commit the check showed. Added in 1.18.43 for source_type version: it must equal the row's commit; a release row lists commit null, so Core resolves the tag at stage time and compares it when a commit was sent. The rest of this text is for source_type branch and release and is unchanged. Core stages exactly that commit with no metadata call, only the archive download. It must equal the saved branch head or the saved release commit; otherwise 409 stale_candidate. Without it the branch or release is resolved as before. 1.17.106: for a branch source Core re-resolves the head on the server first with one forced conditional GET /branches/<ref> (inside the 20-second guard and the single-flight lock; nothing is sent while the rate limit is exhausted). The commit must equal that current head. A head that cannot be confirmed inside the 5-minute limit is refused. A release commit is checked against the saved release, as before",
            },
            "response": {"201": "the staged package inspection. Added in 1.18.43, additive: for a downgrade that crosses a limit, preview.installable is false and preview.install_block_reason is the plain sentence (the install route already refuses a package that is not installable); the limits apply to every downgrade, an offline upload and the stable release included. Added in 1.17.106, additive: preview.downgrade (true when the package version is lower than the installed one; operation is then downgrade), preview.confirmation_required (downgrade or null) and preview.downgrade_warning (text or null). The UI shows its own confirmation for a downgrade; the install route still refuses a downgrade without allow_downgrade=true, so a deliberate downgrade, for example to a stable release, keeps working with that confirmation"},
            "errors": {
                "400": "unknown component, invalid source_type, invalid commit, or a branch or release that cannot be resolved. Added in 1.18.43 for source_type version: version missing or not a string; the row is not installable (the detail is the row's reason: a module needs a newer Core or UI, the build lacks a migration this server applied, or the installed UI needs a newer Core); or 'Core only installs signed builds by version; this one has no valid signed release file.' (the staged package is discarded; never the unsigned, legacy or development override)",
                "403": "caller does not hold core.privileged_operations",
                "409": "added in 1.17.98: {code stale_candidate, detail}. 1.18.43: for source_type version also when the version is no longer a row of the list, or the commit differs from the row's. The commit does not match the saved head, or nothing is saved. Refresh the check and try again; Core never installs another commit silently. 1.17.106: for a branch the detail names the current head, for example 'dev has moved to 28e1396; the check showed 45cbf36. Refresh the check and try again.'; it is also sent when the current head cannot be confirmed (GitHub unreachable, limit exhausted)",
                "429": "added in 1.17.98: GitHub's API limit is exhausted: {code github_rate_limit_exceeded, detail, reset_at, cached_data_available false}",
                "500": "unexpected staging failure",
            },
            "notes": [
                "1.17.2 default change, additive. The saved source only supplies the default. Trust-policy and signed-release checks and the root helper's re-verification still apply.",
                "Changing the saved source does not stage anything. Since 1.17.5 only a superuser can set the saved source.",
            ],
        },
    },
    "/api/tfd/system/updates/versions/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with privileged lifecycle authority",
            "added": "1.18.43 (AD-77)",
            "query": {"component": "framework or ui"},
            "response": {
                "component": "framework or ui",
                "repository": "the GitHub repository read",
                "source": "{type: release|branch, ref}: the server's saved update source (never taken from the client)",
                "installed_version": "the installed version, or null",
                "lowest_installable": "the oldest listed version that passes every limit, or null",
                "migration_check": "done, unavailable (a GitHub probe failed; rows carry no migration verdict, the stage check still decides) or not_applicable (ui)",
                "versions": "newest first: [{version, commit (40 hex on a branch source, null on a release source: resolved at stage time), date, operation (install|update|reinstall|downgrade), installable (true|false), reason (a plain sentence when installable is false, else null)}]. Branch source: the 100 newest commits whose message is a plain version such as 1.18.42 (a message with a -N suffix is skipped). Release source: published releases, drafts and prereleases skipped",
                "github_rate_limit_error": "only when GitHub's API limit is exhausted and a saved list is shown: {code github_rate_limit_exceeded, detail, reset_at, cached_data_available true}",
            },
            "errors": {"400": "unknown component, or the saved source is not usable", "403": "caller does not hold privileged lifecycle authority", "429": "GitHub's API limit is exhausted and nothing is saved to show"},
            "notes": [
                "A row is listed from GitHub's metadata only. Staging a row (POST /api/tfd/system/updates/online/stage/ with source_type version) still verifies the signed tree of the real archive; the root helper re-verifies it as root.",
                "Downgrade limits (AD-77), applied only to a downgrade: below the highest minimum an installed module requires of Core (requires.framework) or UI (requires.ui); a Core build that lacks a migration this server already applied (the way back is the server backup restore); a Core build outside the installed UI's requires.tec-tac-framework range. A limit that cannot be read refuses the downgrade.",
                "Cost: one cached commits or releases request, and on the first view about 7 cached contents probes to find the migration boundary; none inside the 5-minute cache.",
            ],
        },
    },
    "/api/tfd/system/runtime-settings/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; any signed-in user",
            "response": {
                "module_register_timeout_seconds": "object: value, minimum, maximum, default (seconds)",
                "tactical_operation_upload_max_mib": "object: value, minimum, maximum, default, bytes. Added 1.17.14 (CQ40): the largest file one Tactical operation may forward, in whole MiB (1 to 25, default 10). Existing installs read 10",
                "system_name": "object: value, maximum_length, default. Added 1.17.23: the name an authenticator app shows for this system (1 to 60 characters, default Tec-Tac). Existing installs read Tec-Tac. Additive",
                "console_certificate_validity_days": "object: value, minimum (1), maximum (730), default (365). Added 1.18.52: how many days a new Engineer Console certificate lasts. Existing installs read 365. Additive",
                "console_ui_url": "object: value, maximum_length (300), default (''). Added 1.18.58: the https address of the Tec-Tac web page the Engineer Console opens for its sign-in, always ending /tec-tac/; empty means unset (Core then reads the single https CORS origin). Additive",
                "updated_at": "ISO time of the last change",
                "updated_by": "username of the last editor, or null",
            },
        },
        "PATCH": {
            "authorization": "authenticated Tec-Tac session; effective superuser, a role holding core.runtime_settings.manage (1.17.2, grantable in the role editor by any role manager) or a role holding core.privileged_operations",
            "request": {
                "module_register_timeout_seconds": "whole number of seconds from 5 to 300. A boolean, float, string or null is refused. Since 1.17.14 optional: send it, tactical_operation_upload_max_mib, or both",
                "tactical_operation_upload_max_mib": "whole number of MiB from 1 to 25 (added 1.17.14, CQ40). Same strictness as the timeout. Superuser only: a caller who holds core.runtime_settings.manage but is not an effective superuser gets 403 for this key, checked before the value",
                "licensing_enforcement_mode": "text (added 1.17.58): off, log-only or enforce, exactly (lowercase). Anything else, a bool, a number, an empty text or another case is a 400. JSON null resets it to Core's default (log-only; the stored value goes blank, so a later release can move the default without a data migration). Superuser only: a caller who holds core.runtime_settings.manage but is not an effective superuser gets 403, checked before the value, with one best-effort Core deny row (object_id licensing_enforcement_mode, no value), and a body that mixes it with another setting is refused whole. Each change writes its own strict audit row (object_id licensing_enforcement_mode, before and after the effective mode, metadata source_before and source_after: default or set)",
                "system_name": "text (added 1.17.23): the name an authenticator app shows for this system. 1 to 60 characters, trimmed and NFC-normalised. A boolean, number, list, empty text, a control or invisible character or a colon is refused with 400 (a colon is never altered or stored). JSON null resets it to Tec-Tac. Superuser only since 1.17.24 (before, core.runtime_settings.manage was enough): a caller who is not an effective superuser gets 403 for this key, checked before the value, and a body that mixes it with another setting is refused whole. A refusal writes one best-effort Core deny row (object_id system_name, no value). Each change writes its own strict audit row (object_id system_name, before and after the name)",
                "console_certificate_validity_days": "whole number of days from 1 to 730 (added 1.18.52): how long a new Console certificate lasts; it never changes a certificate already issued. A boolean, float, string or null is refused with 400 (null does not reset). Superuser only: a caller who holds core.runtime_settings.manage but is not an effective superuser gets 403, checked before the value, with one deny row. A body that mixes it with a setting the caller may not change is refused whole",
                "console_ui_url": "text (added 1.18.58): https only, a host, no user info, no query or fragment, a path of nothing, '/', '/tec-tac' or '/tec-tac/', stored as the origin plus '/tec-tac/' (at most 300 characters). null or empty text resets it to unset. Superuser only: checked before the value (403 and one deny row); a body that mixes it with another setting from a non-superuser is refused whole. One strict audit row per change",
            },
            "notes": [
                "Writes a strict Core audit row (module_id core, object_type runtime_settings, action modify) with the before and after value, in the same transaction. A failed audit write rolls the change back. Since 1.17.14 each changed setting writes its own row, with object_id the setting name. A setting sent with its current value writes no row.",
                "A body with only module_register_timeout_seconds behaves exactly as before. An empty body or an unknown key is a 400 (since 1.17.14 the empty-body text names both settings).",
                "Write rate limit: 10/min and 200/day per user and IP. Reads are not counted.",
            ],
            "response": "same as GET",
            "errors": {"400": "unknown field, empty body or invalid value", "403": "for the upload key, system_name or licensing_enforcement_mode: the caller is not an effective superuser ('Only a Tec-Tac superuser may change the Tactical operation upload limit.', 'Only a Tec-Tac superuser may change the system name.' or 'Only a Tec-Tac superuser may change the licensing enforcement mode.'; each refusal writes one Core deny row since 1.17.24). Otherwise caller is not an effective superuser and holds neither core.runtime_settings.manage nor core.privileged_operations: 'Tec-Tac core.runtime_settings.manage or core.privileged_operations permission is required to change runtime settings.' Checked before the body, so a caller without the right never sees 400", "429": "write rate limit reached"},
        },
    },
    "/api/tfd/system/licensing/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; an effective superuser or a holder of core.runtime_settings.manage (the people who can set the mode). Anyone else gets 403. A read writes no audit row and makes no network call",
            "response": {
                "mode": "object: value (off, log-only or enforce), source (default or set), choices, default",
                "enforcing": "boolean, true only when the mode is enforce",
                "licence": "object {state, module_licensing, reason}. state is licensing_unavailable when the Licensing module is missing, disabled, unhealthy or provisional (nothing is shown as licensed while module licensing is provisional); otherwise the Licensing module's licence state when it is one of licensed, unlicensed, expired, revoked, unavailable, invalid or provisional, else unknown. module_licensing is provisional, enforced or unknown. reason is a plain sentence or null. Core reads only the public capability status of licensing.entitlements (health keys license_state and module_licensing, registered metadata module_licensing); no key, token, fingerprint or provider text is ever copied",
                "would_block": "object {count, modules, limit}: every installed module whose manifest has licensing.required, run through the same check the gate uses with the mode ignored (what enforce would do). modules is at most 50 rows of {module_id, version, state, reason}; count is the true number. state is Core's own code (for example unlicensed, capability-unavailable, disabled, unhealthy, provider-error, check-error) and reason is Core's own sentence, never the provider's text",
                "grace": "object {window_days, days_left, reason}: window_days is 7. days_left is null until the licensed catalogue and its signed refresh time exist; Core shows no days rather than guess",
                "never_blocked": "array: sign-in, Tactical operations, rollback and security updates are never blocked by licensing",
                "revoked_effect": "plain sentence: a revoked licence will disable new installs only when enforcement is on, and that is not active",
            },
            "errors": {"403": "the caller is neither an effective superuser nor a holder of core.runtime_settings.manage"},
            "notes": ["Added 1.17.58 (additive). The UI context answer (GET /api/tfd/ui/context/) is unchanged. See docs/module-licensing.md."],
        },
    },
    "/api/tfd/account/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; self only",
            "response": {
                "account": "current Tactical user identity and SSO/TOTP state",
                "mfa": "current Tec-Tac backup-code status",
                "tactical_ui": "current Tactical UI preferences plus allowed choices (the same object as GET /api/tfd/account/tactical-ui/; the fields beyond the double-click and URL Action ones were added in 1.17.35)",
            },
        },
    },
    "/api/tfd/account/password/": {
        "PUT": {
            "authorization": "authenticated local Tec-Tac session; self only; current-password proof required",
            "request": {"current_password": "current local password", "new_password": "new password accepted by Django password validators"},
            "response": {"changed": True, "other_sessions_revoked": "integer"},
            "errors": {"400": "SSO-managed account, rejected current password, or invalid new password"},
        },
    },
    "/api/tfd/account/totp/reset/": {
        "POST": {
            "authorization": "authenticated local Tec-Tac session; self only; current password + current TOTP proof required",
            "request": {"current_password": "current local password", "current_totp": "current authenticator code"},
            "response": {"reset": True, "reauthentication_required": True, "sessions_revoked": "integer"},
            "semantics": "clears Tactical TOTP secret, invalidates Tec-Tac backup codes, revokes every active session; normal sign-in performs fresh enrollment",
            "errors": {"400": "SSO-managed account, TOTP not configured, or proof rejected"},
        },
    },
    "/api/tfd/account/tactical-ui/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; self only",
            "response": {
                "preferences": "Tactical agent_dblclick_action/url_action, the UI scalars below, and the valid choices (agent_dblclick_choices, default_agent_tbl_choices, client_tree_sort_choices, url_actions when allowed)",
            },
        },
        "PUT": {
            "authorization": "authenticated Tec-Tac session; self only; partial update (only the fields sent change), all or nothing",
            "request": {
                "agent_dblclick_action": "one of Tactical's current model choices",
                "url_action_id": "integer|null",
                "dark_mode": "boolean (added 1.17.35)",
                "show_community_scripts": "boolean (added 1.17.35)",
                "clear_search_when_switching": "boolean (added 1.17.35)",
                "default_agent_tbl_tab": "server, workstation or mixed (added 1.17.35)",
                "client_tree_sort": "alphafail or alpha (added 1.17.35)",
                "client_tree_splitter": "whole number from 1 to 99 (added 1.17.35)",
                "loading_bar_color, dash_info_color, dash_positive_color, dash_negative_color, dash_warning_color": "a Quasar colour name such as red or deep-purple-3, or a # colour of 3, 4, 6 or 8 digits, at most 40 characters (added 1.17.35)",
                "date_format": "empty or null for the server default, else at most 30 letters, digits, spaces and : / - . , [ ] (added 1.17.35)",
            },
            "response": {"preferences": "updated Tactical UI preferences, as the GET returns them"},
            "errors": {
                "400": "unknown field (block_dashboard_login is not a UI preference and is refused), unsupported action, missing URL Action, URL Action permission denied, or a value outside the rules above (nothing is saved)",
            },
            "audit": "self_tactical_ui_preferences_changed, with the changed field names only, never the values",
        },
    },
    "/api/tfd/modules/<str:plugin_id>/remove/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with module management permission (core.privileged_operations)",
            "request": {"confirm_without_hand_back": "optional boolean (see the module state route, 1.17.14)"},
            "response": {"202": "the queued remove job: id, status, action, plugin_id, requested_by, log_tail and the other job fields. Since 1.18.70 (additive) a module that declares uninstall_action also gets uninstall_action {action, server_job_id, refused_reason, result} and warnings (a list of plain sentences). Both keys are absent for a module without the manifest key."},
            "errors": {"400": "the module is not installed, is framework-protected, is a core module that stays installed (core_module_locked), or a hand-back confirmation is needed (replacement_hand_back_confirmation_required)"},
            "notes": [
                "Added 1.18.70 (module-facing, additive, AD-90): when the installed module's manifest names an uninstall_action, Core creates that server-maintenance action's job when the uninstall is queued, and the root remove job starts it (with no parameters) after it holds the lifecycle lock and its checks have passed, then waits for it before it removes any file. Since 1.18.71 a second remove of a module with a queued or running remove is refused, result may also be not_run (the action never started), warnings also carry a sentence when the action did not succeed, and a remove job that could not be dispatched still gets one uninstall audit row. A refusal, failure or timeout never stops the uninstall: it adds a warning. One audit row (action uninstall, object type module) is written per such uninstall. result is added to uninstall_action by the root helper when it has waited. Read docs/server-maintenance-capability.md.",
            ],
        },
    },
    "/api/tfd/modules/repositories/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; a caller who cannot manage modules gets the redacted form (no address, generic skipped reasons)",
            "export_details": True,
            "response": {
                "schema": "whole number 1",
                "repositories": "the repository status rows. Each row is the public repository record (every stored field except auth_token) plus sync {status, synced_at, last_attempt_at, error, module_count, skipped_count, skipped}. sync.status is 'never' before a first sync. skipped holds at most 100 records {index, id, version, reason}. For a caller who cannot manage modules the address fields (url and every key ending in _url) are left out, sync.error is a generic sentence and each skipped reason is generic",
                "count": "whole number, len(repositories)",
                "manage": "true when the caller may manage modules",
                "sync_schedule": "object or null (added 1.17.42): the daily sync (action tec-tac.module-repository-sync). Null for the whole object when the schedule does not exist. Keys: enabled (true or false), time ('03:00', or null), timezone (the server's Django TIME_ZONE, or null), next_run_at (null when none is due), last_run_at and last_run_status (both null when it has never run). It holds no address.",
            },
            "notes": [
                "Added 1.17.42, additive: sync_schedule. The daily sync syncs the enabled repositories at 03:00 in the server's own time zone (Django TIME_ZONE, shown in sync_schedule.timezone; UTC on stock Tactical, so 05:00 in South Africa) through the Scheduler. The Sync actions and the catalog GET are unchanged: the catalog GET never calls a repository.",
                "Added 1.17.43, documentation only: the official seed's index path is the development channel (CQ125), seeded disabled. A 1.17.42 record that still holds the assumed path is corrected once. No route or field changed.",
                "Added 1.17.103 (AD-56, AD-58 D6, additive; no module calls this route): a repository record may carry kind and channel. kind is 'licensing' for the licensed catalogue (Core seeds one record, id tec-tac-licensing, beside the old entry; a record with no kind is an index repository, as before). For a licensing source Core asks the Licensing module's catalogue provider and never an address: url shows the pinned Licensing Server address and is display only. channel is empty (the licence's own preferred channel) or a name of 1 to 32 lower case letters, digits, '-' or '_', and an administrator edits it per source with PATCH /api/tfd/modules/repositories/<id>/ ({channel}); a change writes a strict audit row first and drops the cached list of the old channel. sync.licensing_state (licensing sources only) is ok or one plain state: not_registered, licence_revoked, licence_expired, licence_grace_expired, licence_refused, channel_not_permitted, licensing_unavailable, invalid_response, bad_request, audit_unavailable. Core never switches a channel by itself. Only name, enabled, priority and channel of a licensing source can be changed; its kind, address and trust are Core's.",
                "Added 1.17.108 (Licensing 0.10.2, additive; no module calls this route): sync.licensing_state can also be licence_policy_unreadable (this Licensing version cannot read the licence's module policy). It fails closed like licence_grace_expired: the list is emptied, no new install is offered, installed modules keep working (AD-58). Only the label and the sentence differ.",
            ],
        },
    },
    "/api/tfd/modules/repositories/sync/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session; module management only (a caller who cannot manage modules is refused)",
            "response": {"repositories": "one row per enabled repository: the public repository fields plus sync {status, synced_at, error, module_count, skipped_count, skipped}"},
            "notes": [
                "Added 1.17.39, additive, informational: sync.skipped_count is the real total of entries Core skipped in the last sync of that repository, and sync.skipped[] lists at most 100 of them, in index order. Each record is {index, id, version, reason}: index is the entry's position in the index; id and version are the entry's text cut to 100 characters with control characters removed (null when not text); reason is the plain-English reason, at most 300 characters. A duplicate id and version are both skipped with reason 'duplicate'.",
                "For a caller who cannot manage modules, each reason is replaced by a generic sentence (a reason can quote a URL or a host from the remote index). id, version, index and skipped_count stay.",
                "Status stays 'ok' when at least one entry was kept. An index whose entries are all invalid fails with status 'error' and the previous cache is kept. Whole-index failures (not schema 1, modules not an array, a fetch, size or address-guard refusal) fail as before.",
                "Added 1.17.39, additive, informational: the five release fields (channel, lifecycle, downgrade_policy, signing_environment, recommended) are shown with each release. Core never acts on them.",
            ],
        },
    },
    "/api/tfd/modules/repositories/<str:repository_id>/sync/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session; module management only",
            "response": {"sync": "{status, synced_at, error, module_count, skipped_count, skipped}, plus the public repository fields"},
            "notes": [
                "Added 1.17.39, additive, informational: sync.skipped_count and sync.skipped[] (at most 100 records, each {index, id, version, reason}), with the same rules and the same redaction for a caller who cannot manage modules as /api/tfd/modules/repositories/sync/. An all-invalid index answers 400 with the reason in detail, and the previous cache is kept.",
            ],
        },
    },
    "/api/tfd/modules/catalog/online/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; a caller who cannot manage modules gets the redacted form (generic skipped reasons)",
            "response": {
                "modules": "array of the online catalog items: the modules that at least one enabled repository's cache offers (since 1.17.41; before it, modules that were only installed also appeared here)",
                "count": "whole number, len(modules) (since 1.17.41)",
                "installed_only": "array of {id, name, installed_version, installed_source} (added 1.17.41): installed modules that no enabled repository offers. They are not presented as available",
                "unavailable": "array (added 1.17.108): licensed releases that are listed but not offered, each {id, name, version, channel, category, repository_id, repository_name, availability_state, reason}; display only",
                "availability": "object (added 1.17.41): state (no_repository, not_synced, sync_failed, repository_retired, empty or ready), enabled_repositories, synced_repositories, message (one plain sentence, empty when ready) and installed_only_count; added 1.17.99: retired_repositories (whole number) and the state repository_retired",
                "repositories": "the repository status rows, with sync.skipped_count and sync.skipped[]",
            },
            "notes": [
                "Changed 1.17.41 (module-facing: used by the browser only, no module calls this route): modules[] now holds only what an enabled repository offers, each item still carrying installed, installed_version, update_available, compatible, available_sources and releases. An installed module that no enabled repository offers moves to the additive installed_only[]. availability.state says why the list is empty: no_repository (no enabled repository), not_synced (enabled, none synced yet), sync_failed (every enabled repository's last sync failed and none has a cache), empty (synced, no modules) or ready. A cache kept after a failed sync still counts as synced, so its modules stay offered. A caller who cannot manage modules gets the same redaction as before and no repository URL. This GET never calls a repository: syncing stays the manual Sync action.",
                "Added 1.17.39, additive, informational: each modules[] item and each modules[].releases[] row carries channel, lifecycle, downgrade_policy and signing_environment (a string of at most 64 characters, or null) and recommended (true, false or null). A modules[] item takes them from the selected release, and is null when nothing is selected or the cache predates them. Core shows them and never acts on them: they are not used for selection, ordering, compatibility, staging or any refusal, and no value is checked against a list.",
                "Added 1.17.99 (AD-56, additive; no module calls this route): a repository sync that gets HTTP 401, 403, 404 or 410 marks the repository retired (cache keys retired, retired_at, error_status; sync.retired in the repository status). Its cached releases carry download_unavailable true and download_unavailable_reason, are left out of modules[] and cannot be staged (the stage route answers 400 with the plain retired message). When every enabled repository is retired, availability.state is repository_retired and message says to upload the signed .zip, .zip.sig and .release.json on Settings > Modules. A network error, a timeout or an HTTP 5xx is not retired: the state and the cached modules stay as before. A 1.17.98 cache whose error reads HTTP 401, 403, 404 or 410 is read as retired without a new sync; the next successful sync clears it.",
                "Module download and staging are not gated on any entitlement or licence (added 1.17.39): Core does not check a licence on sync, listing or download.",
                "Added 1.17.103 (AD-56, additive; no module calls this route): availability.state can also be a state of the Licensing source (not_registered, licence_revoked, licence_expired, licence_grace_expired, licence_refused, channel_not_permitted, licensing_unavailable, invalid_response, bad_request, audit_unavailable) when no repository has a good list; availability.licensing_state names it (null otherwise). A provider that is missing or unhealthy is licensing_unavailable and offers nothing, never an unrestricted list. The 1.17.39 line above still holds for index repositories: for a licensing source the Licensing module decides what the licence allows, and Core does not copy its text. A release row of a licensing source also carries release_id, publisher_id, key_id, entitled, category, entitlement_source and availability; dependencies, optional_dependencies and requires are objects as for every repository; it has no download_url.",
                "Added 1.17.108 (handoff v0.1.44 section 4 item 4, additive; no module calls this route): availability.state and availability.licensing_state can also be licence_policy_unreadable. Each release row of a licensing source carries availability_state: available, entitled_unavailable, blocked_by_channel, missing_or_dependency, not_in_licence or unclassified (a category that is not core, server or premium, AD-21; category is then null). Only available is offered for staging; staging any other gives its own sentence. The new key unavailable[] lists those releases ({id, name, version, channel, category, repository_id, repository_name, availability_state, reason}, at most 500), display only. modules[] and count are unchanged in meaning: they hold only offered releases. Added 1.17.109 (AD-21, additive): a release with no category is treated as test: on a development server (TEC_TAC_ENVIRONMENT=development) in the development channel it is available and carries category_warning \"Unclassified on the Licensing Server: treated as test\"; anywhere else it stays unclassified. modules[] items gain category and category_warning (from the selected release; display and filtering only, the install uses the signed manifest's category). unavailable[].category is always core, server, premium or null.",
            ],
        },
    },
    "/api/tfd/modules/v2/": {
        "response": {
            "modules[].replaces": "string|null, the core or server module this module replaces (added 1.17.9)",
            "modules[].description": "string|null, the manifest description (added 1.17.16), null when the module declares none",
            "modules[].routes": "{prefix, urlconf}|null, the manifest routes key (added 1.17.16): Core serves the module's urlconf at /api/tfd/<prefix>/. null when the module declares none (see tec_tac.route_mounting.mounted_routes)",
            "modules[].replacement": "object|null, replacement status of a module that declares replaces (added 1.17.9). Carries registered_mismatch and a registration-caused degraded since 1.17.10, and conflict (boolean, true while it is enabled next to the module it replaces) since 1.17.11. See replacement_status",
            "modules[].replaced_by": "string|null, the module that honourably replaces this core or server module right now (added 1.17.9)",
            "modules[].will_disable": "array of module ids, added 1.17.11: the modules that enabling this module would disable in the same job (its replaced module, when that is enabled and every other rule passes). Empty when none. Show it, then send it back as disable_replaced. Since 1.17.12 (AD-20 hand-back, same field, new meaning for the replaced module) it also names the enabled replacement(s) that enabling a disabled core or server module would switch off. Enabling the module then needs a second confirmation: see second_confirmation_required",
            "modules[].category": "string|null, added 1.17.13 (AD-21, the declared manifest category: core, server, premium or test; the manifest is read first). The same release adds effective_category (a missing category is test), category_missing, category_refused (effective test on a server that is not a development server) and category_warning (plain English or null) to every extension row, and category_state and category_mismatch (what the install wrote to module state, and whether it differs from the manifest). An install plan that Core refuses for this reason returns the problem type category_refused (module, category, effective_category, message). Since 1.17.14 an enable is never refused for the category. Additive.",
            "modules[].second_confirmation_required": "boolean, added 1.17.12: true when enabling this module would switch off an enabled replacement of it (a disabled core or server module whose replacement is enabled), so the request needs confirm_replacement_switch: true after the disable_replaced list. False for a replacement, which keeps its single confirmation, and for every other module. Lets the UI ask before it sends",
            "modules[].will_enable": "array of module ids, added 1.17.12: for an enabled replacement, the replaced module that disabling it switches back on in the same job (it is installed, a core or server module, disabled, and no other enabled module replaces it). Empty when none, and in the reconcile case where the replaced module is enabled already. Since 1.17.14 (CQ34) it lists only the modules that CAN come back; one that cannot is in hand_back_unavailable. A replacement disabled as part of a deliberate cascade hands back its replaced module too (CQ36)",
            "modules[].hand_back_unavailable": "array of {module, reasons[], required_modules[]}, added 1.17.14 (CQ34): the replaced modules that disabling this replacement would switch back on but that cannot come back (a missing or disabled dependency, a version constraint, a runtime requirement, or a module that cannot be managed from the UI). reasons are plain English. required_modules are the modules named by the missing, disabled or out-of-range dependency rows, so the UI can say which module is needed. Empty when none. This is a warning, not a refusal",
            "modules[].hand_back_confirmation_required": "boolean, added 1.17.14 (CQ34): true when hand_back_unavailable is not empty, so disabling this replacement needs confirm_without_hand_back: true. The system loses the listed modules until they can be enabled",
            "modules[].replacement_dependants": "array of {replacement, modules[]}, added 1.17.14 (CQ35): on a disabled core or server module whose replacement is enabled, the enabled modules that name that replacement DIRECTLY in their dependencies. Modules that depend on this module are not listed: it is the one coming back, and the replacement's contract parity (AD-20 condition 3) keeps them satisfied. A warning shown in the second confirmation, never a refusal and never a cascade",
            "modules[].always_on": "boolean, added 1.18.11 (Johan, 18 November 2026): true when the signed category is core (or the category recorded at install is core). A core module always stays installed and on. false for every other module and for a legacy row",
            "modules[].lifecycle_locked": "boolean, added 1.18.11: true when Disable and Uninstall are refused for this module right now: always_on, the server is not a development server (TEC_TAC_ENVIRONMENT) and no premium module honourably replaces it. Enabling is never refused. A UI can hide or grey the two buttons; Core refuses in any case",
            "modules[].lifecycle_lock_reason": "string|null, added 1.18.11: the plain sentence that explains the lock (the same text as the refusal), or null when lifecycle_locked is false",
            "modules[].dependency_status[].satisfied_by": "string|null, added 1.17.11: the honoured replacement that stands in for this hard dependency while it is disabled. enabled stays truthful. The version constraint still applies to the dependency's own installed version",
        },
        "errors": {"400": "an enable or install that would run a replacement next to a module it replaces and that module cannot be handled (problem type replacement_conflict, for example a rival enabled replacement, or enabling a core or server module while its replacement is enabled) or does not cover every capability of the module it replaces (replacement_incomplete), added 1.17.9. Enabling or installing the replacement itself no longer fails because the replaced module is enabled (1.17.11): it names that module in will_disable and needs confirmation. Since 1.17.12 enabling the replaced module next to its enabled replacement no longer fails either (CQ32): it names the replacement in will_disable and needs two confirmations. Since 1.17.14 replacement_has_dependants and the hand_back_blocked refusal are gone: both are warnings (replacement_dependants and hand_back_unavailable on the catalogue row) that the two-step confirmation shows"},
    },
    "/api/tfd/modules/v2/<str:plugin_id>/state/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with module management permission",
            "request": {
                "enabled": "required boolean",
                "cascade": "optional boolean (disable only)",
                "disable_replaced": "optional array of module ids, added 1.17.11: the list the operator was shown (modules[].will_disable). When enabling this module would disable other modules, the request must name exactly that list. A list that is missing or out of date is refused",
                "confirm_replacement_switch": "optional boolean, added 1.17.12: the second confirmation. Required (it must be exactly true) only when enabling this module would switch off an enabled replacement of it (modules[].second_confirmation_required), and only after disable_replaced is right. Any other type is a plain 400 refusal; false is the same as missing. Ignored when nothing needs it. Disabling needs neither field (except as below)",
                "confirm_without_hand_back": "optional boolean, added 1.17.14 (CQ34): the confirmation to disable a replacement whose replaced module cannot come back (modules[].hand_back_confirmation_required). Required (it must be exactly true) only then. Any other type is a plain 400 refusal; false is the same as missing. Ignored when nothing needs it. With it the job disables the replacement and hands back only the modules that can come back",
            },
            "response": {"202": "the queued job"},
            "errors": {
                "400": "invalid field, or a refusal. code replacement_confirmation_required (added 1.17.11) means the enable would disable the modules in will_disable and the request did not name exactly them; the answer carries detail (plain English), code and the fresh will_disable. Old callers that send no list see this refusal and nothing is changed. code replacement_second_confirmation_required (added 1.17.12) means the list was right but the request did not carry confirm_replacement_switch: true while enabling this module would switch off its replacement; the answer carries detail (plain English, naming the replacement and saying it will be switched off), code, will_disable and module (the id being enabled). Old callers that send no flag see this refusal and nothing is changed. Since 1.17.14 (CQ35) the replacement_second_confirmation_required answer also carries dependants, [{replacement, modules[]}]: the enabled modules that name the replacement directly. It is a warning in the same two-step confirmation. replacement_has_dependants no longer refuses, and nothing cascades. code replacement_hand_back_confirmation_required (added 1.17.14, CQ34) means disabling a replacement would leave a replaced module off because it cannot be enabled, and the request did not carry confirm_without_hand_back: true; the answer carries detail (plain English), code, module, will_enable (the modules that can come back) and hand_back_unavailable ([{module, reasons[], required_modules[]}]). Old callers that send no flag see this refusal and nothing is queued. Until 1.17.14 the same disable was refused with no code (hand_back_blocked)",
            },
            "notes": [
                "Added 1.18.11 (module-facing, Johan, 18 November 2026): a core module cannot be disabled here. Disabling a core module, or any module whose cascade reaches one, is refused with HTTP 400 and code core_module_locked; the answer carries detail (plain English). Nothing is queued, and Core writes one deny audit row (object module, metadata module, action, reason). It is refused again inside the queue function and by the root job helper, so a module backend or a hand-written job file gets the same refusal. It does not apply on a development server (TEC_TAC_ENVIRONMENT=development) or while a premium module honourably replaces the core module (the replacement flow of 1.17.11 to 1.17.15 is unchanged). Enabling is never refused. The status fields are modules[].always_on, lifecycle_locked and lifecycle_lock_reason on GET /api/tfd/modules/v2/. A server owner can still switch a core module off or on from the server with the root-only helper command tec-tac-module-v2-job --server-command (the audit row is written by manage.py tectac_module_state as the Tactical user).",
                "Added 1.17.11 (AD-20): enabling a module with replaces disables the module it replaces in the same job, after the root job helper re-checks the replacement rules from root-owned manifests. The helper refuses anything the operator did not confirm and restores the flags if the runtime sync fails.",
                "Changed 1.17.12: before this, Core wrote a custom:module-replacement-disabled row per disabled module when the job was queued, before anything had changed. The queue-time row is now custom:module-replacement-switch-queued (object the module being enabled or disabled, actor the requesting user, metadata job_id, disable, enable), a request that claims no change. The outcome rows are written by the scheduler tick once the job has finished, with the system service as actor and metadata job_id, requested_by, replacement and replaced: custom:module-replacement-disabled (a module the job disabled), custom:module-replacement-enabled (a replaced module handed back), custom:module-replacement-conflict-resolved (a replacement found enabled next to its replaced module and disabled by the helper) and custom:module-replacement-switch-failed (a failed job that had a planned list; the message says whether the flags were put back or nothing changed, with the stage and error). Each is written once per job, within about a minute of the job finishing, and only for jobs finished in the last 7 days. Nothing in modules/ reads these action names.",
                "Added 1.17.14 (module-facing, Johan CQ34 to CQ36, 9 October 2026): disabling a replacement whose replaced module cannot be enabled warns and continues. The first request is refused with replacement_hand_back_confirmation_required and queues nothing. With confirm_without_hand_back: true the job disables the replacement and hands back only the modules that can come back (the helper still re-checks every rule). The job records hand_back_skipped (the ids left off), the queue-time audit row names what was skipped, and the outcome row says the replaced module stayed off. A deliberate disable always hands back, including a replacement disabled in a cascade; a rollback, a failed job and a reconcile job never do. Core does not offer to install a missing module (the catalogue is not online). A failed module job raises one notice per recipient (source core, level error, client_id module-job-failed:<job id>, action route /modules) for every active superuser and the user who started the job; a failed switch says whether the flags were put back.",
                "Added 1.17.12 (AD-20 hand-back, Johan CQ32 and CQ33): enabling a disabled core or server module whose replacement is enabled switches the replacement off in the same job, after two confirmations in order (disable_replaced, then confirm_replacement_switch: true). The job carries disable_modules and replacement_confirmed. Since 1.17.14 an enabled module that depends on the replacement no longer refuses it: it is listed in the second confirmation (CQ35). Disabling an enabled replacement switches the replaced module back on in the same job (the job carries enable_modules, listed as modules[].will_enable); since 1.17.14 a replaced module that cannot come back is a warning that needs confirm_without_hand_back (CQ34). Dependants of the replaced module stay satisfied throughout and do not block it; dependants of the replacement still need cascade. The root job helper re-checks every rule and both confirmations from root-owned manifests and the root-owned job copy, makes both changes in one state write, and restores both flags (then resyncs) if the runtime sync fails. Old callers that send no list or no second flag get a refusal and nothing changes. The reconcile job (reason replacement_conflict) never hands back.",
            ],
        },
    },
    "/api/tfd/modules/v2/packages/<uuid:upload_id>/install/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with module management permission",
            "request": {
                "kind": "optional: artifact (default) or batch",
                "licence_override_reason": "optional text (added 1.17.58): the same audited licence override as on the inspect route, as a JSON string. Superuser only; 403 licence_override_superuser_required for anyone else, 400 invalid_licence_override_reason when empty, over 500 characters, with a control character or not text. It does not carry over from the stage: the install runs the licence gate again and needs its own reason",
                "order": "optional array of module ids",
                "disable_replaced": "optional array of module ids, added 1.17.11: the list the operator was shown (plan.will_disable from the inspect answer). A fresh install of a module with replaces disables the module it replaces in the same job, so the request must name exactly that list",
            },
            "response": {"202": "the queued job"},
            "errors": {"400": "invalid field or an unsatisfiable plan, or code replacement_confirmation_required (added 1.17.11) with the fresh will_disable when the install would disable modules the request did not name"},
            "notes": ["A single local package that would disable a module is installed by the v2 worker (like a rename), because only the v2 worker disables in the same job. An upgrade of an installed replacement names nothing.", "Added 1.17.58: the licence gate follows the licensing mode as on the inspect route; the 403 licensing_requirement_failed payload gains licensing.enforcement_mode, and a candidate's licensing_status gains enforcement_mode, would_block, audited (log-only) and overridden (an audited override). Additive."],
        },
    },
    "/api/tfd/modules/updates/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with module management permission (core.privileged_operations); anyone else gets 403",
            "response": {
                "updates": "array of {module_id, name, installed_version, available_version, level, repository_id, repository_name, channel, release_notes_url, installable, blocked_reasons[] {code, message}, blocked_reason, source_current}, sorted by module_id: every installed module the Online catalog marks update_available",
                "count": "whole number, len(updates)",
                "installable_count": "whole number, the rows with installable true",
                "levels": "object {major, minor, patch, other}: the count per level. other is any version that is not plain X.Y.Z on both sides (a pre-release, a -N rebuild, build metadata)",
                "availability": "{state, message} from the Online catalog",
                "last_detection": "{at, trigger, updates, current, new} of the last detection run, or null",
                "generated_at": "ISO time the list was built (it is kept for up to 30 seconds per process)",
            },
            "errors": {"403": "no module management permission", "503": "the catalogue could not be read"},
            "notes": [
                "Added 1.17.104 (module automatic updates, phase 1: notify and highlight only; no module calls this route). Read-only and no network call. source_current is true when the release's repository's last sync succeeded; only those releases are announced to superusers as a Core notice (one per module version, never repeated, source core, title 'Module update available') with one custom:update-detected audit row (object_type module_update) when first detected. Detection runs in Celery after a manual sync (the sync routes queue it) and after the daily sync. No email is sent.",
                "Added 1.17.104, additive: a repository index entry may carry release_notes (a link, relative to the index or absolute). Core keeps it as releases[].release_notes_url only when it is https with no credential, query or fragment and at most 500 characters, and never fetches it.",
            ],
        },
    },
    "/api/tfd/modules/updates/count/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with module management permission (core.privileged_operations); anyone else gets 403",
            "response": {"schema": "1", "count": "whole number", "installable_count": "whole number", "levels": "object {major, minor, patch, other}"},
            "errors": {"403": "no module management permission", "503": "the catalogue could not be read"},
            "notes": ["Added 1.17.104: the badge for the Modules menu entry. The same numbers as /api/tfd/modules/updates/."],
        },
    },
    "/api/tfd/modules/catalog/online/stage/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with module management permission",
            "request": {
                "repository_id": "required text",
                "module_id": "required text",
                "version": "optional text",
                "allow_source_change": "optional boolean",
                "licence_override_reason": "optional text (added 1.17.58): the same audited licence override as on the v2 inspect route, as a JSON string. Superuser only; 403 licence_override_superuser_required for anyone else (checked before the package is downloaded), 400 invalid_licence_override_reason when empty, over 500 characters, with a control character or not text. It does not carry over to the install",
            },
            "response": {"201": "the staged package, as the v2 inspect answer"},
            "errors": {"403": "licensing_requirement_failed in enforce when the licence check refuses the module and no valid override was sent (the licensing object names the mode), or an override from a caller who is not a superuser", "400": "invalid field or invalid override reason"},
            "notes": [
                "Added 1.17.58 (additive): the licence gate follows the licensing mode. In log-only (the default) and off a refused module is staged; the download itself was never gated on a licence (1.17.39) and still is not.",
                "Added 1.17.103 (AD-56, AD-58, additive): staging a release of a licensing source writes a strict audit row first (object type licensed_module_release, the release id, never a credential), asks the Licensing module for a short-lived grant, fetches the three returned relative paths from the pinned Licensing Server address with the bearer (in memory only; no redirect is followed), names the file from the validated release.json filename, verifies the SHA-256 and the Ed25519 signature with Core's trusted publisher keys (the catalogue is only a cross-check) and then uses the same staging as an upload with both sidecars. An expired grant gets one new one. A refusal answers 400 with one plain sentence (grant_expired, download_refused, release_not_found, download_failed, verification_failed, release_mismatch, not_in_licence, audit_not_saved, or a Licensing state). Nothing is staged on a failure. The module staged still goes through the install queue and the licence gate above.",
            ],
        },
    },
    "/api/tfd/modules/catalog/online/stage/batch/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with module management permission (core.privileged_operations); anyone else gets 403",
            "request": {
                "items": "required list of 1 to 50 objects {repository_id: required text, module_id: required lower-case module id, version: required text}; a module id may appear once. licence_override_reason, license_override_reason and disable_replaced are refused with 400 (no licence override in a batch)",
            },
            "response": {"201": "one batch, the same shape as the v2 multi-package stage answer: {kind: \"batch\", upload_id, created_at, artifacts, packages, plan}; always a batch, also for one item. Problems of the install plan are in plan.valid and plan.problems, not an error. Install it through POST /api/tfd/modules/v2/packages/<upload_id>/install/ as for any batch"},
            "errors": {"400": "invalid body, or any refusal: one plain sentence starting with the module id (\"<module id>: ...\"); everything already staged by the request is discarded. After 240 seconds: \"The batch took too long to download. Select fewer modules.\"", "403": "no module management permission"},
            "notes": ["Added 1.18.42 (additive). Each item is staged exactly as the single stage route above stages one (same checks, licence audit row, grant, SHA-256, publisher signature, identity check and pinned-repository rule; no source change), one after the other, then written as one batch. Install is unchanged: one job, one Celery restart. The old stage route and its contract text stay as they are."],
        },
    },
    "/api/tfd/modules/catalog/allowed/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations (module management); anyone else gets 403 and no rows",
            "response": {
                "ok": "boolean; true only when Licensing answered ok with a readable list",
                "state": "ok, not_fetched, a Licensing state (not_registered, licence_revoked, licence_expired, licence_grace_expired, licence_refused, channel_not_permitted, plan_*), licensing_unavailable or invalid_response",
                "message": "one plain sentence",
                "modules": "array of {id, name, category (core, server, premium or null), entitled, availability, locked, optional, selected, in_plan, required_by (module ids), notes, category_source, release}; release is null or {release_id, version, channel, dependencies {module id: constraint}}; empty unless state is ok",
                "count": "whole number, len(modules)",
                "plan_state": "valid, expired, none or invalid", "plan_revision": "whole number or null", "channel": "text or null",
                "plan_issued_at": "text or null", "plan_expires_at": "text or null", "fetched_at": "text or null", "from_cache": "boolean", "last_refresh_state": "text or null",
            },
            "errors": {"403": "no module management permission", "502": "Licensing's answer was not in the expected form (state invalid_response)", "503": "the Licensing module is missing, disabled, unhealthy or refused Core (state licensing_unavailable)"},
            "notes": [
                "Added 1.18.10 (module-facing, additive; the first reader is Welcome 1.2.15, no other module calls this route). Core reads the Core-only capability licensing.allowed_modules (AD-56; since 1.18.18 Core requires licensing.allowed_modules >=1.1.0 and calls its Core-only set_selection; a 1.0.0 provider reads as licensing_unavailable) from licensing_catalogue_source.py, the one file Licensing accepts, and answers a whitelisted copy. The release object carries no SHA-256, publisher_id or key_id (Core checks those itself at install). No key, grant, token or Licensing Server address is ever returned. A missing or refusing provider is never an unrestricted list. This GET makes no call to the Licensing Server and installs nothing.",
            ],
        },
    },
    "/api/tfd/modules/catalog/allowed/refresh/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations; audited (action run, object type allowed_modules, object id refresh)",
            "response": {"body": "the same shape as GET /api/tfd/modules/catalog/allowed/; state cached when Licensing refreshed less than a minute ago (modules then hold the saved list)"},
            "errors": {"403": "no module management permission", "502": "invalid_response", "503": "licensing_unavailable"},
            "notes": ["Added 1.18.10 (additive). Licensing asks the Licensing Server at most once a minute. Nothing is installed."],
        },
    },
    "/api/tfd/modules/catalog/allowed/selection/": {
        "PUT": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations; audited (modify on a saved change, deny on a refusal; object type module_selection)",
            "request": {"module_id": "required lower-case module id", "selected": "required boolean"},
            "response": {"200": "{ok, state saved, message, module_id, selected, before, after}: before and after are the lists of deselected premium module ids"},
            "errors": {
                "400": "bad_request: not a valid id or not a boolean",
                "403": "locked: a Core or Server module, an unlicensed module, or no module management permission",
                "404": "unknown_module: the id is not on the allowed list, so nothing can be added",
                "409": "required_by: another selected module needs this one (required_by lists them)",
                "502": "invalid_response", "503": "licensing_unavailable (also when Licensing has no set_selection)",
            },
            "notes": ["Added 1.18.10 (additive). Core refuses before it calls Licensing anything that is not an entitled, optional premium row of the list it just read, then calls Licensing's own set_selection. Deselecting never installs, removes or disables an installed module."],
        },
    },
    "/api/tfd/modules/catalog/online/plan/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations (module management); checked first, anyone else gets 403 and no plan",
            "request": {"modules": "required list of 1 to 50 lower-case module ids; duplicates are dropped, order is kept", "purpose": "optional, \"install\" (default); anything else, including \"upgrade\" (removed in 1.18.42), is 400"},
            "response": {
                "ok": "boolean; true when Core built a plan (blocked modules can still be listed)",
                "state": "ok, or the state of the allowed list when it gave no usable answer (not_fetched, a Licensing state, licensing_unavailable, invalid_response); then there is no plan",
                "message": "one plain sentence", "valid": "boolean; true when none of the requested modules is blocked",
                "requested": "the cleaned ids", "purpose": "install",
                "order": "array of {id, name, version, action (install or replace), current_version, added, added_for, dependencies}; the install order Core's own resolver gives",
                "added_dependencies": "array of {id, version, required_by}: licensed modules added because a requested module needs them",
                "will_disable": "module ids a replacement would disable (empty for licensed releases today)",
                "conflicts": "array of {type, module, dependency, constraint, version, message} the plan could not tie to one module",
                "blocked": "array of {id, code, message, detail}; codes: not_in_allowed_list, not_selected, no_release, not_available, not_in_catalogue_cache, protected, already_installed, older_than_installed, disabled_install, dependency_blocked, plan_conflict, plan_unstable, or a resolver problem type (runtime, category_refused, replacement_conflict, ...)",
                "optional_dependencies": "array of {module, dependency, constraint, installed, satisfied}",
                "plan_state": "text", "plan_revision": "whole number, text or null", "fetched_at": "text or null",
                "checks_deferred": "replacement, rename, signature and licence-in-manifest: they need the package and run at install",
            },
            "errors": {"400": "bad_request: modules is not a list of 1 to 50 valid ids, or purpose is not install", "403": "no module management permission", "502": "invalid_response", "503": "licensing_unavailable"},
            "notes": [
                "1.18.35 (additive): the optional purpose field. Removed in 1.18.42: the field takes only install; use the stage/batch route (POST /api/tfd/modules/catalog/online/stage/batch/) to upgrade several modules.",
                "1.18.38 (upgrade release selection): removed in 1.18.42 together with purpose upgrade; the codes not_installed and other_source are gone. Purpose install is unchanged and still follows the allowed list. A release missing from the saved catalogue of Core is blocked not_in_catalogue_cache.",
                "Added 1.18.19 (module-facing, additive; no module calls this route yet, the first reader is Welcome). Read-only and advisory: it starts no job, fetches no package, makes no network call and writes no audit row. The allowed list is read once through licensing_catalogue_source.py; the release facts the list does not carry come from the saved Licensing catalogue entry with the same module and release id, and a missing entry blocks the module (not_in_catalogue_cache). Every dependency, version, runtime, category, replacement and order rule is the one resolve_install_plan applies to a real install. The install re-checks the signed package and stays authoritative.",
            ],
        },
    },
    "/api/tfd/modules/catalog/online/install/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations (module management); checked first, anyone else gets 403 and no run",
            "request": {"modules": "required list of 1 to 50 lower-case module ids; Core plans again and ignores any order or version from the client. licence_override_reason and disable_replaced are refused with 400", "purpose": "optional, install (default), as on the plan route; upgrade was removed in 1.18.42 and is now 400"},
            "response": {"ok": "boolean", "run_id": "uuid", "status": "running", "purpose": "install (a run file written by 1.18.35 to 1.18.41 may read upgrade)", "started_by": "text", "started_at": "UTC time", "finished_at": "null", "stop_requested": "boolean", "counts": "{pending, downloading, installing, succeeded, failed, skipped, total}", "modules": "array of {id, name, version, action, current_version (1.18.35: the installed version for a replace, else null), state, reason ({code, message} or null), job_id, job_status, job_stage, started_at, ended_at}"},
            "errors": {"400": "bad_request or nothing_to_install (the plan body comes back)", "403": "no module management permission", "409": "run_in_progress with the run_id of the run that is going", "502": "invalid_response", "503": "licensing_unavailable or audit_not_saved"},
            "notes": ["Added 1.18.20 (module-facing, additive; no module calls it yet, the first reader is Welcome 1.2.16). Installs through the same stage and queue calls as the single online install, one module at a time in plan order, by short Celery ticks (task tec_tac.advance_module_install_run, Core-internal). Nothing is removed, uninstalled, enabled or disabled; a module that needs a licence override or a confirmed replacement fails with its sentence.", "1.18.35 (additive): purpose, current_version and correlation. Every audit row of a run (start, each module outcome, end, Stop requested) and the licensed-release grant rows of its modules carry correlation_id equal to the run_id. A failed module does not stop the others; only its dependants are skipped (dependency_failed). Removed in 1.18.42: purpose upgrade and the Module upgrade run started row; the start row reads Module install run started and carries purpose install. Use the stage/batch route to upgrade several modules."],
        },
    },
    "/api/tfd/modules/catalog/online/install/<uuid:run_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations; checked first",
            "response": {"ok": "boolean", "run_id": "uuid", "status": "running, stopping, completed, stopped or interrupted", "purpose": "install (a run file written by 1.18.35 to 1.18.41 may still read upgrade; removed for new runs in 1.18.42)", "started_by": "text", "started_at": "UTC time", "finished_at": "UTC time or null", "stop_requested": "boolean", "counts": "{pending, downloading, installing, succeeded, failed, skipped, total}", "modules": "array of {id, name, version, action, current_version, state, reason, job_id, job_status, job_stage, started_at, ended_at}; no log tail, hash, URL, publisher or key id"},
            "errors": {"403": "no module management permission", "404": "not_found: unknown or malformed run id"},
            "notes": ["Added 1.18.20 (additive). Never starts a module. It reconciles a finished job, queues a tick again when none ran for 30 seconds, and closes a run with no step for 15 minutes and no active job as interrupted."],
        },
    },
    "/api/tfd/modules/catalog/online/install/<uuid:run_id>/stop/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations; checked first",
            "response": {"ok": "boolean", "...": "the same body as the progress route; status is stopping while a module is installing"},
            "errors": {"403": "no module management permission", "404": "not_found", "409": "already_finished", "503": "busy: try again"},
            "notes": ["Added 1.18.20 (additive). The module being installed finishes; no further module starts and the rest end skipped (stopped). A job in flight is never touched."],
        },
    },
    "/api/tfd/modules/v2/packages/inspect/": {
        "POST": {
            "request": {
                "licence_override_reason": "optional text (added 1.17.58): a form field on this multipart route. Plain text of 1 to 500 characters after trimming, no control or invisible characters. Only an effective superuser may send it, and it only matters while the licensing mode is enforce and the licence check refused a module: Core then writes one strict audit row (custom:licence-override, with the reason) and the stage continues. See the notes",
            },
            "notes": [
                "Added 1.17.58 (module-facing, additive): the licence gate follows the licensing mode (GET /api/tfd/system/licensing/). In log-only, the default, and in off, a module whose licence check fails is staged and the answer's licensing_status carries would_block true (log-only) or state not-checked (off); in enforce the stage is refused with 403 {code licensing_requirement_failed, licensing {..., enforcement_mode: enforce}} as before. licence_override_reason from a caller who is not an effective superuser is 403 {code licence_override_superuser_required} plus one Core deny row (object licence_override, no reason text), checked before any package work in every mode. From a superuser an empty, over-long, control-character or non-text value is 400 {code invalid_licence_override_reason}; it is never silently ignored. The override lets one refused module through the licence gate only: signature, trust, compatibility, dependency and replacement checks run exactly as before. If the strict audit row cannot be written the refusal stands. The override does not carry to the install: the install needs its own reason. In log-only and off nothing blocks, so no override row is written.",
                "Since 1.17.11 the install plan carries will_disable (array of module ids) at the top and on each action: the modules a fresh install of a replacement would disable. Show it and send it back as disable_replaced on the install call. The plan stays valid.",
                "Since 1.17.11 a plan problem disabled_dependency is not raised when an honoured replacement stands in for the dependency.",
                "Since 1.17.18 several packages may come with their detached signatures and release metadata. Send them as multipart form fields: packages (repeated), signatures (repeated) and metadata_files (repeated). The old single fields signature and metadata (or release_metadata) still work for one package. Core pairs from the release metadata, never by guessing: metadata.filename must equal an uploaded package name and metadata.signature must equal an uploaded signature name. A package with neither companion stays unsigned and follows the normal unsigned policy. Core refuses with a plain 400, naming the file, when a metadata file matches no uploaded package (a browser-renamed copy such as 'name (1).zip' will not match), a metadata file names a signature that was not uploaded, a signature belongs to no metadata file, or two metadata files are sent for one package. Nothing stays staged when a pairing fails. Trust is still verified for each package at stage time and again when the batch install is queued.",
            ],
        },
    },
    "/api/tfd/modules/v2/jobs/": {
        "query": {"page": "integer >=1", "page_size": "integer 1..100", "status": "optional string", "action": "optional string", "search": "optional string"},
        "response": {"items": "array", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
        "notes": ["Since 1.17.12 a job row carries disabled_modules, enabled_modules and reconciled_modules (arrays of module ids) once the root helper has run it: the modules the job disabled because of a replacement, the replaced modules it switched back on, and the replacements it found enabled next to their replaced module and disabled. Additive: absent on older jobs and on jobs that switched nothing. The request fields (disable_modules, enable_modules, replacement_confirmed) are not exposed."],
    },
    "/api/tfd/modules/v2/jobs/history/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations (the same check as the other module-management routes). 403 without it, no audit row",
            "query": {"page": "integer >=1 (400 when not a whole number or below 1)", "page_size": "integer 1..100, default 50 (a larger value is cut to 100; 400 when not a whole number or below 1)", "module": "optional exact module id; matches any module the job names", "action": "optional string", "status": "optional string", "kind": "optional module | hotfix"},
            "response": {"jobs": "array of rows, newest first", "count": "integer, rows in this page", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
            "row": {"id": "job id", "kind": "module | hotfix", "action": "as stored: install, replace, batch_install, bundle_install, enable, disable, remove, visibility, apply, rollback", "switch": "boolean, true for a replacement switch", "renamed_from": "module id | null", "module_ids": "array of module ids ('batch' is not listed)", "versions": "{module id: version} | null when the job carries none", "requested_by": "string | null", "created_at": "string | null", "started_at": "string | null", "finished_at": "string | null", "status": "string | null", "stage": "string | null", "error": "one short plain sentence, first line only, at most 200 characters, scrubbed | null", "has_log": "boolean", "log_bytes": "integer, size of the log file (0 when there is none)", "disabled_modules": "array", "enabled_modules": "array", "reconciled_modules": "array", "hand_back_skipped": "array"},
            "notes": [
                "Added in 1.17.60. The existing GET /api/tfd/modules/v2/jobs/ is unchanged and still puts log_tail on every row; this route is the one without log text.",
                "No row carries log text, a file path, a package path or hash, or publisher trust. Each row is built from a fixed list of fields.",
                "Rows come from module jobs and hotfix jobs together. A job record that cannot be read is skipped. Finished job records are removed after MODULE_JOB_RETENTION_DAYS (180) days; see docs/module-job-logs.md.",
            ],
        },
    },
    "/api/tfd/modules/v2/jobs/<uuid:job_id>/log/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations. 403 without it, no audit row",
            "query": {"download": "optional; 1 sends the log as a file (Content-Disposition: attachment; filename=module-job-<module>-<action>-<YYYY-MM-DD>.log). Anything else shows it inline"},
            "response": "text/plain; charset=utf-8, the scrubbed log. Headers: X-Content-Type-Options: nosniff, Cache-Control: no-store, X-Tec-Tac-Log-Truncated (true | false), X-Tec-Tac-Log-Bytes (size of the log file on disk), X-Tec-Tac-Log-Kept (all | head-and-tail), and since 1.17.66 on a 200 Access-Control-Expose-Headers: X-Tec-Tac-Log-Truncated, X-Tec-Tac-Log-Bytes, X-Tec-Tac-Log-Kept, Content-Disposition, so a browser on another origin can read them",
            "errors": {"400": "the id is not a canonical lowercase uuid", "403": "no module-management permission", "404": "unknown job, or 'No log was kept for this job.'", "503": "the audit row of this read could not be written, so no log text is sent (strict), or the log could not be read"},
            "audit": "one row per successful read: module core, action view, object type module_job_log, object id the job id, metadata job_id, kind, action, module, bytes, truncated, download. No log text.",
            "notes": [
                "Added in 1.17.60. A log over 5 MB comes back as its first and last 2.5 MB, each cut at a line boundary, with one marker line '[... N bytes were left out of the middle of this log ...]' between them. The headers say so as well.",
                "Secrets are redacted by pattern (private key blocks, Authorization and API-key headers, Bearer, Basic and Token values, URL passwords, password, secret, token and key fields, secret-named paths). A package sha256 after 'sha256=' is kept. Pattern scrubbing cannot be perfect, which is why every read is audited.",
                "The log is plain text. Show it as text, never as HTML.",
            ],
        },
    },
    "/api/tfd/system/updates/jobs/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations. 403 without it, no audit row",
            "query": {"page": "integer >=1 (400 when not a whole number or below 1)", "page_size": "integer 1..100, default 50 (a larger value is cut to 100; 400 when not a whole number or below 1)", "component": "optional framework | ui", "status": "optional string"},
            "response": {"jobs": "array of rows, newest first (finished_at, else created_at)", "count": "integer, rows in this page", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
            "row": {"id": "job id", "status": "queued | running | succeeded | failed", "created_at": "string|null", "started_at": "string|null", "finished_at": "string|null", "stage": "string", "error": "string|null", "error_type": "string|null", "rollback": "object|null: {performed, status: succeeded | failed | warning | not-required, version, error (failed), warning, installer_exit_status and advice (warning, added 1.17.96)}", "action": "string", "component": "framework | ui", "version": "string|null", "installed_version": "string|null, the version that was installed before the update; absent on jobs run by a helper older than 1.17.67", "operation": "string|null", "package_sha256": "string|null", "package_filename": "string|null", "source": "object", "release_trust": "object|null", "requested_by": "string", "source_git": "object|null", "log_bytes": "integer | null, size of the kept log file", "has_log": "boolean"},
            "notes": [
                "Added in 1.17.67 (framework >=1.17.67). Reads the jobs folder and the history folder together, merged by job id (a history row wins). Only the newest 500 files by modification time are read.",
                "Whitelisted fields only. A row carries no log text (use the log route) and no file path: backup_path is left out of this list.",
                "Audit (1.17.67): when an update ends, the Scheduler tick writes one row within about a minute, from the job file: action install (or custom:system-update-failed), object type system_update, object id the component, message 'Update installed successfully 1.17.16 -> 1.17.17' (or 'Update installed successfully to 1.17.17' for a job the older helper ran; 'Update failed 1.17.16 -> 1.17.17. 1.17.16 was restored.'; when the check after the restore reported a warning: '... 1.17.16 was restored; the check after the restore reported a warning, check the server.'), metadata job_id, component, from_version, to_version, operation, result, requested_by, rollback_status (succeeded, failed, warning or not-required). No error text and no path.",
                "Rollback status warning (added 1.17.96, additive): the previous version's files were restored and verified, and only one of the installer's own verification checks reported a failure after the restore (installer exit 79, or the older installer's exit 1 with a known 'verification failed or timed out' line). The job stays status failed with its error; rollback is {performed: true, status: warning, version, warning: the step, installer_exit_status, advice} and the stage is rolled-back. A restore that fails, or any other installer failure, stays status failed. Since 1.17.97 (additive) the warning is for a verification step that TIMED OUT only (exit 79, the VERIFY-FAILED marker and the installer's own 'VERIFY STEP FAILED: <step> (timed out after' line for that step): a check that failed for another reason, and the older installer's exit 1 text, are a failed rollback. The warning record also carries incomplete_stages (helper scripts, timers, service restart), restart (the command to restart the services) and an advice that names what may not have run.",
            ],
        },
    },
    "/api/tfd/system/updates/jobs/<uuid:job_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations. 403 without it",
            "response": "The row of the list above plus backup_path and log_tail (the last 200 log lines, each cut at 2000 characters, added 1.17.96; it was 80).",
            "notes": [
                "Since 1.17.67 a job that is no longer in the jobs folder is read from history instead of answering 404, and the answer carries the additive keys log_bytes (integer | null) and has_log (boolean). Every earlier key is unchanged.",
            ],
        },
    },
    "/api/tfd/system/updates/jobs/<uuid:job_id>/log/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations. 403 without it, no audit row",
            "query": {"download": "optional; 1 sends the log as a file (Content-Disposition: attachment; filename=system-update-<component>-<YYYY-MM-DD>.log). Anything else shows it inline"},
            "response": "text/plain; charset=utf-8, the scrubbed log. The same headers as GET /api/tfd/modules/v2/jobs/<uuid:job_id>/log/: X-Content-Type-Options: nosniff, Cache-Control: no-store, X-Tec-Tac-Log-Truncated, X-Tec-Tac-Log-Bytes, X-Tec-Tac-Log-Kept and, on a 200, Access-Control-Expose-Headers",
            "errors": {"400": "the id is not a canonical lowercase uuid", "403": "no module-management permission", "404": "job_not_found (unknown or unreadable job) or no_log", "503": "the audit row of this read could not be written, so no log text is sent (strict), or the log could not be read"},
            "audit": "one row per successful read: module core, action view, object type system_update_job_log, object id the job id, metadata job_id, component, bytes, truncated, download. No log text.",
            "notes": [
                "Added in 1.17.67 (framework >=1.17.67; UI 0.12.119 request). The job is found in the jobs folder, then in history. Same scrub, same 5 MB head-and-tail cap and same plain-text rule as the module job log.",
            ],
        },
    },
    "/api/tfd/system/sandbox/status/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.sandbox.view (an effective superuser passes, AD-10)",
            "response": "the same answer as tec_tac.sandbox.status(live=True): {enabled, ready, active, reason, systemd_version, address_filter_ok, dns_ok, network_private_ok, egress_ok, selftest_at, slots_total, slots_used, canary_ok, canary_at, runners: [{id, owner, version, runtime_verified}]}. No secret, no path, no environment value.",
            "errors": {"403": "no core.sandbox.view"},
            "notes": [
                "Added in 1.17.118 (framework >=1.17.118). The plan named /api/tfd/core/sandbox/status/; every Core system route sits under system/, so the route is system/sandbox/status/. The capability core.sandbox was 1.0.0 then.",
                "Added in 1.18.25 text only; the keys exist since 1.18.24: network_private_ok (a run has its own, empty network space) and egress_ok (the egress proxy resolves names and opens a tunnel). No route, permission, key or value changed.",
                "Changed in 1.18.27, additive: the key active (enabled and ready, and since 1.18.28 canary_ok) is new. enabled is True since 1.18.28. The capability core.sandbox is 1.1.0.",
            ],
        },
    },
    "/api/tfd/system/sandbox/runs/<str:run_id>/cancel/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with core.sandbox.manage (an effective superuser passes, AD-10)",
            "response": "202 {run_id, cancelled: true}",
            "errors": {"400": "run_id is not 32 lowercase hexadecimal characters", "403": "no core.sandbox.manage", "404": "runner_unknown: that run is not running (the helper stops only a unit it started)", "409": "sandbox_disabled: the kill switch constant is forced off (it is True since 1.18.28)", "502": "the helper could not be asked"},
            "audit": "one row per cancel: module core, action custom:sandbox-run-cancelled, object type sandbox_run, object id the run id, metadata event sandbox.run.cancelled, run_id, by person. Never the output.",
            "notes": [
                "Added in 1.17.118 (framework >=1.17.118). Since 1.18.28 the kill switch is on. A cancel is not gated by readiness: it always reaches the helper, which stops only a unit it started. 409 sandbox_disabled is returned only if the constant is forced False.",
            ],
        },
    },
    "/api/tfd/system/maintenance/jobs/<uuid:job_id>/log/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with core.privileged_operations, and the permission of the job's action when it declares one. A job the caller may not see answers the same 404 as an unknown job",
            "query": {"download": "optional; 1 sends a file (Content-Disposition: attachment; filename=server-maintenance-<action>-<YYYY-MM-DD>.log)", "part": "optional all (default) | log | stdout | stderr. all is three headed sections ('== log ==', '== stdout ==', '== stderr ==') in one text; a file that does not exist is left out"},
            "response": "text/plain; charset=utf-8, scrubbed. The same headers as the module job log route. The 5 MB cap is shared between the non-empty parts.",
            "errors": {"400": "bad id (invalid_job_id) or bad part (invalid_part)", "403": "no core.privileged_operations", "404": "job_not_found (unknown, or hidden by the action's permission) or no_log", "503": "the audit row could not be written (strict), or the log could not be read"},
            "audit": "one row per successful read: module core, action view, object type server_maintenance_job_log, object id the job id, metadata job_id, action, part, bytes, truncated, download. No log text.",
            "notes": [
                "Added in 1.17.67 (framework >=1.17.67; UI 0.12.119 request). The job's own sensitive parameter values are removed before the usual scrub. The capability core.server_maintenance stays 1.1.0: this route adds no operation a module calls.",
            ],
        },
    },
    "/api/tfd/session/audit/": {
        "query": {"page": "integer >=1", "page_size": "integer 1..100", "username": "optional string", "event_type": "optional string"},
        "response": {"items": "array", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
    },
    "/api/tfd/access/sessions/": {
        "query": {"page": "integer >=1", "page_size": "integer 1..100", "search": "optional username/IP string"},
        "response": {"items": "array", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
    },
    "/api/tfd/session/theme/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; reads only the caller's own current session",
            "response": {"theme": "null | dark | light | high-contrast"},
        },
        "PUT": {
            "authorization": "authenticated Tec-Tac session; changes only the caller's own current session row",
            "request": {"theme": "required text, one of dark, light, high-contrast (the values of the saved preference's appearance.theme). A boolean, a number, null and any other text are refused with 400; so is any other body key"},
            "response": {"theme": "the theme now held"},
            "notes": [
                "Added in 1.17.24 (CO9). The theme is held for this sign-in only. It is never written to the saved preference (PUT /api/tfd/ui/preferences/ is unchanged, and a theme put there still works), and it dies with the session, so the next user starts clean: a new sign-in is a new session row.",
                "Not audited: a display choice, not a security event. GET /api/tfd/ui/context/ carries it as session_theme.",
            ],
            "errors": {"400": "body is not an object with only theme, or the theme is not one of the three", "401": "not signed in"},
        },
        "DELETE": {
            "authorization": "authenticated Tec-Tac session; the caller's own current session row",
            "response": {"theme": None},
            "notes": ["Clears the choice for this session. Idempotent."],
        },
    },
    "/api/tfd/access/sessions/revoke-all/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session; effective superuser only (Django is_superuser, the ROOT_USER or a role with is_superuser). An account administrator with only can_manage_accounts gets 403",
            "request": {
                "reason": "optional text, at most 255 characters (longer text is cut). Default administrator-request",
                "include_current": "optional boolean, default true (1.17.25, CQ76): the caller's own session and token end too. false keeps the caller's own session: its token is not deleted and its trust row is not revoked",
            },
            "response": {
                "revoked_tokens": "integer: Tactical Knox tokens deleted, all users, protected accounts included",
                "revoked_sessions": "integer: Tec-Tac session trust rows revoked",
                "users": "integer: distinct users whose tokens were deleted",
                "current_kept": "boolean: true only when the caller's own token and trust row were both spared (never just because include_current is false). False when the caller was signed out",
            },
            "notes": [
                "Added in 1.17.24 (CO17). Core takes no typed confirmation and no confirmation field: the UI asks one Yes or No (AD-27). Changed in 1.17.25 (CQ76): include_current defaults to true, so a caller who relied on the 1.17.24 default must now send include_current false.",
                "Runs in one transaction. It writes one session audit event (all_login_sessions_revoked, counts only, never a token or digest) and one strict Core audit row (action custom:revoke-all-sessions, object_type login_sessions, counts only). A failed audit write rolls everything back.",
                "A refusal writes one best-effort Core deny row. The per-user and per-token revoke routes are unchanged.",
            ],
            "errors": {"400": "include_current is not a boolean, or reason is not text", "401": "not signed in", "403": "the caller is not an effective superuser"},
        },
    },
    "/api/tfd/scheduler/event-jobs/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with server-maintenance authority (the same as scheduler/health/)",
            "response": {
                "jobs": "array of {module_id, job_id, label, registered, pending, running, oldest_pending_age_seconds, published, duplicate, dropped, succeeded, failed, expired, skipped, last_failure_at, last_error, max_backlog}",
                "totals": "sums of the counts",
                "limits": "Core's minimum, default and maximum of each registration limit",
            },
            "notes": [
                "Added in 1.17.45 (core.event_jobs 1.0.0). Counts, ages and the last error text only: never a payload, a key or a row id.",
                "registered is true when this process has the job registered; a job of a module that is disabled still lists its counts.",
            ],
            "errors": {"401": "not signed in", "403": "the caller lacks server-maintenance authority"},
        },
    },
    "/api/tfd/scheduler/system-actions/confirmation/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session. The person is the signed-in user; every creation-time check runs for that person",
            "body": {
                "action_id": "a registered Scheduler action id that is also a declared system action",
                "targets": "the schedule's targets object, as sent to POST /api/tfd/scheduler/schedules/",
                "parameters": "the schedule's parameters object; the confirmed values of a system action sit under system_action_parameters",
                "when": "the timing fields (schedule_type, run_at, run_time, weekdays, day_of_month, month_week, month_weekday, interval_seconds, timezone); {schedule_type: once, run_at: now} for a one-off run",
            },
            "response": {"required": "boolean; false for an action that is not a declared system action (nothing else is set)", "text": "the plain Yes or No text", "confirmation_id": "signed id, valid for expires_in seconds", "total": "endpoints", "groups": "number of groups of at most 2000", "expires_in": "seconds"},
            "errors": {"400": "unknown action", "401": "not signed in", "403": "a creation-time check refused (reason: not_permitted, out_of_scope, targets_unresolved, agent_count, bad_parameters, module_disabled, replacement_not_honoured, owner_inactive, unknown_action, function_unavailable)"},
            "notes": [
                "Added in Core 1.17.66 (core.system_actions 1.1.0). The UI shows text in its plain Yes or No dialog and sends the id back as confirmation_id in the body of POST /api/tfd/scheduler/schedules/ or PATCH /api/tfd/scheduler/schedules/<id>/. A create or edit of a declared system action without a valid id is refused with 403 reason confirmation_required or confirmation_invalid.",
                "Since 1.17.68 (additive, no new route): POST /api/tfd/scheduler/schedules/ stores the creator's Tactical scope and role flags on the schedule, and PATCH stores the editor's when the owner edits. When a person other than the owner changes an edit field (the action, targets, parameters or timing) or switches the schedule on, ownership moves to that person if their own Tactical scope covers every target (no manager bypass); otherwise PATCH answers 403 reason takeover_out_of_scope with the plain text 'You cannot take over this schedule: some of its targets are outside your Tactical scope.' and changes nothing. A rename and switching a schedule off move nothing. A move writes the usual strict audit row (or one modify row) with owner_changed_from, owner_changed_to and previous_confirmed_by. A module-owned target type with a registered resolver is judged by the endpoints it names instead of 'unrestricted scope only'.",
                "The id binds the person, the action, the targets, the parameters and the timing. It is not stored and it does not prove that the button was pressed. A change to the name or to the policies of a schedule that is already on does not need one.",
                "A refusal writes one deny audit row (reason code, no endpoint ids). An allowed create or edit writes one strict audit row with creator, confirmer, schedule, total_agents, groups and when.",
            ],
        },
    },
    "/api/tfd/scheduler/orphaned/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with the Scheduler manager right (superuser, or the server-maintenance role flag)",
            "response": {
                "modules": "array of {module_id, label ('Owner module not installed'), count, enabled_count, schedules: [{id, name, action_id, owner_key, owner_type, enabled}]}, only the rows inside the caller's target scope",
                "count": "integer: modules",
                "out_of_scope": "integer: orphaned schedules left out because their targets are outside the caller's scope",
                "registry_unreadable": "boolean: true when the module registry cannot be read (nothing is listed and nothing destructive is offered)",
            },
            "notes": ["Added in Core 1.17.97. A schedule is orphaned when its owner module (a module-owned schedule) or its action's module (a user schedule) is not installed. Core's own ids and legacy plugins are never orphaned."],
            "errors": {"401": "not signed in", "403": "the caller is not a Scheduler manager"},
        },
    },
    "/api/tfd/scheduler/orphaned/<id>/disable/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with the Scheduler manager right",
            "response": {"module_id": "string", "count": "integer: 1", "schedule_id": "string", "mode": "disable", "skipped_out_of_scope": "integer: 0"},
            "notes": ["Added in Core 1.17.97. Switches one orphaned schedule off (enabled false). One strict audit row (action disable) names the owner module, the owner key and the schedule id. If the row cannot be written nothing changes."],
            "errors": {"403": "not a Scheduler manager, or the schedule's targets are outside the caller's Tactical scope", "404": "no such schedule", "409": "owner_module_installed (the module is installed, or the registry cannot be read) or active_runs (a queued or running run; there is no force)", "503": "audit_unavailable"},
        },
    },
    "/api/tfd/scheduler/orphaned/<id>/": {
        "DELETE": {
            "authorization": "authenticated Tec-Tac session with the Scheduler manager right",
            "response": {"module_id": "string", "count": "integer: 1", "schedule_id": "string", "mode": "remove", "skipped_out_of_scope": "integer: 0"},
            "notes": ["Added in Core 1.17.97. Removes one orphaned schedule. A module-owned schedule is remembered (reconcile_schedule without a person's request will not bring it back; scheduler.removed_owned_schedule says so). One strict audit row (action delete) with the earlier schedule. Same refusals as disable."],
            "errors": {"403": "not a Scheduler manager, or out of the caller's Tactical scope", "404": "no such schedule", "409": "owner_module_installed or active_runs", "503": "audit_unavailable"},
        },
    },
    "/api/tfd/scheduler/orphaned/modules/<module_id>/disable/": {
        "POST": {
            "authorization": "authenticated Tec-Tac session with the Scheduler manager right",
            "body": {"confirm": "boolean, must be true: the UI asks one plain Yes or No first"},
            "response": {"module_id": "string", "count": "integer: schedules switched off", "mode": "disable", "skipped_out_of_scope": "integer"},
            "notes": ["Added in Core 1.17.97. Switches off every orphaned schedule of that module that is on. One strict audit row (object type scheduler_module) with the count and the ids. A row outside the caller's target scope is skipped and counted. One schedule with a queued or running run stops the whole call (409 active_runs)."],
            "errors": {"400": "confirmation_required", "403": "not a Scheduler manager", "404": "no schedule of that module", "409": "owner_module_installed or active_runs", "503": "audit_unavailable"},
        },
    },
    "/api/tfd/scheduler/orphaned/modules/<module_id>/": {
        "DELETE": {
            "authorization": "authenticated Tec-Tac session with the Scheduler manager right",
            "body": {"confirm": "boolean, must be true"},
            "response": {"module_id": "string", "count": "integer: schedules removed", "mode": "remove", "skipped_out_of_scope": "integer"},
            "notes": ["Added in Core 1.17.97. Removes every orphaned schedule of that module (each module-owned one is remembered). One strict audit row with the count and the ids. Same refusals as the bulk disable."],
            "errors": {"400": "confirmation_required", "403": "not a Scheduler manager", "404": "no schedule of that module", "409": "owner_module_installed or active_runs", "503": "audit_unavailable"},
        },
    },
    "/api/tfd/scheduler/runs/": {
        "query": {"page": "integer >=1", "page_size": "integer 1..100", "status": "optional string", "search": "optional string"},
        "response": {"items": "array", "total": "integer", "page": "integer", "page_size": "integer", "pages": "integer", "next_page": "integer|null", "previous_page": "integer|null"},
    },
    "/api/tfd/access/sso-origin/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session whose role may list accounts (the people who see the SSO panel)",
            "response": {
                "status": "pass, warning or unknown",
                "ui_origin": "the origin the Tec-Tac UI is served from (the request Origin, else the Referer, else console_ui_url), or null",
                "trusted_origin": "the first origin Tactical trusts (what Tactical's own sign-in follows), or null",
                "trusted_origins": "list of Tactical's CSRF-trusted origins (CORS_ORIGIN_WHITELIST[0] when a 1.5.2 server has no CSRF list)",
                "summary": "one plain sentence; on a warning: SSO sign-in will fail: put <origin> first in CORS_ORIGIN_WHITELIST in local_settings.py and restart Tactical.",
                "fix": "a note that Tactical keeps one trusted frontend, or null",
            },
            "errors": {"403": "the role may not list accounts"},
            "notes": [
                "Core 1.18.62, additive and read-only. A warning aid only: the origin is normalised, never stored and never a trust decision. Core never edits local_settings.py.",
                "Also shown as the system health check core.sso.ui_origin.",
            ],
        },
    },
    "/api/tfd/access/security-policy/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session with account-security administration permission",
            "response": {
                "policy": {
                    "schema": "integer policy schema version",
                    "protect_superuser_accounts": "boolean",
                    "updated_at": "UTC timestamp",
                    "updated_by": "actor username",
                },
                "can_change": "boolean; true only for an effective superuser",
            },
            "errors": {
                "403": "account-security administration permission denied",
                "500": "root-owned policy could not be read",
            },
        },
        "PUT": {
            "authorization": "effective Tactical superuser",
            "request": {"protect_superuser_accounts": "boolean"},
            "response": {
                "policy": {
                    "schema": "integer policy schema version",
                    "protect_superuser_accounts": "boolean",
                    "updated_at": "UTC timestamp",
                    "updated_by": "actor username",
                },
                "can_change": True,
            },
            "errors": {
                "400": "missing/invalid boolean or privileged policy helper validation failure",
                "403": "effective-superuser authority required",
                "500": "strict Core audit failed and the requested policy change was rolled back/fail-closed",
            },
        },
    },
    "/api/tfd/system/backups/restore/": {
        "GET": {
            "authorization": "effective Tactical superuser with a valid Tec-Tac session",
            "response": {"destinations": "array of server-registered backup destinations; browser cannot supply arbitrary destination configuration"},
            "errors": {"403": "effective-superuser authority required"},
        },
        "POST": {
            "authorization": "effective Tactical superuser with a valid Tec-Tac session",
            "request": {
                "action": "list|validate|restore",
                "destination_ids": "list action: array of registered destination ids",
                "backup_ref": "validate/restore: selected backup reference",
                "destination_id": "validate/restore: registered destination id",
                "restore_mode": "full|tactical|tec_tac",
                "validation_job_id": "restore only: successful matching validation job id",
                "overrides": "validate: array of check ids; restore: object mapping check ids to audit ids",
                "confirmed": "restore only: literal true",
            },
            "response": {"job_id": "UUID", "status": "queued/dispatched job state"},
            "errors": {
                "400": "invalid action/input, missing explicit confirmation, or validation mismatch",
                "403": "effective-superuser authority required",
            },
        },
    },
    "/api/tfd/system/backups/restore/jobs/<uuid:job_id>/": {
        "GET": {
            "authorization": "effective Tactical superuser with a valid Tec-Tac session",
            "response": {
                "job": {
                    "job_id": "UUID",
                    "action": "list_registered_backups|validate_registered_restore|restore_registered_backup",
                    "status": "queued|dispatched|running|succeeded|failed",
                    "request": "sanitized job request metadata",
                    "result": "operation result; validation includes recovery signer/source identity and version_transition",
                    "error": "sanitized error text when failed",
                }
            },
            "errors": {"403": "effective-superuser authority required or job is not a native Backup & Restore UI job"},
        },
    },
    "/api/tfd/system/updates/trust-policy/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session",
            "response": {
                "minimum_level": "unsigned|signed_development|signed_production|secure_signed",
                "minimum_label": "display label for the current floor",
                "levels": "ordered trust-level metadata",
                "environment": "production|development",
                "help_article": "core.trust-policy",
                "help_url": "compatible help URL",
            },
        },
        "PUT": {
            "authorization": "authenticated Tec-Tac session with trust-policy authority",
            "request": {"minimum_level": "unsigned|signed_development|signed_production|secure_signed"},
            "responses": {
                "applied": {
                    "shape": "effective trust-policy object",
                    "meaning": "requested level was applied through the privileged helper",
                },
                "console_required": {
                    "status": "console_required",
                    "requested_level": "requested lower trust level",
                    "environment": "production|development",
                    "command": "root-console command that must be run explicitly",
                    "help_article": "core.trust-policy",
                    "help_url": "compatible help URL",
                },
            },
        },
    },
    "/api/tfd/ui/result-checks/<uuid:check_id>/": {
        "GET": {
            "authorization": "authenticated Tec-Tac session; only the person who started the check (a superuser who did not start it is not an exception)",
            "added": "1.18.44 (core.result_checks 1.0.0)",
            "query": {"page": "positive whole number, default 1", "page_size": "whole number from 1 to 100, default 50"},
            "response": {
                "id": "the check id",
                "label": "the name the module gave the run",
                "status": "open or closed",
                "created_at": "ISO time",
                "closed_at": "ISO time, or null while open",
                "deadline_at": "ISO time",
                "summary": "{total, done, failed, offline, running, no_result}",
                "message": "one sentence: the same text the closing notice carries, or a 'still checking' sentence while open",
                "items": "[{endpoint_id, hostname, state, exit_code}] sorted by hostname then endpoint id, one page",
                "count": "all items of the check",
                "page": "the page returned",
                "page_size": "the page size used",
                "next_page": "the next page number, or null at the end",
            },
            "errors": {"400": "page or page_size is not a valid positive whole number", "404": "{\"detail\": \"Not found.\"}: no such check, a check of another person, a check older than the 30-day retention, or an inactive person; all the same body, so existence is not revealed"},
            "notes": [
                "No output text, no job reference, no reader id and no module id is ever returned. A success body uses message, never detail or error.",
                "The states are running, done, failed, offline and no_result (still running at the deadline). offline is final: an endpoint that comes back later is not followed.",
            ],
        },
    },
}


BROWSER_CONTRACTS = (
    {
        "id": "ui.authenticated.transport",
        "phase": "authenticated",
        "service": "api",
        "operations": ["api", "apiRaw", "apiBlob", "apiText"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Use Core-owned authenticated browser transport without reading Tactical tokens or authentication storage.",
        "details": [
            "Error shape: every error thrown by api, apiRaw, apiBlob, apiText and publicApi carries status, payload and code.",
            "status is 0 when no response arrived, 401 when there is no token, otherwise the HTTP status. For the error-key rejection it is the 2xx status of the response.",
            "payload is the parsed response body. It is null for a 204, for an empty or unparseable body, and when status is 0. The field is payload; there is no body alias.",
            "code is payload.code when that is a string, otherwise null.",
            "api() also throws on any 2xx JSON object with a truthy error or detail key, unless rejectErrorPayload: false is passed. apiRaw, apiBlob and apiText never do.",
            "While signed out the shell refuses the call with status 401 and code signed_out, with no request.",
        ],
    },
    {
        "id": "ui.authenticated.audit",
        "phase": "authenticated",
        "service": "audit",
        "operations": ["record"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-audit.md",
        "purpose": (
            "Write module audit events through Core instead of Tactical AuditLog internals. Permissioned modules need one of their grants. "
            "Since Core 1.16.0 a permissionless module may also post events it declares in its manifest audit_events; "
            "since 1.17.0 the object type may be any lowercase slug. Client, site and agent objects must be inside the signed-in user's scope. "
            "Those rows carry a browser_provenance marker. "
            "Deprecated since Core 1.17.7 for declared events: the path still works and answers with a Deprecation: true header. "
            "An event for a Tactical call moves to a registered Tactical operation, so Core writes the row server-side; "
            "an event for the module's own backend action is written by the module's backend with tec_tac.audit.record; "
            "a browser-only event with no server action has no replacement yet. The permissioned-module path is not deprecated."
        ),
    },
    {
        "id": "ui.authenticated.context-actions",
        "phase": "authenticated",
        "service": "contextActions",
        "operations": ["register", "list", "execute", "clear"],
        "placements": ["client.context-menu", "site.context-menu", "endpoint.context-menu", "alert.context-menu", "patch.context-menu"],
        "context": {
            "client.context-menu": ["resource_type", "resource", "client", "selection"],
            "site.context-menu": ["resource_type", "resource", "site", "client", "selection"],
        },
        "audience": "provider/consumer browser",
        "docs": "tec-tac-ui/docs/context-actions.md",
        "purpose": "Contribute and consume resource actions through stable shared placements without importing provider UI internals.",
        "details": [
            "Since UI 0.12.99 client.context-menu and site.context-menu are also shown in a right-click menu on a client row and on a site row, with the same action context (the browser contextmenu event, so Shift+F10 and the menu key work too). A right-click on a client row selects it. The built-in entries stay first, then a divider, then the contributed actions.",
            "A contributed action runs as the Extensions button runs it. A disabled action shows its reason and does not run. A dangerous action asks the one Yes or No question first. An action the person may not use stays hidden (AD-12).",
        ],
    },
    {
        "id": "ui.authenticated.context-interactions",
        "phase": "authenticated",
        "service": "contextInteractions",
        "operations": ["register", "list", "execute", "clear"],
        "audience": "provider/consumer browser",
        "docs": "tec-tac-ui/docs/context-interactions.md",
        "purpose": "Contribute and consume cross-module drag/drop interactions through shared surfaces.",
    },
    {
        "id": "ui.authenticated.resource-views",
        "phase": "authenticated",
        "service": "resourceViews",
        "operations": ["register", "list", "clear", "gridColumns", "loadGridColumns"],
        "audience": "provider/consumer browser",
        "docs": "tec-tac-ui/docs/module-resource-views.md",
        "purpose": "Render optional module-owned visual contributions on consumer-owned resource placements.",
        "details": [
            "Since UI 0.12.93 one placement takes data instead of a component: endpoint.grid-columns, a column of the Endpoints grid. See 'Grid columns' in tec-tac-ui/docs/module-resource-views.md. A module registers {id, resource: 'endpoint', placement: 'endpoint.grid-columns', label, order, permission, sortable, filterable, cell, load}. load is required at this placement and refused at every other one. cell is an optional badge component. sortable and filterable are strict booleans, default false.",
            "load(agentIds, {resource, placement, context, signal}) returns an object keyed by agent id. It runs once per page with string ids and no duplicates, and an id it was not given is dropped from the answer. The host pages at most 100 ids per call.",
            "A thrown error, a rejection or an answer that is not an object gives the status failed. Hitting the module register time limit (30 seconds by default) gives timeout and aborts signal. The host shows a quiet dash in both cases. Permission is checked when columns are listed and again just before load runs, so a column the user may not see is never called (AD-12).",
            "gridColumns({resource, ids, context}) and loadGridColumns({columns, agentIds, context, signal}) are for the host that draws the grid (Endpoints). gridColumns returns the visible columns, or those named by ids in that order. loadGridColumns returns an object keyed by column id, each value a promise that never rejects and resolves {id, status: 'ready' | 'failed' | 'timeout', values}. A saved view stores only the column id.",
            "Display only. The backend decides every call. Needs UI 0.12.93.",
        ],
    },
    {
        "id": "ui.authenticated.code-editor",
        "phase": "authenticated",
        "service": "codeEditor",
        "operations": ["create", "createModel", "registerCompletionProvider", "registerHoverProvider", "registerDiagnosticsProvider", "languages", "clear"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-code-editor.md",
        "purpose": "Use Core-owned shared editor infrastructure without importing Monaco or Tactical editor internals.",
    },
    {
        "id": "ui.authenticated.dashboard-widgets",
        "phase": "authenticated",
        "service": "dashboardWidgets",
        "operations": ["register", "list", "clear"],
        "audience": "provider/browser",
        "docs": "tec-tac-ui/docs/module-dashboard-widgets.md",
        "purpose": "Contribute module widgets while Core owns dashboard layout, persistence and visibility.",
    },
    {
        "id": "ui.authenticated.quick-actions",
        "phase": "authenticated",
        "service": "quickActions",
        "operations": ["register", "pin", "pinAction", "listPins", "listCatalog", "clear"],
        "audience": "provider/browser",
        "docs": "tec-tac-ui/docs/module-quick-actions.md",
        "purpose": "Expose module-owned operator actions through Core-owned personal Quick Actions.",
    },
    {
        "id": "ui.authenticated.notifications",
        "phase": "authenticated",
        "service": "notifications",
        "operations": ["info", "success", "warning", "error", "show", "dismiss", "clear"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-notifications.md",
        "purpose": "Show bounded in-app operator notices without creating another notification surface.",
        "details": [
            "Nothing shows and nothing is sent while the person is signed out; a module treats status 401 as signed out and stays silent.",
            "While signed out, show, info, success, warning and error return null: no toast and no stored notice (UI 0.12.103).",
        ],
    },
    {
        "id": "ui.authenticated.help",
        "phase": "authenticated",
        "service": "help",
        "operations": ["register", "open", "openContext", "list", "clear"],
        "audience": "provider/browser",
        "docs": "tec-tac-ui/docs/module-help.md",
        "purpose": "Contribute module help articles to the Core Help and Knowledge Base surfaces.",
    },
    {
        "id": "ui.authenticated.header",
        "phase": "authenticated",
        "service": "header",
        "operations": ["register", "list", "clear"],
        "audience": "provider/browser",
        "docs": "tec-tac-ui/docs/module-header.md",
        "purpose": "Contribute compact module-owned components such as an Alerts bell to the Core top bar.",
        "details": [
            "popoverTarget (UI 0.12.101): header.popoverTarget is '#tec-tac-popover-layer'. Use it as the target of a Teleport for a pop-up opened from a header item. The layer is fixed above the top bar and page content, and below the help drawer, shell dialogs, quick actions, toasts and the confirm dialog. It is not rendered in a popup window, which has no header.",
        ],
    },
    {
        "id": "ui.authenticated.module-status",
        "phase": "authenticated",
        "service": "modules",
        "operations": ["list", "get", "has", "isInstalled", "isEnabled", "isActive", "version", "satisfies"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-status.md",
        "purpose": "Inspect installed/enabled module state without additional HTTP calls; backend capability checks remain authoritative.",
        "details": [
            "Each row is {id, version, installed, enabled, active, legacy, replaces}. replaces (needs Core 1.17.11) is the id of the core or server module the module declares it replaces in its manifest, or null.",
            "replaces is the declared value, not the honoured one. Core's executor still re-checks honouring on every call.",
            "A replacement that is enabled next to the module it replaces is reported with enabled false and active false (1.17.11): Core does not load its backend, so the UI must not load it either.",
        ],
    },
    {
        "id": "ui.authenticated.runtime-context",
        "phase": "authenticated",
        "service": "context / state.context",
        "operations": ["read", "locale", "timeZone", "dateTimeFormat", "tactical_ui.agent_dblclick_action", "tactical_ui.url_action_id", "tactical_ui.can_run_url_actions", "tactical_ui.dark_mode", "tactical_ui.show_community_scripts", "tactical_ui.clear_search_when_switching", "tactical_ui.default_agent_tbl_tab", "tactical_ui.client_tree_sort", "tactical_ui.client_tree_splitter", "tactical_ui.loading_bar_color", "tactical_ui.dash_info_color", "tactical_ui.dash_positive_color", "tactical_ui.dash_negative_color", "tactical_ui.dash_warning_color", "tactical_ui.date_format", "tactical_web_ui.installed", "tactical_web_ui.url", "server_url", "module_register_timeout_seconds", "system_name", "user.id", "user.superuser", "tactical_permissions.<flag>", "tactical_scope.mode", "tactical_scope.unrestricted", "tactical_scope.whole_client_count", "tactical_scope.site_count"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Read the Core-provided authenticated register(context).context object (also available as state.context), including permissions, preferences, authoritative locale/time-zone/date-format fields, Tactical UI preferences, and whether the standard Tactical web UI is installed; treat it as read-only state.",
        "details": [
            "tactical_ui (added 1.17.35): the scalars dark_mode, show_community_scripts, clear_search_when_switching (booleans), default_agent_tbl_tab (server, workstation or mixed), client_tree_sort (alphafail or alpha): alphafail is Tactical's 'Move failing clients to the top' and alpha is A to Z. Core publishes the person's setting and, on core.resources client and site records, the failing state (failing_checks, as of Tactical's last periodic refresh). Core never sorts: the ordering and any colour marking is the consumer's, client_tree_splitter (1 to 99), loading_bar_color and the four dash_*_color values (Quasar colour names or # colours), and date_format (a string, or null for the server default). Read-only and additive: the three keys from 1.15.178 are unchanged, and the choice lists are not in the context.",
            "server_url: the Tactical API base without a trailing slash. It is an empty string when unset or not http(s). Read-only.",
            "module_register_timeout_seconds: whole seconds from 5 to 300, default 30. The UI applies it. It covers loading the module's entry file plus its register() call. A module that takes longer is marked failed and the UI carries on.",
            "system_name: string, added in Core 1.17.23. The name an authenticator app shows for this system (default Tec-Tac). Read-only, display only. The set-up answer of POST /api/tfd/auth/totp/enrollment/ carries it as issuer; no unauthenticated read exists.",
            "module_status[].replaces: string or null, added in Core 1.17.11. The core or server module id that module's manifest declares it replaces (AD-20), null for a module that declares none and for a legacy plugin. It is the declared value, not the honoured one. UI 0.12.88 reads it to scope tacticalOperation to the AD-20 module the caller replaces and fails closed when it is absent. Additive: older UI builds ignore it.",
            "module_status[].category, effective_category, category_missing, category_refused and category_warning: added in Core 1.17.13 (AD-21), see docs/module-categories.md. category is the declared value (core, server, premium or test) or null, effective_category is what Core acts on (a missing category is test), category_missing and category_refused are booleans (category_refused means an install is refused, install only since 1.17.14), category_warning is plain English or null. The UI shows them as a badge. Additive: older UI builds ignore them.",
            "tactical_permissions: a plain object of can_* keys with strict boolean values (needs Core 1.17.7). The UI drops any key that does not start with can_ and any value that is not exactly true or false. A missing or non-object value becomes an empty map. Core sends only booleans from tactical_permission_catalog, so the rule is defence in depth. Use hasTacticalPermission(flag) to read it.",
            "user.id (UI 0.12.101): the signed-in person's Tactical user id, which is Tactical's own user primary key. It is a whole number of at least 1. A module uses it as an owner or author id only when it is valid, and otherwise asks the person to sign in again rather than guess one. Read-only.",
            "user.superuser (sent since before 1.17.38, listed in the row from 1.17.39): the effective superuser, a strict boolean. It is true when Tactical's is_superuser or the role's is_superuser is true, and it is not the Tactical flag alone (that is user.tactical_superuser, which this row does not promise). A display hint only: Core and Tactical decide every call (AD-12, AD-35). A module treats a missing or non-boolean value as false (fail closed).",
            "tactical_scope: {mode, unrestricted, whole_client_count, site_count}, the signed-in user's Tactical client and site scope as counts only (Core 1.17.17, read by UI 0.12.93). mode is unrestricted, clients, sites, mixed or none. unrestricted is true only when mode is unrestricted. The counts are whole numbers and there are no id lists. An older Core, a lookup that failed or a value the UI does not recognise becomes {mode: 'none', unrestricted: false, whole_client_count: 0, site_count: 0}. Use tacticalScope() to read it. A display hint only: Tactical and Core decide every call (AD-12).",
        ],
    },
    {
        "id": "ui.authenticated.navigation",
        "phase": "authenticated",
        "service": "addNavigation",
        "operations": ["addNavigation"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Add a left-navigation item with addNavigation(item) from register(context). The item may be gated by permission.",
        "details": [
            "The item may carry one optional permission (a single code) or permissions (a list of codes).",
            "The item is hidden when the user lacks any listed code. Superusers always see it. An item with neither field is shown.",
            "When the backend supplied no context, a gated item is hidden.",
            "This is a display rule only. The backend still refuses what the user may not do.",
            "tacticalPermission (UI 0.12.99): one Tactical flag name, or a list in which every flag must be strictly true in context.tactical_permissions. It is read live, so the item appears or disappears when the role changes. It has no superuser shortcut: Tactical's flags are Tactical's own. Without a backend-supplied context a gated item is hidden. It combines with permission and permissions, and every rule must pass. An item without the field behaves as before. Display only.",
            "addNavigation is refused after the module was abandoned by a failed or timed-out register().",
        ],
    },
    {
        "id": "ui.authenticated.router",
        "phase": "authenticated",
        "service": "router",
        "operations": ["addRoute"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Add module routes through the guarded module router passed to register(context). Other vue-router members pass through unchanged.",
        "details": [
            "addRoute(route) and addRoute(parentName, route) are both guarded.",
            "A route whose path or name another owner already holds is refused.",
            "meta.dynamicModule is set on every route the module adds.",
            "addRoute returns the remover. Core runs the removers when the module is abandoned.",
            "addRoute is refused after the module was abandoned by a failed or timed-out register().",
            "Since UI 0.12.96 the guard refuses a route path or alias that starts with /popup/. The shell owns that prefix and adds the popup address itself for a route with meta.popup. It also refuses an alias that another owner already holds.",
            "Every other vue-router member (for example push, resolve and currentRoute) passes through unchanged.",
        ],
    },
    {
        "id": "ui.authenticated.popup",
        "phase": "authenticated",
        "service": "popupHref",
        "operations": ["popupHref", "route.meta.popup", "route.meta.permission", "route.meta.permissions", "route.meta.popupPublishers"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Open one of the module's own pages in its own window, without the Tec-Tac chrome. Ask for the address with context.popupHref(path) and open the window with your own window.open call. Needs UI 0.12.95; no Core change.",
        "details": [
            "Doc section: Popup mode.",
            "popupHref(path) returns an absolute address of the form https://<host>/tec-tac/#/popup/<module id><path>, or an empty string when it cannot build the address safely.",
            "It refuses a query string, '..', control characters, zero-width characters, and a path that starts with /popup. It always names the calling module, so one module cannot point at another module's window.",
            "It opens nothing. The module keeps its own window.open call and window features.",
            "popupHref is refused after the module was abandoned by a failed or timed-out register(). Public modules (registerPublic) do not get it.",
            "meta.popup: true lets a route open in a popup. A route without it has no popup address, and a popup request for it shows a refusal.",
            "meta.permission (one Tec-Tac code) or meta.permissions (a list) names the codes the person must hold. A superuser passes. Otherwise every code is required. A context that did not come from the backend is denied. The person sees a plain refusal before the component renders. The backend stays the authority (AD-12).",
            "A popup loads only the owning module's bundle and its hard dependencies from tec_tac.json, dependencies first. It does not load public modules, the dashboard, notice polling, header contributions or the register() of any other module.",
            "Refusal texts: 'This page is not available to you.' (module skipped, not installed, disabled, failed to load, or the permission is missing) and 'This page cannot open in its own window.' (the route does not exist or has no meta.popup). Neither makes a request for the module's page.",
            "route.meta.popupPublishers (UI 0.12.97): true, or an array of module ids. It is opt-in per route. The shell reads it from the matched route after the owner registers and before the popup address is replayed, then loads the extra modules, each with its hard dependencies first. It skips modules already loaded, modules with no authenticated entry, modules the person may not use and ids that are not module ids. Extra modules get no popup alias and keep every loader guard. Each extra module costs one more bundle and one more register().",
            "Route-path rule (UI 0.12.97): a route path may use ':name', one optional '(...)' group, and one modifier '?', '*' or '+' right after it. Any other '?', '#', whitespace, '..', backslash, control character or zero-width character gives the route no popup alias. A route path or alias under /popup/ is refused by the router (UI 0.12.96).",
            "Warnings (UI 0.12.97): a route that asks for a popup and cannot get an alias gets a console.warn that names the module, the route path and the reason. A popup address that does not land on a module route after the modules loaded also warns in the console, with the hash, the module id and the parsed path.",
            "forModule(moduleId, { isAbandoned }) on the context action registry (UI 0.12.97): a handler's confirm is refused (it rejects) once the module that owns the action was abandoned after a failed or timed-out register(), the same as register(context).confirm.",
        ],
    },
    {
        "id": "ui.authenticated.confirm",
        "phase": "authenticated",
        "service": "confirm",
        "operations": ["confirm", "contextActions.execute handler argument: confirm"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Ask the person one plain Yes or No question before an action that changes or deletes something, with context.confirm(options). Answers a Promise of true or false. Needs UI 0.12.96; no Core change.",
        "details": [
            "Doc section: confirm(options).",
            "register(context).confirm(options) is bound to the calling module. It is refused after the module was abandoned by a failed or timed-out register().",
            "A context action handler receives the same helper as the confirm key of its argument. The shell's value wins over a confirm key the caller supplied. Every other key passes through untouched.",
            "Options: question (required, text of at most 300 characters), target (at most 200), count (a whole number of 1 or more; any other value is dropped), noun (at most 30, default endpoints), detail (at most 400), danger (only changes how the Yes button looks), yesLabel and noLabel (at most 24 each, default Yes and No).",
            "A missing or empty question rejects with a TypeError. There is no input field: do not ask the person to type a name, a hostname or a number.",
            "Text is shown as text. Control characters and zero-width characters are removed, and a text over its limit is cut.",
            "One dialog shows at a time and requests queue. A module's call shows 'Asked by <module id>', added by the shell.",
            "Display only. The dialog never authorises anything: permissions, scope, caps and audit rows stay as they are.",
        ],
    },
    {
        "id": "ui.authenticated.module-descriptor",
        "phase": "authenticated",
        "service": "modules.json",
        "operations": ["descriptor.dependencies"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Additive descriptor field dependencies in the UI's modules.json: the hard dependency ids of a module, so a popup can load them. Core writes no descriptor itself; this row documents the field only.",
        "details": [
            "Doc section: Popup mode.",
            "dependencies is a list of the hard dependency ids from the module's tec_tac.json, sorted. The UI's scripts/sync-modules.sh writes it.",
            "Older shells ignore the field. A descriptor without it loads the module alone.",
            "Optional dependencies (optional_dependencies) are never loaded in a popup. A module checks modules.isActive(id) and degrades without them.",
        ],
    },
    {
        "id": "ui.authenticated.permissions",
        "phase": "authenticated",
        "service": "hasPermission",
        "operations": ["hasPermission"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Ask whether the signed-in user holds a permission code with hasPermission(code), to show or hide a control.",
        "details": [
            "Returns true for a superuser, or when the code is in the user's effective permission set.",
            "Display only. The backend refuses what the user may not do.",
        ],
    },
    {
        "id": "ui.authenticated.tactical-operation",
        "phase": "authenticated",
        "service": "tacticalOperation",
        "operations": ["tacticalOperation"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Run one declared Tactical operation through Core's server-side executor (AD-19) with tacticalOperation(moduleId, operationId, options), instead of calling Tactical from the browser.",
        "details": [
            "Sends POST /api/tfd/tactical-operations/<moduleId>/<operationId>/ through apiRaw: the JSON {params, body}, or {params, body, query}, or multipart/form-data when a file is given. Needs Core 1.17.7 and UI 0.12.87. The query and file options need Core 1.17.13 and UI 0.12.91.",
            "Both ids must match ^[A-Za-z0-9][A-Za-z0-9_-]*$. params is a plain object of string or number values. body is a plain object.",
            "The options are params, body, query, file and signal. There is no auth option. It never accepts headers or an audit field, so there is no audit option either: Core writes the audit row where the call happens.",
            "query is optional: a flat plain object of at most 16 whitelisted names. Each value is a string or a whole number of at most 512 characters (4096 for a name the operation lists in path_query_params since 1.18.30), with no control characters. Core accepts only the names the operation lists and answers query_field_not_allowed or invalid_query. Without a file, a call with query sends the JSON {params, body, query}; a call without query still sends exactly {params, body}.",
            "file is optional: a File, or a Blob with a non-empty name (at most 255 characters, no control characters). A Blob without a name, a string, an array or a second file is refused before any request. A file named params, body or query is refused in the browser, because those are the text parts. With a file the helper sends multipart/form-data with the text parts params, body and (only when given) query, each the JSON of a plain object, then exactly one file part. The file part is named after the file and carries the same filename, which is what an operation with the upload field {file_name} expects. The helper sets no Content-Type, so the browser writes the boundary.",
            "Size and type: Core checks the file against the operation's own cap and the upload ceiling. The ceiling is 10 MiB by default and a system setting since Core 1.17.14 (tactical_operation_upload_max_mib, 1 to 25 MiB). A web-server body limit still applies. Core answers upload_too_large, upload_type_not_allowed, upload_not_allowed or invalid_upload; these pass through as error.code. The helper covers only operations that declare the upload field {file_name}; an operation with a fixed field name is not covered yet.",
            "The result is {ok, status, data, blob, contentType, contentDisposition, filename, audit, auditRecorded}. audit reads the X-Tec-Tac-Audit response header.",
            "A failure keeps status, payload and code, plus a non-enumerable headers property. Core refusal codes such as tactical_permission_denied and object_not_found pass through unchanged.",
            "What Core checks: the operation is declared by the moduleId in the URL, the signed-in user holds the Tactical permission and the role scope, and the route is owned (AD-19, AD-20). Core cannot tell which module's browser code made the call.",
            "Scoping rule (the contract): a module passes its own id. The helper refuses another module's id unless that module is the AD-20 core module the caller replaces, and it refuses calls after a failed or timed-out register() abandoned the module.",
            "From UI 0.12.88 the shell binds tacticalOperation to the calling module. It refuses another module's id except the AD-20 module the caller replaces, which it reads from descriptor.replaces or from the module's module_status row (module_status[].replaces, needs Core 1.17.11). It refuses every call after a failed or timed-out register(), and it fails closed when the row carries no replaces, so a replacement can then pass only its own id.",
            "From UI 0.12.89 api, apiRaw, apiBlob and apiText refuse a tactical-operations path for an id other than the module's own id or the one it replaces. The replaced id is a snapshot taken before any register() runs. The guard is a helper-level guard, not a sandbox: a module that calls fetch itself is not stopped by it. Core's own checks stay the authority: the operation is declared by the module id in the URL, the user holds the Tactical permission and role scope, the route is owned, and the replacement is honoured. A path hidden behind tab, CR, LF or other control characters is a finding held for the UI.",
            "Public modules (registerPublic) do not get tacticalOperation.",
        ],
    },
    {
        "id": "ui.authenticated.tactical-permissions",
        "phase": "authenticated",
        "service": "hasTacticalPermission",
        "operations": ["hasTacticalPermission"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Ask whether the signed-in user holds one Tactical role flag with hasTacticalPermission(flag), to show or hide a control. Needs Core 1.17.7 and UI 0.12.87.",
        "details": [
            "Returns true only when context.context.tactical_permissions[flag] is exactly true.",
            "Returns false for an unknown flag, a flag that is not a string, an empty map, an older Core and a non-backend context.",
            "Display only. Tactical decides every call (AD-12).",
        ],
    },
    {
        "id": "ui.authenticated.tactical-scope",
        "phase": "authenticated",
        "service": "tacticalScope",
        "operations": ["tacticalScope"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-runtime-api.md",
        "purpose": "Ask which clients and sites the signed-in user's Tactical role covers with tacticalScope(), to say 'you see part of the estate' or to hide a control that needs full scope. Needs Core 1.17.17 and UI 0.12.93.",
        "details": [
            "Documented in the section tacticalScope() of tec-tac-ui/docs/module-runtime-api.md.",
            "Returns a fresh object each call: {mode, unrestricted, whole_client_count, site_count}. mode is unrestricted, clients, sites, mixed or none. unrestricted is true only when mode is unrestricted (a role with no client or site limits, a role superuser or a superuser).",
            "The counts are whole numbers. There are no id lists: Core keeps those.",
            "An older Core, a lookup that failed, a non-backend context and a value the UI does not recognise give {mode: 'none', unrestricted: false, whole_client_count: 0, site_count: 0}, so no null check is needed.",
            "Display only. Tactical and Core decide every call (AD-12). A control for an operation declared caller_scope 'unrestricted' (see the tactical-operations rows) should be hidden when unrestricted is false; Core refuses the call with 403 scope_unrestricted_required anyway.",
            "Public modules (registerPublic) do not get tacticalScope.",
        ],
    },
    {
        "id": "ui.authenticated.websocket",
        "phase": "authenticated",
        "service": "tacticalWebSocket",
        "operations": ["open", "session.start", "session.input", "session.resize", "session.kill", "session.close", "session.on"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-tactical-websocket.md",
        "purpose": "Open one Tactical terminal for the signed-in person with tacticalWebSocket.open(moduleId, kind, {agentId, signal}). The module never holds a Tactical token: Core issues a single-use ticket and the browser opens Core's socket with it. Needs Core 1.17.31 or later and UI 0.12.102 or later.",
        "details": [
            "Session members: start({shell, runAsUser}) sends the start frame (shell at most 260 characters, empty for Tactical's default shell); input(text) sends the data frame (at most 64 KB); resize(rows, cols) (whole numbers from 1 to 1000); kill(); close(). Calls before the session is open throw and send nothing. Tactical's own messages are unchanged (AD-25).",
            "Events, through session.on(event, fn): output (fields output, sessionId, exitCode, done, messageId; from trmmcli.output), error (message, code; from terminal_error, and unknown_action for a bare error frame), info (message, code; from terminal_info) and close (code, reason, message). Frames that are not JSON and frames with an unknown action are ignored. No frame is ever logged.",
            "Close codes: 4401 (reason signin-ended): 'Your terminal session ended. Open the terminal again.' 4003 (reason not-allowed): 'You are not allowed to use the terminal on this endpoint.' 4503 (reason unavailable): 'Tactical's terminal is not available right now. Try again later.' 1000 (reason normal): 'The terminal closed.' Any other code (reason unexpected): 'The terminal connection closed unexpectedly.' A close before the socket opens rejects open() with the same message, and the error carries closeCode.",
            "Ticket route: POST /api/tfd/tactical-websocket/<module_id>/<kind>/tickets/ with the body exactly {agent_id}. The answer is 201 {ticket, path, session_id, expires_in, kind}, where path is exactly /ws/tfd/agent-terminal/<ticket>/. Refusals: 400 invalid_agent_id; 401 authenticated_request_required; 401 tactical_session_required; 403 websocket_owner_required; 403 tactical_permission_denied (the detail names can_use_terminal); 404 object_not_found; 404 websocket_kind_not_found; 429 throttle; 503 websocket_unavailable. Core writes one deny row for each 403 and scope refusal.",
            "A ticket lives 30 seconds and works once. A new one is asked for each terminal tab, and the helper never reuses or retries one. The ticket never appears in an error message, a console line or a stored value.",
            "Bound-module rule: moduleId must be the module's own id, or the core module it replaces under AD-20. Any other id is refused before any request. The api, apiRaw, apiBlob and apiText helpers also refuse a /api/tfd/tactical-websocket/ path for another id.",
            "Public modules (registerPublic) do not get tacticalWebSocket. A module whose register() failed or timed out cannot open a terminal.",
            "At most 8 terminals open or connecting per module; a ninth is refused. Terminals close when the module is cleaned up, when the Tactical session ends and when the page is left. There is no reconnect: a dropped terminal reports close, and a new terminal needs a new ticket.",
            "Display only: hide a Terminal tab with hasTacticalPermission('can_use_terminal'). Core and Tactical decide every call (AD-12).",
            "Core 1.17.34 (AD-35) adds the ticket kind server-terminal for the server web terminal: the body is exactly {}, only the module globalsettings may ask, and only an effective superuser may have it (403 superuser_required; 403 server_terminal_disabled where Tactical's switch is off or can_use_webterm is missing). Its path is /ws/tfd/server-terminal/<ticket>/. Its frames are Tactical's trmmcli.input {data:{input}}, trmmcli.resize {data:{rows, cols}} and trmmcli.disconnect, and it answers trmmcli.output; there is no start frame, the shell starts when the socket is accepted. Close 4502 (audit unavailable, no shell) and 4003 are terminal refusals. UI 0.12.105 or later opens this kind: open('globalsettings', 'server-terminal', {signal}), which refuses agentId before any request, and the ticket path must be exactly /ws/tfd/server-terminal/<ticket>/. session.start() throws and sends nothing. input sends trmmcli.input {data:{input}}, resize sends trmmcli.resize {data:{rows, cols}} and kill sends trmmcli.disconnect. Tactical's answer trmmcli.output {data:{output, messageId}} reaches the output event. Close 4502 (reason audit-unavailable) and 4003 are terminal refusals with no reconnect. The ticket refusals 403 superuser_required and 403 server_terminal_disabled keep error.status and error.code. Only the module's own id may open it: no AD-20 replacement. Needs Core 1.17.34 or later and UI 0.12.105 or later.",
            "Terminal input and resize frames count as session activity (Core 1.17.34, AD-35), so a terminal in use keeps its sign-in alive. Output alone does not. An idle socket, the absolute maximum, a disabled user, a revoked session or a deleted token close 4401. Nothing changes for the helper: the existing close codes and messages apply.",
        ],
    },
    {
        "id": "ui.authenticated.terminal",
        "phase": "authenticated",
        "service": "terminal",
        "operations": [
            "create", "write", "writeln", "clear", "reset", "focus", "blur", "fit", "size", "getText", "getSelection", "hasSelection",
            "copy", "paste", "setTheme", "setOptions", "onInput", "onResize", "dispose",
        ],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-terminal.md",
        "purpose": "Draw a real terminal in the module's own window with context.terminal.create(host, options). The widget is xterm.js, needs no Core API and pairs with ui.authenticated.websocket for a Tactical terminal. Needs UI 0.12.104 or later.",
        "details": [
            "create(host, options) resolves with a handle and rejects with a plain message when it cannot open. The terminal fills the host element you own and keeps it fitted as the window changes. The handle has write, writeln, clear, reset, focus, blur, fit, size, getText, getSelection, hasSelection, copy, paste, setTheme, setOptions, onInput, onResize and dispose.",
            "Options: theme (colour names; each value a # colour of 3, 4, 6 or 8 digits, or an rgb(), rgba(), hsl() or hsla() colour, and any other value is dropped), fontFamily (up to 300 characters, no control characters, none of ; { } < >, no url(), checked), fontSize (whole number 8 to 32, default 14), cursorBlink (default true), scrollback (whole number 0 to 50000, default 50000; a larger value is clamped), convertEol (default true), focus (takes keyboard focus on open, default true), rows and cols (whole numbers 1 to 1000, default 24 and 80, the size until the first fit), ariaLabel (up to 200 characters, control characters removed), onInput(data) and onResize({rows, cols}).",
            "Limits: scrollback 50000 lines at most; 8 live terminals per module, and a ninth create() is refused with a plain message; resize 1 to 1000 rows and 1 to 1000 columns.",
            "Handle rules: write and writeln take text only, drawn as text and never as HTML; any other value throws a plain error. An OSC 8 link from the remote end is shown as text and clicking it does nothing. There is no clipboard addon and no web-links addon, so the remote end cannot read or write the clipboard. Window title changes and window-size requests from the remote end are ignored.",
            "setTheme and setOptions follow the same colour and fontFamily checks; a font change fits the terminal again. copy({selectionOnly}) and paste(text) use the shell's clipboard helper; copy rejects with a plain message where the browser gives no clipboard.",
            "Registered by register(context) only: no registerPublic access, because the public pages are signed out. The scope is bound to the calling module, so no module id is passed and a module cannot open a terminal for another module. The widget needs no Core API.",
            "Pairing with ui.authenticated.websocket: session output is written with write(), and onInput and onResize go to session.input and session.resize. The server terminal (server-terminal, UI 0.12.105) is paired the same way, with no start step.",
        ],
    },
    {
        "id": "ui.authenticated.modulePreferences",
        "phase": "authenticated",
        "service": "modulePreferences",
        "operations": ["get", "getAll", "set", "remove", "flush"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-preferences.md",
        "purpose": "Keep small per-person display choices with context.modulePreferences: get(name, fallback), getAll(), set(name, value), remove(name) and flush(), all async. Core keeps each choice for the one person and one module, so it follows the person to another browser. Needs Core 1.17.35 or later and UI 0.12.106 or later for get, getAll, set and remove; the debounce, flush() and the two refusals below need UI 0.12.108 and Core 1.17.38; the per-caller results of a merged set() and remove() need UI 0.12.109 or later (the earlier helper gave a result of the wrong type).",
        "details": [
            "get(name, fallback) returns the stored value, or fallback when the person has none. getAll() returns a new object of { name: value } for this module. set(name, value) stores one value and returns what Core stored. remove(name) deletes one preference and returns true when Core removed a row. Every call reads from Core: nothing is cached, and nothing is kept in browser storage (no localStorage, sessionStorage or cache).",
            "Debounce (UI 0.12.108): set() and remove() on the same name within 400 ms become one request, which carries the last operation (the last value, or a remove if remove came last). The window restarts with each call, but a write is never held more than 2 seconds from its first call. Each merged call resolves a value of its own type, and the last operation in the window decides it: when the last operation is a set(), every set() resolves the value Core stored and every remove() resolves false (the later set replaced it, so it removed nothing); when the last operation is a remove(), every remove() resolves true or false as Core answered and every set() resolves undefined (it stored nothing). So a merged set() that a later remove() superseded resolves undefined, and a merged remove() that a later set() superseded resolves false. Every merged caller gets the same rejection. Different names are independent. get() and getAll() see a write that has not finished yet, and a waiting remove reads as absent. Validation runs when the call is made, so a refused name or value sends nothing.",
            "flush() (UI 0.12.108): sends every write that is still waiting now, at once, and resolves when they are all done. It does not reject when a write failed: that failure goes to the caller of that write. It is for a module that is leaving its page and wants its last choice saved first.",
            "Own id only: the module id is bound to the loader's descriptor id, so no module id is passed and a module cannot read or change another module's preferences. There is no AD-20 replaced-module exception: a replacement module keeps its own preferences and cannot reach the module it replaces. The api, apiRaw, apiBlob and apiText helpers also refuse a raw path to /api/tfd/module-preferences/ for any other id (the path is decoded first). registerPublic does not get modulePreferences, because a public page has no signed-in person.",
            "Limits, checked in the browser before any request and again by Core: name 1 to 64 characters matching [a-z0-9][a-z0-9._-]{0,63}; value plain JSON (null, booleans, finite numbers, strings, arrays and plain objects), at most 4 KiB when stored and at most 5 levels deep; at most 50 names per module for one person. A bad name gives invalid_name and a bad value gives invalid_value (both status 400, no request).",
            "Refusals from Core: preference_limit (status 400, a 51st name), module_not_found (status 404), and since Core 1.17.38 module_not_allowed (status 403, the person may not use the module) and audit_failed (status 503, the change was not saved and the old value stays; a later get() returns it). From UI 0.12.108 the 403 error carries hideControl: true, so the module hides the control that uses the helper (AD-12). A 401 is treated as signed out (signed_out) and the helper stays silent. Too many writes give 429.",
            "Core 1.17.35 or later and UI 0.12.106 or later. The Python functions of core.module_preferences are a separate contract (Core 1.17.37 adds the verified caller; Core 1.17.38 adds the audit row and the two refusals above).",
        ],
    },
    {
        "id": "ui.authenticated.components",
        "phase": "authenticated",
        "service": "components",
        "operations": ["SearchSelect", "TagEditor", "DataTable", "FormRow", "EditorWindow", "Stepper", "FilterEditor", "FormSaveBar"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-components.md",
        "purpose": "Shared components for a module's own screens, from context.components in register(context): SearchSelect picks one item from a searchable list, TagEditor edits a list of text values, and since UI 0.12.114 DataTable, FormRow, EditorWindow and Stepper draw the board's table, settings row, editor window and step list. Draw them with context.Vue.h(SearchSelect, props) and context.Vue.h(TagEditor, props); the kit components draw the same way. The value stays with the module: each component emits update:modelValue and keeps no value of its own. Needs UI 0.12.111 and Core 1.17.41 or later. Since UI 0.12.116 FilterEditor, the shared filter editor, bound per module.",
        "details": [
            "SearchSelect props: modelValue (the chosen option's value, null for none), options (each { value, label, description, favourite, chip, chipTone, disabled, searchText }), placeholder, inputId, ariaLabel, disabled (default false), clearable (default false), emptyText (default 'No matches. Check the spelling.'), favouriteLabel (default 'Favourites') and allLabel (default 'All'). Events: update:modelValue (the chosen value, or null after clear) and select (the chosen option object, or null after clear), both at the same moment. Server mode props (UI 0.12.112, all off by default): serverSearch, loading, hasMore and selectedLabel (text shown for a chosen value that is not in the loaded rows). Server mode events (UI 0.12.112): search (the typed text, empty when the list opens; server mode only; the module debounces) and more (no payload; server mode only; fires once when the highlight reaches the last row or the list is scrolled to its end while hasMore is true, and not again until options changes or loading returns to false).",
            "SearchSelect server mode (UI 0.12.112): the component skips its own filter and the 300 row cap, shows at most 1000 loaded rows and then the line 'Showing the first 1000 loaded. Keep typing to narrow it.' loading shows one 'Loading...' line, sets aria-busy and hides 'No matches'. Typing never changes modelValue. A static list keeps the local filter and the 300 cap. The new props and events need UI 0.12.112; a picker that does not use them behaves as before.",
            "SearchSelect shows at most 300 rows and then the line 'Showing the first 300. Keep typing to narrow it.' The search matches label, description and searchText, ignoring case. Favourites are grouped first. It has the combobox and listbox roles, with aria-expanded, aria-controls, aria-activedescendant and role option on each row. Keys: ArrowDown and ArrowUp move, Enter chooses, Escape closes the list only, Tab closes and moves on. Disabled rows are skipped and cannot be chosen.",
            "TagEditor props: modelValue (an array of strings, default []), placeholder, ariaLabel, disabled (default false), readonly (default false), maxItems (default 200), maxLength (default 500 characters), commaAdds (default true; a comma adds the typed value), validate(value) (returns '' for a good value or a plain sentence for a bad one). Events: update:modelValue (the new array) and reject ({value, reason}, the plain sentence shown to the person).",
            "TagEditor trims values, ignores empties and duplicates without a message, and strips control characters. A value over maxLength, past maxItems or refused by validate is rejected: the sentence shows under the box, reject fires and the typed text stays in the box. Every label, description and value is shown as text, never as HTML.",
            "Registered by register(context) only: registerPublic gets no components, because a public page has no signed-in person. The components object is frozen. Needs UI 0.12.111 and Core 1.17.41 or later. Documentation only: no endpoint, capability or version moves.",
            "SearchSelect accessibility props (UI 0.12.114, all off by default): required (sets aria-required on the combobox input), invalid (sets aria-invalid and shows the invalid border) and describedBy (sets aria-describedby to one id, or to several ids separated by spaces).",
            "Component kit (UI 0.12.114): DataTable, FormRow, EditorWindow and Stepper join SearchSelect and TagEditor on context.components. Each draws with context.Vue.h(Component, props), keeps no value of its own and shows every label, title and cell as text. They carry the tt-ws work-surface scope, so a module adds nothing for the board's density. No component confirms or discards anything: a module asks one plain Yes or No through context.confirm.",
            "DataTable props: columns ([{ key, label, sortable, align, width }], align left, right or center, at most 40 columns), rows (at most 2000 are drawn), rowKey, selectedKey, sortKey, sortDir (ascending or descending), loading, emptyTitle, emptyText, footer, ariaLabel and cell(row, column). Events: sort (key, dir: ascending, then descending, then null), select (row), rowmenu (row, event) and activate (row).",
            "FormRow props: label, hint, help, error and forId. EditorWindow props: title, dirty, canSave, saving and status. Events: save, discard and close. Stepper props: steps ([{ key, label, state }], state done or error, at most 12 steps), current and ariaLabel. Event: select (key). Needs UI 0.12.114. A module that does not use them behaves as before.",
            "Kit details (UI 0.12.114, added to this row in Core 1.17.51). EditorWindow areas: actions (slot) draws the header buttons, left of the close button; properties (slot) is the left column, left out for a single content area; content (slot, or the default slot) is the main area; footer (slot) holds the footer buttons, left of Discard and Save. FormRow: the control goes in the default slot; the help line has the id forId + '-hint' and the error line the id forId + '-error', so give the control aria-describedby with those two ids. DataTable: a column width is a number with px or %; past 2000 rows the footer says 'Showing the first 2000 rows.'; a cell(row, column) that throws shows an empty cell; keys: Tab reaches the selected row (or the first), ArrowUp and ArrowDown move between rows, Home and End jump to the ends, Enter or Space on a sortable header sorts, Space on a row selects it and Enter activates it. Documentation only: no endpoint, capability or version moves.",
            "UI 0.12.118 props (added to this row in Core 1.17.66; documentation only, all off by default): EditorWindow floating (draws the window fixed over the page as a dialog on layer 1050; it takes the focus when it opens and gives it back to the opener when it closes) and readOnly (hides Save and Discard changes, for a viewer such as a log window; Close and Escape stay), FormRow stacked (puts the label above the control at any width), and TagEditor inputId and describedBy (the id and the aria-describedby of the real text input). Layer order (UI 0.12.118, docs/module-dialogs.md): a floating window sits at 1050, above the resource menu (1000), below module dialogs and the SearchSelect list (1100), the row menu (1150), toasts (1200), the unsaved-changes prompt (1300) and the shell Yes or No confirm (1400). A module that does not pass these props behaves as before.",
            "FilterEditor (UI 0.12.116, added to this row in Core 1.17.53): the shared filter editor, a seventh member of context.components. The first six members are unchanged and keep their places. Props: viewKey (required; a lower-case slug matching ^[a-z0-9][a-z0-9_-]{0,60}$, saved sets are kept per module and view key), modelValue (the current definition { version: 1, match: 'all' or 'any', rules }, or null for no filter) and disabled. Events: update:modelValue (the definition, or null when there are no rules) and apply with the payload { definition, filterSetId }: exactly one of the two is set, and both null means no filter. A module never sends an empty definition, because a filter with no rules matches nothing in Core; null means do not filter.",
            "FilterEditor binding and reads (UI 0.12.116): there is no module id prop. The loader binds each module's own copy to that module's own id, and there is no AD-20 replacement exception: a replacement module registers its own filter fields and gets its own filters. This is not a sandbox: Core, not the editor, decides what a person may read for any module id. The editor reads only GET /api/tfd/filter-sets/fields/, GET /api/tfd/filter-values/ and /api/tfd/filter-sets/ (POST, PUT and DELETE for Only me sets), always with the module's own id, and builds every operator and value picker from Core's answer. registerPublic gets no components. Needs UI 0.12.116 and Core 1.17.50 (core.filter_sets 1.0.0). The guide is tec-tac-ui/docs/module-filters.md; docs above stays the one path tec-tac-ui/docs/module-components.md.",
            "FilterEditor date and number controls (UI 0.12.117): needs UI 0.12.117 and Core 1.17.52 (core.filter_sets 1.1.0). A module declares a date or number field only once UI 0.12.117 is installed. The operators and constraints (integer, minimum, maximum) and relative_units come from the fields answer and are never assumed. A date operator on a single day uses a date box and sends strict YYYY-MM-DD (1970-01-01 to 2100-12-31). A date between sends { from, to }. in_the_last and not_in_the_last send { amount, unit }, with amount a whole number up to the unit's max_amount. A number operator uses a number box and sends a JSON number: no exponent, NaN or infinity, nothing over 10**15, no decimal on an integer field and nothing outside minimum and maximum. A number between sends { from, to } with from <= to. Days are UTC days. A row with no value never matches a positive operator. Documentation only: no endpoint, capability or version moves.",
            "Forms parts (UI 0.13.11, added to this row in Core 1.18.62; documentation only, a copy of tec-tac-ui/docs/module-components.md). FormRow has an optional required prop (default false) that draws a small star after the label with the hidden text \"required\"; a row that shows an error also turns its control border red. FormSaveBar is an eighth member of context.components: one full-width sticky Save bar at the bottom of a tab or page, for a Save that covers more than one card. It hides itself when dirty is false and never confirms or discards by itself: it emits save and discard, and the module asks context.confirm before discarding. Props: label (default Save), dirty (shows the bar), saving (shows Saving and turns the buttons off), canSave (default true; turns Save off), disabledReason (why Save is off, shown as the button title) and summary (the text on the left, for example 2 unsaved changes). context.forms is frozen and has two functions: fieldErrors(error, { fields }) reads a refused save (HTTP 400) and returns { byField, unplaced, summary } (the reason for each field as text, the refused keys with no visible field as [{ field, message }], and one summary sentence or an empty string), and missingRequired(values, names) returns the required names that are blank. fieldErrors reads payload.fields, payload.errors (an object or [{ field, message }]) and the top-level { name: [text] } map, and ignores detail, code, message and non_field_errors. Authenticated modules get context.forms; registerPublic gets neither it nor FormSaveBar. A module on an older UI sees context.forms as undefined, so it checks first. Needs UI 0.13.11. The earlier seven operations and their props are unchanged.",
        ],
    },
    {
        "id": "ui.authenticated.dialogs",
        "phase": "authenticated",
        "service": "dialogs",
        "operations": ["register", "open"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-dialogs.md",
        "purpose": "Open a short task above the page, such as a wizard, an input form or a result, with context.dialogs. register(descriptor) names a dialog and open(id or descriptor) shows it. The shell draws the box and the rules around it; the module draws what goes inside. Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        "details": [
            "register(descriptor) names a dialog and open(id or descriptor) opens a registered one, or one given in the call. open returns a Promise that resolves when the dialog closes.",
            "Descriptor fields: id (required, module-local: letters, digits, _ and -, at most 64 characters, no dot; the full id is <module id>.<id>), title (plain text, at most 200 characters), size ('default' is 520px, 'wide' is 760px), mount(element, {close}) (required; may be async; may return a cleanup function or {unmount}; close() closes at once and does not ask beforeClose) and beforeClose() (optional; false or a rejected Promise keeps the dialog open).",
            "One dialog at a time: a second open is refused with a rejected Error that has status 0 and no code.",
            "Layers: the dialog is at 1100, toasts at 1200, the unsaved-changes prompt at 1300 and the Yes or No confirm at 1400.",
            "Refused in a popup window, while signed out, outside a backend-supplied context, after register() failed or timed out, after the module was unloaded, and for an id the module did not register or that names another module. The shell binds every call to the module's own id.",
            "Mount limit: mount must finish within context.module_register_timeout_seconds, or the dialog shows a plain line with a Close button.",
            "registerPublic gets no dialogs, because a public page has no signed-in person. The shell never runs HTML from a title; the backend still decides every action (AD-12).",
            "Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        ],
    },
    {
        "id": "ui.authenticated.signInLanding",
        "phase": "authenticated",
        "service": "signInLanding",
        "operations": ["register"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-sign-in-landing.md",
        "purpose": "Ask the shell to send a person somewhere after sign-in, such as a first-run setup page, with context.signInLanding.register({id, permission, check}). The module decides whether its page is still needed; the shell only asks, and only at the one moment it is allowed to. Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        "details": [
            "register({id, permission, check}): id is a module-local name (letters, digits, _ and -, at most 64 characters), permission is an optional permission code (the check is called only for a person who has it) and check is required. One registration per module: a second register replaces the first.",
            "check({reason: 'landing', signal, context}) returns nothing, a route path, or {dialog: '<module id>.<dialog id>'}. signal aborts when the person signs out or the session ends. context is the person's shell context.",
            "Shell rules: the check runs on the default landing only (the page opened on / or /dashboards, or with no address). It never runs in a popup window, on a public page, on /sso/callback, or while signed out. Unsaved changes win: the landing is dropped and not retried.",
            "A failure is ignored with one warning: a check that throws, rejects, returns a value the shell cannot use, or does not answer within context.module_register_timeout_seconds is ignored, and the next check still runs.",
            "A route result must be one plain path of the module's own page or one of Core's named pages, and never under /popup/, /public/ or /sso/. A dialog result must start with the module's id and be a dialog the module registered.",
            "One landing per page load: the checks run once, in module load order, and the first check that returns something acts. Disabled, failed or unloaded modules are never called.",
            "registerPublic gets no signInLanding.",
            "Two points are open questions for Johan and are stated here only as built in UI 0.12.112, not as a Core promise: a reload on /dashboards runs the checks again (Q66), and a route may point only at the module's own pages and Core's named pages (Q67).",
            "Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        ],
    },
    {
        "id": "ui.authenticated.rowMenu",
        "phase": "authenticated",
        "service": "rowMenu",
        "operations": ["open", "shouldHandle"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-row-menu.md",
        "purpose": "Show a right-click menu on a module table row without drawing one, with context.rowMenu. The shell places the menu, handles the keys and closes it; the module says what is in it and what each item does. Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        "details": [
            "open({event, element, label, items}) returns true when the menu is shown. event is the contextmenu or keydown event (a key gives no pointer position, so the menu opens under element). element is the row that gets focus back on close. label is the optional accessible name (plain text, at most 80 characters, default 'Actions').",
            "shouldHandle(event) returns false for a right-click on a text field (an input, a textarea, a select or an editable element), which the browser keeps, and true otherwise.",
            "Item fields: id (required; letters, digits and _ - . :, at most 64 characters, unique in the menu), label (required, 80 characters), hint (120), danger, disabled, reason (120, default 'Unavailable for this selection.') and run (required unless disabled).",
            "1 to 40 items; more is a TypeError. A menu with no items, an item without an id or a label, a repeated id, and an enabled item without run are also a TypeError. Labels, hints, reasons and the menu label are plain text only.",
            "Layer 1150: above module dialogs (1100), below toasts (1200), the unsaved-changes prompt (1300) and the Yes or No confirm (1400). One menu at a time: a second open replaces the first.",
            "An error in run() is caught and logged as one warning that names the module. The menu is refused in a popup window, while signed out and outside a signed-in session. After the module is unloaded or fails, open is refused and no item runs.",
            "An action the person may not do is left out of items (AD-12); an action that is allowed but not possible now is disabled with its reason. registerPublic gets no rowMenu.",
            "Needs UI 0.12.112. Documentation only: no endpoint, capability or version moves.",
        ],
    },
    {
        "id": "ui.authenticated.services",
        "phase": "authenticated",
        "service": "services",
        "operations": ["provide", "has", "call", "list"],
        "audience": "provider/consumer browser",
        "docs": "tec-tac-ui/docs/module-services.md",
        "purpose": "Publish a named browser operation with services.provide(name, handler, options) so other modules can call it through services.call(name, args). Services arrived in UI 0.12.101; the one-permission rule needs UI 0.12.102.",
        "details": [
            "provide(name, handler, {label, permission, permissions, tacticalPermission}) returns a remover that removes that service only. The name begins with the provider's module id and a dot, uses letters, digits, '.', '_' and '-', and is at most 120 characters. Another module cannot take a name that is already provided; the same module providing it again replaces it.",
            "Permissions: the provider module's own permissions always apply. permission or permissions can only narrow a service, never widen it. tacticalPermission (one Tactical flag or a list) must be strictly true for each flag. The handler receives (args, {caller}). The shell binds caller to the calling module, so no value in args can change it. caller is a hint for the provider and never authorization.",
            "A service needs at least one permission (UI 0.12.102): the module's permissions, permission or permissions, or tacticalPermission, taken together. A provide with none throws 'Service <name> needs at least one permission: declare one for the module or for this service.' and registers nothing.",
            "Outside a backend-supplied context every service is hidden and a call is refused (AD-12): has() is false, list() is empty and call() refuses with service_denied. A service the person may not use is hidden the same way and does not appear in list().",
            "Calls: has(name) is true only when the provider is loaded and the person passes the checks. call(name, args) checks again at call time and awaits the handler. list() returns {name, label, provider} for each service the person may see. Refusal codes: service_unavailable (no such service) and service_denied (the person may not use it). An error thrown by the handler reaches the caller as 'Service <name> from <provider> failed: <message>'.",
            "Everything a module provides is removed when its register() fails, times out or is abandoned, and an abandoned module cannot provide or call a service. A module switched off while the page is open stops answering at once (UI 0.12.102).",
        ],
    },
    {
        "id": "ui.authenticated.jobs",
        "phase": "authenticated",
        "service": "jobs",
        "operations": ["follow"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/module-job-follow.md",
        "purpose": "Follow a background job through a read route after the person leaves the page.",
        "details": [
            "follow(descriptor) returns {id, cancel()}. The shell polls the read route itself, so the follow keeps running after the person leaves the module's page. The service only reads; the backend decides everything (AD-12). Needs UI 0.12.103.",
            "Descriptor keys: id (a module-local key; a second follow with the same id replaces the first), title, path (a GET read route, called through the module's own guarded api), check(payload) (returns 'success', 'error' or a false value while the job is still running), successMessage, errorMessage and timeoutMessage (each text, or a function of the payload), intervalMs (default 5000, clamped to 2000 to 60000) and timeLimitMs (required, clamped to 10000 to 1800000).",
            "A follow stops at the first finish with one success or error notice, and at the time limit with one timeout notice. cancel(), an unloaded or abandoned module, the end of the session and pagehide stop it silently. A read that fails with status 401 stops it silently. Three failed reads in a row (any other status, or a check that throws) stop it with one error notice.",
            "Notices use dedupeKey job-follow:<id>.",
            "Limits: 10 live follows per module and 50 in all. A further follow throws a plain error.",
            "Refusals: a follow is refused outside a context Core supplied (the same rule as services), while signed out, and for an abandoned or unloaded module. The module id is bound by the shell; an argument cannot name another module.",
            "The read goes through the module's guarded api, so the rule that keeps a module off another module's tactical-operations routes still applies.",
        ],
    },
    {
        "id": "ui.authenticated.styleTokens",
        "phase": "authenticated",
        "service": "styleTokens",
        "operations": ["--text-body", "--text-ws", "--text-sm", "--text-xs", "--cell-y", "--cell-x", "--ctl-y", "--ctl-x", "--radius-control", "--radius-panel", "--label-track-ws", "tt-ws"],
        "audience": "module/browser",
        "docs": "tec-tac-ui/docs/ui-design-standards.md",
        "purpose": "CSS a module's own screens may read since UI 0.12.114: the size, density and radius tokens on :root and the opt-in work-surface scope class tt-ws. They are additive; the older tokens keep their values. Documentation only: no endpoint, capability or version moves.",
        "details": [
            "Tokens on :root: --text-body (Core page text, 15.5px scaled), --text-ws (work-surface text, 12.1px scaled), --text-sm (help lines and small labels, 11px scaled), --text-xs (status lines and footers, 10.5px scaled), --cell-y and --cell-x (table cell padding, 7px and 8px), --ctl-y and --ctl-x (input, select and textarea padding, 6px and 8px), --radius-control (buttons and inputs, 2px), --radius-panel (panels, windows and toasts, 3px) and --label-track-ws (label and header tracking on work surfaces, .08em).",
            "Scaled means calc(Npx * var(--font-scale)), so the person's text-size setting moves it. A module writes every font size through --font-scale or one of these tokens, never a raw px value.",
            "The opt-in scope class tt-ws: inside an element with that class, text, table cells, field labels, inputs, selects, textareas and buttons use the work-surface sizes and padding. Outside tt-ws nothing changes. The module dialog host panel and the four kit components carry tt-ws already.",
            "The older tokens --label, --label-track and --font-scale keep their values. A module does not redefine the tokens or the kit's class names.",
            "Needs UI 0.12.114. registerPublic gets no components. Documentation only: no endpoint, capability or version moves.",
        ],
    },
    {
        "id": "ui.public.sso-providers",
        "phase": "public",
        "service": "ssoProviders",
        "operations": ["register", "list", "begin", "clear"],
        "audience": "provider/public-browser",
        "docs": "tec-tac-ui/docs/module-sso.md",
        "purpose": "Contribute sign-in providers from registerPublic(context) before Tactical authentication exists. Core owns the browser callback and token-completion boundary; public modules only initiate the provider redirect and never receive Tactical credentials or access tokens.",
    },
    {
        "id": "ui.public.module-runtime",
        "phase": "public",
        "service": "registerPublic(context)",
        "operations": ["publicApi", "addPublicRoute", "ssoProviders"],
        "audience": "module/public-browser",
        "docs": "tec-tac-ui/docs/module-sso.md",
        "purpose": "Expose bounded anonymous module routes and public API calls without Tactical credentials or authenticated runtime state. SSO callbacks and Tactical token exchange are reserved to Core and are not exposed through registerPublic(context).",
    },
)

RULES = (
    "Manifest key added in 1.18.70 (additive, AD-90): uninstall_action (extensions only) names ONE of the module's own server_maintenance_actions, as one string <module_id>.<action> (not a list), that Core runs once when the module is uninstalled. It is refused at install unless the action is declared in the same manifest's server_maintenance_actions, the module also declares publisher_permissions server_maintenance.register, the action has no required parameter without a default (it runs with no parameters) and it does not set waits_for_person. Core creates its job when the uninstall is queued, as the person who uninstalls, and the root remove job starts it only after the lifecycle lock is held and the remove checks have passed (1.18.71), who needs only the module-manager permission (core.privileged_operations), not the action's own permission, and even when the module is disabled. The root remove job waits for it to finish before it removes any file, for the action's timeout_seconds plus 120 seconds for the maintenance lock queue (at most 2 hours); on a timeout it cancels the job. It then carries on whatever happened: a refused, failed, timed-out or missing action only adds a warning. Core writes one audit row per such uninstall: action uninstall, object type module, the module id as object, metadata job_id, uninstall_action and result (succeeded, failed, timeout or refused) and, for a result other than succeeded, a plain reason; never a parameter or log text. This changes no capability: core.server_maintenance stays 1.3.0. Changed HTTP (additive): the 202 body of POST /api/tfd/modules/<id>/remove/ and the module job record gain uninstall_action {action, server_job_id, refused_reason, result} and warnings (a list of plain sentences); both are absent when the module declares no uninstall_action. An older Core refuses an unknown manifest key, so a module that declares it must require framework >=1.18.70. Since 1.18.71 the action never runs when the uninstall cannot go on (lock held, hand-back refused, module already gone or the remove job not dispatched): its unstarted job is deleted and result is not_run. An uninstall_action that lists secret_inputs is refused at install, because a root dispatch cannot hand secrets over. A manifest without the key is unchanged and its uninstall takes exactly the earlier path. Read docs/server-maintenance-capability.md, Registering from a module manifest.",
    "Shared helpers (Core 1.18.65, additive, each 1.0.0): core.stored_scope (tec_tac.stored_scope: require_stored_scope, stored_scope_allowed, require_row_in_scope) checks a person may still use the client, site or endpoint a module's own stored row names, with one identical refusal for a missing and an out-of-scope record. core.audit_outcome (tec_tac.audit: record_outcome, audited_change) writes success, refused (deny) and failed (custom:operation-failed) rows; a refusal or failure row survives the rollback of its change, a success row never outlives it. core.job_outcome (tec_tac.job_outcome) names a job's end done, failed or unknown; the Scheduler stores a handler's JobOutcome and never retries it. A module that uses one requires framework >=1.18.65 and feature-detects it with has_capability. See docs/stored-scope.md, docs/audit-outcome.md and docs/job-outcome.md. Core 1.18.67 adds core.user_directory 1.0.1 (tec_tac.user_directory: search_people, get_person, get_people), a read-only people directory for an allow-listed module; people are not client-scoped in Core today. See docs/user-directory.md.",
    "Agent downloads (core.agent_downloads 1.0.0, Core 1.18.37): a module that must hand one of its own files (an agent installer) to one device calls tec_tac.agent_downloads.grant_download(module_id, agent_id=..., path=..., sha256=..., ttl_seconds=600) after has_capability('core.agent_downloads'), requires framework >=1.18.37 and lists the capability under dependencies. The file must sit in the module's own installed folder or /var/lib/tec-tac/<module id>/, with no symlink, up to 100 000 000 bytes; the link lasts 30 to 900 seconds and serves only that device, which proves itself with its agent token and X-Agent-Id. Keep the SHA-256 of each file yourself. Core verifies the caller from the call stack and never knows what the file means.",
    "Public Endpoint Agent installer (core.agent_downloads 1.1.0, Core 1.18.39, AD-74): the one module Core names as publisher (endpoint-agent-management) calls tec_tac.agent_downloads.publish_installer(module_id, path=..., sha256=..., version=...) after has_capability('core.agent_downloads'), requires framework >=1.18.39 and lists the capability under dependencies, to make one .msi file in its own folder the installer that GET /api/tfd/endpoint-agent/<part>/installer.msi serves without sign-in (the fixed address without a part was removed in Core 1.18.61). Only one installer exists at a time; unpublish_installer withdraws it. Core hashes the file once at publish, re-hashes it only when its size or modified time change, and answers 404 on any mismatch or while the publisher module is disabled. Publish and unpublish write strict audit rows; a download writes none. A module that is not the publisher gets denied.",
    "First-install address of the public installer (core.agent_downloads 1.2.0, Core 1.18.60, additive): the publisher calls tec_tac.agent_downloads.installer_address(module_id) and gets https://<host>/api/tfd/endpoint-agent/<part>/installer.msi, where <part> is 32 random URL-safe characters that differ on every server (made on first use, kept in Core's runtime configuration, never logged, audited or returned by a Core route). publish_installer's ok result carries the same address as url. A wrong, short, long or old part answers the same empty 404 as nothing published. A superuser regenerates the part with POST /api/tfd/system/installer-address/regenerate/ ({confirm: true}) and the old address stops at once; the change is audited without the part. Requires framework >=1.18.60. The fixed GET /api/tfd/endpoint-agent/installer.msi was removed in Core 1.18.61 and answers 404; installer_address() is the only way to the address.",
    "Agent API address (core.agent_downloads 1.3.0, Core 1.18.69, additive, framework >=1.18.69): agent_api_address(module_id) -> {outcome, url, host, reason} returns https://<host>, the address agents register at, to the installer publisher only (endpoint-agent-management); it is read only and writes no row. A second installer publisher (unified-agents) and a second public installer route are NOT part of this release: they wait for Johan's signed AD-74 amendment.",
    "Install token for the Tec-Tac Agent (core.tactical_operations 1.19.0, Core 1.18.69, additive, framework >=1.18.69, AD-88): Core opens Tactical's POST agents/installer/ to ONE module, the server module unified-agents, as a named exception beside Licensing's core/codesign. unified-agents declares it from AppConfig.ready() with register_tactical_operation: server_only=True, POST, permissions exactly ['can_install_agents'], body_selector installMethod equals 'manual', scope {site, body:site} and {client, body:client}, a module_permission, and no audit field that reads Tactical's answer. run_tactical_operation checks that the verified calling module is unified-agents (403 operation_caller_not_verified otherwise, a deny row, nothing sent to Tactical); the person's own request is required and Core re-checks can_install_agents and the client and site scope. The answer {cmd, url} holds the install token: Core relays it in memory only and never stores, logs or audits it. Every other module, Agent Management included, is refused this route, and agents/installer/<x>/ stays forbidden.",
    "Client address (core.client_address 1.0.0, Core 1.18.6): a module that needs the person's address for a request uses tec_tac.client_address.client_address(request) after has_capability('core.client_address'), requires framework >=1.18.6 and lists the capability under dependencies. It returns Core's own answer (Core's trusted proxy list, no policy argument); '' means unknown and the module must refuse. A loopback or private-proxy answer means Nginx did not forward the address: do not treat it as the person's address. See docs/client-address.md.",
    "System actions (core.system_actions 1.2.0 since Core 1.17.68, 1.1.0 since Core 1.17.66; first shipped in Core 1.17.61, AD-13): a module that needs Core to run typed Tactical work unattended for a named owner (a scheduled patch scan) lists the action ids in its manifest key `system_actions` (a JSON list of '<module id>.<name>', at most 20, extensions only) and registers each with tec_tac.system_actions.register_system_action from AppConfig.ready(). A manifest with the key needs requires.framework >=1.17.61: an older Core refuses an unknown manifest key. The function table is Core's: winupdate.scan and winupdate.install, Windows Patching's (patching, or the premium module that honourably replaces it; since 1.17.66 install is allowed for the replacement too, with a fixed plain warning, CQ173), and since 1.17.66 scripts.run, Script Execution's. A run of more than 2000 endpoints is split into groups of at most 2000 (CQ178), up to 20 groups. Since 1.17.66 a person who creates or edits a schedule for a system action passes the permission and scope checks and one plain Yes or No at that moment (POST /api/tfd/scheduler/system-actions/confirmation/); a scheduled run is not re-checked against its creator. There is no global off switch: disable the owning module or its schedule to stop a run. Since 1.17.68 (Johan, 21 October 2026): a schedule keeps the scope its person had when they created or last edited it, an unattended run reads that stored scope and not the person's live row (VerifiedSchedulerRun.held_at_creation and resolved_endpoints), and the next person who edits the schedule or profile through reconcile_schedule(confirmed_by_request=...) becomes its owner if their own scope covers every target; a module-owned target type reads as endpoints through the resolver its module registered (register_target_resolver); a module may start another module's scheduled install through a delegation grant a person confirmed once (describe_delegation, register_delegation_grant, issue_delegation_ticket, start_delegated_run), with run_system_action unchanged; and while an honoured replacement of Windows Patching is installed Tactical's own patch policy is switched off (core.patch_lockdown). Since 1.17.70 (CQ203, AD-45, framework >=1.17.70; core.system_actions is 1.3.0 from this release): the table has a second kind of row, a write, for the premium module that is the honoured replacement of Windows Patching. Its first and only row is winupdate.set_action (the approve, ignore or do-nothing decision of one Windows update). The module registers it with dangerous=True and no delegable_to, its manifest lists the action, and it calls run_system_write(context, action_id=, changes=[{update_id, action}]) from its own Scheduler handler; Core reads the endpoint of every update itself, judges that set like agent_ids, writes one strict audit row with the earlier and the new decision of every update BEFORE it writes, never overwrites a decision a person changed in the meantime, and writes at most once. Windows Patching does not register it. Tactical keeps the decisions if the module is later removed, and Tactical's own audit log does not show Core's write: Core's audit rows are the record. Since 1.17.74 (framework >=1.17.74; core.system_actions is 1.4.0 from this release): resolve_delegated_targets(ticket, *, action_id, endpoint_ids) tells the provider which endpoints a ticket covers. Core publishes no 'endpoint is back' event: polling Agents' get_reboot_status is the supported way to resume after a reboot (docs/system-actions.md, 'Durable runs with a reboot'). Since 1.17.111 (framework >=1.17.111; core.system_actions is 1.6.0 from this release, additive, the operations are unchanged): a module's own Scheduler person action, one its signed manifest lists under scheduler_person_actions, may be named in a delegation grant for the one pair Core's allow-list names (owner module maintenance, action wapm.profile-install, AD-43). The provider registers it with register_scheduled_action(..., delegable_to=('maintenance',)); the five delegation functions then accept it, with the same grant, ticket, 24 hour life, one run per ticket, stored scope, strict audit rows and revocation, and the person's own permission with no bypass for a scheduler manager (docs/system-actions.md, 'Delegating a person action').",
    "A permissionless extension that needs a browser audit trail declares audit_events in tec_tac.json: [{\"object_type\": \"agent\", \"actions\": [\"view\", \"run\"]}]. object_type is a lowercase slug; each action is a standard Tec-Tac audit action or custom:<slug>. For client, site and agent Core checks the signed-in user's scope; other types have no scope check. Core sets the actor and marks the row browser_provenance. A module that declares audit_events must require framework >=1.16.0, and >=1.17.0 when it declares an object type other than client, site or agent.",
    "The UI, not modules, applies the module register() time limit. A module does not read or enforce module_register_timeout_seconds, and its register() must not assume more than the configured time. Core only stores and publishes the value (GET /api/tfd/ui/context/).",
    "Saved views belong to the Core saved views service (tec_tac.saved_views, /api/tfd/saved-views/). Modules must not keep saved views in browser storage, cookies or their own tables. A payload holds filters and layout only, never data, secrets or tokens. A module that uses the service must require framework >=1.17.0.",
    "Module categories (AD-21, since 1.17.13): the manifest key category accepts core, server, premium and test. A manifest with no category is treated as test, and Core refuses to install a test module on a server that is not a development server (root config TEC_TAC_ENVIRONMENT); the refusal is install-only since 1.17.14, so a module that is already installed keeps loading and can be enabled. Module status, the runtime context and the modules/v2 catalogue carry category, effective_category, category_missing, category_refused and category_warning (docs/module-categories.md). A manifest that writes premium or test must require framework >=1.17.13, because an older Core rejects the value. The Tactical operations executor and the AD-20 replacement checks use the effective category: a replacement must be premium (or have no category on a development server, reason code replacement-category), and a test module may not declare replaces.",
    "A module that is neither a core nor a server module may replace one core or server module (AD-20, since 1.17.9; server modules since 1.17.11) by declaring replaces=<module id> and capabilities={id: X.Y.Z} in tec_tac.json; the replaced module declares capabilities too (an empty {} is allowed). Core honours the replacement only while the replacement is enabled, the replaced module is installed and disabled, no other enabled module replaces it, and the replacement declares every capability of the replaced module at the same major version with a minor.patch that is not lower. While honoured the replacement owns the replaced core module's Tactical routes (and no others; a server module has none) and may register its capability names, and it satisfies a hard dependency on the replaced module id (1.17.11). Enabling or installing the replacement names the module it will disable (will_disable) and disables it in the same job once the exact list is confirmed (disable_replaced); the root job helper re-checks the rules. If state shows both enabled, Core does not load the replacement, reports it as not enabled, queues a job that disables it and keeps the replaced module; it never stops Tactical at start-up. Since 1.17.12 handing back is one action either way: disabling the replacement switches the replaced module back on in the same job (when it can be enabled), and enabling the replaced module switches its enabled replacement off in the same job, after two confirmations (disable_replaced, then confirm_replacement_switch: true). A module that uses these keys must require framework >=1.17.9 (>=1.17.11 for category server or for any of the 1.17.11 behaviour). Other modules keep calling capabilities by name.",
    "Module switch fields (AD-20, the HTTP fields the Modules page uses, listed here because this export carries rules and browser rows, not the HTTP field tables; the route entries for /api/tfd/modules/v2/ and /api/tfd/modules/v2/<id>/state/ carry the full tables). On GET /api/tfd/modules/v2/ each module row has will_disable (the modules that enabling it switches off), will_enable (the replaced modules that disabling it hands back, only those that can come back), second_confirmation_required (enabling a replaced module whose replacement is enabled), and, since 1.17.14, replacement_dependants ([{replacement, modules[]}]: the enabled modules that name that replacement directly), hand_back_unavailable ([{module, reasons[], required_modules[]}]: the replaced modules that cannot come back, with the modules they need) and hand_back_confirmation_required (boolean). The request to POST /api/tfd/modules/v2/<id>/state/ may carry disable_replaced (the list the operator was shown), confirm_replacement_switch (the second confirmation, exactly true) and, since 1.17.14, confirm_without_hand_back (exactly true, to disable a replacement whose replaced module cannot come back). The refusal codes are replacement_confirmation_required, replacement_second_confirmation_required (since 1.17.14 it also carries dependants) and, since 1.17.14, replacement_hand_back_confirmation_required (it carries module, will_enable and hand_back_unavailable); each answer carries detail in plain English and queues nothing. A module job carries disabled_modules, enabled_modules and reconciled_modules (what the root helper switched) and, since 1.17.14, hand_back_skipped (the replaced modules a confirmed disable left off). The problem type replacement_has_dependants and the hand_back_blocked refusal were removed in 1.17.14: where 1.17.12 said a disable or an enable was refused for those reasons, it now warns, asks for the confirmation, and continues once it is given. Old callers that send no new flag see the refusal and nothing changes. Since 1.18.11 each row also has always_on, lifecycle_locked and lifecycle_lock_reason (a core module always stays installed and on). POST /api/tfd/modules/v2/<id>/state/ (disable) and POST /api/tfd/modules/<id>/remove/ answer HTTP 400 with code core_module_locked and a plain detail for a locked core module, and GET /api/tfd/modules/v2/<id>/remove-check/ keeps valid and dependants as before (valid means no enabled module needs it) and adds locked and message, so a client that stops on valid false still reaches the remove call and its core_module_locked answer. Not locked on a development server or while a premium replacement is honoured.",
    "Result checks (core.result_checks 1.0.0, Core 1.18.44): a module that starts a bulk run and wants the person told when the results are in registers a reader from AppConfig.ready() with tec_tac.result_checks.register_reader(id, module_id, reader) and calls tec_tac.result_checks.start(user, reader_id=..., label=..., endpoint_ids=..., job_ref=..., deadline_seconds=...) from its own code. Core asks the reader once a minute as the person (the reader must be idempotent and read-only), stores states and exit codes only, sends one notice linking to /results/<id> and answers the starter alone at GET /api/tfd/ui/result-checks/<id>/. See docs/result-checks.md.",
    "Notices Core creates itself (1.17.14, Johan CQ36 and CQ41): when a module job fails (enable, disable, install, bundle install or batch install) the scheduler tick stores one notice per recipient, readable through GET /api/tfd/ui/notices/ like any other: source core, level error, client_id module-job-failed:<job id>, action route /modules. Recipients are every active superuser and the user who started the job. A failed switch says whether the flags were put back. The text is plain English and holds no paths. The browser toast for a new server-created notice is a UI change; until then the notice shows in the notice history.",
    "A core or server module that declares `capabilities` in tec_tac.json must register exactly the capability ids it declares, and a replacement must register at the declared major version with a minor.patch that is not lower (since 1.17.10; server modules since 1.17.11). Core does not register anything else: it logs one warning, registers nothing, drops an earlier registration of the same id by the same module (1.17.11) and never raises out of AppConfig.ready(). A module with no `capabilities` key is unchanged.",
    "A Tactical call that must be audited (reboot, Wake-on-LAN, report changes, code signing) is declared once by the owning core module with tec_tac.tactical_operations.register_tactical_operation and run through core.tactical_operations (POST /api/tfd/tactical-operations/<module_id>/<operation_id>/ or the capability's run). Core writes the audit row where the call happens, so the browser cannot misreport it. The browser-declared audit_events path is deprecated since 1.17.7 for declared events (see docs/module-audit.md for the replacement of each event).",
    "Manifest keys added in 1.17.16: routes {prefix, urlconf} lets Core serve the module's urlconf at /api/tfd/<prefix>/ instead of the module appending to tacticalrmm.urls or tec_tac.urls (see tec_tac.route_mounting.mounted_routes; the old append keeps working); description is a plain text of 1 to 500 characters with no control characters, shown on the module catalogue and runtime rows as description (null when absent). Neither is required. A module that uses routes requires framework >=1.17.16.",
    "Manifest key added in 1.17.116: sandbox_runners (extensions only, at most 4 entries) lets a signed module register programs that core.sandbox may run as an unprivileged, resource-limited process. Each entry is {id, description, executable, argv, parameters, environment, runtime_roots, credential_files, credential_return, limits, revision, allowed_hosts} and any other key is refused. id begins with <module_id>.; description is 1 to 200 plain characters; executable is a file below the module's sandbox/runners/ folder (relative, no .., no symlink); argv entries are literal strings or {param: name} and parameters are typed, so there is no shell text; environment is a fixed map of non-secret text and may not use HOME, TMPDIR, SSL_CERT_FILE, SANDBOX_WORK, SANDBOX_OUT or (since 1.18.24) HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy, ALL_PROXY, NO_PROXY or no_proxy, which are Core's; runtime_roots lists absolute normalised folders, each strictly below /opt/tec-tac/runtimes/<module id>/ (since 1.17.117), with a signed tree_sha256_file; credential_files names at most 2 files and credential_return needs one of them; limits are whole numbers at or below the Core ceilings (memory_mb 2048, cpu_percent 200, tasks 512, run_seconds 600, stdout_kib 1024, stderr_kib 64, scratch_mb 256, input_kib 256, queue_seconds 30). allowed_hosts (optional again since 1.18.24, AD-65 Patch B; additive) is a list of at most 16 exact lower-case DNS names with at least two labels, no wildcard, no port (always 443), no IP literal in any spelling, nothing ending .local, .internal, .localhost or .lan, no repeats; a runner without it has no network at all. Since 1.18.26 (additive wording; no module declares sandbox_runners today): a parameter's max_length, minimum and maximum must be whole numbers (max_length 1 to 65536), and a pattern field is not supported: pattern is not a parameter field of a sandbox runner, use enum choices or max_length; a manifest that carries it is refused at registration. The module must also declare publisher_permissions sandbox.register, which the publisher that signs the package must hold and install.sh grants to nobody, and requires.framework >=1.17.116. Core's root job helpers register the runners after the install and drop them when the module is upgraded to a manifest without them or removed. A manifest without the key is unchanged.",
    "Manifest key added in 1.17.17: server_maintenance_actions (extensions only, at most 32 entries) lets a signed module register its own Core server-maintenance actions when it is installed, with no manual root script. Each entry is {id, description, permission, executable, argv, parameters, timeout_seconds, success_exit_codes, revision} and may add protected: true. id must begin with <module_id>.; permission is required and must be one the same module declares in permission_groups; executable is a file below the module's server_maintenance/actions/ folder (relative, no .., no symlink); argv entries are literal strings or {param: name} and parameters are typed (string, integer, boolean or enum), so there is no shell text; the module must also declare publisher_permissions server_maintenance.register, which the publisher that signs the package must hold (AD-10). Core's root job helpers call the root server-maintenance helper after the module files are installed and the runtime is synced: it re-checks the root-owned installed manifest, copies each executable into the Core action root as a root-owned 0755 file (an action never runs from the module folder), records its SHA-256 (dispatch and run check it again, so a changed executable stops the action), and removes the module's actions that a newer manifest no longer declares. Uninstalling the module removes its actions and executables; disabling does not, but start() refuses a permissioned action whose owner module is not enabled. A hotfix does not change the registered copy: it writes only under the module folder and never re-registers, so the executable Core copied at install keeps running, unchanged, until the module is installed again (corrected in 1.17.18; the hash guards the root-owned copy, not the module folder). Removing a module's actions (uninstall, or the sweep of a newer manifest) deletes only the registry files the helper wrote itself (registered_by module-manifest) and never an administrator's hand registration, protected ones included (1.17.18). Actions marked protected: true are never registered automatically. The Tactical account's sudo rule reached only --dispatch and --cancel until 1.17.111. Capability core.server_maintenance 1.1.0, requires framework >=1.17.17. The module validator under pipeline/ must learn the key before it accepts a manifest that carries it. Keys added to an entry in 1.17.112 (capability 1.2.0, requires framework >=1.17.112, both optional): signals, a list of at most 2 different names from continue and abort that the action accepts through send_signal; and waits_for_person, true or false (default false), which lets a signed module's action program take the global lock itself (timeout_seconds at most 14400; an administrator's hand registration may not set it). The Tactical account's sudo rule now also reaches --signal. The module validator under pipeline/ must learn both keys. Key added to an entry in 1.17.113 (capability 1.3.0, requires framework >=1.17.113, optional): secret_inputs, a list of at most 8 entries, each {name, required} (required defaults to true; a plain name string is accepted and means required), names matching the core.secrets pattern [a-z0-9][a-z0-9._-]{0,63}, no repeats, extensions only. It lets a module hand ITS OWN core.secrets values to ITS OWN root program without the value passing through the job, argv, the environment or a log. There is no owner field: the owner is always the module that owns the action, so a module cannot name another module's secret. start() reads each named secret inside the Core process before any job file exists; a required secret that is not configured refuses with classification secret_not_configured, one that cannot be read with secret_unreadable (nothing is created, no value is named). Core writes one strict audit row per start that hands secrets over (module core, action run, object type server_maintenance_job, metadata job_id, action, owner_module, secret_names; never a value) BEFORE the dispatch, so a hand-over that cannot be audited is not made. The secrets reach the root helper on the stdin of the existing --dispatch call, never in argv or the environment; the helper keeps them only on tmpfs, in /run/tec-tac/server-maintenance/secrets/<job id>/<name> (folder 0700 root, files 0400 root), and the program finds the folder through the new environment variable TEC_TAC_SERVER_MAINTENANCE_SECRET_DIR (a path, not a value; set only for an action that lists secret_inputs). The folder is removed when the job ends for any reason and swept if a helper crash leaves one; after the program exits the helper replaces the exact secret values in the job logs with ***. The job record, list_actions rows and public jobs carry only the names (secret_inputs). A hand registration (--register) may not set the key. The program must read the file and never print it; Core cannot enforce that, and the Core worker holds the plaintext in memory for the moment of the call. STATUS: ON since 1.17.114 (AD-62, Johan, 10 November 2026): the provider metadata secret_inputs_enabled is true. A module that needs the feature requires framework >=1.17.114 or reads secret_inputs_enabled from the provider metadata; on a Core that has it off, start() of an action that lists secret_inputs refuses with classification secret_inputs_disabled, reads nothing and creates no job (the kill switch). Since 1.17.114 Core reads secret_inputs by the helper's rules (a plain name or an object with name and optional required, no other key), and a value those rules refuse makes start() refuse with action_invalid before anything is read or created. Calls to the helper without a hand-over (--dispatch, --cancel, --signal) get no stdin. Standing limits: the Core worker holds the plaintext in memory for the moment of the call; the log scrub runs only after the program exits; Core's check of the calling code is code-path evidence, not a sandbox. The module validator under pipeline/ must learn the key.",
    "API keys (Tactical's /accounts/apikeys/ and /accounts/apikeys/<id>/, Core 1.17.26, parity with Tactical's API key admin; docs/api-keys.md): the browser may call Tactical's own routes. GET lists (needs the Tactical flag can_list_api_keys); POST creates, PUT edits and DELETE deletes (need can_manage_api_keys). Tactical returns and accepts what it does today, key values included in the list. Core adds only its account guard: with account protection on, a caller who is not an effective superuser gets 403 for a key on or for a protected superuser account (one Core deny row, object_type superuser_account_protection, operation create_api_key, update_api_key or delete_api_key) and the list shows [REDACTED] in place of a protected owner's key. A successful create, edit or delete writes one strict Core audit row in the same transaction (module_id core, object_type api_key, action add, modify or delete; a failed audit write rolls the change back). The row names the key's id, name and owner (metadata name, owner, owner_id). An edit row adds metadata changed (field names among name, owner, expiration) and before and after objects of name, owner and expiration. The key value is never in a row. A create row takes its object_id from the new key found by name and owner; when it cannot be found the row still goes out with no object_id and metadata matched 0. A refused call writes the deny row only, and a call Tactical refuses (validation or 404) writes no success row. Nothing in the Python contract changes: the guard is not a module surface.",
    "SSO admin (Tactical's /accounts/ssoproviders/ routes, Core 1.17.28, CQ84 a; docs/sso-admin.md): GET /accounts/ssoproviders/ lists the providers (needs the Tactical flag can_list_accounts) and shows secret as [REDACTED] to anyone who is not an effective superuser. POST /accounts/ssoproviders/ (add), PUT and DELETE /accounts/ssoproviders/<id>/ (edit, delete), POST /accounts/ssoproviders/settings/ (save sso_enabled and block_local_user_logon) and DELETE /accounts/ssoproviders/account/ (disconnect) need the Tactical flag can_manage_accounts and, from Core 1.17.28, an effective superuser. Anyone else gets 403 {detail: 'Only a Tec-Tac superuser may change SSO providers or SSO settings.'}, checked before the body is read, and one Core deny row (object_type sso_admin_superuser_required; metadata operation add_provider, edit_provider, delete_provider, save_settings or disconnect_account). A settings save that would leave block_local_user_logon true with no provider row, and a delete of the last provider while block_local_user_logon is true, give 409 {detail: a plain sentence, code: 'sso_lockout_guard'}, one Core deny row (object_type sso_lockout_guard) and no change. Tactical's 423 (licence) and its 400 or 404 change nothing and write no success row. Each successful write writes one strict Core audit row in the same transaction: sso_provider add; sso_provider modify (module_id core; before and after hold name, provider_id, server_url and role; metadata adds changed, the names among name, client_id, secret, server_url and role that changed; the client id and the secret are never stored); sso_provider delete (the same view); sso_settings modify (object_id sso_settings; before and after {sso_enabled, block_local_user_logon}, read from Tactical's stored settings after the save, so the failsafe is visible); sso_account delete (object_id the Tactical user id; metadata provider and username, never the external uid). A create whose new provider cannot be matched by id is still written, with matched 0 and no id. Sign-in routes (ssoproviders/token/, the OIDC callback and the allauth routes) are not touched. Core reads only sso_enabled, block_local_user_logon and the provider and account rows. Requires framework >=1.17.28.",
    "Network Probe tunnel scope (core.probe_transport 1.2.0, Core 1.18.50): the owner of the tunnel (networkprobe) passes the probe's site as site_id in the issue_tunnel_ticket spec and calls set_tunnel_site(module_id, probe_id, site_id) when a probe moves to another site; Core then refuses, and ends, a tunnel session whose opener cannot see that site (ended_by_core, detail scope_lost), within about 10 seconds of a role, scope or account change and at the latest at the 5-minute re-check. The owner needs no signal receiver for this and publishes no read of other people's access. A spec without site_id gets no Core scope check, so the owner must send it. Require framework >=1.18.50.",
    "Network Probe tunnel certificate (core.probe_transport 1.3.0, Core 1.18.53, additive): issue_tunnel_ticket answers outcome denied with code console_certificate_required for a person who holds no valid Engineer Console certificate (after the permission and scope checks, before the probe's presence; one deny row; the message says to enrol from My Account). The owner (networkprobe) needs no change: a module that maps every denied to one generic answer keeps working. Require framework >=1.18.53 only to rely on the code. The Console connect, the server proof and the new end details (certificate_revoked, certificate_expired, ca_replaced, in Core's own end row) are Core's and the Console's business, not the owner's.",
    "Access changes (Core 1.18.51): access events are Core-internal. Core 1.18.50 offered them as core.access_events 1.0.0; Core 1.18.51 withdraws that capability, its two contract rows (access_changed and changed_at) and the public Signal. No module may connect to them, read them or raise them: Core's own calls are checked by caller and a module's call is refused. Johan decided on 25 November 2026 that modules may listen only in a declared form (the manifest names it, the review checks the reason, the admin sees it at install). That form is built the first time a module needs it; until then there is none (reviews/questions/core.md). A module that must react when a person's access changes keeps a periodic re-check of its own. Core's tunnel relay needs nothing from a module: it reads its own marker.",
    "Use Python tec_tac.* contracts inside the Tec-Tac/Tactical backend; use HTTP only at browser/external process boundaries.",
    "UI modules must use the documented browser contracts passed to register(context) or registerPublic(context); do not import Core UI internals or read Tactical authentication storage.",
    "Swagger grouping is Core-owned: installed extension endpoints are grouped from their registered Django app ownership even when the URL prefix differs from the module ID. Module manifests may declare a readable name and category=core, server, premium or test (premium and test since 1.17.13); groups are named Core module · <name>, Server module · <name> or Module · <name>. Core HTTP surfaces use explicit subsystem groups, module callback ownership wins over path prefixes, and there is no generic Framework catch-all.",
    "Filter sets and value pickers belong to Core's filter-sets service (core.filter_sets 1.1.0, tec_tac.filter_sets, /api/tfd/filter-sets/ and /api/tfd/filter-values/, framework >=1.17.50; date and number fields need >=1.17.52). A module that offers filters registers '<module id>.filter_fields' 1.0.0 (describe_fields and distinct_values), lists it in its manifest capabilities when it is a core or server module, and filters distinct values at the source inside context.scope. It keeps no filter vocabulary of its own for new filters, evaluates a set only with build_q or matches on its own declared fields, and never takes field names, lookups, SQL or regular expressions from the browser. Core publishes no Python function that calls a provider for another module. The saved view key prefix 'fs-' is reserved for filter sets.",
    "Network Probe tunnel permission list (core.probe_transport 1.4.0, Core 1.18.58, additive): the issue_tunnel_ticket spec takes permissions, a list of 1 to 4 distinct networkprobe. permissions that must all hold, next to the single permission (which must be in the list when both are sent). Core checks all of them at the ticket, the Console connect and every re-check. The single permission form is the compatibility path and is unchanged; the owner (networkprobe 0.2.29) keeps working without a change. Require framework >=1.18.58 and core.probe_transport >=1.4 only to rely on the list. Core-internal in the same release: the ui_url key of the Console enrolment answer, the sign-in-info route and the console_ui_url runtime setting; no capability changed for them.",
    "Engineer Console certificates (Core 1.18.52, C3) are Core-internal: Core signs an engineer's Console key with its own certificate authority, and the routes under /api/tfd/console-certificates/ are for the browser shell and the Engineer Console only. A module has no use for them, there is no Python contract and no capability, and a module never reads, stores or asks for a Console certificate, a code or a key. Since Core 1.18.53 (core.probe_transport 1.3.0) a tunnel connect needs a certificate: only the owner of the tunnel (networkprobe) is affected, and only by one new denied code from issue_tunnel_ticket.",
    "Engineer Console sessions (core.console_session 1.0.0, Core 1.18.56, C1): the Engineer Console signs in through the browser (a one-time code over a loopback address, PKCE and the PC's certificate) and Core gives it a session that is a normal Tec-Tac session (idle limit, absolute limit, IP-change policy, administrator revoke and the sweep all apply). A module route that the Console calls lists authentication_classes = [tec_tac.console_sessions.ConsoleSessionAuthentication] and permission_classes = [tec_tac.console_sessions.ConsoleSessionAuthenticated] (after has_capability('core.console_session'), requires.framework >=1.18.56), then checks its own permission as always; console_info(request) names the PC. Every Console request carries a signature of its own bytes, so a copied token is useless; the Console token is refused on every other route. A module never sees a token, a code, a certificate or a key, never mints or stores a Console credential and never writes a Console session row. A tunnel ticket asked for from a Console session connects only with that session's own certificate (core.probe_transport was not changed by it: 1.3.0 in 1.18.56, 1.4.0 since 1.18.58). See docs/console-sessions.md.",
    "Do not import another module's private models, helpers, services, filesystem layout or database tables.",
    "Feature modules must consume Tactical clients/sites/agents through tec_tac.resources; direct Tactical resource-model imports are a Core-only compatibility boundary.",
    "Resolve cross-module business operations through the capability registry and re-check runtime availability at execution time.",
    "Optional integrations must soft-fail only the dependent feature when a provider is missing, disabled, unhealthy or incompatible.",
    "Modules define WHAT can run; the shared Scheduler owns WHEN it runs, recurrence, retry, concurrency and history.",
    "Backend authorization is authoritative; frontend visibility is never a substitute for permission checks.",
    "Tec-Tac authenticated backend endpoints must use the Core session-security guard; Tactical token validity alone is not sufficient for Tec-Tac trust.",
    "SSO provider modules may initiate sign-in only. Core owns /account/provider/callback, exchanges the Tactical SSO session for a Knox token, and establishes the normal Tec-Tac session-security boundary before the operational shell loads.",
    "Report-facing module models register through the reportmanager.registry capability (Report Manager owns the report-model registry, AD-15); tec_tac.reporting remains a forwarding shim until every module has switched; modules must not import or mutate ee.reporting internals or Tactical schema files.",
    "One-off schedule definitions are operational state, not permanent history; the Scheduler may remove completed one-off definitions after the configured retention period while preserving run history.",
    "Scheduler handlers must distinguish permanent from transient failures so retries are not wasted on invalid parameters, unavailable contracts, or incompatible dependencies.",
    "Treat transport acknowledgement as transport state, not operation success; providers must verify downstream execution outcome before returning success.",
    "Scheduled handlers must propagate downstream execution failures so Scheduler history and retry semantics reflect the real result.",
    "When dispatching raw OS commands, build and test the command for the exact shell used by the agent; Windows cmd.exe quoting, especially Program Files paths, must be deliberate.",
    "Module user preferences (core.module_preferences 1.2.0, Core 1.17.38): a module that uses tec_tac.module_preferences or /api/tfd/module-preferences/ must require framework >=1.17.38. A module may use the Python functions only for its own module id: Core verifies the calling module (AD-26, from 1.17.37) and refuses any other caller with 403 caller_not_allowed. Each real add, modify or delete writes one strict Core audit row (1.17.38) that names the person, the module and the name, and holds the size but never the value; reads and unchanged writes write nothing; if the row cannot be written the change is rolled back with 503 audit_failed. Core checks that the person may use the module (403 module_not_allowed, from 1.17.38). A preference is one person's own non-secret display choice for one module. No secret, token or personal data may be stored. Core checks the person and that the module is installed and enabled. Rows of a removed module stay until the person is deleted. What Core can and cannot prove about the module id (1.17.38): Core can prove the person (their session), that the module is installed and enabled, that the person may use it, and that a row belongs only to that person and that module id pair; Core cannot prove that a browser request came from that module's page, so the browser route's module id is a claim and the audit row records it as source browser, module_verified false. See docs/module-preferences.md.",
    "Module updates (core.module_updates 1.0.0, Core 1.17.104): a server module that reports available module updates calls tec_tac.module_updates.updates_for_module() from its own server-side code (other categories are refused) and must require framework >=1.17.104, after has_capability('core.module_updates'). It is read-only. Core already announces each new version to the superusers as a Core notice.",
    "Module secrets (core.secrets 1.0.0, Core 1.17.100, AD-57): a module that keeps a token, a private key or any other private value uses tec_tac.secret_store (put, get, delete, configured, list_names) and must require framework >=1.17.100, after has_capability('core.secrets'). Never keep a secret in a database column, a file, a setting, a log or an audit row. The owner is the verified calling module, so a module reads only its own secrets, only in its server-side code. No route returns a value; do not build one. Core refuses with caller_not_allowed (403) a caller it cannot verify, master_key_unavailable (503) when the master key file is missing or unsafe (an administrator fixes the file; Core never makes a key), secret_unreadable (503) when a row cannot be decrypted (ask for the value again) audit_failed (503) when the change could not be audited and, since 1.17.101, secret_conflict (409) when two first writes of one name collided twice. A read updates its counters at most once a minute. See docs/secret-store.md. Core keeps a module's secrets when it is uninstalled: unreadable while the module is not installed and enabled, readable again by a later install of the same id; a module deletes its own values first (offer a 'remove connection' action).",
    "Core sandbox (core.sandbox 1.1.0, Core 1.17.116, AD-63): a module that wants to run a program of its own without giving it the server's files uses tec_tac.sandbox (status, describe, start, run, cancel), after has_capability('core.sandbox'), and must require framework >=1.17.116 and declare sandbox_runners with publisher_permissions sandbox.register. Since 1.17.118 the launch path is built: start returns a RunHandle, run waits for it and cancel stops a run; each is the owning module's call (AD-26). Since Core 1.18.27 (AD-65) the readiness gate is built, and since Core 1.18.28 (AD-65 amendment, Johan, 20 November 2026) the kill switch is on; there is no admin toggle and no new permission. It fails closed: start and run read the root selftest's status.json fresh on every call and raise sandbox_not_ready (one sandbox.run.refused audit row, the helper never started) unless this server's selftest is ready and a full canary has passed for this Core build and selftest run; cancel is never gated by readiness. status() has the additive key active (enabled and ready and canary_ok). A module that wants the gate requires framework >=1.18.27 and may declare sandbox_runners with allowed_hosts. Core writes audit rows (module core, object type sandbox_run) for started (strict, before the launch), ended, refused and cancelled, never with a credential, input or output. The permissions core.sandbox.view (read GET /api/tfd/system/sandbox/status/) and core.sandbox.manage (cancel a run by id through POST /api/tfd/system/sandbox/runs/<run_id>/cancel/) are in the Sandbox permission group. The ai module (0.8.5 and newer) is the first module that uses core.sandbox: it reads the active key of status() and maps sandbox_not_ready and sandbox_disabled. Since Core 1.18.29, Core runs the canary at the end of an install or update and re-verifies a module's runners after its server-maintenance action job ends, so runtime_verified is current right after an Install or Repair runtime action. Since 1.18.24 (AD-65 Patch B) a run is an unprivileged process that cannot see the server's files and has its own, empty network space: only its own loopback, no route, no DNS and no resolv.conf. It reaches only the hosts its runner lists in allowed_hosts, on port 443, through the egress proxy (HTTPS_PROXY is set to http://127.0.0.1:3128 inside the run); AF_UNIX is allowed for that door only. A runner that declares no allowed_hosts has no network at all. status() keeps address_filter_ok and dns_ok with the new meaning (network wall proven; the proxy resolves names) and adds network_private_ok and egress_ok. Use it from server-side code only and never send a status detail you do not need to a browser. Read docs/sandbox-capability.md.",
)


def framework_version() -> str:
    try:
        return (TEC_TAC_ROOT / "VERSION").read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        return "unknown"


def _http_contracts() -> list[dict]:
    # Import lazily to avoid a module-import cycle while tec_tac.urls itself is
    # importing the contract views.
    from . import urls as tec_tac_urls

    rows = []
    for entry in tec_tac_urls.urlpatterns:
        route = str(getattr(entry, "pattern", ""))
        if not route:
            continue
        if getattr(entry, "_tec_tac_module_route", None):
            continue  # a module's own urls, mounted from its manifest routes key (1.17.16): not a Core HTTP contract
        callback = getattr(entry, "callback", None)
        view_class = getattr(callback, "view_class", None)
        methods = []
        if view_class is not None:
            for method in ("get", "post", "put", "patch", "delete"):
                if method in view_class.__dict__:
                    methods.append(method.upper())
        row = {
            "route": f"/api/tfd/{route}",
            "name": getattr(entry, "name", None),
            "methods": methods or ["GET"],
            "kind": "http",
            "audience": "browser/external",
        }
        detail = HTTP_CONTRACT_DETAILS.get(row["route"])
        if detail:
            row["contract"] = detail
        rows.append(row)
    return sorted(rows, key=lambda row: row["route"])


def build_contract_catalog() -> dict:
    # Contract discovery must be side-effect free and fast. Capability health
    # callbacks can perform provider/network I/O, so do not execute them while
    # rendering documentation or during framework install verification.
    capabilities = list_capabilities(check_health=False)
    actions = [serialize_action(action) for action in scheduled_actions()]
    permissions = permission_catalog()
    reporting_models = list_reporting_models()
    http = _http_contracts()
    browser = [dict(row) for row in BROWSER_CONTRACTS]
    core = []
    for source in (*CORE_RESOURCE_CONTRACTS, *CORE_CONTRACTS):
        row = dict(source)
        try:
            obj = getattr(import_module(row["import_path"]), row["name"])
            row["signature"] = str(signature(obj)) if callable(obj) else ""
        except Exception as exc:
            row["signature"] = ""
            row["signature_error"] = f"{exc.__class__.__name__}: {exc}"
        core.append(row)
    return {
        "schema": 1,
        "framework_version": framework_version(),
        "generated_at": timezone.now().isoformat(),
        "rules": list(RULES),
        "core": core,
        "browser": browser,
        "capabilities": capabilities,
        "scheduler_actions": actions,
        "permissions": permissions,
        "reporting_models": reporting_models,
        "http": http,
        "resource_directory": resource_contract_metadata(),
        "counts": {
            "core": len(core),
            "browser": len(browser),
            "capabilities": len(capabilities),
            "scheduler_actions": len(actions),
            "permission_modules": len(permissions),
            "reporting_models": len(reporting_models),
            "http": len(http),
        },
    }


def _lines_table(rows: Iterable[tuple[str, ...]], widths: tuple[int, ...]) -> list[str]:
    rendered = []
    for row in rows:
        rendered.append("  ".join(str(value).ljust(width) for value, width in zip(row, widths)).rstrip())
    return rendered


def render_markdown(catalog: dict | None = None) -> str:
    data = catalog or build_contract_catalog()
    out = [
        "# Tec-Tac Public Contracts",
        "",
        f"Framework: **{data['framework_version']}**  ",
        f"Generated: `{data['generated_at']}`",
        "",
        "This document is generated from the live Tec-Tac framework and registered module contracts.",
        "",
        "## Development rules",
        "",
    ]
    out.extend(f"- {rule}" for rule in data["rules"])
    out.extend(["", "## Core Python contracts", "", "| Import | Function / signature | Audience | Purpose |", "| --- | --- | --- | --- |"])
    for row in data["core"]:
        out.append(f"| `{row['import_path']}` | `{row['name']}{row.get('signature') or '()'}` | {row['audience']} | {row['purpose']} |")

    out.extend(["", "## Browser / UI module contracts", "", "These contracts are supplied by the Tec-Tac UI runtime. They are stable integration surfaces even when no provider modules are currently registered.", "", "| Contract | Phase | Service | Operations | Audience | Canonical docs | Purpose |", "| --- | --- | --- | --- | --- | --- | --- |"])
    for row in data.get("browser", []):
        operations = ", ".join(f"`{op}`" for op in row.get("operations", [])) or "_none_"
        out.append(f"| `{row['id']}` | `{row['phase']}` | `{row['service']}` | {operations} | {row['audience']} | `{row['docs']}` | {row['purpose']} |")
    for row in data.get("browser", []):
        if row.get("details"):
            out.extend(["", f"### `{row['id']}` details", ""])
            out.extend(f"- {line}" for line in row["details"])

    resource = data.get("resource_directory") or {}
    if resource:
        out.extend(["", "## Core Resource Directory", "", f"Contract: **`{resource.get('id')}`** version **`{resource.get('version')}`**  ", f"Namespace: **`{resource.get('namespace')}`**  ", f"Read-only: **`{str(bool(resource.get('read_only'))).lower()}`**", ""])
        out.append("Backend modules should import `tec_tac.resources` directly. Browser/external callers use the `/api/tfd/resources/...` HTTP representation. Raw Tactical ORM objects are never part of this contract.")
        out.extend(["", "### Resource shapes", "", "| Type | Public ID | Stable fields | Filters | Writes |", "| --- | --- | --- | --- | --- |"] )
        for rtype, spec in (resource.get("resource_types") or {}).items():
            writes = (resource.get("write_support") or {}).get(rtype) or []
            out.append(f"| `{rtype}` | `{spec.get('id_type')}` | {', '.join(f'`{v}`' for v in spec.get('fields', []))} | {', '.join(f'`{v}`' for v in spec.get('filters', []))} | {', '.join(f'`{v}`' for v in writes) or '_none_'} |")
        out.extend(["", "### Authorization", "", f"- Interactive reads: {resource.get('authorization', {}).get('interactive')}", f"- Service reads: {resource.get('authorization', {}).get('service')}", f"- Writes: {resource.get('authorization', {}).get('write')}"])
        pagination = resource.get("pagination") or {}
        if pagination:
            out.extend([
                "",
                "### Pagination",
                "",
                f"- Default page size: `{pagination.get('default_page_size')}`",
                f"- Maximum page size: `{pagination.get('maximum_page_size')}`",
                f"- Maximum page number: `{pagination.get('maximum_page_number')}`",
            ])
        list_contracts = resource.get("list_contracts") or {}
        if list_contracts:
            out.extend(["", "### List contracts", "", "| Resource | HTTP | Query | Response |", "| --- | --- | --- | --- |"] )
            for name, spec in list_contracts.items():
                query = ", ".join(f"`{key}`={value}" for key, value in (spec.get("query") or {}).items())
                response = ", ".join(f"`{key}`={value}" for key, value in (spec.get("response") or {}).items())
                out.append(f"| `{name}` | `{spec.get('http')}` | {query} | {response} |")
        mutation_contracts = resource.get("mutation_contracts") or {}
        if mutation_contracts:
            out.extend(["", "### Mutation contracts", "", "| Operation | HTTP | Semantics |", "| --- | --- | --- |"] )
            for name, spec in mutation_contracts.items():
                out.append(f"| `{name}` | `{spec.get('http')}` | {spec.get('semantics') or spec.get('response') or ''} |")
        if resource.get("rbac"):
            out.extend(["", "### Resource write RBAC", ""] )
            for name, codename in resource.get("rbac", {}).items():
                out.append(f"- `{name}`: `{codename}`")
        out.extend(["", "### Error semantics", ""] )
        for code, description in (resource.get("errors") or {}).items():
            out.append(f"- `{code}` — {description}")
        out.extend(["", f"Active-state semantics: {resource.get('active_semantics')}", "", f"Compatibility: {resource.get('compatibility')}", ""])

    out.extend(["", "## Registered capabilities", ""])
    if not data["capabilities"]:
        out.append("_No module capabilities are currently registered._")
    for row in data["capabilities"]:
        out.extend([
            f"### `{row['id']}`",
            "",
            f"- Provider module: `{row['module_id']}`",
            f"- Capability version: `{row.get('capability_version') or 'unknown'}`",
            f"- Installed module version: `{row.get('installed_version') or 'n/a'}`",
            f"- Runtime state: `{row.get('state')}`",
            f"- Available: `{str(bool(row.get('available'))).lower()}`",
            f"- Operations: {', '.join(f'`{op}`' for op in row.get('operations', [])) or '_not declared_'}",
            f"- Description: {row.get('description') or '_none_'}",
        ])
        if row.get("reason"):
            out.append(f"- Diagnostic: {row['reason']}")
        if row.get("metadata"):
            import json
            out.extend(["- Published metadata:", "", "```json", json.dumps(row["metadata"], indent=2, sort_keys=True, default=str), "```"])
        out.append("")

    out.extend(["## Schedulable actions", ""])
    if not data["scheduler_actions"]:
        out.append("_No scheduler actions are currently registered._")
    else:
        out.extend(["| Action | Module | Targets | Permission | Dangerous |", "| --- | --- | --- | --- | --- |"])
        for row in data["scheduler_actions"]:
            out.append(
                f"| `{row['id']}` | `{row['module_id']}` | "
                f"{', '.join(f'`{v}`' for v in row.get('target_types', []))} | "
                f"`{row.get('permission') or ''}` | `{str(bool(row.get('dangerous'))).lower()}` |"
            )

    out.extend(["", "## Extension permissions", ""])
    if not data["permissions"]:
        out.append("_No extension permission groups are registered._")
    for module in data["permissions"]:
        out.append(f"### `{module['id']}` package `{module['version']}`")
        out.append("")
        for group in module.get("groups", []):
            out.append(f"- **{group['name']}**: " + ", ".join(f"`{code}`" for code in group.get("permissions", [])))
        events = module.get("audit_events") or []
        if events:
            out.append("- **Declared browser audit events**: " + ", ".join(
                f"`{event['object_type']}`: " + "/".join(f"`{action}`" for action in event.get("actions", []))
                for event in events
            ))
        out.append("")

    out.extend(["## Registered reporting models", ""])
    if not data.get("reporting_models"):
        out.append("_No Tec-Tac reporting models are currently registered._")
    else:
        out.extend(["| Reporting ID | Provider | Django model | State | Fields | Description |", "| --- | --- | --- | --- | --- | --- |"])
        for row in data["reporting_models"]:
            fields = ", ".join(f"`{field}`" for field in row.get("queryable_fields", [])) or "_none_"
            out.append(
                f"| `{row['id']}` | `{row['module_id']}` | `{row['app_label']}.{row['model']}` | "
                f"`{row.get('state')}` | {fields} | {row.get('description') or ''} |"
            )

    out.extend(["## HTTP boundary", "", "Use these endpoints from the browser or an external process. Backend Tec-Tac modules should prefer the Python contracts above.", "", "| Methods | Endpoint | Route name |", "| --- | --- | --- |"])
    for row in data["http"]:
        out.append(f"| `{'/'.join(row['methods'])}` | `{row['route']}` | `{row.get('name') or ''}` |")
    # Routes that opt in with export_details (1.17.44) get their authorization, response keys and notes. A row with no contract adds nothing.
    for row in data["http"]:
        for method, block in (row.get("contract") or {}).items():
            if not isinstance(block, dict) or not block.get("export_details"):
                continue
            if "### HTTP response details" not in out:
                out.extend(["", "### HTTP response details", "", "Only the routes below are described in full here.", ""])
            out.extend([f"#### `{method} {row['route']}`", "", f"- Authorization: {block.get('authorization') or ''}"])
            out.extend(f"- Response `{key}`: {text}" for key, text in (block.get("response") or {}).items())
            out.extend(f"- Note: {note}" for note in (block.get("notes") or []))
            out.append("")

    out.extend([
        "",
        "## Capability consumer pattern",
        "",
        "```python",
        "from tec_tac.capabilities import get_capability, build_operation_context",
        "",
        "provider = get_capability(",
        '    "provider.capability",',
        '    version=">=1.0.0,<2.0.0",',
        "    required=False,",
        ")",
        "",
        "if provider is None:",
        "    # soft-fail only the optional integration feature",
        "    ...",
        "```",
        "",
        "## Scheduler provider pattern",
        "",
        "```python",
        "from tec_tac.scheduler import register_scheduled_action",
        "",
        "register_scheduled_action(",
        '    id="module.business-action",',
        '    module_id="module",',
        '    label="Business action",',
        "    handler=handler,",
        ")",
        "```",
        "",
        "Backend-owned recurring definitions should use `reconcile_schedule(...)` rather than importing TecTacSchedule directly.",
        "",
        "`permission` is a Tec-Tac permission code, a Tactical role flag written `tactical:can_manage_winupdates`, or a list of those (any-of, at most 8). Requires framework >=1.17.17 for the `tactical:` form and the list.",
        "",
    ])
    return "\n".join(out)


def render_text(catalog: dict | None = None) -> str:
    data = catalog or build_contract_catalog()
    out = [
        "TEC-TAC PUBLIC CONTRACTS",
        f"Framework: {data['framework_version']}",
        f"Generated: {data['generated_at']}",
        "",
        "DEVELOPMENT RULES",
    ]
    out.extend(f"- {rule}" for rule in data["rules"])
    out.extend(["", "CORE PYTHON CONTRACTS"])
    for row in data["core"]:
        out.append(f"- {row['import_path']}.{row['name']}{row.get('signature') or '()'} [{row['audience']}] - {row['purpose']}")

    out.extend(["", "BROWSER / UI MODULE CONTRACTS"])
    for row in data.get("browser", []):
        operations = ",".join(row.get("operations", [])) or "none"
        out.append(
            f"- {row['id']} | phase={row['phase']} | service={row['service']} | "
            f"operations={operations} | audience={row['audience']} | docs={row['docs']} - {row['purpose']}"
        )
        for line in row.get("details") or []:
            out.append(f"    * {line}")

    resource = data.get("resource_directory") or {}
    if resource:
        out.extend(["", "CORE RESOURCE DIRECTORY"])
        out.append(f"- contract={resource.get('id')} version={resource.get('version')} namespace={resource.get('namespace')} read_only={str(bool(resource.get('read_only'))).lower()}")
        for rtype, spec in (resource.get("resource_types") or {}).items():
            writes = ','.join((resource.get("write_support") or {}).get(rtype) or []) or 'none'
            out.append(f"  {rtype}: id={spec.get('id_type')} fields={','.join(spec.get('fields', []))} filters={','.join(spec.get('filters', []))} writes={writes}")
        out.append(f"  interactive_auth: {resource.get('authorization', {}).get('interactive')}")
        out.append(f"  service_auth: {resource.get('authorization', {}).get('service')}")
        out.append(f"  write_auth: {resource.get('authorization', {}).get('write')}")
        pagination = resource.get("pagination") or {}
        if pagination:
            out.append(
                f"  pagination: default={pagination.get('default_page_size')} max_size={pagination.get('maximum_page_size')} max_page={pagination.get('maximum_page_number')}"
            )
        for name, spec in (resource.get("list_contracts") or {}).items():
            query = ",".join(f"{key}={value}" for key, value in (spec.get("query") or {}).items())
            response = ",".join(f"{key}={value}" for key, value in (spec.get("response") or {}).items())
            out.append(f"  list.{name}: {spec.get('http')} query[{query}] response[{response}]")
        for name, codename in (resource.get("rbac") or {}).items():
            out.append(f"  rbac.{name}: {codename}")
        for code, description in (resource.get("errors") or {}).items():
            out.append(f"  error {code}: {description}")

    out.extend(["", "REGISTERED CAPABILITIES"])
    if not data["capabilities"]:
        out.append("- none")
    for row in data["capabilities"]:
        ops = ", ".join(row.get("operations", [])) or "not declared"
        out.append(
            f"- {row['id']} | module={row['module_id']} | capability={row.get('capability_version') or 'unknown'} | "
            f"package={row.get('installed_version') or 'n/a'} | state={row.get('state')} | operations={ops}"
        )
        if row.get("description"):
            out.append(f"  {row['description']}")
        if row.get("reason"):
            out.append(f"  diagnostic: {row['reason']}")
        if row.get("metadata"):
            import json
            out.append(f"  metadata: {json.dumps(row['metadata'], sort_keys=True, default=str)}")

    out.extend(["", "SCHEDULABLE ACTIONS"])
    if not data["scheduler_actions"]:
        out.append("- none")
    for row in data["scheduler_actions"]:
        out.append(
            f"- {row['id']} | module={row['module_id']} | targets={','.join(row.get('target_types', []))} | "
            f"permission={row.get('permission') or 'none'} | dangerous={str(bool(row.get('dangerous'))).lower()}"
        )

    out.extend(["", "EXTENSION PERMISSIONS"])
    if not data["permissions"]:
        out.append("- none")
    for module in data["permissions"]:
        out.append(f"- {module['id']} package {module['version']}")
        for group in module.get("groups", []):
            out.append(f"  {group['name']}: {', '.join(group.get('permissions', []))}")
        for event in module.get("audit_events") or []:
            out.append(f"  audit_events {event['object_type']}: {', '.join(event.get('actions', []))}")

    out.extend(["", "REGISTERED REPORTING MODELS"])
    if not data.get("reporting_models"):
        out.append("- none")
    for row in data.get("reporting_models", []):
        fields = ",".join(row.get("queryable_fields", [])) or "none"
        out.append(
            f"- {row['id']} | module={row['module_id']} | model={row['app_label']}.{row['model']} | "
            f"state={row.get('state')} | fields={fields}"
        )

    out.extend(["", "HTTP BOUNDARY"])
    for row in data["http"]:
        out.append(f"- {'/'.join(row['methods'])} {row['route']} ({row.get('name') or 'unnamed'})")
    for row in data["http"]:
        for method, block in (row.get("contract") or {}).items():
            if not isinstance(block, dict) or not block.get("export_details"):
                continue
            if "HTTP RESPONSE DETAILS" not in out:
                out.extend(["", "HTTP RESPONSE DETAILS"])
            out.append(f"- {method} {row['route']}")
            out.append(f"    authorization: {block.get('authorization') or ''}")
            out.extend(f"    response {key}: {text}" for key, text in (block.get("response") or {}).items())
            out.extend(f"    note: {note}" for note in (block.get("notes") or []))

    out.extend([
        "",
        "RULE OF THUMB",
        "Python inside the Tec-Tac backend; HTTP at browser/external process boundaries.",
        "Capabilities are public cross-module business contracts. Scheduler actions expose WHAT can run; the Scheduler owns WHEN.",
        "",
    ])
    return "\n".join(out)
