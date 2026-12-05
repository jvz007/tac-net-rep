import logging

from django.apps import AppConfig
from django.urls import include, path

logger = logging.getLogger("tec_tac.apps")


class TecTacFrameworkConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tec_tac"
    verbose_name = "Tec-Tac Framework"

    def ready(self):
        # Framework-owned privileged capabilities are registered before module
        # AppConfig.ready() consumers resolve them. The provider exposes only
        # typed operations; privileged execution remains in the root helper.
        from .session_security import register_core_session_security_capability
        from .server_backup import register_core_server_backup_capability
        from .server_maintenance import register_core_server_maintenance_capability
        from .resources import register_core_resources_capability
        from .reporting import install_tactical_reporting_bridge
        register_core_session_security_capability()
        register_core_server_backup_capability()
        register_core_server_maintenance_capability()
        register_core_resources_capability()
        # 1.17.27: core.accounts (Tactical accounts for an accepted invite, and the roles an inviter may grant). Guarded, so a fault
        # here never aborts start-up; a module that finds no capability refuses (has_capability).
        try:
            from .accounts import register_core_accounts_capability

            register_core_accounts_capability()
        except Exception:
            logger.exception("Tec-Tac core.accounts capability registration failed")
        # 1.17.31 (C4): the ticketed Tactical terminal capability. Guarded like core.accounts; a missing capability refuses.
        try:
            from .tactical_websocket import register_core_tactical_websocket_capability

            register_core_tactical_websocket_capability()
        except Exception:
            logger.exception("Tec-Tac core.tactical_websocket capability registration failed")
        # 1.17.90: core.endpoint_transport (the endpoint agent transport, for the owning module nats-comms only). Guarded like the others.
        try:
            from .endpoint_transport import register_core_endpoint_transport_capability

            register_core_endpoint_transport_capability()
        except Exception:
            logger.exception("Tec-Tac core.endpoint_transport capability registration failed")
        # 1.18.46: core.probe_transport (the Network Probe transport, for the owning module networkprobe only). Guarded like the others.
        try:
            from .probe_transport import register_core_probe_transport_capability

            register_core_probe_transport_capability()
        except Exception:
            logger.exception("Tec-Tac core.probe_transport capability registration failed")
        # 1.18.51: access events are Core-internal (no capability is registered). One guarded block connects the receivers on Tactical's
        # models. A fault never aborts start-up; the 5-minute tunnel re-check stays as the backstop.
        try:
            from .access_events import connect_receivers

            connect_receivers()
        except Exception:
            logger.exception("Tec-Tac access-change receivers could not be connected")
        # 1.18.37: core.agent_downloads (a short, device-bound download link for a file a verified module owns). Guarded like the others.
        try:
            from .agent_downloads import register_core_agent_downloads_capability

            register_core_agent_downloads_capability()
        except Exception:
            logger.exception("Tec-Tac core.agent_downloads capability registration failed")
        # 1.18.38: the agent download link token never reaches a log file (django.request logs the path of a 5xx). Guarded like the others.
        try:
            from .log_redaction import install_log_redaction

            install_log_redaction()
        except Exception:
            logger.exception("Tec-Tac log redaction install failed")
        # 1.17.35: core.module_preferences (one per-person choice a module keeps through Core). Guarded like core.accounts.
        try:
            from .module_preferences import register_core_module_preferences_capability

            register_core_module_preferences_capability()
        except Exception:
            logger.exception("Tec-Tac core.module_preferences capability registration failed")
        # 1.17.100: core.secrets (the encrypted secret store, AD-57). Guarded like the others: a fault here never aborts start-up, and a
        # module that finds no capability (has_capability) does not store a secret. The store itself fails closed without its master key.
        try:
            from .secret_store import register_core_secrets_capability

            register_core_secrets_capability()
        except Exception:
            logger.exception("Tec-Tac core.secrets capability registration failed")
        # 1.18.6: core.client_address (the request's client address as Core resolves it). Guarded like core.secrets: a fault here never
        # aborts start-up, and a module that finds no capability (has_capability) refuses.
        try:
            from .client_address import register_core_client_address_capability

            register_core_client_address_capability()
        except Exception:
            logger.exception("Tec-Tac core.client_address capability registration failed")
        # 1.17.116: core.sandbox (runs a signed module's program unprivileged; AD-63). Patch 1: status and describe only; the kill switch is on since 1.18.28 (AD-65 amendment), behind the readiness and canary gates.
        # Guarded like core.secrets: a fault here never aborts start-up, and a module that finds no capability (has_capability) does not use it.
        try:
            from .sandbox import register_core_sandbox_capability

            register_core_sandbox_capability()
        except Exception:
            logger.exception("Tec-Tac core.sandbox capability registration failed")
        # 1.17.7: the server-side Tactical operation path. Guarded, because a fault here must never abort start-up.
        # The registry is empty until an owning core module declares an operation, so this changes nothing by itself.
        try:
            from .tactical_operations import register_core_tactical_operations_capability

            register_core_tactical_operations_capability()
            # 1.17.21: the verified calling-module identity. Same guard: a fault here must never abort start-up, and a provider that
            # cannot find the capability (has_capability) refuses, so a missing registration fails closed.
            from .caller_identity import register_core_caller_identity_capability
            register_core_caller_identity_capability()
        except Exception:
            logger.exception("Tec-Tac core.tactical_operations or core.caller_identity capability registration failed")

        # 1.17.45: core.event_jobs (event-started, time-limited system jobs a module publishes from a signal). Guarded like the other
        # capabilities: a fault here never aborts start-up, and a module that finds no capability (has_capability) does not publish.
        try:
            from .event_jobs import register_core_event_jobs_capability

            register_core_event_jobs_capability()
        except Exception:
            logger.exception("Tec-Tac core.event_jobs capability registration failed")

        # 1.17.61: core.system_actions (typed Tactical functions Core runs unattended for a named owner, AD-13). Guarded like the others:
        # a fault here never aborts start-up, and a module that finds no capability (has_capability) registers no system action.
        try:
            from .system_actions import register_core_system_actions_capability

            register_core_system_actions_capability()
        except Exception:
            logger.exception("Tec-Tac core.system_actions capability registration failed")

        # 1.17.50: core.filter_sets (universal filters: vocabulary, validator, evaluators, saved filter sets). Guarded like core.event_jobs:
        # a fault here never aborts start-up, and a module that finds no capability (has_capability) offers no filters.
        try:
            from .filter_sets import register_core_filter_sets_capability

            register_core_filter_sets_capability()
        except Exception:
            logger.exception("Tec-Tac core.filter_sets capability registration failed")

        # 1.17.104: core.module_updates (the read-only list of available module updates, phase 1 of module automatic updates). Guarded like
        # the others: a fault here never aborts start-up, and a module that finds no capability (has_capability) reads nothing.
        try:
            from .module_updates import register_core_module_updates_capability

            register_core_module_updates_capability()
        except Exception:
            logger.exception("Tec-Tac core.module_updates capability registration failed")

        # Tactical's native role/account editors can otherwise grant effective
        # superuser authority to mid-level managers. Install the Core-owned,
        # authenticated mutation guard without modifying upstream Tactical code.
        try:
            # Keep the precise guard import inside the compatibility boundary.
            # A syntax/import error in that module must not abort AppConfig.ready().
            from .tactical_account_guard import install_tactical_account_guard

            install_tactical_account_guard()
        except Exception:
            # Tec-Tac must never make Tactical unavailable because an upstream
            # account view or the precise guard module itself changed. The
            # fail-closed installer lives in a separate module so it remains
            # available even when the precise module cannot import.
            logger.exception(
                "Tec-Tac precise Tactical account guard failed; enabling fail-closed compatibility guard"
            )
            try:
                from .tactical_account_guard_fallback import install_tactical_account_guard_fail_closed

                install_tactical_account_guard_fail_closed()
            except Exception:
                # Last-resort startup safety: log loudly but never abort Tactical.
                logger.exception("Tec-Tac fail-closed Tactical account guard installation failed")

        # 1.17.68 (Johan, 21 October 2026): while a replacement of Windows Patching (Advanced Patch Management) is honoured, Tactical's own patch
        # policy is switched off: its two documented task switches are set and Agent.approve_updates is inert. Nothing is written to Tactical.
        # Guarded step by step inside apply_at_startup: a fault leaves Tactical's own patching on and never aborts start-up.
        try:
            from .patch_lockdown import apply_at_startup, register_core_patch_lockdown_capability

            register_core_patch_lockdown_capability()
            apply_at_startup()
        except Exception:
            logger.exception("Tec-Tac patch lockdown could not be applied; Tactical's own patch policy stays as it was")

        # 1.17.71: the capability that tells a module which installed modules depend on it (Groups uses it before a delete). Its own try block:
        # a fault is logged and never stops start-up.
        try:
            from .module_dependants import register_core_module_dependants_capability

            register_core_module_dependants_capability()
        except Exception:
            logger.exception("Tec-Tac core.module_dependants capability could not be registered")

        # 1.18.44: the capability that follows a bulk run after the page is closed. Its own try block: a fault is logged and never stops start-up.
        try:
            from .result_checks import register_core_result_checks_capability

            register_core_result_checks_capability()
        except Exception:
            logger.exception("Tec-Tac core.result_checks capability could not be registered")

        # 1.18.65: three small helpers every module can use (core.stored_scope, core.audit_outcome, core.job_outcome). Each in its own try block:
        # a fault is logged and never stops start-up, and a module that finds no capability (has_capability) does not use it.
        try:
            from .stored_scope import register_core_stored_scope_capability

            register_core_stored_scope_capability()
        except Exception:
            logger.exception("Tec-Tac core.stored_scope capability could not be registered")

        try:
            from .audit import register_core_audit_outcome_capability

            register_core_audit_outcome_capability()
        except Exception:
            logger.exception("Tec-Tac core.audit_outcome capability could not be registered")

        try:
            from .job_outcome import register_core_job_outcome_capability

            register_core_job_outcome_capability()
        except Exception:
            logger.exception("Tec-Tac core.job_outcome capability could not be registered")

        # 1.18.67: the people directory a module calls instead of reading the user model (core.user_directory). Its own try block.
        try:
            from .user_directory import register_core_user_directory_capability

            register_core_user_directory_capability()
        except Exception:
            logger.exception("Tec-Tac core.user_directory capability could not be registered")

        # 1.18.56: the capability a module uses to take a request from the Engineer Console (core.console_session). Its own try block: a fault is
        # logged and never stops start-up.
        try:
            from .console_sessions import register_core_console_session_capability

            register_core_console_session_capability()
        except Exception:
            logger.exception("Tec-Tac core.console_session capability could not be registered")

        # Core owns the compatibility boundary with Tactical Report Manager.
        # Install this before module AppConfig.ready() registrations execute so
        # modules never need to import ee.reporting internals themselves.
        install_tactical_reporting_bridge()

        # Swagger/OpenAPI is generated after Django app startup. Install one
        # post-processing hook so all Core and dynamically mounted module
        # endpoints under /api/tfd/ are grouped consistently.
        try:
            from .openapi import install_openapi_grouping
            install_openapi_grouping()
        except Exception:
            # Documentation grouping must never affect Tactical availability.
            logger.exception("Tec-Tac OpenAPI grouping hook installation failed")

        # Register framework-owned API routes in memory. This deliberately
        # avoids editing Tactical's tracked tacticalrmm/urls.py file.
        from tacticalrmm import urls as tactical_urls

        route_prefix = "api/tfd/"
        route_exists = any(
            str(getattr(pattern, "pattern", "")) == route_prefix
            for pattern in tactical_urls.urlpatterns
        )
        if not route_exists:
            tactical_urls.urlpatterns.append(
                path(route_prefix, include("tec_tac.urls"))
            )

        # 1.17.31 (C4): the ticketed terminal socket ws/tfd/agent-terminal/<ticket>/, appended once to Tactical's ws_urlpatterns.
        # Guarded: a fault here must never abort start-up. Skipped in DEMO, where Tactical also has no terminal route.
        try:
            from .tactical_websocket import install_tactical_websocket_route

            install_tactical_websocket_route()
        except Exception:
            logger.exception("Tec-Tac ticketed terminal socket route installation failed")

        # 1.17.90: the endpoint agent socket ws/tfd/endpoint-agent/ (AD-54). Its own guarded block: a fault here is logged and start-up
        # goes on, and a fault in the consumer later closes the socket 4503 and never stops Tactical.
        try:
            from .endpoint_transport import install_endpoint_agent_route, raise_open_file_limit, serves_asgi

            install_endpoint_agent_route()
            # 1.17.93: an ASGI worker holds one descriptor per agent socket; the default soft limit of 1024 ran out near 968 agents.
            # Celery workers and manage.py commands are left alone. The route raises it again at the first socket (once per process).
            if serves_asgi():
                raise_open_file_limit()
        except Exception:
            logger.exception("Tec-Tac endpoint agent socket route installation failed")

        # 1.18.46: the Network Probe socket ws/tfd/network-probe/ (AD-54, C1). Its own guarded block, apart from the agent route: a fault here is
        # logged and start-up goes on, and a fault in the consumer later closes the socket 4503 and never stops Tactical.
        try:
            from .probe_transport import install_probe_route

            install_probe_route()
        except Exception:
            logger.exception("Tec-Tac network probe socket route installation failed")
        # 1.18.47: the two tunnel data routes (C2): ws/tfd/network-probe/tunnel/ (the probe) and ws/tfd/probe-tunnel/ (the engineer's Console).
        # Each in its own guarded block, apart from the control route and the agent route: a fault is logged and start-up goes on, and a
        # fault in a consumer later closes that socket 4503 and never stops Tactical.
        try:
            from .probe_tunnel import install_tunnel_probe_route

            install_tunnel_probe_route()
        except Exception:
            logger.exception("Tec-Tac network probe tunnel (probe side) route installation failed")

        try:
            from .probe_tunnel import install_tunnel_console_route

            install_tunnel_console_route()
        except Exception:
            logger.exception("Tec-Tac network probe tunnel (Console side) route installation failed")
