from .account_security_views import AccountSecurityPolicyView
from .account_self_service_views import MyAccountPasswordView, MyAccountTacticalUiView, MyAccountTotpResetView, MyAccountView
from .resource_views import ResourceListView, ResourceDetailView, ResourceMutableListView, ResourceMutableDetailView, ResourceCustomFieldsView, ResourceCustomFieldDefinitionsView
from .server_backup_views import BackupRestoreView, BackupRestoreJobView
from .sandbox_views import SandboxRunCancelView, SandboxStatusView
from .console_certificate_views import (
    ConsoleCertificateCaReplaceView, ConsoleCertificateCaView, ConsoleCertificateEnrolmentCancelView, ConsoleCertificateEnrolmentCodeView,
    ConsoleCertificateEnrolView, ConsoleCertificateIssueView, ConsoleCertificateListView, ConsoleCertificateMineView, ConsoleCertificateRevokeView,
)
from .console_session_views import (
    ConsoleSessionActivityView, ConsoleSessionAuthoriseView, ConsoleSessionCurrentView, ConsoleSessionSignInInfoView, ConsoleSessionSignOutView,
    ConsoleSessionTokenView,
)
from .server_maintenance_views import (
    ServerMaintenanceActionListView, ServerMaintenanceJobListView,
    ServerMaintenanceJobDetailView, ServerMaintenanceJobCancelView, ServerMaintenanceJobLogView,
)
from .session_security_views import (
    CurrentSessionView, SessionActivityView, SessionListView, SessionRevokeView,
    RevokeOtherSessionsView, SessionPolicyView, SessionAuditView, SessionDiagnosticsView,
    AdminAllLoginSessionsRevokeView, SessionThemeView, AdminLoginSessionListView, AdminLoginSessionRevokeView, AdminUserLoginSessionsRevokeView,
)
from .dashboard_views import DashboardListCreateView, DashboardDetailView
from .runtime_settings import RuntimeSettingsView, UpdateSourceView
from .module_licensing_views import LicensingStatusView
from .saved_view_views import SavedViewListCreateView, SavedViewDetailView
from .filter_set_views import FilterSetListCreateView, FilterSetDetailView, FilterSetFieldsView, FilterValuesView
from .preference_views import UserPreferencesView
from .module_preference_views import ModulePreferenceDetailView, ModulePreferenceListView
from .notice_views import NoticeListCreateView, NoticeReadView, NoticeReadAllView, NoticeClearReadView
from .result_check_views import ResultCheckView
from .mfa_backup_views import MfaBackupCodesView, AdminUserMfaRecoveryView, BackupCodeLoginView
from .housekeeping_views import HousekeepingStatusView, HousekeepingPurgeView
from .diagnostic_views import SystemDiagnosticsView
from .sso_origin_views import SsoOriginCheckView
from .capability_views import CapabilityListView, CapabilityDetailView
from .contract_views import ContractCatalogView, ContractExportView
from .audit_views import AuditRecordView
from .tactical_operation_views import TacticalOperationView
from .tactical_websocket_views import TacticalWebSocketTicketView
from .agent_download_views import AgentDownloadView, InstallerDownloadView
from .installer_address_views import InstallerAddressRegenerateView
from django.urls import path
from .views import (
    ExtensionPermissionCatalogView, ModuleCatalogView, ModuleJobView,
    ModulePackageInspectView, ModulePackageStageView, ModulePackageInstallView,
    ModuleRemoveView, RoleExtensionPermissionsView, TotpEnrollmentView, TotpQrView,
    SystemUpdateStatusView, SystemUpdatePackageInspectView, SystemUpdatePackageStageView,
    SystemUpdatePackageInstallView, SystemUpdateJobView, SystemUpdateOnlineStatusView,
    SystemUpdateBranchesView, SystemUpdateVersionsView, SystemUpdateOnlineStageView, SystemUpdateJobListView, SystemUpdateJobLogView, SystemUpdateTrustPolicyView, UiContextView,
)
from .module_repository_views import (
    ModuleRepositoryListView, ModuleRepositoryDetailView, ModuleRepositorySyncView,
    ModuleRepositorySyncAllView, ModuleOnlineCatalogView, ModuleOnlineStageView, ModuleOnlineStageBatchView,
)
from .module_allowed_views import ModuleAllowedCatalogView, ModuleAllowedRefreshView, ModuleAllowedSelectionView, ModuleOnlineInstallPlanView
from .module_install_run_views import ModuleOnlineInstallProgressView, ModuleOnlineInstallRunView, ModuleOnlineInstallStopView
from .module_update_views import ModuleUpdateListView, ModuleUpdateCountView
from .scheduler_views import (
    SchedulerActionListView, SchedulerListView, SchedulerDetailView,
    SchedulerRunNowView, SchedulerRunListView, SchedulerConfigView, SchedulerHealthView, SchedulerSelfTestView,
    SchedulerEventJobsView, SchedulerSystemActionConfirmationView,
    SchedulerOrphanedListView, SchedulerOrphanedDisableView, SchedulerOrphanedRemoveView,
    SchedulerOrphanedModuleDisableView, SchedulerOrphanedModuleRemoveView,
)
from .module_v2_views import (
    ModuleV2CatalogView, ModuleV2InspectView, ModuleV2StageView, ModuleV2InstallView,
    ModuleV2StateView, ModuleV2VisibilityView, ModuleV2RemoveCheckView, ModuleV2JobHistoryView, ModuleV2JobHistoryListView, ModuleV2JobView, ModuleV2JobLogView,
)
from .module_hotfix_views import (
    ModuleHotfixInspectView, ModuleHotfixStageView, ModuleHotfixApplyView,
    ModuleHotfixListView, ModuleHotfixRollbackView, ModuleHotfixJobView,
)
urlpatterns = [
    path("account/", MyAccountView.as_view(), name="tec-tac-my-account"),
    path("account/password/", MyAccountPasswordView.as_view(), name="tec-tac-my-account-password"),
    path("account/totp/reset/", MyAccountTotpResetView.as_view(), name="tec-tac-my-account-totp-reset"),
    path("account/tactical-ui/", MyAccountTacticalUiView.as_view(), name="tec-tac-my-account-tactical-ui"),
    path("session/current/", CurrentSessionView.as_view(), name="tec-tac-session-current"),
    path("session/activity/", SessionActivityView.as_view(), name="tec-tac-session-activity"),
    path("session/sessions/", SessionListView.as_view(), name="tec-tac-session-list"),
    path("session/sessions/<uuid:session_id>/revoke/", SessionRevokeView.as_view(), name="tec-tac-session-revoke"),
    path("session/theme/", SessionThemeView.as_view(), name="tec-tac-session-theme"),
    path("session/revoke-others/", RevokeOtherSessionsView.as_view(), name="tec-tac-session-revoke-others"),
    path("session/policy/", SessionPolicyView.as_view(), name="tec-tac-session-policy"),
    path("session/audit/", SessionAuditView.as_view(), name="tec-tac-session-audit"),
    path("session/diagnostics/", SessionDiagnosticsView.as_view(), name="tec-tac-session-diagnostics"),
    path("access/sso-origin/", SsoOriginCheckView.as_view(), name="tec-tac-access-sso-origin"),
    path("access/security-policy/", AccountSecurityPolicyView.as_view(), name="tec-tac-access-security-policy"),
    path("access/sessions/", AdminLoginSessionListView.as_view(), name="tec-tac-access-login-sessions"),
    path("access/sessions/revoke-all/", AdminAllLoginSessionsRevokeView.as_view(), name="tec-tac-access-login-sessions-revoke-all"),
    path("access/sessions/<str:session_ref>/revoke/", AdminLoginSessionRevokeView.as_view(), name="tec-tac-access-login-session-revoke"),
    path("access/users/<int:user_id>/sessions/revoke/", AdminUserLoginSessionsRevokeView.as_view(), name="tec-tac-access-user-login-sessions-revoke"),
    path("auth/mfa/backup-codes/", MfaBackupCodesView.as_view(), name="tec-tac-mfa-backup-codes"),
    path("access/users/<int:user_id>/mfa/", AdminUserMfaRecoveryView.as_view(), name="tec-tac-access-user-mfa-recovery"),
    path("auth/login/backup-code/", BackupCodeLoginView.as_view(), name="tec-tac-backup-code-login"),
    path("dashboards/", DashboardListCreateView.as_view(), name="tec-tac-dashboards"),
    path("dashboards/<uuid:dashboard_id>/", DashboardDetailView.as_view(), name="tec-tac-dashboard-detail"),
    path("saved-views/", SavedViewListCreateView.as_view(), name="tec-tac-saved-views"),
    path("saved-views/<uuid:view_id>/", SavedViewDetailView.as_view(), name="tec-tac-saved-view-detail"),
    path("filter-sets/", FilterSetListCreateView.as_view(), name="tec-tac-filter-sets"),
    path("filter-sets/fields/", FilterSetFieldsView.as_view(), name="tec-tac-filter-set-fields"),
    path("filter-sets/<uuid:set_id>/", FilterSetDetailView.as_view(), name="tec-tac-filter-set-detail"),
    path("filter-values/", FilterValuesView.as_view(), name="tec-tac-filter-values"),
    path("contracts/", ContractCatalogView.as_view(), name="tec-tac-contracts"),
    path("contracts/export/", ContractExportView.as_view(), name="tec-tac-contract-export"),
    path("resources/custom-fields/", ResourceCustomFieldDefinitionsView.as_view(), name="tec-tac-resource-custom-field-definitions"),
    path("resources/clients/", ResourceMutableListView.as_view(resource_type="client"), name="tec-tac-resource-clients"),
    path("resources/clients/<int:resource_id>/", ResourceMutableDetailView.as_view(resource_type="client"), name="tec-tac-resource-client-detail"),
    path("resources/clients/<int:resource_id>/custom-fields/", ResourceCustomFieldsView.as_view(resource_type="client"), name="tec-tac-resource-client-custom-fields"),
    path("resources/sites/", ResourceMutableListView.as_view(resource_type="site"), name="tec-tac-resource-sites"),
    path("resources/sites/<int:resource_id>/", ResourceMutableDetailView.as_view(resource_type="site"), name="tec-tac-resource-site-detail"),
    path("resources/sites/<int:resource_id>/custom-fields/", ResourceCustomFieldsView.as_view(resource_type="site"), name="tec-tac-resource-site-custom-fields"),
    path("resources/agents/", ResourceListView.as_view(resource_type="agent"), name="tec-tac-resource-agents"),
    path("resources/agents/<str:resource_id>/", ResourceDetailView.as_view(resource_type="agent"), name="tec-tac-resource-agent-detail"),
    path("audit/record/", AuditRecordView.as_view(), name="tec-tac-audit-record"),
    path("tactical-operations/<str:module_id>/<str:operation_id>/", TacticalOperationView.as_view(), name="tec-tac-tactical-operations"),
    path("tactical-websocket/<str:module_id>/<str:kind>/tickets/", TacticalWebSocketTicketView.as_view(), name="tec-tac-tactical-websocket-ticket"),
    path("console-certificates/", ConsoleCertificateListView.as_view(), name="tec-tac-console-certificates"),
    path("console-certificates/mine/", ConsoleCertificateMineView.as_view(), name="tec-tac-console-certificates-mine"),
    path("console-certificates/mine/enrolment-code/", ConsoleCertificateEnrolmentCodeView.as_view(), name="tec-tac-console-certificates-code"),
    path("console-certificates/enrol/", ConsoleCertificateEnrolView.as_view(), name="tec-tac-console-certificates-enrol"),
    path("console-certificates/issue/", ConsoleCertificateIssueView.as_view(), name="tec-tac-console-certificates-issue"),
    path("console-certificates/enrolments/<uuid:enrolment_id>/cancel/", ConsoleCertificateEnrolmentCancelView.as_view(), name="tec-tac-console-certificates-cancel"),
    path("console-certificates/ca/", ConsoleCertificateCaView.as_view(), name="tec-tac-console-certificates-ca"),
    path("console-certificates/ca/replace/", ConsoleCertificateCaReplaceView.as_view(), name="tec-tac-console-certificates-ca-replace"),
    path("console-certificates/<str:serial>/revoke/", ConsoleCertificateRevokeView.as_view(), name="tec-tac-console-certificates-revoke"),
    path("console-sessions/authorise/", ConsoleSessionAuthoriseView.as_view(), name="tec-tac-console-sessions-authorise"),
    path("console-sessions/token/", ConsoleSessionTokenView.as_view(), name="tec-tac-console-sessions-token"),
    path("console-sessions/sign-in-info/", ConsoleSessionSignInInfoView.as_view(), name="tec-tac-console-sessions-sign-in-info"),
    path("console-sessions/current/", ConsoleSessionCurrentView.as_view(), name="tec-tac-console-sessions-current"),
    path("console-sessions/activity/", ConsoleSessionActivityView.as_view(), name="tec-tac-console-sessions-activity"),
    path("console-sessions/sign-out/", ConsoleSessionSignOutView.as_view(), name="tec-tac-console-sessions-sign-out"),
    path("agent-downloads/<str:token>/", AgentDownloadView.as_view(), name="tec-tac-agent-download"),
    path("endpoint-agent/<str:part>/installer.msi", InstallerDownloadView.as_view(), name="tec-tac-endpoint-agent-installer-part"),
    path("system/installer-address/regenerate/", InstallerAddressRegenerateView.as_view(), name="tec-tac-installer-address-regenerate"),
    path("capabilities/", CapabilityListView.as_view(), name="tec-tac-capabilities"),
    path("capabilities/<str:capability_id>/", CapabilityDetailView.as_view(), name="tec-tac-capability-detail"),
    path("scheduler/actions/", SchedulerActionListView.as_view(), name="tec-tac-scheduler-actions"),
    path("scheduler/schedules/", SchedulerListView.as_view(), name="tec-tac-scheduler-schedules"),
    path("scheduler/schedules/<uuid:schedule_id>/", SchedulerDetailView.as_view(), name="tec-tac-scheduler-schedule-detail"),
    path("scheduler/schedules/<uuid:schedule_id>/run/", SchedulerRunNowView.as_view(), name="tec-tac-scheduler-run-now"),
    path("scheduler/runs/", SchedulerRunListView.as_view(), name="tec-tac-scheduler-runs"),
    path("scheduler/config/", SchedulerConfigView.as_view(), name="tec-tac-scheduler-config"),
    path("scheduler/health/", SchedulerHealthView.as_view(), name="tec-tac-scheduler-health"),
    path("scheduler/event-jobs/", SchedulerEventJobsView.as_view(), name="tec-tac-scheduler-event-jobs"),
    path("scheduler/self-test/", SchedulerSelfTestView.as_view(), name="tec-tac-scheduler-self-test"),
    path("scheduler/orphaned/", SchedulerOrphanedListView.as_view(), name="tec-tac-scheduler-orphaned"),
    path("scheduler/orphaned/<uuid:schedule_id>/disable/", SchedulerOrphanedDisableView.as_view(), name="tec-tac-scheduler-orphaned-disable"),
    path("scheduler/orphaned/<uuid:schedule_id>/", SchedulerOrphanedRemoveView.as_view(), name="tec-tac-scheduler-orphaned-remove"),
    path("scheduler/orphaned/modules/<str:module_id>/disable/", SchedulerOrphanedModuleDisableView.as_view(), name="tec-tac-scheduler-orphaned-module-disable"),
    path("scheduler/orphaned/modules/<str:module_id>/", SchedulerOrphanedModuleRemoveView.as_view(), name="tec-tac-scheduler-orphaned-module-remove"),
    path("scheduler/system-actions/confirmation/", SchedulerSystemActionConfirmationView.as_view(), name="tec-tac-scheduler-system-action-confirmation"),

    path("ui/context/", UiContextView.as_view(), name="tec-tac-ui-context"),
    path("ui/preferences/", UserPreferencesView.as_view(), name="tec-tac-user-preferences"),
    path("module-preferences/<str:module_id>/", ModulePreferenceListView.as_view(), name="tec-tac-module-preferences"),
    path("module-preferences/<str:module_id>/<str:name>/", ModulePreferenceDetailView.as_view(), name="tec-tac-module-preference-detail"),
    path("ui/notices/", NoticeListCreateView.as_view(), name="tec-tac-notices"),
    path("ui/notices/<uuid:notice_id>/read/", NoticeReadView.as_view(), name="tec-tac-notice-read"),
    path("ui/notices/read-all/", NoticeReadAllView.as_view(), name="tec-tac-notices-read-all"),
    path("ui/notices/clear-read/", NoticeClearReadView.as_view(), name="tec-tac-notices-clear-read"),
    path("ui/result-checks/<uuid:check_id>/", ResultCheckView.as_view(), name="tec-tac-ui-result-check"),
    path("system/runtime-settings/", RuntimeSettingsView.as_view(), name="tec-tac-runtime-settings"),
    path("system/update-source/", UpdateSourceView.as_view(), name="tec-tac-update-source"),
    path("system/licensing/", LicensingStatusView.as_view(), name="tec-tac-licensing-status"),
    path("system/diagnostics/", SystemDiagnosticsView.as_view(), name="tec-tac-system-diagnostics"),
    path("system/backups/restore/", BackupRestoreView.as_view(), name="tec-tac-backup-restore"),
    path("system/backups/restore/jobs/<uuid:job_id>/", BackupRestoreJobView.as_view(), name="tec-tac-backup-restore-job"),
    path("system/storage/", HousekeepingStatusView.as_view(), name="tec-tac-housekeeping-status"),
    path("system/storage/purge/", HousekeepingPurgeView.as_view(), name="tec-tac-housekeeping-purge"),
    path("system/maintenance/actions/", ServerMaintenanceActionListView.as_view(), name="tec-tac-server-maintenance-actions"),
    path("system/maintenance/jobs/", ServerMaintenanceJobListView.as_view(), name="tec-tac-server-maintenance-jobs"),
    path("system/maintenance/jobs/<uuid:job_id>/", ServerMaintenanceJobDetailView.as_view(), name="tec-tac-server-maintenance-job-detail"),
    path("system/maintenance/jobs/<uuid:job_id>/log/", ServerMaintenanceJobLogView.as_view(), name="tec-tac-server-maintenance-job-log"),
    path("system/maintenance/jobs/<uuid:job_id>/cancel/", ServerMaintenanceJobCancelView.as_view(), name="tec-tac-server-maintenance-job-cancel"),
    path("system/sandbox/status/", SandboxStatusView.as_view(), name="tec-tac-sandbox-status"),
    path("system/sandbox/runs/<str:run_id>/cancel/", SandboxRunCancelView.as_view(), name="tec-tac-sandbox-run-cancel"),
    path("system/updates/", SystemUpdateStatusView.as_view(), name="tec-tac-system-update-status"),
    path("system/updates/trust-policy/", SystemUpdateTrustPolicyView.as_view(), name="tec-tac-system-update-trust-policy"),
    path("system/updates/packages/inspect/", SystemUpdatePackageInspectView.as_view(), name="tec-tac-system-update-package-inspect"),
    path("system/updates/packages/<uuid:upload_id>/", SystemUpdatePackageStageView.as_view(), name="tec-tac-system-update-package-stage"),
    path("system/updates/packages/<uuid:upload_id>/install/", SystemUpdatePackageInstallView.as_view(), name="tec-tac-system-update-package-install"),
    path("system/updates/jobs/", SystemUpdateJobListView.as_view(), name="tec-tac-system-update-jobs"),
    path("system/updates/jobs/<uuid:job_id>/", SystemUpdateJobView.as_view(), name="tec-tac-system-update-job"),
    path("system/updates/jobs/<uuid:job_id>/log/", SystemUpdateJobLogView.as_view(), name="tec-tac-system-update-job-log"),
    path("system/updates/online/", SystemUpdateOnlineStatusView.as_view(), name="tec-tac-system-update-online-status"),
    path("system/updates/branches/", SystemUpdateBranchesView.as_view(), name="tec-tac-system-update-branches"),
    path("system/updates/versions/", SystemUpdateVersionsView.as_view(), name="tec-tac-system-update-versions"),
    path("system/updates/online/stage/", SystemUpdateOnlineStageView.as_view(), name="tec-tac-system-update-online-stage"),
    path("auth/totp/enrollment/", TotpEnrollmentView.as_view(), name="tec-tac-totp-enrollment"),
    path("auth/totp/qr/", TotpQrView.as_view(), name="tec-tac-totp-qr"),
    path("access/extensions/", ExtensionPermissionCatalogView.as_view(), name="tec-tac-extension-permissions"),
    path("modules/", ModuleCatalogView.as_view(), name="tec-tac-module-catalog"),
    path("modules/packages/inspect/", ModulePackageInspectView.as_view(), name="tec-tac-module-package-inspect"),
    path("modules/packages/<uuid:upload_id>/", ModulePackageStageView.as_view(), name="tec-tac-module-package-stage"),
    path("modules/packages/<uuid:upload_id>/install/", ModulePackageInstallView.as_view(), name="tec-tac-module-package-install"),
    path("modules/<str:plugin_id>/remove/", ModuleRemoveView.as_view(), name="tec-tac-module-remove"),
    path("modules/jobs/<uuid:job_id>/", ModuleJobView.as_view(), name="tec-tac-module-job"),
    path("modules/repositories/", ModuleRepositoryListView.as_view(), name="tec-tac-module-repositories"),
    path("modules/repositories/sync/", ModuleRepositorySyncAllView.as_view(), name="tec-tac-module-repositories-sync"),
    path("modules/repositories/<str:repository_id>/", ModuleRepositoryDetailView.as_view(), name="tec-tac-module-repository-detail"),
    path("modules/repositories/<str:repository_id>/sync/", ModuleRepositorySyncView.as_view(), name="tec-tac-module-repository-sync"),
    path("modules/catalog/online/", ModuleOnlineCatalogView.as_view(), name="tec-tac-module-online-catalog"),
    path("modules/catalog/online/stage/", ModuleOnlineStageView.as_view(), name="tec-tac-module-online-stage"),
    path("modules/catalog/online/stage/batch/", ModuleOnlineStageBatchView.as_view(), name="tec-tac-module-online-stage-batch"),
    path("modules/catalog/allowed/", ModuleAllowedCatalogView.as_view(), name="tec-tac-module-allowed-catalog"),
    path("modules/catalog/allowed/refresh/", ModuleAllowedRefreshView.as_view(), name="tec-tac-module-allowed-refresh"),
    path("modules/catalog/allowed/selection/", ModuleAllowedSelectionView.as_view(), name="tec-tac-module-allowed-selection"),
    path("modules/catalog/online/plan/", ModuleOnlineInstallPlanView.as_view(), name="tec-tac-module-online-plan"),
    path("modules/catalog/online/install/", ModuleOnlineInstallRunView.as_view(), name="tec-tac-module-online-install"),
    path("modules/catalog/online/install/<uuid:run_id>/", ModuleOnlineInstallProgressView.as_view(), name="tec-tac-module-online-install-progress"),
    path("modules/catalog/online/install/<uuid:run_id>/stop/", ModuleOnlineInstallStopView.as_view(), name="tec-tac-module-online-install-stop"),
    path("modules/updates/", ModuleUpdateListView.as_view(), name="tec-tac-module-updates"),
    path("modules/updates/count/", ModuleUpdateCountView.as_view(), name="tec-tac-module-updates-count"),
    path("modules/v2/", ModuleV2CatalogView.as_view(), name="tec-tac-module-v2-catalog"),
    path("modules/v2/packages/inspect/", ModuleV2InspectView.as_view(), name="tec-tac-module-v2-inspect"),
    path("modules/v2/packages/<uuid:upload_id>/", ModuleV2StageView.as_view(), name="tec-tac-module-v2-stage"),
    path("modules/v2/packages/<uuid:upload_id>/install/", ModuleV2InstallView.as_view(), name="tec-tac-module-v2-install"),
    path("modules/v2/<str:plugin_id>/state/", ModuleV2StateView.as_view(), name="tec-tac-module-v2-state"),
    path("modules/v2/<str:plugin_id>/visibility/", ModuleV2VisibilityView.as_view(), name="tec-tac-module-v2-visibility"),
    path("modules/v2/<str:plugin_id>/remove-check/", ModuleV2RemoveCheckView.as_view(), name="tec-tac-module-v2-remove-check"),
    path("modules/v2/jobs/", ModuleV2JobHistoryView.as_view(), name="tec-tac-module-v2-job-history"),
    path("modules/v2/jobs/history/", ModuleV2JobHistoryListView.as_view(), name="tec-tac-module-v2-job-history-list"),
    path("modules/v2/jobs/<uuid:job_id>/", ModuleV2JobView.as_view(), name="tec-tac-module-v2-job"),
    path("modules/v2/jobs/<uuid:job_id>/log/", ModuleV2JobLogView.as_view(), name="tec-tac-module-v2-job-log"),
    path("modules/hotfixes/inspect/", ModuleHotfixInspectView.as_view(), name="tec-tac-module-hotfix-inspect"),
    path("modules/hotfixes/<uuid:upload_id>/", ModuleHotfixStageView.as_view(), name="tec-tac-module-hotfix-stage"),
    path("modules/hotfixes/<uuid:upload_id>/apply/", ModuleHotfixApplyView.as_view(), name="tec-tac-module-hotfix-apply"),
    path("modules/hotfixes/jobs/<uuid:job_id>/", ModuleHotfixJobView.as_view(), name="tec-tac-module-hotfix-job"),
    path("modules/v2/<str:plugin_id>/hotfixes/", ModuleHotfixListView.as_view(), name="tec-tac-module-hotfix-list"),
    path("modules/v2/<str:plugin_id>/hotfixes/<str:hotfix_id>/rollback/", ModuleHotfixRollbackView.as_view(), name="tec-tac-module-hotfix-rollback"),
    path("access/roles/<int:role_id>/permissions/", RoleExtensionPermissionsView.as_view(), name="tec-tac-role-extension-permissions"),
]
