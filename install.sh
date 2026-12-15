#!/usr/bin/env bash
set -euo pipefail

TACTICAL_ROOT="${TACTICAL_ROOT:-/rmm}"
BACKEND_DIR="${TACTICAL_ROOT}/api/tacticalrmm"
VENV_PYTHON="${TACTICAL_ROOT}/api/env/bin/python"
MANAGE_PY="${BACKEND_DIR}/manage.py"
LOCAL_SETTINGS="${BACKEND_DIR}/tacticalrmm/local_settings.py"

SOURCE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEC_TAC_CONFIG_FILE="${TEC_TAC_CONFIG_FILE:-/opt/tec-tac/etc/tec-tac.conf}"
load_tec_tac_config() {
    local file="$1" line key value
    [[ -f "$file" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        [[ "$line" == *=* ]] || { printf '[TEC-TAC] ERROR: Malformed Tec-Tac config line in %s\n' "$file" >&2; return 1; }
        key="${line%%=*}"; value="${line#*=}"
        [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || { printf '[TEC-TAC] ERROR: Invalid Tec-Tac config key: %s\n' "$key" >&2; return 1; }
        case "$key" in
            TEC_TAC_*|TACTICAL_*|FRAMEWORK_REPOSITORY|UI_REPOSITORY|REPO_ROOT|UI_SYNC_SCRIPT|UI_ROOT|GITHUB_TOKEN_FILE) ;;
            *) printf '[TEC-TAC] ERROR: Unsupported Tec-Tac config key: %s\n' "$key" >&2; return 1 ;;
        esac
        printf -v "$key" '%s' "$value"
    done < "$file"
}
# 1.17.48: TEC_TAC_API_URL is the address of this server's Tec-Tac API. The UI installer owns the order (caller, config file, the file it
# wrote last time, Tactical's PROD_URL) and checks the format. Core only keeps the key. The caller's value is read before the config is
# loaded, because the loader would otherwise let the file override the caller, and the UI installer deliberately lets the caller win.
CALLER_API_URL="${TEC_TAC_API_URL-}"
# 1.17.98: read before the config, like CALLER_API_URL, so only the caller (the root system updater) can set it.
CALLER_STAGED_SOURCE="${TEC_TAC_STAGED_SOURCE_CHECKOUT-}"
load_tec_tac_config "${TEC_TAC_CONFIG_FILE}" || exit 1
if [[ -n "${CALLER_API_URL}" ]]; then
    TEC_TAC_API_URL="${CALLER_API_URL}"
fi
TEC_TAC_ROOT="${TEC_TAC_ROOT:-/opt/tec-tac}"
TEC_TAC_SOURCE_ROOT="${TEC_TAC_SOURCE_ROOT:-/opt/tec-tac-src}"
TEC_TAC_FRAMEWORK_SOURCE="${TEC_TAC_FRAMEWORK_SOURCE:-${SOURCE_ROOT}}"
TEC_TAC_UI_SOURCE="${TEC_TAC_UI_SOURCE:-${TEC_TAC_SOURCE_ROOT}/ui}"
FRAMEWORK_DIR="${TEC_TAC_FRAMEWORK_ROOT:-${TEC_TAC_ROOT}/framework}"
EXTENSIONS_DIR="${TEC_TAC_EXTENSIONS_ROOT:-${TEC_TAC_ROOT}/extensions}"
REPORTSETS_DIR="${TEC_TAC_REPORTSETS_ROOT:-${TEC_TAC_ROOT}/reportsets}"
RUNTIME_SCRIPTS_DIR="${TEC_TAC_SCRIPTS_ROOT:-${TEC_TAC_ROOT}/scripts}"
SOURCE_FRAMEWORK_DIR="${SOURCE_ROOT}/framwork"
SOURCE_EXTENSIONS_DIR="${SOURCE_ROOT}/extensions"
SOURCE_REPORTSETS_DIR="${SOURCE_ROOT}/reportsets"
SOURCE_SCRIPTS_DIR="${SOURCE_ROOT}/scripts"
SOURCE_TEMPLATES_DIR="${SOURCE_ROOT}/templates"
BOOTSTRAP_MODULE_DIR="${TEC_TAC_BOOTSTRAP_MODULE_DIR:-${SOURCE_ROOT}/bootstrap-modules}"
VERSION_FILE="${SOURCE_ROOT}/VERSION"
REPO_ROOT="${TEC_TAC_ROOT}"

BEGIN_MARKER="# BEGIN TEC-TAC EXTENSION FRAMEWORK"
END_MARKER="# END TEC-TAC EXTENSION FRAMEWORK"
OLD_BEGIN_MARKER="# BEGIN TFD REPORTING EXTENSION"
OLD_END_MARKER="# END TFD REPORTING EXTENSION"

log() { printf '[TEC-TAC] %s\n' "$*"; }
fail() { printf '[TEC-TAC] ERROR: %s\n' "$*" >&2; exit 1; }
# 1.17.43: refuse() is fail() for a pre-flight that stops before the first mutation (no mkdir, cp, chown or migration has run yet).
# It exits 78 (EX_CONFIG). The update helper reads that status as "refused, nothing changed": it restores the source checkout and
# does not reinstall. Use it only before the first mutation; every later failure keeps fail() and exit 1.
refuse() { printf '[TEC-TAC] ERROR: %s\n' "$*" >&2; printf '[TEC-TAC-INSTALL] REFUSED: %s\n' "$*" >&2; exit 78; }
# 1.17.15: a root helper is copied with any trailing carriage return removed. A Windows checkout can carry CRLF line endings,
# and then the shebang names a file that does not exist, which sudo reports as "unable to execute".
install_root_script() {
    local source="$1" target="$2" staged
    staged="$(mktemp)"
    sed 's/\r$//' "${source}" > "${staged}"
    install -o root -g root -m 0755 "${staged}" "${target}"
    rm -f "${staged}"
}

if [[ ${EUID} -ne 0 ]]; then
    fail "Run this installer as root (for example: sudo bash install.sh)."
fi

PACKAGE_VERSION="unknown"
if [[ -f "${VERSION_FILE}" ]]; then
    PACKAGE_VERSION="$(tr -d '[:space:]' < "${VERSION_FILE}")"
fi
log "Installing Tec-Tac framework ${PACKAGE_VERSION}."
log "Tec-Tac source: ${SOURCE_ROOT}"
# 1.17.98: System Update runs this installer from a root-owned staging copy that was verified against the signed release, and
# names the source checkout that copy stands for. The config then keeps pointing at the checkout, never at the staging copy.
# A direct run (sudo bash install.sh in the checkout) records its own folder, as before.
RECORDED_FRAMEWORK_SOURCE="${CALLER_STAGED_SOURCE:-${SOURCE_ROOT}}"
[[ "${RECORDED_FRAMEWORK_SOURCE}" == /* ]] || fail "TEC_TAC_STAGED_SOURCE_CHECKOUT must be an absolute path."
if [[ "${RECORDED_FRAMEWORK_SOURCE}" != "${SOURCE_ROOT}" ]]; then
    log "Running from a verified staging copy of the source checkout ${RECORDED_FRAMEWORK_SOURCE}."
fi
# 1.17.98: the one runtime ownership rule (framework, scripts and templates root:root 0755; VERSION and tec_tac_package.json
# root:root 0644). The system updater, a rollback and a restore apply and check the same rule from the same code.
runtime_ownership_rule() {
    /usr/bin/python3 -I "${SOURCE_ROOT}/scripts/system-update-helper.py" --runtime-ownership "$1" \
        "${TEC_TAC_ROOT}" "${FRAMEWORK_DIR}" "${RUNTIME_SCRIPTS_DIR}"
}
log "Tec-Tac runtime: ${TEC_TAC_ROOT}"

[[ -d "${TACTICAL_ROOT}/.git" ]] || fail "${TACTICAL_ROOT} is not a Tactical RMM Git checkout."
[[ -f "${MANAGE_PY}" ]] || fail "Tactical manage.py was not found at ${MANAGE_PY}."
[[ -x "${VENV_PYTHON}" ]] || fail "Tactical Python was not found at ${VENV_PYTHON}."
REQUIRED_FILES=(
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/__init__.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/bootstrap.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/registry.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/rbac.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/tactical_account_guard.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/account_security_policy.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/account_security_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/apps.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/urls.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/contracts.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/reporting.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/runtime_settings.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/contract_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/resources.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/resources_adapter.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/resource_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_manager.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_manager_v2.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_state.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_v2_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_hotfix.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_hotfix_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_repository.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/module_repository_views.py"
    "${SOURCE_ROOT}/scripts/framework-info.sh"
    "${SOURCE_ROOT}/scripts/plugin-info.sh"
    "${SOURCE_ROOT}/scripts/scaffold-plugin.sh"
    "${SOURCE_ROOT}/scripts/install-extension.sh"
    "${SOURCE_ROOT}/scripts/remove-extension.sh"
    "${SOURCE_ROOT}/scripts/module-job-helper.py"
    "${SOURCE_ROOT}/scripts/privileged-trust.py"
    "${SOURCE_ROOT}/scripts/module-v2-job-helper.py"
    "${SOURCE_ROOT}/scripts/module-hotfix-job-helper.py"
    "${SOURCE_ROOT}/scripts/trust-policy-migration.py"
    "${SOURCE_ROOT}/scripts/server-backup-helper.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/server_backup_views.py"
    "${SOURCE_ROOT}/scripts/reload-rmm-uwsgi.sh"
    "${SOURCE_ROOT}/scripts/tec-tac-config.sh"
    "${SOURCE_ROOT}/framwork/tec_tac/config.py"
    "${SOURCE_ROOT}/tests/framework-foundation.sh"
    "${SOURCE_ROOT}/tests/access-api-foundation.sh"
    "${SOURCE_ROOT}/tests/module-management-foundation.sh"
    "${SOURCE_ROOT}/tests/module-hotfix-foundation.sh"
    "${SOURCE_ROOT}/docs/module-hotfixes.md"
    "${SOURCE_ROOT}/tests/scheduler-foundation.sh"
    "${SOURCE_ROOT}/tests/contracts-foundation.sh"
    "${SOURCE_ROOT}/tests/recovery-foundation.sh"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/server_backup.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/scheduler.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/scheduler_views.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/tasks.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/models.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/migrations/0001_scheduler.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/migrations/0002_scheduler_hardening.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/migrations/0003_scheduler_model_options.py"
    "${SOURCE_ROOT}/scripts/recovery/lib.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-repair.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-diagnostics.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-repair-permissions.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-repair-modules.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-recover-modules-from-backup.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-repair-runtime.sh"
    "${SOURCE_ROOT}/scripts/recovery/tec-tac-repair-scheduler.sh"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/management/commands/tec_tac_scheduler_tick.py"
    "${SOURCE_FRAMEWORK_DIR}/tec_tac/management/commands/tec_tac_install_bootstrap_modules.py"
    "${SOURCE_ROOT}/tests/registry-validation.sh"
    "${SOURCE_ROOT}/tests/tactical-update-survival.sh"
    "${SOURCE_ROOT}/tests/example-plugin.sh"
    "${SOURCE_ROOT}/extensions/example/tec_tac.json"
    "${SOURCE_ROOT}/extensions/example/tec_tac_example_extension/__init__.py"
    "${SOURCE_ROOT}/extensions/example/tec_tac_example_extension/apps.py"
    "${SOURCE_ROOT}/extensions/example/tec_tac_example_extension/sample.py"
    "${SOURCE_ROOT}/reportsets/example/tec_tac.json"
    "${SOURCE_ROOT}/reportsets/example/tec_tac_example_reportset/__init__.py"
    "${SOURCE_ROOT}/reportsets/example/tec_tac_example_reportset/apps.py"
    "${SOURCE_ROOT}/reportsets/example/tec_tac_example_reportset/sample.py"
    "${SOURCE_ROOT}/templates/plugin/extension/tec_tac.json"
    "${SOURCE_ROOT}/templates/plugin/reportset/tec_tac.json"
)
for required_file in "${REQUIRED_FILES[@]}"; do
    [[ -f "${required_file}" ]] || refuse "Installer payload is missing ${required_file}."
done
log "Preflight source repository layout: OK"

# Root-side signature verification depends on the system Python cryptography
# package. This is a hard preflight requirement: fail before any runtime,
# migration, policy, sudoers or helper mutation occurs.
[[ -x /usr/bin/python3 ]] || refuse "System Python was not found at /usr/bin/python3."
/usr/bin/python3 -I -c 'import cryptography' >/dev/null 2>&1 || refuse "System Python cryptography support is required for root-side Tec-Tac signature verification."
log "Preflight system Python cryptography support: OK"

# Deploy framework-owned code into a Git-independent runtime tree. Dynamic
# extensions/reportsets are deliberately preserved and never copied back into
# the source checkout.
mkdir -p "${TEC_TAC_ROOT}" "${EXTENSIONS_DIR}" "${REPORTSETS_DIR}" "${TEC_TAC_ROOT}/etc"
TRUSTED_PUBLISHERS_ROOT="/etc/tec-tac/trusted-publishers"
mkdir -p "${TRUSTED_PUBLISHERS_ROOT}"
chown root:root "${TRUSTED_PUBLISHERS_ROOT}"
chmod 0755 "${TRUSTED_PUBLISHERS_ROOT}"

# Recovery bundles carry a stable installation identity for provenance only.
# AD-3 removed backup signing, recovery keys and replacement-server trust.
# Preserve the old installation id when upgrading from the previous signing design.
INSTALLATION_ID_FILE="/etc/tec-tac/installation-id"
LEGACY_INSTALLATION_ID_FILE="/etc/tec-tac/recovery-signing/installation-id"
mkdir -p /etc/tec-tac
chown root:root /etc/tec-tac
chmod 0755 /etc/tec-tac
if [[ ! -f "${INSTALLATION_ID_FILE}" && -f "${LEGACY_INSTALLATION_ID_FILE}" ]]; then
    install -o root -g root -m 0600 "${LEGACY_INSTALLATION_ID_FILE}" "${INSTALLATION_ID_FILE}"
fi
/usr/bin/python3 -I - "${INSTALLATION_ID_FILE}" <<'PY_INSTALLATION_ID'
import os, pathlib, re, sys, uuid
path=pathlib.Path(sys.argv[1])
if path.exists():
    value=path.read_text(encoding='utf-8').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', value):
        raise SystemExit('existing Tec-Tac installation id is invalid')
else:
    value=str(uuid.uuid4()); path.write_text(value+'\n', encoding='utf-8')
os.chown(path,0,0); os.chmod(path,0o600)
PY_INSTALLATION_ID
TEC_TAC_INSTALLATION_ID="$(tr -d '\r\n' < "${INSTALLATION_ID_FILE}")"
[[ -n "${TEC_TAC_INSTALLATION_ID}" ]] || fail "Tec-Tac installation identity could not be created."
rm -f /usr/local/sbin/tec-tac-recovery-key
log "Backup provenance installation identity: OK (${TEC_TAC_INSTALLATION_ID})"
rm -rf "${FRAMEWORK_DIR}" "${RUNTIME_SCRIPTS_DIR}" "${TEC_TAC_ROOT}/templates"
# 1.17.98: ownership is set explicitly below, never carried over by cp -a from a Tactical-owned checkout.
cp -R --preserve=mode,timestamps "${SOURCE_FRAMEWORK_DIR}" "${FRAMEWORK_DIR}"
cp -R --preserve=mode,timestamps "${SOURCE_SCRIPTS_DIR}" "${RUNTIME_SCRIPTS_DIR}"
cp -R --preserve=mode,timestamps "${SOURCE_TEMPLATES_DIR}" "${TEC_TAC_ROOT}/templates"
for rel in extensions/example reportsets/example; do
    source_path="${SOURCE_ROOT}/${rel}"
    target_path="${TEC_TAC_ROOT}/${rel}"
    if [[ -e "${source_path}" ]]; then
        rm -rf "${target_path}"
        mkdir -p "$(dirname "${target_path}")"
        cp -a "${source_path}" "${target_path}"
    fi
done
install -o root -g root -m 0644 "${SOURCE_ROOT}/VERSION" "${TEC_TAC_ROOT}/VERSION"
install -o root -g root -m 0644 "${SOURCE_ROOT}/tec_tac_package.json" "${TEC_TAC_ROOT}/tec_tac_package.json"
chmod -R a+rX "${FRAMEWORK_DIR}" "${EXTENSIONS_DIR}" "${REPORTSETS_DIR}" "${RUNTIME_SCRIPTS_DIR}"
runtime_ownership_rule apply || fail "Could not apply the Tec-Tac runtime ownership rule."
log "Deployed framework-owned runtime code without altering dynamic modules."

[[ -f "${LOCAL_SETTINGS}" ]] || fail "Tactical local_settings.py was not found at ${LOCAL_SETTINGS}."
[[ -f "${BACKEND_DIR}/ee/reporting/constants.py" ]] || fail "Tactical Report Manager (ee.reporting) was not found."

TACTICAL_USER="$(systemctl show rmm.service -p User --value 2>/dev/null || true)"
if [[ -z "${TACTICAL_USER}" ]]; then
    TACTICAL_USER="$(awk -F= '$1 == "User" {print $2; exit}' /etc/systemd/system/rmm.service 2>/dev/null || true)"
fi
[[ -n "${TACTICAL_USER}" ]] || fail "Could not determine the Tactical service user from rmm.service."
id "${TACTICAL_USER}" >/dev/null 2>&1 || fail "Detected Tactical user '${TACTICAL_USER}' does not exist."
TACTICAL_GROUP="$(id -gn "${TACTICAL_USER}")"

# The Tec-Tac bootstrap imports module state during the very first Django
# settings load. Create the cross-privilege lock before local_settings.py is
# modified or any manage.py command is run so upgrades from pre-lock releases
# and fresh installs cannot fail during settings import.
MODULE_STATE_ROOT="${TEC_TAC_MODULE_STATE_ROOT:-/var/lib/tec-tac/module-manager}"
MODULE_STATE_LOCK="${MODULE_STATE_ROOT}/module-state.lock"
install -d -o root -g "${TACTICAL_GROUP}" -m 2755 "${MODULE_STATE_ROOT}"
touch "${MODULE_STATE_LOCK}"
chown root:root "${MODULE_STATE_LOCK}"
chmod 0600 "${MODULE_STATE_LOCK}"

# 1.17.100 (AD-57): the master key of Core's secret store. This installer is the only thing that ever creates it: Core never makes
# one, so a missing key is a loud fault and not a silent new key. An existing key is NEVER overwritten (not even by an empty or wrong
# one): only its owner and mode are put right when it is a regular 32-byte file. A link, or a file of the wrong size, stops the install
# with the path named, because a new key would make every stored secret unreadable. The key bytes are never printed.
# Not part of any routine backup (the backup helper excludes it); keep one offline copy (docs/secret-store.md).
# BEGIN secret-store-master-key
SECRETS_ROOT="/etc/tec-tac/secrets"
SECRET_MASTER_KEY="${SECRETS_ROOT}/master.key"
if [[ -L "${SECRETS_ROOT}" || ( -e "${SECRETS_ROOT}" && ! -d "${SECRETS_ROOT}" ) ]]; then
    fail "The secret store folder ${SECRETS_ROOT} must be a real folder. Nothing was changed there."
fi
install -d -o root -g "${TACTICAL_GROUP}" -m 0750 "${SECRETS_ROOT}"
if [[ -L "${SECRET_MASTER_KEY}" ]]; then
    fail "The secret store master key ${SECRET_MASTER_KEY} is a link. Nothing was changed. See Troubleshooting."
elif [[ -e "${SECRET_MASTER_KEY}" ]]; then
    [[ -f "${SECRET_MASTER_KEY}" ]] || fail "The secret store master key ${SECRET_MASTER_KEY} is not a regular file. Nothing was changed. See Troubleshooting."
    [[ "$(stat -c %s "${SECRET_MASTER_KEY}")" == "32" ]] || fail "The secret store master key ${SECRET_MASTER_KEY} is not 32 bytes. It was NOT replaced, because a new key would make every stored secret unreadable. Restore your offline copy. See Troubleshooting."
    chown root:"${TACTICAL_GROUP}" "${SECRET_MASTER_KEY}"
    chmod 0640 "${SECRET_MASTER_KEY}"
    log "Secret store master key: kept (${SECRET_MASTER_KEY}, root:${TACTICAL_GROUP} 0640)"
else
    SECRET_KEY_TMP="$(mktemp "${SECRETS_ROOT}/.master.key.XXXXXX")" || fail "Could not create a temporary file in ${SECRETS_ROOT}."
    if ! head -c 32 /dev/urandom > "${SECRET_KEY_TMP}" || [[ "$(stat -c %s "${SECRET_KEY_TMP}")" != "32" ]]; then
        rm -f "${SECRET_KEY_TMP}"
        fail "Could not create the secret store master key."
    fi
    chown root:"${TACTICAL_GROUP}" "${SECRET_KEY_TMP}"
    chmod 0640 "${SECRET_KEY_TMP}"
    # mv -n never replaces a key that appeared since the check. On coreutils 9.2 to 9.4 it can also exit non-zero when it skips, which
    # would end the install under set -e, so its status is handled here and the checks below decide whether the key is right.
    if ! mv -n -- "${SECRET_KEY_TMP}" "${SECRET_MASTER_KEY}"; then
        log "Secret store master key: mv -n reported a non-zero status; checking the key file."
    fi
    rm -f "${SECRET_KEY_TMP}"
    if [[ -L "${SECRET_MASTER_KEY}" || ! -f "${SECRET_MASTER_KEY}" ]]; then
        fail "The secret store master key was not created. See Troubleshooting."
    fi
    SECRET_KEY_FACTS="$(stat -c '%U:%G %a %s' "${SECRET_MASTER_KEY}")" || fail "Could not check the secret store master key."
    [[ "${SECRET_KEY_FACTS}" == "root:${TACTICAL_GROUP} 640 32" ]] || fail "The secret store master key has the wrong owner, mode or size (${SECRET_KEY_FACTS}; expected root:${TACTICAL_GROUP} 640 32). See Troubleshooting."
    log "Secret store master key: created (${SECRET_MASTER_KEY}, root:${TACTICAL_GROUP} 0640). Keep one offline copy of it; it is not in any backup."
fi
# 1.17.102: record the group the key was given, so Core checks the same group (it is not always "tactical"). Root-owned, 0640.
SECRET_GROUP_FILE="${SECRETS_ROOT}/key-group"
if [[ "${TACTICAL_GROUP}" =~ ^[a-z_][a-z0-9_.-]{0,63}$ ]]; then
    # 1.17.103: written to a temporary file in the same folder, then moved over the record in one step (mv -f), so Core never sees a
    # half-written or missing record. Until the move it keeps reading the old one, or fails closed (wrong_group) if there was none.
    SECRET_GROUP_TMP="$(mktemp "${SECRETS_ROOT}/.key-group.XXXXXX")" || fail "Could not create a temporary file in ${SECRETS_ROOT}."
    (umask 077 && printf '%s\n' "${TACTICAL_GROUP}" > "${SECRET_GROUP_TMP}") || { rm -f "${SECRET_GROUP_TMP}"; fail "Could not record the secret store key group."; }
    # 1.17.105: a failed chown or chmod removes the temporary file too, so no .key-group.XXXXXX is left in the secret store.
    chown root:"${TACTICAL_GROUP}" "${SECRET_GROUP_TMP}" || { rm -f "${SECRET_GROUP_TMP}"; fail "Could not record the secret store key group."; }
    chmod 0640 "${SECRET_GROUP_TMP}" || { rm -f "${SECRET_GROUP_TMP}"; fail "Could not record the secret store key group."; }
    mv -f -- "${SECRET_GROUP_TMP}" "${SECRET_GROUP_FILE}" || { rm -f "${SECRET_GROUP_TMP}"; fail "Could not record the secret store key group."; }
    log "Secret store key group: recorded (${SECRET_GROUP_FILE}: ${TACTICAL_GROUP})"
else
    # 1.17.103: an unusual group name no longer stops the whole install. The record is not written (a stale one is removed), so Core
    # fails closed with wrong_group for the secret store only. Everything else installs.
    rm -f "${SECRET_GROUP_FILE}"
    log "WARNING: the Tactical group name '${TACTICAL_GROUP}' is not one Core can record for the secret store. The record was not written, so the secret store stays closed (wrong_group). Nothing else is affected. See Troubleshooting."
fi
# END secret-store-master-key

run_as_tactical() {
    runuser -u "${TACTICAL_USER}" -- "$@"
}

log "Detected Tactical root: ${TACTICAL_ROOT}"
log "Detected Tactical service user: ${TACTICAL_USER}"
log "Tec-Tac framework: ${FRAMEWORK_DIR}"

log "Extensions root: ${EXTENSIONS_DIR}"
log "Reportsets root: ${REPORTSETS_DIR}"

if ! run_as_tactical git -C "${TACTICAL_ROOT}" check-ignore -q "api/tacticalrmm/tacticalrmm/local_settings.py"; then
    fail "Tactical no longer treats local_settings.py as ignored. Refusing to install because the bootstrap would not be upgrade-safe."
fi
log "Confirmed local_settings.py is ignored by Tactical Git."

# Ensure Tactical can traverse/read the checkout without changing repository
# ownership. This is intentionally limited to read/execute permissions.
chmod -R a+rX "${FRAMEWORK_DIR}" "${EXTENSIONS_DIR}" "${REPORTSETS_DIR}"

BACKUP_DIR="${TEC_TAC_BACKUP_DIR:-/var/lib/tec-tac/backups}"
mkdir -p "${BACKUP_DIR}"
BACKUP_FILE="${BACKUP_DIR}/local_settings.py.$(date +%Y%m%dT%H%M%S).bak"
cp -a "${LOCAL_SETTINGS}" "${BACKUP_FILE}"
log "Backed up local_settings.py to ${BACKUP_FILE}."

BEGIN_COUNT="$(grep -Fxc "${BEGIN_MARKER}" "${LOCAL_SETTINGS}" || true)"
END_COUNT="$(grep -Fxc "${END_MARKER}" "${LOCAL_SETTINGS}" || true)"
if [[ "${BEGIN_COUNT}" -ne "${END_COUNT}" ]] || [[ "${BEGIN_COUNT}" -gt 1 ]]; then
    fail "Malformed Tec-Tac loader markers in ${LOCAL_SETTINGS}. Backup: ${BACKUP_FILE}"
fi

TMP_SETTINGS="$(mktemp)"
trap 'rm -f "${TMP_SETTINGS}"' EXIT

# Replace either the previous TFD loader or an existing Tec-Tac loader.
awk \
    -v begin1="${BEGIN_MARKER}" -v end1="${END_MARKER}" \
    -v begin2="${OLD_BEGIN_MARKER}" -v end2="${OLD_END_MARKER}" '
    $0 == begin1 {skip=1; next}
    $0 == end1 {skip=0; next}
    $0 == begin2 {skip=1; next}
    $0 == end2 {skip=0; next}
    !skip {print}
' "${LOCAL_SETTINGS}" > "${TMP_SETTINGS}"

if grep -Eq '(^|[^[:alnum:]_])_tfd_populate([^[:alnum:]_]|$)|Apps\.populate[[:space:]]*=[[:space:]]*_tfd_populate' "${TMP_SETTINGS}"; then
    fail "Legacy unmarked TFD loader detected in ${LOCAL_SETTINGS}. Backup: ${BACKUP_FILE}"
fi

cat >> "${TMP_SETTINGS}" <<PYEOF

${BEGIN_MARKER}
# Minimal bootstrap only. Path generated from the Tec-Tac repository location.
import sys

_TEC_TAC_FRAMEWORK = "${FRAMEWORK_DIR}"
if _TEC_TAC_FRAMEWORK not in sys.path:
    sys.path.insert(0, _TEC_TAC_FRAMEWORK)

from tec_tac.bootstrap import load_extensions
load_extensions()
${END_MARKER}
PYEOF

cat "${TMP_SETTINGS}" > "${LOCAL_SETTINGS}"
chown "${TACTICAL_USER}:${TACTICAL_GROUP}" "${LOCAL_SETTINGS}"

POST_BEGIN_COUNT="$(grep -Fxc "${BEGIN_MARKER}" "${LOCAL_SETTINGS}" || true)"
POST_END_COUNT="$(grep -Fxc "${END_MARKER}" "${LOCAL_SETTINGS}" || true)"
if [[ "${POST_BEGIN_COUNT}" -ne 1 ]] || [[ "${POST_END_COUNT}" -ne 1 ]]; then
    cp -a "${BACKUP_FILE}" "${LOCAL_SETTINGS}"
    chown "${TACTICAL_USER}:${TACTICAL_GROUP}" "${LOCAL_SETTINGS}"
    fail "Tec-Tac bootstrap verification failed. Previous local_settings.py restored."
fi
log "Installed minimal Tec-Tac bootstrap in local_settings.py."

log "Running Django system checks."
run_as_tactical bash -lc "cd '${BACKEND_DIR}' && '${VENV_PYTHON}' '${MANAGE_PY}' check"

log "Applying Tec-Tac framework migrations."
run_as_tactical bash -lc "cd '${BACKEND_DIR}' && '${VENV_PYTHON}' '${MANAGE_PY}' migrate tec_tac --noinput"

# Core-owned migrations must always match the shipped Core models. Dynamic
# module apps are reported separately so their own release lifecycle can fix
# drift without blocking a framework upgrade.
log "Verifying Tec-Tac Core migration state."
CORE_MIGRATION_OUTPUT=""
if ! CORE_MIGRATION_OUTPUT="$(run_as_tactical bash -lc "cd '${BACKEND_DIR}' && '${VENV_PYTHON}' '${MANAGE_PY}' makemigrations tec_tac --check --dry-run --verbosity 1" 2>&1)"; then
    printf '%s\n' "${CORE_MIGRATION_OUTPUT}"
    fail "Tec-Tac Core models have changes that are not represented by committed migrations."
fi
log "Tec-Tac Core migration state: clean."

log "Checking installed module migration state."
MODULE_MIGRATION_OUTPUT=""
if MODULE_MIGRATION_OUTPUT="$(run_as_tactical bash -lc "cd '${BACKEND_DIR}' && '${VENV_PYTHON}' '${MANAGE_PY}' makemigrations --dry-run --verbosity 1" 2>&1)"; then
    mapfile -t MODULE_MIGRATION_APPS < <(printf '%s\n' "${MODULE_MIGRATION_OUTPUT}" | sed -n "s/^Migrations for '\([^']*\)':$/\1/p")
    MODULE_DRIFT_COUNT=0
    for migration_app in "${MODULE_MIGRATION_APPS[@]}"; do
        [[ "${migration_app}" == "tec_tac" ]] && continue
        MODULE_DRIFT_COUNT=$((MODULE_DRIFT_COUNT + 1))
        log "WARNING: Module migration drift detected: ${migration_app}"
    done
    if [[ "${MODULE_DRIFT_COUNT}" -eq 0 ]]; then
        log "Installed module migration state: clean."
    else
        log "WARNING: ${MODULE_DRIFT_COUNT} installed module app(s) need committed migrations in their own module releases."
    fi
else
    log "WARNING: Installed module migration drift check could not complete; framework installation will continue."
    printf '%s\n' "${MODULE_MIGRATION_OUTPUT}"
fi

# 1.17.96: every post-install verification step runs through run_verify_step with one time limit. A step that takes longer than the limit
# (the contract catalog check took 46 s on dev02 and the old 45 s limit stopped the install) now has 120 s. On a failure the step label, the
# elapsed seconds, the exit status (124 is the time limit) and the last 20 lines of the step's output are logged, with passwords, secrets,
# tokens, keys and authorization text masked. A fatal step exits 79 (INSTALL_VERIFY_FAILED_EXIT) after the same "[TEC-TAC] ERROR:" line as
# before and a "[TEC-TAC-INSTALL] VERIFY-FAILED: <step>" marker; the update helper reads either to tell a failed check from a failed restore.
VERIFY_STEP_TIMEOUT_SECONDS=120
INSTALL_VERIFY_FAILED_EXIT=79
verify_fail() {
    printf '[TEC-TAC] ERROR: %s\n' "$2" >&2
    printf '[TEC-TAC-INSTALL] VERIFY-FAILED: Verifying %s\n' "$1" >&2
    exit "${INSTALL_VERIFY_FAILED_EXIT}"
}
scrub_verify_output() {
    # GNU sed. The I flag makes the names case-insensitive (PASSWORD, Secret, TOKEN, api_key, SECRET_KEY ...).
    sed -E \
        -e 's#(://[^/:@[:space:]]+:)[^@[:space:]]+@#\1***@#g' \
        -e 's/(authorization["'"'"']?[[:space:]]*[:=][[:space:]]*)([A-Za-z]+[[:space:]]+)?[^[:space:],;&]+/\1***/gI' \
        -e 's/(bearer[[:space:]]+)[A-Za-z0-9._~+\/=-]+/\1***/gI' \
        -e 's/([A-Za-z0-9_.-]*(pass(word|wd)?|secret|token|key)[A-Za-z0-9_.-]*["'"'"']?[[:space:]]*[=:][[:space:]]*)("[^"]*"|'"'"'[^'"'"']*'"'"'|[^[:space:],;&]+)/\1***/gI'
}
run_verify_step() {
    local label="$1" code="$2" mode="${3:-fatal}" noun="${4:-verification}"
    local out rc=0 started="${SECONDS}" elapsed reason
    out="$(mktemp)" || fail "Unable to create a temporary file for the ${label} check."
    # 1.17.98: the code travels as a positional argument ($4), so no character of it is parsed by a second shell. Before, a double quote
    # inside a check (c["framework_version"]) ended the quoting and Python saw c[framework_version]: a NameError hid the real assertion.
    run_as_tactical timeout "${VERIFY_STEP_TIMEOUT_SECONDS}s" bash -lc 'cd "$1" && "$2" "$3" shell -c "$4"' _ "${BACKEND_DIR}" "${VENV_PYTHON}" "${MANAGE_PY}" "${code}" >"${out}" 2>&1 || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        scrub_verify_output < "${out}"  # 1.17.97: a passing step still shows its OK line, masked; a failed step's full output never reaches the log
        rm -f "${out}"
        return 0
    fi
    elapsed=$(( SECONDS - started ))
    if [[ "${rc}" -eq 124 ]]; then reason="timed out after ${VERIFY_STEP_TIMEOUT_SECONDS} s"; else reason="exit status ${rc}"; fi
    log "VERIFY STEP FAILED: ${label} (${reason}; ${elapsed} s elapsed)"
    log "Last 20 lines of the ${label} output (passwords, secrets, tokens and keys masked):"
    tail -n 20 "${out}" | scrub_verify_output | sed 's/^/[TEC-TAC]   /'
    rm -f "${out}"
    if [[ "${mode}" == "fatal" ]]; then
        verify_fail "${label}" "${label} ${noun} failed or timed out."
    fi
    return "${rc}"
}

log "Verifying framework models and RBAC."
VERIFY_MODEL_CODE="from django.apps import apps; assert apps.is_installed('tec_tac'), 'tec_tac app is not installed'; p=apps.get_model('tec_tac','ExtensionRolePermission'); assert p._meta.db_table=='tfdreporting_extensionrolepermission', p._meta.db_table; from tec_tac.rbac import registered_permissions; assert len(registered_permissions()) >= 1, 'no registered Tec-Tac permissions'; rc=apps.get_model('tec_tac','TecTacRuntimeConfig'); sm=apps.get_model('tec_tac','TecTacSchedule'); sr=apps.get_model('tec_tac','TecTacScheduleRun'); ss=apps.get_model('tec_tac','TecTacSessionTrust'); sc=apps.get_model('tec_tac','TecTacSessionSecurityConfig'); sa=apps.get_model('tec_tac','TecTacSessionAudit'); print('TEC-TAC model/RBAC verification OK:', p._meta.label, rc._meta.label, sm._meta.label, sr._meta.label, ss._meta.label, sc._meta.label, sa._meta.label)"
run_verify_step "Framework model/RBAC" "${VERIFY_MODEL_CODE}"

log "Returning old saved views with a reserved 'fs-' key to the saved views list."
VERIFY_STRAY_VIEWS_CODE="from tec_tac.filter_sets import repair_stray_saved_views; r=repair_stray_saved_views(); print('TEC-TAC saved views repaired:', r['renamed'], 'renamed,', r['skipped'], 'skipped')"
if ! run_verify_step "Saved views repair" "${VERIFY_STRAY_VIEWS_CODE}" warn; then
    log "WARNING: The saved views repair step failed or timed out; installation will continue. It is safe to run again on the next install."
fi

log "Verifying Tec-Tac API routes."
VERIFY_ROUTE_CODE="from django.urls import resolve; checks=[('/api/tfd/ui/context/','tec-tac-ui-context'),('/api/tfd/system/runtime-settings/','tec-tac-runtime-settings'),('/api/tfd/system/update-source/','tec-tac-update-source'),('/api/tfd/access/extensions/','tec-tac-extension-permissions'),('/api/tfd/access/security-policy/','tec-tac-access-security-policy'),('/api/tfd/modules/','tec-tac-module-catalog'),('/api/tfd/system/updates/','tec-tac-system-update-status'),('/api/tfd/system/diagnostics/','tec-tac-system-diagnostics'),('/api/tfd/capabilities/','tec-tac-capabilities'),('/api/tfd/contracts/','tec-tac-contracts'),('/api/tfd/contracts/export/','tec-tac-contract-export'),('/api/tfd/resources/clients/','tec-tac-resource-clients'),('/api/tfd/resources/sites/','tec-tac-resource-sites'),('/api/tfd/resources/agents/','tec-tac-resource-agents'),('/api/tfd/audit/record/','tec-tac-audit-record'),('/api/tfd/scheduler/actions/','tec-tac-scheduler-actions'),('/api/tfd/scheduler/schedules/','tec-tac-scheduler-schedules'),('/api/tfd/scheduler/runs/','tec-tac-scheduler-runs'),('/api/tfd/modules/repositories/','tec-tac-module-repositories'),('/api/tfd/modules/catalog/online/','tec-tac-module-online-catalog'),('/api/tfd/modules/hotfixes/inspect/','tec-tac-module-hotfix-inspect'),('/api/tfd/session/current/','tec-tac-session-current'),('/api/tfd/session/activity/','tec-tac-session-activity'),('/api/tfd/session/policy/','tec-tac-session-policy'),('/api/tfd/session/audit/','tec-tac-session-audit'),('/api/tfd/session/diagnostics/','tec-tac-session-diagnostics')]; resolved=[(path, resolve(path).url_name) for path,_ in checks]; assert all(actual == expected for (path,actual),(_,expected) in zip(resolved,checks)), resolved; print('TEC-TAC route verification OK:', resolved)"
run_verify_step "Framework API route" "${VERIFY_ROUTE_CODE}"

log "Verifying Tec-Tac developer contract catalog."
VERIFY_CONTRACT_CODE="from tec_tac.contracts import build_contract_catalog,render_markdown,render_text; from tec_tac.resources import CONTRACT_ID,CONTRACT_VERSION; c=build_contract_catalog(); expected='${PACKAGE_VERSION}'; resource_version=tuple(int(x) for x in CONTRACT_VERSION.split('.')); assert c['framework_version']==expected, f'framework version mismatch: expected {expected}, got {c[\"framework_version\"]}'; assert any(x['name']=='get_capability' for x in c['core']), 'get_capability missing from core contract catalog'; assert any(x['name']=='revoke_user_sessions' and x['area']=='session-security' for x in c['core']), 'session-security revoke_user_sessions contract missing'; assert any(x['name']=='record' and x['area']=='audit' for x in c['core']), 'audit record contract missing'; assert any(x['name']=='list_clients' and x['area']=='resources' for x in c['core']), 'resource list_clients contract missing'; assert (1,1,0) <= resource_version < (2,0,0), f'unsupported core.resources contract version {CONTRACT_VERSION}; expected >=1.1.0,<2.0.0'; assert c['resource_directory']['id']==CONTRACT_ID, f'resource directory id mismatch: expected {CONTRACT_ID}, got {c[\"resource_directory\"][\"id\"]}'; assert c['resource_directory']['version']==CONTRACT_VERSION, f'resource directory version mismatch: expected {CONTRACT_VERSION}, got {c[\"resource_directory\"][\"version\"]}'; assert all(x.get('health_checked') is False for x in c['capabilities']), 'contract catalog unexpectedly performed capability health checks'; assert any(x['route']=='/api/tfd/contracts/' for x in c['http']), 'contracts HTTP route missing'; assert any(x['route']=='/api/tfd/audit/record/' for x in c['http']), 'audit record HTTP route missing'; assert any(x['route']=='/api/tfd/session/current/' for x in c['http']), 'session current HTTP route missing'; assert '# Tec-Tac Public Contracts' in render_markdown(c), 'markdown contract rendering header missing'; assert 'TEC-TAC PUBLIC CONTRACTS' in render_text(c), 'text contract rendering header missing'; print('TEC-TAC developer contract catalog OK:', c['counts'], 'version='+expected, 'core.resources='+CONTRACT_VERSION)"
run_verify_step "Tec-Tac developer contract catalog" "${VERIFY_CONTRACT_CODE}"

log "Verifying Core Tactical Report Manager bridge."
VERIFY_REPORTING_CODE="from tec_tac.reporting import reporting_bridge_status; from ee.reporting import constants as c,utils as u,views as v; s=reporting_bridge_status(); assert s['installed'] or s['handover'], s; assert not s['bridge_error'], s; s['handover_error'] and print('TEC-TAC reporting handover warning (Report Manager owns the bridge but is unhealthy):', s['handover_error']); assert (not s['installed']) or s['available'], s; assert (not s['installed']) or c.REPORTING_MODELS == u.REPORTING_MODELS, 'Report Manager model registry mismatch'; assert (not s['installed']) or getattr(v.QuerySchema.get,'_tec_tac_reporting_bridge',False), 'QuerySchema reporting bridge marker missing'; assert (not s['installed']) or getattr(u.resolve_model,'_tec_tac_reporting_bridge',False), 'resolve_model reporting bridge marker missing'; print('TEC-TAC reporting bridge OK:', s)"
run_verify_step "Tec-Tac Tactical Report Manager bridge" "${VERIFY_REPORTING_CODE}"

log "Verifying Tec-Tac scheduler/capability Celery task registration."
VERIFY_SCHEDULER_CODE="from tacticalrmm.celery import app; app.autodiscover_tasks(force=True); assert 'tec_tac.execute_schedule_run' in app.tasks and 'tec_tac.capability_probe' in app.tasks, sorted(k for k in app.tasks if k.startswith('tec_tac')); print('TEC-TAC scheduler/capability Celery tasks OK')"
run_verify_step "Tec-Tac scheduler/capability Celery task" "${VERIFY_SCHEDULER_CODE}" fatal "registration"

log "Verifying Tec-Tac capability registry."
VERIFY_CAPABILITY_CODE="from tec_tac.capabilities import register_capability,get_capability,capability_status; provider=object(); register_capability(id='tec-tac.install-probe',module_id='tec-tac',version='1.0.0',provider=provider); assert get_capability('tec-tac.install-probe',version='>=1,<2') is provider, 'install-probe capability provider mismatch'; status=capability_status('tec-tac.install-probe'); assert status['available'] and status['state']=='available', status; print('TEC-TAC capability registry OK:', status['id'], status['capability_version'])"
run_verify_step "Tec-Tac capability registry" "${VERIFY_CAPABILITY_CODE}"

log "Verifying Core session-security capability."
VERIFY_SESSION_SECURITY_CODE="from tec_tac.capabilities import get_capability,capability_status; p=get_capability('core.session_security',version='>=2.0.0,<3.0.0'); policy=p.get_policy(context={'source':'installer'}); assert policy['idle_timeout_minutes']>=1 and policy['absolute_lifetime_minutes']>=1, f'invalid session-security policy: {policy}'; status=capability_status('core.session_security'); assert status['available'] and status['capability_version']=='2.0.0', status; print('TEC-TAC session-security capability OK:', policy['ip_change_policy'])"
run_verify_step "Tec-Tac session-security capability" "${VERIFY_SESSION_SECURITY_CODE}"

log "Verifying Core Resource Directory capability."
VERIFY_RESOURCE_CODE="from tec_tac.capabilities import get_capability,capability_status; from tec_tac.resources import CONTRACT_ID,CONTRACT_VERSION,resource_contract_metadata; resource_version=tuple(int(x) for x in CONTRACT_VERSION.split('.')); assert (1,1,0) <= resource_version < (2,0,0), f'unsupported core.resources contract version {CONTRACT_VERSION}; expected >=1.1.0,<2.0.0'; p=get_capability(CONTRACT_ID,version='>=1.1.0,<2.0.0'); m=resource_contract_metadata(); assert m['version']==CONTRACT_VERSION, f'resource metadata version mismatch: expected {CONTRACT_VERSION}, got {m[\"version\"]}'; assert set(m['resource_types'])=={'client','site','agent'}, f'unexpected resource types: {m[\"resource_types\"]}'; required=('list_clients','get_client','create_client','update_client','list_sites','get_site','create_site','update_site','list_agents','get_agent','resolve_resource'); missing=[n for n in required if not hasattr(p,n)]; assert not missing, f'core.resources provider missing operations: {missing}'; status=capability_status(CONTRACT_ID); assert status['available'], f'core.resources capability unavailable: {status}'; assert status['capability_version']==CONTRACT_VERSION, f'capability version mismatch: expected {CONTRACT_VERSION}, got {status[\"capability_version\"]}'; print('TEC-TAC Resource Directory OK:', CONTRACT_VERSION, m['resource_types'].keys())"
run_verify_step "Tec-Tac Core Resource Directory capability" "${VERIFY_RESOURCE_CODE}"

MODULE_HELPER="/usr/local/sbin/tec-tac-module-job"
MODULE_V2_HELPER="/usr/local/sbin/tec-tac-module-v2-job"
MODULE_HOTFIX_HELPER="/usr/local/sbin/tec-tac-module-hotfix"
MODULE_CONFIG_DIR="${TEC_TAC_ROOT}/etc"
MODULE_CONFIG="${TEC_TAC_CONFIG_FILE}"
MODULE_SUDOERS="/etc/sudoers.d/tec-tac-module-manager"
MODULE_V2_SUDOERS="/etc/sudoers.d/tec-tac-module-manager-v2"
MODULE_HOTFIX_SUDOERS="/etc/sudoers.d/tec-tac-module-hotfix"
MODULE_STATE_FILE="${MODULE_STATE_ROOT}/module-state.json"
TEC_TAC_UI_REPO="${TEC_TAC_UI_SOURCE}"
TEC_TAC_UI_ROOT="${TEC_TAC_UI_DEPLOY_ROOT:-/var/lib/tec-tac/ui/tec-tac}"

# 1.18.54: every service whose code can call the secret store gets the Tactical account's own group as a supplementary group, so it can
# read the master key (root:tactical 0640). rmm and daphne serve module routes and the tunnel, celery runs module tasks, celerybeat imports
# the same app. The unit's Group=www-data hides the group; nothing new is opened and the key file is not touched.
KEY_GROUP_SERVICES="rmm daphne celery celerybeat"
install_service_group_dropin() {
    local base="$1" svc dir
    for svc in ${KEY_GROUP_SERVICES}; do
        dir="${base}/${svc}.service.d"
        mkdir -p "${dir}"
        cat > "${dir}/tec-tac.conf" <<EOF
[Service]
SupplementaryGroups=${TACTICAL_GROUP}
EOF
        chown root:root "${dir}/tec-tac.conf"
        chmod 0644 "${dir}/tec-tac.conf"
        log "Installed ${svc}.service supplementary-group drop-in for Tec-Tac runtime access: ${TACTICAL_GROUP}"
    done
    systemctl daemon-reload
}
install_service_group_dropin "/etc/systemd/system"

# ZIP extraction does not reliably preserve executable bits. Repair the
# Recovery Toolkit scripts before sourcing/calling them so offline framework
# updates remain self-healing. Keep the toolkit local to the framework tree.
find "${REPO_ROOT}/scripts/recovery" -maxdepth 1 -type f -name '*.sh' -exec chmod 0755 {} +
for recovery_script in "${REPO_ROOT}"/scripts/recovery/*.sh; do
    [[ -x "${recovery_script}" ]] || fail "Recovery Toolkit script is not executable: ${recovery_script}"
done
log "Verified Tec-Tac Recovery Toolkit scripts are executable."

# Use the same permission repair contract as the console recovery toolkit so
# installer and recovery behavior cannot drift. This also repairs existing
# directories whose modes were created incorrectly by earlier releases.
# shellcheck source=/dev/null
source "${REPO_ROOT}/scripts/recovery/lib.sh"
repair_module_permissions
chmod 0755 "$(dirname "${MODULE_STATE_ROOT}")"
HOTFIX_ROOT="${MODULE_STATE_ROOT}/hotfixes"
mkdir -p "${HOTFIX_ROOT}/staged" "${HOTFIX_ROOT}/jobs" "${HOTFIX_ROOT}/running" "${HOTFIX_ROOT}/logs" "${HOTFIX_ROOT}/backups" "${HOTFIX_ROOT}/applied" "${HOTFIX_ROOT}/history"
chown root:"${TACTICAL_GROUP}" "${HOTFIX_ROOT}" "${HOTFIX_ROOT}/logs" "${HOTFIX_ROOT}/backups" "${HOTFIX_ROOT}/applied" "${HOTFIX_ROOT}/history"
chmod 2750 "${HOTFIX_ROOT}" "${HOTFIX_ROOT}/logs" "${HOTFIX_ROOT}/backups" "${HOTFIX_ROOT}/applied" "${HOTFIX_ROOT}/history"
chown root:root "${HOTFIX_ROOT}/running"
chmod 0700 "${HOTFIX_ROOT}/running"
chown root:"${TACTICAL_GROUP}" "${HOTFIX_ROOT}/staged" "${HOTFIX_ROOT}/jobs"
chmod 2770 "${HOTFIX_ROOT}/staged" "${HOTFIX_ROOT}/jobs"

for writable_path in \
    "${MODULE_STATE_ROOT}/staged" \
    "${MODULE_STATE_ROOT}/staged/bundles" \
    "${MODULE_STATE_ROOT}/staged/batches" \
    "${MODULE_STATE_ROOT}/jobs" \
    "${MODULE_STATE_ROOT}/install-runs" \
    "${HOTFIX_ROOT}/staged" \
    "${HOTFIX_ROOT}/jobs"; do
    run_as_tactical test -w "${writable_path}" || fail "Tactical service user cannot write ${writable_path} after permission repair."
done
# 1.18.71: the remove queue lock lives in the jobs folder, which the Tactical user can write.
run_as_tactical bash -c 'touch "$1/.remove.lock"' _ "${MODULE_STATE_ROOT}/jobs" || fail "Tactical service user cannot create the remove lock in ${MODULE_STATE_ROOT}/jobs."
log "Verified Module Manager staging paths are writable by ${TACTICAL_USER}."
REPOSITORY_CONFIG="${MODULE_STATE_ROOT}/repositories/repositories.json"
if [[ ! -f "${REPOSITORY_CONFIG}" ]]; then
    printf '%s\n' '{"schema":1,"repositories":[]}' > "${REPOSITORY_CONFIG}"
fi
chown root:"${TACTICAL_GROUP}" "${REPOSITORY_CONFIG}"
chmod 0660 "${REPOSITORY_CONFIG}"
if [[ ! -f "${MODULE_STATE_FILE}" ]]; then
    printf '%s\n' '{"schema":1,"modules":{}}' > "${MODULE_STATE_FILE}"
fi
chown root:root "${MODULE_STATE_FILE}"
chmod 0644 "${MODULE_STATE_FILE}"
touch "${MODULE_STATE_LOCK}"
chown root:root "${MODULE_STATE_LOCK}"
chmod 0600 "${MODULE_STATE_LOCK}"

install_root_script "${REPO_ROOT}/scripts/module-job-helper.py" "${MODULE_HELPER}"
install_root_script "${REPO_ROOT}/scripts/module-v2-job-helper.py" "${MODULE_V2_HELPER}"
install_root_script "${REPO_ROOT}/scripts/module-hotfix-job-helper.py" "${MODULE_HOTFIX_HELPER}"

# Recovery scripts intentionally remain under /opt/tec-tac/scripts/recovery.
# Remove convenience links created by 1.12.0 when they still point at this
# framework's recovery scripts; do not remove unrelated administrator files.
for recovery_link in /usr/local/sbin/tec-tac-repair /usr/local/sbin/tec-tac-diagnostics; do
    if [[ -L "${recovery_link}" ]]; then
        recovery_target="$(readlink -f "${recovery_link}" 2>/dev/null || true)"
        case "${recovery_target}" in
            "${REPO_ROOT}/scripts/recovery/"*) rm -f "${recovery_link}" ;;
        esac
    fi
done
log "Tec-Tac Recovery Toolkit retained under ${REPO_ROOT}/scripts/recovery."
mkdir -p "${MODULE_CONFIG_DIR}"
# The runtime parses this file as key=value data rather than sourcing it. Keep
# each value on exactly one line so an environment/path cannot inject another
# privileged configuration key. Shell metacharacters are therefore literal.
for config_value in \
    "${TEC_TAC_ROOT}" "${TEC_TAC_CONFIG_FILE}" "${TEC_TAC_SOURCE_ROOT}" "${SOURCE_ROOT}" "${RECORDED_FRAMEWORK_SOURCE}" \
    "${TEC_TAC_UI_SOURCE}" "${FRAMEWORK_DIR}" "${EXTENSIONS_DIR}" "${REPORTSETS_DIR}" \
    "${RUNTIME_SCRIPTS_DIR}" "${MODULE_STATE_ROOT}" "${TRUSTED_PUBLISHERS_ROOT}" \
    "${TEC_TAC_UI_ROOT}" "${TACTICAL_ROOT}" "${BACKEND_DIR}" "${VENV_PYTHON}" "${TACTICAL_USER}" \
    "${TEC_TAC_ENVIRONMENT:-production}" "${TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS:-/rmmbackups,/mnt,/media,/srv,/backup,/backups}" \
    "${TEC_TAC_FRAMEWORK_REPOSITORY:-jvz007/tac-net-rep}" "${TEC_TAC_UI_REPOSITORY:-jvz007/tec-tac-ui}" \
    "${TEC_TAC_INSTALLATION_ID}" "${TEC_TAC_API_URL:-}"; do
    [[ "${config_value}" != *$'\n'* && "${config_value}" != *$'\r'* ]] || fail "Tec-Tac config values may not contain CR/LF characters."
done
# 1.17.98: module jobs run the UI module sync script as root. The UI checkout belongs to the Tactical account, so they use the
# root-owned copy the system updater publishes from a verified UI tree (--publish-ui-sync below), and never a file in the UI
# source checkout. Until a verified copy is published, module jobs leave UI sync off and say so in their log.
UI_SYNC_SCRIPT_PATH="/usr/local/lib/tec-tac-ui-sync/scripts/sync-modules.sh"
# 1.17.99 (AD-56): TEC_TAC_LICENSING_SERVER_URL is written only when the key is absent. An administrator's value is carried over
# exactly as it is, valid or not (Core reads it and refuses a bad one with a logged reason). A first install may pass the value in the
# environment. Read as data, never sourced; one line only.
EXISTING_LICENSING_SERVER_URL=""
LICENSING_SERVER_URL_PRESENT=0
if [[ -f "${MODULE_CONFIG}" && ! -L "${MODULE_CONFIG}" ]]; then
    while IFS= read -r licensing_line || [[ -n "${licensing_line}" ]]; do
        licensing_line="${licensing_line%$'\r'}"
        if [[ "${licensing_line}" == TEC_TAC_LICENSING_SERVER_URL=* ]]; then
            LICENSING_SERVER_URL_PRESENT=1
            EXISTING_LICENSING_SERVER_URL="${licensing_line#TEC_TAC_LICENSING_SERVER_URL=}"
        fi
    done < "${MODULE_CONFIG}"
fi
cat > "${MODULE_CONFIG}" <<EOF
# Tec-Tac installation layout. Managed by install.sh.
TEC_TAC_ROOT=${TEC_TAC_ROOT}
TEC_TAC_CONFIG_FILE=${TEC_TAC_CONFIG_FILE}
TEC_TAC_SOURCE_ROOT=${TEC_TAC_SOURCE_ROOT}
TEC_TAC_FRAMEWORK_SOURCE=${RECORDED_FRAMEWORK_SOURCE}
TEC_TAC_UI_SOURCE=${TEC_TAC_UI_SOURCE}
TEC_TAC_FRAMEWORK_ROOT=${FRAMEWORK_DIR}
TEC_TAC_EXTENSIONS_ROOT=${EXTENSIONS_DIR}
TEC_TAC_REPORTSETS_ROOT=${REPORTSETS_DIR}
TEC_TAC_SCRIPTS_ROOT=${RUNTIME_SCRIPTS_DIR}
TEC_TAC_STATE_ROOT=/var/lib/tec-tac
TEC_TAC_POLICY_ROOT=/etc/tec-tac/policy
TEC_TAC_MODULE_STATE_ROOT=${MODULE_STATE_ROOT}
TEC_TAC_TRUSTED_PUBLISHERS_ROOT=${TRUSTED_PUBLISHERS_ROOT}
TEC_TAC_INSTALLATION_ID=${TEC_TAC_INSTALLATION_ID}
TEC_TAC_ENVIRONMENT=${TEC_TAC_ENVIRONMENT:-production}
TEC_TAC_ALLOW_UNSIGNED_DEVELOPMENT_UPDATES=${TEC_TAC_ALLOW_UNSIGNED_DEVELOPMENT_UPDATES:-false}
TEC_TAC_ALLOW_UNSIGNED_DEVELOPMENT_PACKAGES=${TEC_TAC_ALLOW_UNSIGNED_DEVELOPMENT_PACKAGES:-false}
TEC_TAC_ALLOW_SYSTEM_DOWNGRADES=${TEC_TAC_ALLOW_SYSTEM_DOWNGRADES:-false}
TEC_TAC_SYSTEM_UPDATE_ROOT=/var/lib/tec-tac/system-updates
TEC_TAC_SERVER_BACKUP_ROOT=/var/lib/tec-tac/server-backup
TEC_TAC_SERVER_MAINTENANCE_ROOT=/var/lib/tec-tac/server-maintenance
TEC_TAC_SERVER_MAINTENANCE_REGISTRY_ROOT=/etc/tec-tac/server-maintenance/actions.d
TEC_TAC_SERVER_MAINTENANCE_ACTION_ROOT=/usr/local/lib/tec-tac/server-maintenance/actions
TEC_TAC_HOUSEKEEPING_ROOT=/var/lib/tec-tac/housekeeping
TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS=${TEC_TAC_SERVER_BACKUP_LOCAL_ROOTS:-/rmmbackups,/mnt,/media,/srv,/backup,/backups}
TEC_TAC_UI_DEPLOY_ROOT=${TEC_TAC_UI_ROOT}
REPO_ROOT=${TEC_TAC_ROOT}
UI_SYNC_SCRIPT=${UI_SYNC_SCRIPT_PATH}
UI_ROOT=${TEC_TAC_UI_ROOT}
GITHUB_TOKEN_FILE=${TEC_TAC_ROOT}/etc/github-token
TACTICAL_ROOT=${TACTICAL_ROOT}
TACTICAL_BACKEND_ROOT=${BACKEND_DIR}
TACTICAL_PYTHON=${VENV_PYTHON}
TACTICAL_USER=${TACTICAL_USER}
FRAMEWORK_REPOSITORY=${TEC_TAC_FRAMEWORK_REPOSITORY:-jvz007/tac-net-rep}
UI_REPOSITORY=${TEC_TAC_UI_REPOSITORY:-jvz007/tec-tac-ui}
EOF
# 1.17.48: exactly one TEC_TAC_API_URL line when there is a value, none when there is not. Written as data with printf, never sourced.
if [[ -n "${TEC_TAC_API_URL:-}" ]]; then
    printf 'TEC_TAC_API_URL=%s\n' "${TEC_TAC_API_URL}" >> "${MODULE_CONFIG}"
fi
if [[ "${LICENSING_SERVER_URL_PRESENT}" == "1" ]]; then
    printf 'TEC_TAC_LICENSING_SERVER_URL=%s\n' "${EXISTING_LICENSING_SERVER_URL}" >> "${MODULE_CONFIG}"
elif [[ -n "${TEC_TAC_LICENSING_SERVER_URL:-}" ]]; then
    [[ "${TEC_TAC_LICENSING_SERVER_URL}" != *$'\n'* && "${TEC_TAC_LICENSING_SERVER_URL}" != *$'\r'* ]] || fail "TEC_TAC_LICENSING_SERVER_URL may not contain CR/LF characters."
    printf 'TEC_TAC_LICENSING_SERVER_URL=%s\n' "${TEC_TAC_LICENSING_SERVER_URL}" >> "${MODULE_CONFIG}"
fi
chown root:root "${MODULE_CONFIG}"
chmod 0644 "${MODULE_CONFIG}"
GITHUB_TOKEN_PATH="${TEC_TAC_ROOT}/etc/github-token"
if [[ -e "${GITHUB_TOKEN_PATH}" ]]; then
    [[ -f "${GITHUB_TOKEN_PATH}" && ! -L "${GITHUB_TOKEN_PATH}" ]] || fail "GitHub token path must be a regular non-symlink file: ${GITHUB_TOKEN_PATH}"
    chown root:"${TACTICAL_GROUP}" "${GITHUB_TOKEN_PATH}"
    chmod 0640 "${GITHUB_TOKEN_PATH}"
fi
log "Wrote Tec-Tac installation config: ${MODULE_CONFIG}"

cat > "${MODULE_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${MODULE_HELPER} --dispatch *
EOF
cat > "${MODULE_V2_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${MODULE_V2_HELPER} --dispatch *
EOF
cat > "${MODULE_HOTFIX_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${MODULE_HOTFIX_HELPER} --dispatch *
EOF
chown root:root "${MODULE_SUDOERS}" "${MODULE_V2_SUDOERS}" "${MODULE_HOTFIX_SUDOERS}"
chmod 0440 "${MODULE_SUDOERS}" "${MODULE_V2_SUDOERS}" "${MODULE_HOTFIX_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${MODULE_SUDOERS}" >/dev/null || fail "Module manager sudoers validation failed."
    visudo -cf "${MODULE_V2_SUDOERS}" >/dev/null || fail "Module manager v2 sudoers validation failed."
    visudo -cf "${MODULE_HOTFIX_SUDOERS}" >/dev/null || fail "Module hotfix sudoers validation failed."
fi
log "Installed privileged module lifecycle helper: ${MODULE_HELPER}"
log "Installed privileged Module Management v2 helper: ${MODULE_V2_HELPER}"
log "Installed privileged module hotfix helper: ${MODULE_HOTFIX_HELPER}"


POLICY_ROOT="/etc/tec-tac/policy"
mkdir -p "${POLICY_ROOT}"
chown root:root "${POLICY_ROOT}"
chmod 0755 "${POLICY_ROOT}"
POLICY_FILE="${POLICY_ROOT}/update-trust-policy.json"
LEGACY_POLICY_FILE="/var/lib/tec-tac/policy/update-trust-policy.json"
# Monotonic policy migration: preserve the strongest valid floor across the
# historic /var/lib location, the current root-owned policy and the secure
# environment default. Invalid legacy input is quarantined by the migration
# helper; corruption of the authoritative current /etc policy remains fatal.
# An upgrade may strengthen policy, never weaken it.
if ! /usr/bin/python3 -I "${SOURCE_ROOT}/scripts/trust-policy-migration.py" \
    --current "${POLICY_FILE}" \
    --legacy "${LEGACY_POLICY_FILE}" \
    --environment "${TEC_TAC_ENVIRONMENT:-production}" >/dev/null; then
    fail "Tec-Tac trust-policy upgrade migration failed; refusing to continue."
fi
chown root:root "${POLICY_FILE}"
chmod 0644 "${POLICY_FILE}"

# Narrow the legacy broad system.update publisher permission into explicit
# component permissions. Publishers without system.update are not granted new
# authority automatically.
/usr/bin/python3 -I - "${TRUSTED_PUBLISHERS_ROOT}" <<'PY_PUBLISHERS'
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
for path in root.glob("*/publisher.json"):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        continue
    perms = data.get("permissions")
    if not isinstance(perms, list) or "system.update" not in perms:
        continue
    values = [str(v) for v in perms if str(v) != "system.update"]
    for value in ("framework.update", "ui.update"):
        if value not in values:
            values.append(value)
    data["permissions"] = values
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644); os.replace(tmp, path)
PY_PUBLISHERS

# 1.17.98 (Johan, 2 November 2026, spec "Trust Bundle Fix"): the Tech Flow Dynamics dev publisher signs Core and UI releases, so it
# holds framework.update and ui.update next to module.install and server_maintenance.register. The grant is made only to that
# publisher id, only while it is trusted, and only when its active key is the real Tech Flow Dynamics public key below. No key
# is written, created or replaced: a server without that publisher, or with another key under that id, is left as it is.
# Other publishers and every other permission are untouched; Framework updates still need framework.update and UI updates ui.update.
DEV_PUBLISHER_ID="tech_flow_dynamics-dev"
DEV_PUBLISHER_KEY_ID="tech-key-dev-1025"
DEV_PUBLISHER_PUBLIC_KEY="ed25519:SddWHe5LBIIPA4rbOsFVagnNyO2xQzbMfNgWvRy1+5k="
/usr/bin/python3 -I - "${TRUSTED_PUBLISHERS_ROOT}" "${DEV_PUBLISHER_ID}" "${DEV_PUBLISHER_KEY_ID}" "${DEV_PUBLISHER_PUBLIC_KEY}" <<'PY_DEV_PUBLISHER'
import base64, binascii, json, os, pathlib, re, sys, tempfile
root, publisher_id, key_id, expected_text = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
GRANT = ("framework.update", "ui.update")

def raw_key(text):
    text = text.strip()
    if text.lower().startswith("ed25519:"):
        text = text.split(":", 1)[1].strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text)
    try:
        value = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return value if len(value) == 32 else None

def done(message):
    print(f"[TEC-TAC] Dev publisher update permissions: {message}")
    sys.exit(0)

expected = raw_key(expected_text)
folder = root / publisher_id
path = folder / "publisher.json"
if folder.is_symlink() or path.is_symlink() or not path.is_file():
    done(f"{publisher_id} is not installed here; nothing changed.")
data = json.loads(path.read_text(encoding="utf-8"))
if not isinstance(data, dict) or data.get("publisher_id") != publisher_id or str(data.get("status") or "").lower() != "trusted":
    done(f"{publisher_id} is not a trusted publisher policy; nothing changed.")
record = next((k for k in data.get("keys") or [] if isinstance(k, dict) and k.get("key_id") == key_id), None)
if record is None or str(record.get("status") or "").lower() != "active":
    done(f"{publisher_id} has no active key {key_id}; nothing changed.")
key_name = str(record.get("public_key_file") or record.get("public_key") or "public.key")
key_path = folder / key_name
if "/" in key_name or key_name in {"", ".", ".."} or key_path.is_symlink() or not key_path.is_file():
    done(f"{publisher_id} key file is missing or unsafe; nothing changed.")
if expected is None or raw_key(key_path.read_bytes().decode("ascii", "ignore")) != expected:
    done(f"{publisher_id} key {key_id} is not the Tech Flow Dynamics key; nothing changed.")
perms = data.get("permissions")
if not isinstance(perms, list):
    done(f"{publisher_id} permissions are not a list; nothing changed.")
missing = [value for value in GRANT if value not in perms]
if not missing:
    done(f"{publisher_id} already holds {', '.join(GRANT)}.")
data["permissions"] = [*perms, *missing]
fd, tmp = tempfile.mkstemp(prefix=".publisher.", suffix=".tmp", dir=str(folder))
try:
    os.write(fd, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    os.fchmod(fd, 0o644)
    if os.geteuid() == 0:
        os.fchown(fd, 0, 0)
finally:
    os.close(fd)
os.replace(tmp, path)
done(f"granted {', '.join(missing)} to {publisher_id} (key {key_id}).")
PY_DEV_PUBLISHER

PRIVILEGED_TRUST_DIR="/usr/local/lib/tec-tac-security"
PRIVILEGED_TRUST_HELPER="${PRIVILEGED_TRUST_DIR}/privileged-trust.py"
mkdir -p "${PRIVILEGED_TRUST_DIR}"
install_root_script "${REPO_ROOT}/scripts/privileged-trust.py" "${PRIVILEGED_TRUST_HELPER}"

TRUST_POLICY_CLI="/usr/local/sbin/tec-tac-trust-policy"
install_root_script "${REPO_ROOT}/scripts/trust-policy-cli.py" "${TRUST_POLICY_CLI}"
mkdir -p /var/log/tec-tac
chown root:root /var/log/tec-tac
chmod 0750 /var/log/tec-tac
touch /var/log/tec-tac/trust-policy-audit.jsonl
chown root:root /var/log/tec-tac/trust-policy-audit.jsonl
chmod 0640 /var/log/tec-tac/trust-policy-audit.jsonl
log "Installed root-console trust policy CLI: ${TRUST_POLICY_CLI}"

TRUST_POLICY_REVERT_SERVICE="/etc/systemd/system/tec-tac-trust-policy-revert.service"
TRUST_POLICY_REVERT_TIMER="/etc/systemd/system/tec-tac-trust-policy-revert.timer"
cat > "${TRUST_POLICY_REVERT_SERVICE}" <<EOF
[Unit]
Description=Tec-Tac Trust Policy Temporary Revert Check
After=local-fs.target

[Service]
Type=oneshot
User=root
Group=root
ExecStart=${TRUST_POLICY_CLI} check-revert

[Install]
WantedBy=multi-user.target
EOF
cat > "${TRUST_POLICY_REVERT_TIMER}" <<EOF
[Unit]
Description=Check Tec-Tac temporary trust-policy reverts

[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
Persistent=true
AccuracySec=15s
Unit=tec-tac-trust-policy-revert.service

[Install]
WantedBy=timers.target
EOF
chown root:root "${TRUST_POLICY_REVERT_SERVICE}" "${TRUST_POLICY_REVERT_TIMER}"
chmod 0644 "${TRUST_POLICY_REVERT_SERVICE}" "${TRUST_POLICY_REVERT_TIMER}"
systemctl daemon-reload
systemctl enable tec-tac-trust-policy-revert.service >/dev/null
systemctl enable --now tec-tac-trust-policy-revert.timer >/dev/null
# Run one immediate check during upgrade so an already-expired pending revert
# is not left lowered until the next timer tick. The timer is the durable
# recovery path, so an unexpected one-shot failure must not abort Core install.
TRUST_POLICY_CHECK_TIMEOUT_SECONDS="${TEC_TAC_TRUST_POLICY_CHECK_TIMEOUT_SECONDS:-30}"
if ! [[ "${TRUST_POLICY_CHECK_TIMEOUT_SECONDS}" =~ ^[0-9]+$ ]] || (( TRUST_POLICY_CHECK_TIMEOUT_SECONDS < 1 || TRUST_POLICY_CHECK_TIMEOUT_SECONDS > 300 )); then
    TRUST_POLICY_CHECK_TIMEOUT_SECONDS=30
fi
if ! TRUST_POLICY_CHECK_OUTPUT="$(timeout --signal=TERM --kill-after=5s "${TRUST_POLICY_CHECK_TIMEOUT_SECONDS}s" "${TRUST_POLICY_CLI}" check-revert 2>&1)"; then
    log "WARNING: immediate trust-policy revert check failed or timed out; the persistent timer will retry: ${TRUST_POLICY_CHECK_OUTPUT}"
fi
log "Installed persistent trust-policy revert service/timer."

SYSTEM_UPDATE_ROOT="${TEC_TAC_SYSTEM_UPDATE_ROOT:-/var/lib/tec-tac/system-updates}"
SYSTEM_UPDATE_HELPER="/usr/local/sbin/tec-tac-system-update"
SYSTEM_UPDATE_LIB="/usr/local/lib/tec-tac-updater"
SYSTEM_UPDATE_CONFIG="${TEC_TAC_CONFIG_FILE}"
SYSTEM_UPDATE_SUDOERS="/etc/sudoers.d/tec-tac-system-update"
FRAMEWORK_REPOSITORY="${TEC_TAC_FRAMEWORK_REPOSITORY:-jvz007/tac-net-rep}"
UI_REPOSITORY="${TEC_TAC_UI_REPOSITORY:-jvz007/tec-tac-ui}"

mkdir -p "${SYSTEM_UPDATE_ROOT}/staged" "${SYSTEM_UPDATE_ROOT}/jobs" "${SYSTEM_UPDATE_ROOT}/cache" "${SYSTEM_UPDATE_ROOT}/running" "${SYSTEM_UPDATE_ROOT}/logs" "${SYSTEM_UPDATE_ROOT}/backups" "${SYSTEM_UPDATE_ROOT}/history"
# 1.17.107: the cache folder's contents are left out of the recursive owner change. Its lock files are the Tactical account's
# (Core opens them read-write); a recursive chown made them root:tactical 0640, so the Tactical account fell back to a stale
# branch head. -h and find -P change a link itself and never follow it.
find -P "${SYSTEM_UPDATE_ROOT}" -path "${SYSTEM_UPDATE_ROOT}/cache/*" -prune -o -exec chown -h root:"${TACTICAL_GROUP}" {} +
# Repair: delete a cache lock file left root-owned by an earlier install or a root run. Core re-creates it as the Tactical account
# on the next check. Lock files only; release-cache.json stays as it is. Deleting a name never follows a link.
SYSTEM_UPDATE_ROOT_LOCKS="$(find -P "${SYSTEM_UPDATE_ROOT}/cache" -maxdepth 1 -name '*.lock' -type f -user root -print -delete | wc -l)"
if (( SYSTEM_UPDATE_ROOT_LOCKS > 0 )); then
    log "Removed ${SYSTEM_UPDATE_ROOT_LOCKS} root-owned System Update cache lock file(s) from ${SYSTEM_UPDATE_ROOT}/cache; Core re-creates them as ${TACTICAL_USER}."
fi
chmod 2750 "${SYSTEM_UPDATE_ROOT}" "${SYSTEM_UPDATE_ROOT}/running" "${SYSTEM_UPDATE_ROOT}/logs" "${SYSTEM_UPDATE_ROOT}/backups" "${SYSTEM_UPDATE_ROOT}/history"
chmod 2770 "${SYSTEM_UPDATE_ROOT}/staged" "${SYSTEM_UPDATE_ROOT}/jobs" "${SYSTEM_UPDATE_ROOT}/cache"

mkdir -p "${SYSTEM_UPDATE_LIB}"
install_root_script "${REPO_ROOT}/scripts/system-update-helper.py" "${SYSTEM_UPDATE_LIB}/system-update-helper.py"
ln -sfn "${SYSTEM_UPDATE_LIB}/system-update-helper.py" "${SYSTEM_UPDATE_HELPER}"
chown -h root:root "${SYSTEM_UPDATE_HELPER}"

# System Update and Module Manager share the authoritative Tec-Tac config.
# Keep repository identifiers current without relocating the config into /etc.
if ! grep -q '^FRAMEWORK_REPOSITORY=' "${SYSTEM_UPDATE_CONFIG}"; then
    printf 'FRAMEWORK_REPOSITORY=%s\n' "${FRAMEWORK_REPOSITORY}" >> "${SYSTEM_UPDATE_CONFIG}"
fi
if ! grep -q '^UI_REPOSITORY=' "${SYSTEM_UPDATE_CONFIG}"; then
    printf 'UI_REPOSITORY=%s\n' "${UI_REPOSITORY}" >> "${SYSTEM_UPDATE_CONFIG}"
fi
chown root:root "${SYSTEM_UPDATE_CONFIG}"
chmod 0644 "${SYSTEM_UPDATE_CONFIG}"

# Privileged helpers cannot trust TEC_TAC_CONFIG_FILE from a sudo environment.
# Persist the installer-selected path in a fixed root-owned pointer instead.
TEC_TAC_CONFIG_POINTER="/etc/tec-tac/config-path"
mkdir -p /etc/tec-tac
printf '%s\n' "${TEC_TAC_CONFIG_FILE}" > "${TEC_TAC_CONFIG_POINTER}"
chown root:root "${TEC_TAC_CONFIG_POINTER}"
chmod 0644 "${TEC_TAC_CONFIG_POINTER}"

cat > "${SYSTEM_UPDATE_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SYSTEM_UPDATE_HELPER} --dispatch *
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SYSTEM_UPDATE_HELPER} --set-trust-policy *
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SYSTEM_UPDATE_HELPER} --set-account-security-policy *
EOF
chown root:root "${SYSTEM_UPDATE_SUDOERS}"
chmod 0440 "${SYSTEM_UPDATE_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${SYSTEM_UPDATE_SUDOERS}" >/dev/null || fail "System update sudoers validation failed."
fi
log "Installed independent Tec-Tac system update worker: ${SYSTEM_UPDATE_HELPER}"
# 1.17.98: publish the UI module sync script as a root-owned copy, taken from the UI checkout only after it verified against its
# signed release (the same staging and verifier as a System Update). Without a signed UI checkout nothing changes.
# 1.18.3: the helper's stdout (published line or skip reason) goes to the install output; only stderr is kept for the warning.
UI_SYNC_ERR="$(mktemp)"
if ! /usr/bin/python3 -I "${SOURCE_ROOT}/scripts/system-update-helper.py" --publish-ui-sync 2>"${UI_SYNC_ERR}"; then
    UI_SYNC_REASON="$(tr -s '\n' ' ' < "${UI_SYNC_ERR}")"
    UI_SYNC_REASON="${UI_SYNC_REASON% }"
    log "WARNING: ${UI_SYNC_REASON:-the UI module sync script was not published from a verified UI checkout}. Module UI sync stays off until a UI install or System Update publishes it (${UI_SYNC_SCRIPT_PATH}); a later UI install publishes it automatically."
fi
rm -f "${UI_SYNC_ERR}"

# 1.18.2: publish the UI sync script after a UI install without a second Core install. The UI installer re-creates the deployed
# UI folder; this root path unit sees its VERSION file change and runs the same verified --publish-ui-sync (no new sudoers line).
UI_SYNC_PUBLISH_SERVICE="/etc/systemd/system/tec-tac-ui-sync-publish.service"
UI_SYNC_PUBLISH_PATH="/etc/systemd/system/tec-tac-ui-sync-publish.path"
UI_DEPLOYED_VERSION_FILE="${TEC_TAC_UI_DEPLOY_ROOT:-/var/lib/tec-tac/ui/tec-tac}/VERSION"
cat > "${UI_SYNC_PUBLISH_SERVICE}" <<EOF
[Unit]
Description=Tec-Tac publish UI module sync script after a UI install

[Service]
Type=oneshot
User=root
Group=root
ExecStartPre=/bin/sleep 5
ExecStart=/usr/bin/python3 -I ${SYSTEM_UPDATE_LIB}/system-update-helper.py --publish-ui-sync
EOF
cat > "${UI_SYNC_PUBLISH_PATH}" <<EOF
[Unit]
Description=Watch the deployed Tec-Tac UI version

[Path]
PathChanged=${UI_DEPLOYED_VERSION_FILE}
Unit=tec-tac-ui-sync-publish.service

[Install]
WantedBy=multi-user.target
EOF
chown root:root "${UI_SYNC_PUBLISH_SERVICE}" "${UI_SYNC_PUBLISH_PATH}"
chmod 0644 "${UI_SYNC_PUBLISH_SERVICE}" "${UI_SYNC_PUBLISH_PATH}"
systemctl daemon-reload
systemctl enable --now tec-tac-ui-sync-publish.path >/dev/null
log "Installed UI sync publish path unit: tec-tac-ui-sync-publish.path"


SERVER_BACKUP_ROOT="${TEC_TAC_SERVER_BACKUP_ROOT:-/var/lib/tec-tac/server-backup}"
SERVER_BACKUP_HELPER="/usr/local/sbin/tec-tac-server-backup"
SERVER_BACKUP_LIB="/usr/local/lib/tec-tac-backup"
SERVER_BACKUP_SUDOERS="/etc/sudoers.d/tec-tac-server-backup"
SERVER_MAINTENANCE_ROOT="${TEC_TAC_SERVER_MAINTENANCE_ROOT:-/var/lib/tec-tac/server-maintenance}"
SERVER_MAINTENANCE_REGISTRY_ROOT="${TEC_TAC_SERVER_MAINTENANCE_REGISTRY_ROOT:-/etc/tec-tac/server-maintenance/actions.d}"
SERVER_MAINTENANCE_ACTION_ROOT="${TEC_TAC_SERVER_MAINTENANCE_ACTION_ROOT:-/usr/local/lib/tec-tac/server-maintenance/actions}"
SERVER_MAINTENANCE_HELPER="/usr/local/sbin/tec-tac-server-maintenance"
SERVER_MAINTENANCE_LIB="/usr/local/lib/tec-tac-server-maintenance"
SERVER_MAINTENANCE_SUDOERS="/etc/sudoers.d/tec-tac-server-maintenance"
HOUSEKEEPING_ROOT="${TEC_TAC_HOUSEKEEPING_ROOT:-/var/lib/tec-tac/housekeeping}"
HOUSEKEEPING_HELPER="/usr/local/sbin/tec-tac-housekeeping"
HOUSEKEEPING_LIB="/usr/local/lib/tec-tac-housekeeping"
HOUSEKEEPING_SUDOERS="/etc/sudoers.d/tec-tac-housekeeping"

mkdir -p "${SERVER_BACKUP_ROOT}/jobs" "${SERVER_BACKUP_ROOT}/logs" "${SERVER_BACKUP_ROOT}/staging" "${SERVER_BACKUP_ROOT}/pre-restore" "${SERVER_BACKUP_ROOT}/restore-overrides" "${SERVER_BACKUP_ROOT}/secrets" "${SERVER_BACKUP_ROOT}/destinations"
chown root:"${TACTICAL_GROUP}" "${SERVER_BACKUP_ROOT}" "${SERVER_BACKUP_ROOT}/jobs" "${SERVER_BACKUP_ROOT}/logs" "${SERVER_BACKUP_ROOT}/staging" "${SERVER_BACKUP_ROOT}/pre-restore" "${SERVER_BACKUP_ROOT}/restore-overrides"
chmod 2750 "${SERVER_BACKUP_ROOT}" "${SERVER_BACKUP_ROOT}/logs" "${SERVER_BACKUP_ROOT}/staging" "${SERVER_BACKUP_ROOT}/pre-restore" "${SERVER_BACKUP_ROOT}/restore-overrides"
chmod 2770 "${SERVER_BACKUP_ROOT}/jobs"
chown root:root "${SERVER_BACKUP_ROOT}/secrets" "${SERVER_BACKUP_ROOT}/destinations"
chmod 0700 "${SERVER_BACKUP_ROOT}/secrets" "${SERVER_BACKUP_ROOT}/destinations"
run_as_tactical test -w "${SERVER_BACKUP_ROOT}/jobs" || fail "Tactical service user cannot write ${SERVER_BACKUP_ROOT}/jobs."

mkdir -p "${SERVER_BACKUP_LIB}"
install_root_script "${REPO_ROOT}/scripts/server-backup-helper.py" "${SERVER_BACKUP_LIB}/server-backup-helper.py"
install_root_script "${REPO_ROOT}/scripts/tactical-backup-sudo.py" "${SERVER_BACKUP_LIB}/sudo"
ln -sfn "${SERVER_BACKUP_LIB}/server-backup-helper.py" "${SERVER_BACKUP_HELPER}"
chown -h root:root "${SERVER_BACKUP_HELPER}"
cat > "${SERVER_BACKUP_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SERVER_BACKUP_HELPER} --dispatch *
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SERVER_BACKUP_HELPER} --tactical-privileged *
EOF
chown root:root "${SERVER_BACKUP_SUDOERS}"
chmod 0440 "${SERVER_BACKUP_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${SERVER_BACKUP_SUDOERS}" >/dev/null || fail "Server backup sudoers validation failed."
fi
log "Installed privileged Core server-backup helper: ${SERVER_BACKUP_HELPER}"
# 1.18.7: make existing recovery files private (0600) and /rmmbackups 0700. Root only; the sudoers lines above do not allow this argument.
"${SERVER_BACKUP_HELPER}" --repair-backup-permissions || log "WARNING: backup permission repair did not finish; the next backup run repairs again."

mkdir -p "${SERVER_MAINTENANCE_ROOT}/jobs" "${SERVER_MAINTENANCE_ROOT}/cancel-requests" "${SERVER_MAINTENANCE_ROOT}/signal-requests" "${SERVER_MAINTENANCE_ROOT}/logs" "${SERVER_MAINTENANCE_ROOT}/running" "${SERVER_MAINTENANCE_REGISTRY_ROOT}" "${SERVER_MAINTENANCE_ACTION_ROOT}" "${SERVER_MAINTENANCE_LIB}"
chown root:"${TACTICAL_GROUP}" "${SERVER_MAINTENANCE_ROOT}" "${SERVER_MAINTENANCE_ROOT}/jobs" "${SERVER_MAINTENANCE_ROOT}/cancel-requests" "${SERVER_MAINTENANCE_ROOT}/signal-requests" "${SERVER_MAINTENANCE_ROOT}/logs"
chown root:root "${SERVER_MAINTENANCE_ROOT}/running"
chmod 2750 "${SERVER_MAINTENANCE_ROOT}" "${SERVER_MAINTENANCE_ROOT}/logs"
chmod 2770 "${SERVER_MAINTENANCE_ROOT}/jobs" "${SERVER_MAINTENANCE_ROOT}/cancel-requests" "${SERVER_MAINTENANCE_ROOT}/signal-requests"
chmod 0700 "${SERVER_MAINTENANCE_ROOT}/running"
chown root:root "${SERVER_MAINTENANCE_REGISTRY_ROOT}" "${SERVER_MAINTENANCE_ACTION_ROOT}" "${SERVER_MAINTENANCE_LIB}"
chmod 0755 "${SERVER_MAINTENANCE_REGISTRY_ROOT}" "${SERVER_MAINTENANCE_ACTION_ROOT}" "${SERVER_MAINTENANCE_LIB}"
run_as_tactical test -w "${SERVER_MAINTENANCE_ROOT}/jobs" || fail "Tactical service user cannot write ${SERVER_MAINTENANCE_ROOT}/jobs."
run_as_tactical test -w "${SERVER_MAINTENANCE_ROOT}/cancel-requests" || fail "Tactical service user cannot write ${SERVER_MAINTENANCE_ROOT}/cancel-requests."
run_as_tactical test -w "${SERVER_MAINTENANCE_ROOT}/signal-requests" || fail "Tactical service user cannot write ${SERVER_MAINTENANCE_ROOT}/signal-requests."
install_root_script "${REPO_ROOT}/scripts/server-maintenance-helper.py" "${SERVER_MAINTENANCE_LIB}/server-maintenance-helper.py"
ln -sfn "${SERVER_MAINTENANCE_LIB}/server-maintenance-helper.py" "${SERVER_MAINTENANCE_HELPER}"
chown -h root:root "${SERVER_MAINTENANCE_HELPER}"
cat > "${SERVER_MAINTENANCE_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SERVER_MAINTENANCE_HELPER} --dispatch *, ${SERVER_MAINTENANCE_HELPER} --cancel *, ${SERVER_MAINTENANCE_HELPER} --signal *
EOF
chown root:root "${SERVER_MAINTENANCE_SUDOERS}"
chmod 0440 "${SERVER_MAINTENANCE_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${SERVER_MAINTENANCE_SUDOERS}" >/dev/null || fail "Server maintenance sudoers validation failed."
fi
log "Installed durable Core server-maintenance helper: ${SERVER_MAINTENANCE_HELPER}"

# 1.17.116: core.sandbox, Patch 1 (the foundation, AD-63). The root helper registers the programs a signed module declares, tests this
# server and keeps the kill switch, which is a constant inside the helper and is on since 1.18.28. Nothing here runs a program.
# The sudo rule has exactly three commands, with no trailing wildcard: a command with no arguments in sudoers allows no extra arguments.
# The register, unregister, selftest and sweep modes are root only. Nothing here grants the publisher permission
# sandbox.register to anyone: the local trust policy stays the authority.
SANDBOX_HELPER="/usr/local/sbin/tec-tac-sandbox"
SANDBOX_LIB="/usr/local/lib/tec-tac/sandbox"
SANDBOX_STATE="/var/lib/tec-tac/sandbox"
SANDBOX_SUDOERS="/etc/sudoers.d/tec-tac-sandbox"
SANDBOX_SLICE="/etc/systemd/system/tec-tac-sandbox.slice"
SANDBOX_SLICE_DROPIN_DIR="/etc/systemd/system/tec-tac-sandbox.slice.d"
SANDBOX_SWEEP_SERVICE="/etc/systemd/system/tec-tac-sandbox-sweep.service"
SANDBOX_SWEEP_TIMER="/etc/systemd/system/tec-tac-sandbox-sweep.timer"
SANDBOX_SELFTEST_TIMEOUT_SECONDS=300

mkdir -p "${SANDBOX_LIB}/runners" "${SANDBOX_LIB}/registry" "${SANDBOX_STATE}" "${SANDBOX_SLICE_DROPIN_DIR}"
chown root:root "${SANDBOX_LIB}" "${SANDBOX_LIB}/runners" "${SANDBOX_LIB}/registry" "${SANDBOX_STATE}"
chmod 0755 "${SANDBOX_LIB}" "${SANDBOX_LIB}/runners" "${SANDBOX_LIB}/registry" "${SANDBOX_STATE}"
install_root_script "${REPO_ROOT}/scripts/sandbox-helper.py" "${SANDBOX_LIB}/sandbox-helper.py"
# 1.18.26 (AD-65 Patch C): the selftest and the canary are test code and no longer sit in the helper the sudo rule reaches. This file is root only
# (0700), is never named in sudoers and is not linked into /usr/local/sbin; it loads the helper beside it by path.
install_root_script "${REPO_ROOT}/scripts/sandbox-selftest.py" "${SANDBOX_LIB}/sandbox-selftest.py"
chown root:root "${SANDBOX_LIB}/sandbox-selftest.py"
chmod 0700 "${SANDBOX_LIB}/sandbox-selftest.py"
# 1.17.118: the in-unit launcher (credential return, dead-man watch) and the canary's attack program. Both root-owned 0755, bound read-only into a unit.
mkdir -p "${SANDBOX_LIB}/canary"
chown root:root "${SANDBOX_LIB}/canary"
chmod 0755 "${SANDBOX_LIB}/canary"
install_root_script "${REPO_ROOT}/scripts/sandbox-launcher.py" "${SANDBOX_LIB}/sandbox-launcher.py"
# 1.18.24 (AD-65 Patch B): the egress door. A run has its own, empty network space and reaches the network only through this proxy, one
# socket-activated instance per run (the helper starts and stops tec-tac-sandbox-egress@<run id>.socket; the instance name is the validated
# 32-hex run id). The units are static templates: nothing in them comes from a module.
install_root_script "${REPO_ROOT}/scripts/sandbox-egress.py" "${SANDBOX_LIB}/sandbox-egress.py"
SANDBOX_EGRESS_SOCKET="/etc/systemd/system/tec-tac-sandbox-egress@.socket"
SANDBOX_EGRESS_SERVICE="/etc/systemd/system/tec-tac-sandbox-egress@.service"
install_root_script "${REPO_ROOT}/scripts/sandbox-canary-runner.py" "${SANDBOX_LIB}/canary/sandbox-canary-runner.py"
# 1.18.8: the sandbox root. A run no longer gets the host's file system with a list of hidden folders: its root (RootDirectory=) is this
# Core-made skeleton of EMPTY mount points, and only what a runner needs is bound into it, read only. The skeleton is rebuilt in place on every
# install: entries that are not on the list (or are the wrong type) are removed, missing ones are created, root:root 0755 (files 0644). For each
# of bin sbin lib lib64 lib32 libx32 the skeleton copies this server's own form: a symlink with the same target on a merged-/usr host (Ubuntu
# 22.04 and later), an empty folder on a host with a real folder (it is then bound read only), absent where the host has none. The helper
# re-checks the whole skeleton at every start and in the selftest (check_skeleton); a mismatch means no run, with the plain reason.
# Nothing here removes anything outside ${SANDBOX_ROOT_DIR}: only entries found by find under it, with rm -f (links, files) or rmdir.
SANDBOX_ROOT_DIR="${SANDBOX_LIB}/root"
declare -A SANDBOX_SKEL=()
for sandbox_entry in usr work tmp var var/tmp proc sys dev run run/systemd run/systemd/incoming run/egress root opt opt/tec-tac opt/tec-tac/runtimes etc etc/ssl etc/ssl/certs etc/ca-certificates; do
    SANDBOX_SKEL["${sandbox_entry}"]="d"
done
for sandbox_entry in etc/passwd etc/group etc/ld.so.cache etc/nsswitch.conf etc/localtime; do
    SANDBOX_SKEL["${sandbox_entry}"]="f"
done
for sandbox_entry in bin sbin lib lib64 lib32 libx32; do
    if [[ -L "/${sandbox_entry}" ]]; then
        SANDBOX_SKEL["${sandbox_entry}"]="l:$(readlink "/${sandbox_entry}")"
    elif [[ -d "/${sandbox_entry}" ]]; then
        SANDBOX_SKEL["${sandbox_entry}"]="d"
    fi
done
if [[ -L "${SANDBOX_ROOT_DIR}" ]]; then
    rm -f -- "${SANDBOX_ROOT_DIR}"
fi
mkdir -p "${SANDBOX_ROOT_DIR}"
chown root:root "${SANDBOX_ROOT_DIR}"
chmod 0755 "${SANDBOX_ROOT_DIR}"
while IFS= read -r -d '' sandbox_path; do
    sandbox_rel="${sandbox_path#"${SANDBOX_ROOT_DIR}"/}"
    sandbox_want="${SANDBOX_SKEL[${sandbox_rel}]-}"
    sandbox_keep=0
    if [[ -L "${sandbox_path}" ]]; then
        [[ "${sandbox_want}" == "l:$(readlink "${sandbox_path}")" ]] && sandbox_keep=1
    elif [[ -d "${sandbox_path}" ]]; then
        # an empty mount point per module that has run (opt/tec-tac/runtimes/<module id>) is the one entry that is not on the fixed list
        if [[ "${sandbox_want}" == "d" ]] || [[ "${sandbox_rel}" =~ ^opt/tec-tac/runtimes/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$ ]]; then sandbox_keep=1; fi
    elif [[ -f "${sandbox_path}" ]]; then
        [[ "${sandbox_want}" == "f" ]] && sandbox_keep=1
    fi
    if [[ "${sandbox_keep}" -ne 1 ]]; then
        if [[ -d "${sandbox_path}" && ! -L "${sandbox_path}" ]]; then
            rmdir -- "${sandbox_path}" || fail "Sandbox root: cannot remove an unexpected folder."
        else
            rm -f -- "${sandbox_path}" || fail "Sandbox root: cannot remove an unexpected entry."
        fi
    fi
done < <(find "${SANDBOX_ROOT_DIR}" -mindepth 1 -depth -print0)
# parents before children: a plain sort puts "etc" before "etc/passwd" (the order of an associative array is not defined)
mapfile -t SANDBOX_ORDER < <(printf '%s
' "${!SANDBOX_SKEL[@]}" | LC_ALL=C sort)
for sandbox_rel in "${SANDBOX_ORDER[@]}"; do
    sandbox_want="${SANDBOX_SKEL[${sandbox_rel}]}"
    sandbox_path="${SANDBOX_ROOT_DIR}/${sandbox_rel}"
    case "${sandbox_want}" in
        d)
            [[ -L "${sandbox_path}" ]] && fail "Sandbox root: a folder is a symlink."
            mkdir -p "${sandbox_path}"
            chown root:root "${sandbox_path}"
            # 1.18.12: `root` is only the mount point systemd covers (ProtectHome=yes); it is 0700, every other folder 0755
            if [[ "${sandbox_rel}" == "root" ]]; then chmod 0700 "${sandbox_path}"; else chmod 0755 "${sandbox_path}"; fi
            ;;
        f)
            [[ -L "${sandbox_path}" ]] && fail "Sandbox root: a file is a symlink."
            [[ -e "${sandbox_path}" ]] || install -m 0644 -o root -g root /dev/null "${sandbox_path}"
            chown root:root "${sandbox_path}"
            chmod 0644 "${sandbox_path}"
            ;;
        l:*)
            [[ -L "${sandbox_path}" ]] || ln -s -- "${sandbox_want#l:}" "${sandbox_path}"
            chown -h root:root "${sandbox_path}"
            ;;
    esac
done
ln -sfn "${SANDBOX_LIB}/sandbox-helper.py" "${SANDBOX_HELPER}"
chown -h root:root "${SANDBOX_HELPER}"
cat > "${SANDBOX_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${SANDBOX_HELPER} --start, ${SANDBOX_HELPER} --stop, ${SANDBOX_HELPER} --status
EOF
chown root:root "${SANDBOX_SUDOERS}"
chmod 0440 "${SANDBOX_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${SANDBOX_SUDOERS}" >/dev/null || fail "Sandbox sudoers validation failed."
fi
# One group for every sandbox run, with a server-wide memory and task cap for all runs together. A run is limited on its own as well.
cat > "${SANDBOX_SLICE}" <<EOF
[Unit]
Description=Tec-Tac sandbox runs

[Slice]
EOF
cat > "${SANDBOX_SLICE_DROPIN_DIR}/limits.conf" <<EOF
[Slice]
MemoryMax=6G
MemorySwapMax=0
TasksMax=2048
EOF
# The egress door templates. The socket lives in a per-run folder below a root 0700 parent (the helper makes both); only the run, through its own
# read-only bind of that one folder, can reach it. The service runs as its own dynamic user with the run's configuration as a credential, no
# capabilities, a strict system call filter and a second wall of its own: the numeric private ranges are denied by address and only the
# systemd-resolved stub (127.0.0.53) is allowed through, so a flaw in its own checks still cannot reach loopback, the LAN or another service.
cat > "${SANDBOX_EGRESS_SOCKET}" <<EOF
[Unit]
Description=Tec-Tac sandbox egress door %i

[Socket]
ListenStream=/run/tec-tac/sandbox/egress-door/%i/door.sock
SocketMode=0666
DirectoryMode=0755
Accept=no
RemoveOnStop=yes
EOF
cat > "${SANDBOX_EGRESS_SERVICE}" <<EOF
[Unit]
Description=Tec-Tac sandbox egress proxy %i
RefuseManualStart=yes

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I ${SANDBOX_LIB}/sandbox-egress.py
DynamicUser=yes
LoadCredential=run.json:/run/tec-tac/sandbox/egress-config/%i.json
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=64M
MemorySwapMax=0
TasksMax=64
LimitNOFILE=256
LimitCORE=0
UMask=0077
RuntimeMaxSec=720
IPAddressDeny=127.0.0.0/8 ::1/128 169.254.0.0/16 fe80::/10 224.0.0.0/4 ff00::/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7
IPAddressAllow=127.0.0.53/32
RuntimeDirectory=tec-tac-sbx-egress/%i
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
KillMode=control-group
EOF
chown root:root "${SANDBOX_EGRESS_SOCKET}" "${SANDBOX_EGRESS_SERVICE}"
chmod 0644 "${SANDBOX_EGRESS_SOCKET}" "${SANDBOX_EGRESS_SERVICE}"
# Boot and daily: check the runtime folders of every registered program again, and remove stray selftest folders.
cat > "${SANDBOX_SWEEP_SERVICE}" <<EOF
[Unit]
Description=Tec-Tac sandbox sweep

[Service]
Type=oneshot
User=root
ExecStart=${SANDBOX_HELPER} --sweep
EOF
cat > "${SANDBOX_SWEEP_TIMER}" <<EOF
[Unit]
Description=Run the Tec-Tac sandbox sweep at boot and daily

[Timer]
OnBootSec=3min
OnCalendar=daily
Persistent=true
RandomizedDelaySec=15min
Unit=tec-tac-sandbox-sweep.service

[Install]
WantedBy=timers.target
EOF
chown root:root "${SANDBOX_SLICE}" "${SANDBOX_SLICE_DROPIN_DIR}" "${SANDBOX_SLICE_DROPIN_DIR}/limits.conf" "${SANDBOX_SWEEP_SERVICE}" "${SANDBOX_SWEEP_TIMER}"
chmod 0644 "${SANDBOX_SLICE}" "${SANDBOX_SLICE_DROPIN_DIR}/limits.conf" "${SANDBOX_SWEEP_SERVICE}" "${SANDBOX_SWEEP_TIMER}"
chmod 0755 "${SANDBOX_SLICE_DROPIN_DIR}"
systemctl daemon-reload
systemctl enable --now tec-tac-sandbox-sweep.timer >/dev/null
log "Installed Core sandbox helper: ${SANDBOX_HELPER}"
# The selftest probes this server. A failed or not-ready selftest never fails the Core install: no run can start here (sandbox_not_ready), with its reason.
if timeout "${SANDBOX_SELFTEST_TIMEOUT_SECONDS}s" /usr/bin/python3 -I "${SANDBOX_LIB}/sandbox-selftest.py" --selftest >/dev/null 2>&1; then
    log "Sandbox selftest passed: this server can host the sandbox. The sandbox switch is on; a run can start only after the canary has passed for this Core build and this selftest run."
else
    SANDBOX_OFF_REASON="$("${SANDBOX_HELPER}" --status 2>/dev/null | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["status"]["reason"])' 2>/dev/null || true)"
    [[ -n "${SANDBOX_OFF_REASON}" ]] || SANDBOX_OFF_REASON="the selftest did not finish"
    log "WARNING: Sandbox is off: ${SANDBOX_OFF_REASON}. ai ChatGPT stays off."
fi

# Housekeeping trust boundary: the parent must not be writable by Tactical,
# otherwise Tactical can replace root-owned running/results entries with
# symlinks before the privileged helper touches them.
if [[ -L "${HOUSEKEEPING_ROOT}" ]]; then
    fail "Housekeeping root may not be a symlink: ${HOUSEKEEPING_ROOT}"
fi
mkdir -p "${HOUSEKEEPING_ROOT}" "${HOUSEKEEPING_LIB}"
[[ -d "${HOUSEKEEPING_ROOT}" && ! -L "${HOUSEKEEPING_ROOT}" ]] || fail "Housekeeping root is not a real directory: ${HOUSEKEEPING_ROOT}"
chown root:root "${HOUSEKEEPING_ROOT}"
chmod 00755 "${HOUSEKEEPING_ROOT}"

# The parent is now root-only for directory-entry mutation, so it is safe to
# repair legacy/malicious child entries without a Tactical rename race.
for hk_dir in requests results running config; do
    hk_path="${HOUSEKEEPING_ROOT}/${hk_dir}"
    if [[ -L "${hk_path}" || ( -e "${hk_path}" && ! -d "${hk_path}" ) ]]; then
        rm -rf -- "${hk_path}"
    fi
    mkdir -p "${hk_path}"
done
chown root:"${TACTICAL_GROUP}" "${HOUSEKEEPING_ROOT}/requests" "${HOUSEKEEPING_ROOT}/config"
chmod 2770 "${HOUSEKEEPING_ROOT}/requests" "${HOUSEKEEPING_ROOT}/config"
# Results are root-published and Tactical-readable only.  This prevents the
# service account from replacing result entries before Django consumes them.
chown root:"${TACTICAL_GROUP}" "${HOUSEKEEPING_ROOT}/results"
chmod 2750 "${HOUSEKEEPING_ROOT}/results"
chown root:root "${HOUSEKEEPING_ROOT}/running"
chmod 00700 "${HOUSEKEEPING_ROOT}/running"

# Migrate the pre-1.15.63-2 housekeeping config out of the root-owned parent.
# The parent has already been locked to root:root 0755, so Tactical cannot swap
# the legacy entry while it is inspected or moved. Symlinked/non-regular legacy
# entries are discarded rather than followed.
LEGACY_HOUSEKEEPING_CONFIG="${HOUSEKEEPING_ROOT}/config.json"
HOUSEKEEPING_CONFIG="${HOUSEKEEPING_ROOT}/config/config.json"
if [[ -L "${LEGACY_HOUSEKEEPING_CONFIG}" || ( -e "${LEGACY_HOUSEKEEPING_CONFIG}" && ! -f "${LEGACY_HOUSEKEEPING_CONFIG}" ) ]]; then
    rm -f -- "${LEGACY_HOUSEKEEPING_CONFIG}"
elif [[ -f "${LEGACY_HOUSEKEEPING_CONFIG}" && ! -e "${HOUSEKEEPING_CONFIG}" ]]; then
    mv -- "${LEGACY_HOUSEKEEPING_CONFIG}" "${HOUSEKEEPING_CONFIG}"
fi
if [[ -f "${HOUSEKEEPING_CONFIG}" && ! -L "${HOUSEKEEPING_CONFIG}" ]]; then
    chown root:"${TACTICAL_GROUP}" "${HOUSEKEEPING_CONFIG}"
    chmod 0640 "${HOUSEKEEPING_CONFIG}"
fi
install_root_script "${REPO_ROOT}/scripts/housekeeping-helper.py" "${HOUSEKEEPING_LIB}/housekeeping-helper.py"
ln -sfn "${HOUSEKEEPING_LIB}/housekeeping-helper.py" "${HOUSEKEEPING_HELPER}"
chown -h root:root "${HOUSEKEEPING_HELPER}"
cat > "${HOUSEKEEPING_SUDOERS}" <<EOF
${TACTICAL_USER} ALL=(root) NOPASSWD: ${HOUSEKEEPING_HELPER} --scan *, ${HOUSEKEEPING_HELPER} --purge *
EOF
chown root:root "${HOUSEKEEPING_SUDOERS}"
chmod 0440 "${HOUSEKEEPING_SUDOERS}"
if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${HOUSEKEEPING_SUDOERS}" >/dev/null || fail "Housekeeping sudoers validation failed."
fi
log "Installed Core housekeeping helper: ${HOUSEKEEPING_HELPER}"

log "Verifying Core server-backup capability registration."
VERIFY_SERVER_BACKUP_CODE="from tec_tac.capabilities import capability_status,get_capability; s=capability_status('core.server_backup',version='>=1.6.0,<2.0.0'); assert s['available'], s; p=get_capability('core.server_backup',version='>=1.6.0,<2.0.0'); assert all(hasattr(p,n) for n in ('create_backup','list_backups','restore_backup','validate_restore','apply_retention','store_secret','delete_secret')); print('TEC-TAC core.server_backup OK:', s['capability_version'], s['operations'])"
run_verify_step "Core server-backup capability" "${VERIFY_SERVER_BACKUP_CODE}"


log "Verifying Core server-maintenance capability registration."
VERIFY_SERVER_MAINTENANCE_CODE="from tec_tac.capabilities import capability_status,get_capability; s=capability_status('core.server_maintenance',version='>=1,<2'); assert s['available'], s; p=get_capability('core.server_maintenance',version='>=1,<2'); assert all(hasattr(p,n) for n in ('start','get_job','cancel','list_jobs','send_signal')); import tec_tac.server_maintenance as m; assert callable(getattr(m,'_resolve_secret_inputs',None)) and tuple(map(int,s['capability_version'].split('.')))>=(1,3,0), 'core.server_maintenance secret_inputs missing'; print('TEC-TAC core.server_maintenance OK:', s['capability_version'], s['operations'])"
run_verify_step "Core server-maintenance capability" "${VERIFY_SERVER_MAINTENANCE_CODE}"

log "Verifying Core Tactical operations capability registration."
VERIFY_TACTICAL_OPERATIONS_CODE="from django.urls import resolve; from tec_tac.capabilities import capability_status,get_capability; s=capability_status('core.tactical_operations',version='>=1,<2'); assert s['available'], s; p=get_capability('core.tactical_operations',version='>=1,<2'); assert all(hasattr(p,n) for n in ('run','list_operations','get_operation')), 'core.tactical_operations provider incomplete'; assert resolve('/api/tfd/tactical-operations/probe/probe/').url_name=='tec-tac-tactical-operations', 'tactical-operations route missing'; print('TEC-TAC core.tactical_operations OK:', s['capability_version'], len(p.list_operations()), 'declared operation(s)')"
run_verify_step "Core Tactical operations capability" "${VERIFY_TACTICAL_OPERATIONS_CODE}"

log "Verifying Core Tactical websocket ticket capability registration."
VERIFY_TACTICAL_WEBSOCKET_CODE="from tec_tac.capabilities import capability_status,get_capability; s=capability_status('core.tactical_websocket',version='>=1,<2'); assert s['available'], s; p=get_capability('core.tactical_websocket',version='>=1,<2'); assert hasattr(p,'issue_ticket'), 'core.tactical_websocket provider incomplete'; print('TEC-TAC core.tactical_websocket OK:', s['capability_version'])"
run_verify_step "Core Tactical websocket ticket capability" "${VERIFY_TACTICAL_WEBSOCKET_CODE}"

# 1.17.116: core.sandbox is registered, status() answers (enabled is True since 1.18.28, active needs a passed canary), and start() from Core code is refused with not_owner before any readiness check (nothing is launched, and a server that is not ready still installs). The inner exec keeps
# the try/except on one line of shell; it runs in the same namespace as this code.
log "Verifying Core sandbox capability registration."
VERIFY_SANDBOX_CODE="from tec_tac.capabilities import capability_status,get_capability; from tec_tac.sandbox import SandboxError, SANDBOX_ENABLED; s=capability_status('core.sandbox',version='>=1,<2'); assert s['available'], s; p=get_capability('core.sandbox',version='>=1,<2'); st=p.status(); assert isinstance(st, dict) and st['enabled'] is bool(SANDBOX_ENABLED) and 'active' in st and 'ready' in st and isinstance(st['runners'], list), st; sandbox_code=None; exec('try:\n p.start()\nexcept SandboxError as e:\n sandbox_code=e.code'); assert sandbox_code==('not_owner' if SANDBOX_ENABLED else 'sandbox_disabled'), sandbox_code; print('TEC-TAC core.sandbox verification OK: ready=%s enabled=%s' % (st['ready'], st['enabled']))"
run_verify_step "Core sandbox capability" "${VERIFY_SANDBOX_CODE}"


SCHEDULER_SERVICE="/etc/systemd/system/tec-tac-scheduler.service"
SCHEDULER_TIMER="/etc/systemd/system/tec-tac-scheduler.timer"
cat > "${SCHEDULER_SERVICE}" <<EOF
[Unit]
Description=Tec-Tac Scheduler Tick
After=network.target redis-server.service

[Service]
Type=oneshot
User=${TACTICAL_USER}
Group=${TACTICAL_GROUP}
WorkingDirectory=${BACKEND_DIR}
ExecStart=${VENV_PYTHON} ${MANAGE_PY} tec_tac_scheduler_tick
EOF
cat > "${SCHEDULER_TIMER}" <<EOF
[Unit]
Description=Run Tec-Tac Scheduler every minute

[Timer]
OnCalendar=*-*-* *:*:00
Persistent=true
AccuracySec=1s
Unit=tec-tac-scheduler.service

[Install]
WantedBy=timers.target
EOF
chown root:root "${SCHEDULER_SERVICE}" "${SCHEDULER_TIMER}"
chmod 0644 "${SCHEDULER_SERVICE}" "${SCHEDULER_TIMER}"
systemctl daemon-reload
systemctl enable --now tec-tac-scheduler.timer >/dev/null
log "Installed Tec-Tac scheduler timer: tec-tac-scheduler.timer"


# Optional first-install module intake. Packages placed in bootstrap-modules/ are
# not unpacked directly: they are staged, dependency-planned, license-checked,
# audited and installed through the same Module Manager lifecycle used by the UI.
if [[ -d "${BOOTSTRAP_MODULE_DIR}" ]]; then
    # 1.17.98: the Tactical account reads the packages from a root-owned, read-only copy. The source folder may be a root-only
    # staging copy (System Update), and it is no longer chmod-ed here.
    BOOTSTRAP_COPY="$(mktemp -d /tmp/tec-tac-bootstrap.XXXXXX)"
    trap 'rm -f "${TMP_SETTINGS}"; rm -rf "${BOOTSTRAP_COPY}"' EXIT
    cp -R --no-preserve=ownership,mode "${BOOTSTRAP_MODULE_DIR}/." "${BOOTSTRAP_COPY}/"
    chown -R root:root "${BOOTSTRAP_COPY}"
    chmod -R u=rwX,go=rX "${BOOTSTRAP_COPY}"
    log "Checking bootstrap module intake: ${BOOTSTRAP_MODULE_DIR}"
    run_as_tactical "${VENV_PYTHON}" "${MANAGE_PY}" tec_tac_install_bootstrap_modules \
        --path "${BOOTSTRAP_COPY}" \
        --requested-by "bootstrap:install.sh"
    rm -rf "${BOOTSTRAP_COPY}"
    trap 'rm -f "${TMP_SETTINGS}"' EXIT
else
    log "Bootstrap module directory not present; Core-only installation continues."
fi

log "Restarting Tactical services."
systemctl restart rmm daphne celery celerybeat

for svc in rmm daphne celery celerybeat; do
    ACTIVE=0
    for _attempt in $(seq 1 30); do
        if systemctl is-active --quiet "${svc}"; then
            ACTIVE=1
            break
        fi
        sleep 1
    done
    if [[ "${ACTIVE}" -ne 1 ]]; then
        systemctl --no-pager --full status "${svc}" || true
        fail "${svc} did not return to active state."
    fi
    log "${svc}: active"

    SERVICE_USER="$(systemctl show "${svc}.service" -p User --value 2>/dev/null || true)"
    [[ -n "${SERVICE_USER}" ]] || SERVICE_USER="root"
    if ! runuser -u "${SERVICE_USER}" -- test -r "${MODULE_STATE_FILE}"; then
        fail "${svc} service user '${SERVICE_USER}' cannot read ${MODULE_STATE_FILE}."
    fi
    log "${svc}: module state readable by ${SERVICE_USER}"
done

# 1.18.55: the live part of the key-group check, for one service. systemd cannot always name a MainPID (celery is Type=forking with no PIDFile,
# so it can answer 0 or a short-lived parent). A usable MainPID (a number above 1 whose status file is readable) is checked as before. Otherwise
# the processes in the unit's control group that run as the service user are checked (a root helper in the same group is ignored). It passes only
# when at least one process was inspected and every inspected one carries the Tactical gid; it fails closed when none could be inspected. A process
# that exits while it is being read is skipped. It never opens the key file. PROC_ROOT and CGROUP_ROOT exist so the test can point at fake trees.
service_group_check() {
    local svc="$1" gid="$2" group_name="$3"
    local PROC_ROOT="${PROC_ROOT:-/proc}" CGROUP_ROOT="${CGROUP_ROOT:-/sys/fs/cgroup}"
    local pid pids="" cgroup_path user uid proc content proc_uid live_groups inspected=0 from_cgroup=0
    pid="$(systemctl show "${svc}.service" -p MainPID --value 2>/dev/null || true)"
    if [[ "${pid}" =~ ^[0-9]+$ && "${pid}" -gt 1 && -r "${PROC_ROOT}/${pid}/status" ]]; then
        pids="${pid}"
    else
        from_cgroup=1
        cgroup_path="$(systemctl show "${svc}.service" -p ControlGroup --value 2>/dev/null || true)"
        user="$(systemctl show "${svc}.service" -p User --value 2>/dev/null || true)"
        [[ -n "${user}" ]] || user="root"
        uid="$(id -u "${user}" 2>/dev/null || true)"
        if [[ -n "${cgroup_path}" && "${uid}" =~ ^[0-9]+$ && -r "${CGROUP_ROOT}${cgroup_path}/cgroup.procs" ]]; then
            pids="$(cat "${CGROUP_ROOT}${cgroup_path}/cgroup.procs" 2>/dev/null || true)"
        fi
    fi
    for proc in ${pids}; do
        [[ "${proc}" =~ ^[0-9]+$ ]] || continue
        content="$(cat "${PROC_ROOT}/${proc}/status" 2>/dev/null)" || continue
        [[ -n "${content}" ]] || continue
        if [[ "${from_cgroup}" -eq 1 ]]; then
            proc_uid="$(awk '/^Uid:/ {print $2; exit}' <<< "${content}")"
            [[ "${proc_uid}" == "${uid}" ]] || continue
        fi
        live_groups="$(awk '/^Groups:/ {$1=""; sub(/^ /, ""); print}' <<< "${content}")"
        inspected=$((inspected + 1))
        case " ${live_groups} " in
            *" ${gid} "*) ;;
            *) fail "Live ${svc} process is missing Tec-Tac runtime group ${group_name} (gid ${gid}), so it cannot read the secret store master key. Nothing was changed on the key." ;;
        esac
    done
    if [[ "${inspected}" -lt 1 ]]; then
        fail "Could not inspect live ${svc} process after restart."
    fi
    log "Verified live ${svc} process has Tec-Tac runtime group ${group_name} (gid ${gid})."
}

TACTICAL_GID="$(id -g "${TACTICAL_USER}")"
for key_svc in ${KEY_GROUP_SERVICES}; do
    SVC_SUPPLEMENTARY="$(systemctl show "${key_svc}.service" -p SupplementaryGroups --value)"
    case " ${SVC_SUPPLEMENTARY} " in
        *" ${TACTICAL_GROUP} "*) ;;
        *) fail "${key_svc}.service did not load required supplementary group '${TACTICAL_GROUP}', so it cannot read the secret store master key. Nothing was changed on the key." ;;
    esac
    service_group_check "${key_svc}" "${TACTICAL_GID}" "${TACTICAL_GROUP}"
done

runtime_ownership_rule verify || fail "The Tec-Tac runtime does not match the ownership rule after installation."

# --- sandbox canary begin (1.18.29) ---
# Run the sandbox canary once, now that the services run again, and log exactly one result line ("Sandbox: active" or "Sandbox: not active: <reason>").
# This is the same command the manual canary script runs in its step 4: it writes canary.json, which the sandbox gate needs for this Core build and
# the selftest run above. It never fails the install: a failed, timed-out or crashed canary leaves the sandbox inactive (fail closed) and the
# reason shows on the status route. It adds nothing to sudoers and does not touch rmm, daphne, celery, celerybeat or nginx.
SANDBOX_SELFTEST_PY="${SANDBOX_LIB}/sandbox-selftest.py"
SANDBOX_CANARY_TIMEOUT_SECONDS=900
SANDBOX_CANARY_MIN_SECONDS=120
SANDBOX_CANARY_INSTALL_BUDGET_SECONDS=1700   # the update worker bounds the whole installer at 1800 s

# One line: <ready 0|1> <canary_ok 0|1> <enabled 0|1> <reason>, from the helper's --status. The reason is printable ASCII, at most 300 characters.
sandbox_status_line() {
    timeout 30s "${SANDBOX_HELPER}" --status 2>/dev/null | /usr/bin/python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)["status"]
    reason = "".join(c for c in str(d.get("reason") or "") if 32 <= ord(c) < 127)[:300]
    print(int(d.get("ready") is True), int(d.get("canary_ok") is True), int(d.get("enabled") is True), reason)
except Exception:
    print(0, 0, 0, "the sandbox status could not be read")
' 2>/dev/null || echo "0 0 0 the sandbox status could not be read"
}

sandbox_canary_step() {
    local line s_ready="0" s_canary="0" s_enabled="0" s_reason="" budget out rc failing
    line="$(sandbox_status_line)" || true
    read -r s_ready s_canary s_enabled s_reason <<<"${line}" || true
    if [[ "${s_ready}" != "1" ]]; then
        [[ -n "${s_reason}" ]] || s_reason="the selftest did not finish"
        log "Sandbox: not active: ${s_reason}"
        return 0
    fi
    budget="${SANDBOX_CANARY_TIMEOUT_SECONDS}"
    if (( SANDBOX_CANARY_INSTALL_BUDGET_SECONDS - SECONDS < budget )); then
        budget=$(( SANDBOX_CANARY_INSTALL_BUDGET_SECONDS - SECONDS ))
    fi
    if (( budget < SANDBOX_CANARY_MIN_SECONDS )); then
        log "Sandbox: not active: not enough install time left to run the canary"
        return 0
    fi
    out="$(mktemp)" || { log "Sandbox: not active: the canary output file could not be made"; return 0; }
    rc=0
    timeout "${budget}s" /usr/bin/python3 -I "${SANDBOX_SELFTEST_PY}" --selftest --canary >"${out}" 2>&1 || rc=$?
    line="$(sandbox_status_line)" || true
    s_ready="0"; s_canary="0"; s_enabled="0"; s_reason=""
    read -r s_ready s_canary s_enabled s_reason <<<"${line}" || true
    if [[ "${s_ready}" == "1" && "${s_canary}" == "1" && "${s_enabled}" == "1" ]]; then
        log "Sandbox: active"
    elif [[ "${rc}" -eq 124 ]]; then
        log "Sandbox: not active: the canary did not finish in ${budget} s"
    elif [[ "${s_ready}" != "1" && -n "${s_reason}" ]]; then
        log "Sandbox: not active: ${s_reason}"
    else
        failing="$( { grep -E '^ROW [^ ]+ ' "${out}" | grep -Ev ' OK$' | awk '{print $2}' | head -n 8 | paste -sd, -; } 2>/dev/null | LC_ALL=C tr -cd '\040-\176' | cut -c1-200 || true)"
        [[ -n "${failing}" ]] || failing="it ended with status ${rc}"
        log "Sandbox: not active: the canary failed: ${failing}"
    fi
    rm -f "${out}" || true
    return 0
}
sandbox_canary_step || true
# --- sandbox canary end ---

log "Installation complete."
log "Framework source: ${RECORDED_FRAMEWORK_SOURCE}"
log "Framework runtime: ${FRAMEWORK_DIR}"
log "Extensions: ${EXTENSIONS_DIR}"
log "Reportsets: ${REPORTSETS_DIR}"

# Reaching this point means every installer verification and service restart
# succeeded. Clear the temporary-file EXIT trap explicitly so cleanup cannot
# turn a completed self-update into a non-zero installer result.
rm -f "${TMP_SETTINGS}" || true
trap - EXIT
exit 0
