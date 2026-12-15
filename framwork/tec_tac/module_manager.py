"""Tec-Tac module discovery, package inspection, staging, and job dispatch.

The Django process never performs privileged installation work directly.
It validates/stages packages under /var/lib/tec-tac/module-manager and asks the
root-owned helper installed by ``install.sh`` to execute an opaque UUID job.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import module_job_logs
from .registry import RegistryError, discover_plugins, framework_requirement_problem, get_plugins
from .safe_files import atomic_json
from .trust_policy import TrustPolicyError
from .trust_policy import require_accepted as require_trust_accepted
from .trusted_publishers import PublisherTrustError, verify_release_files

STATE_ROOT = Path("/var/lib/tec-tac/module-manager")
STAGED_ROOT = STATE_ROOT / "staged"
JOBS_ROOT = STATE_ROOT / "jobs"
LOGS_ROOT = STATE_ROOT / "logs"
# 1.17.96: a single job returns the last 200 log lines; each row of the old history list (up to 1000 rows) keeps 40 so that payload does not grow five-fold.
HISTORY_ROW_LOG_TAIL_LINES = 40
HELPER = Path("/usr/local/sbin/tec-tac-module-job")
MAX_PACKAGE_BYTES = 100 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10000
PROTECTED_PLUGIN_IDS = frozenset({"example"})
logger = logging.getLogger(__name__)


def _development_unsigned_package_allowed() -> bool:
    config = Path("/opt/tec-tac/etc/tec-tac.conf")
    values = {}
    if config.is_file():
        try:
            for raw in config.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        except OSError:
            return False
    env = str(values.get("TEC_TAC_ENVIRONMENT") or "production").strip().lower()
    flag = str(values.get("TEC_TAC_ALLOW_UNSIGNED_DEVELOPMENT_PACKAGES") or "").strip().lower()
    return env == "development" and flag in {"1", "true", "yes", "on"}


class ModuleManagerError(RuntimeError):
    pass


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_json(path: Path, payload: dict) -> None:
    atomic_json(path, payload, mode=0o660)


def _safe_archive_name(name: str) -> Path:
    normalized = name.replace("\\", "/")
    value = PurePosixPath(normalized)
    if value.is_absolute() or ".." in value.parts:
        raise ModuleManagerError(f"Unsafe archive path: {name!r}")
    return Path(*value.parts)


def _extract_archive(archive: Path, dest: Path) -> None:
    lower = archive.name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ModuleManagerError("Archive contains too many members.")
            if sum(info.file_size for info in infos) > MAX_EXTRACTED_BYTES:
                raise ModuleManagerError("Archive expands beyond the allowed size limit.")
            for info in infos:
                rel = _safe_archive_name(info.filename)
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ModuleManagerError(f"Archive contains a symbolic link: {info.filename!r}")
                target = (dest / rel).resolve()
                try:
                    target.relative_to(dest.resolve())
                except ValueError as exc:
                    raise ModuleManagerError(f"Archive path escapes extraction root: {info.filename!r}") from exc
            zf.extractall(dest)
        return

    if lower.endswith(".tar.gz") or lower.endswith(".tgz"):
        with tarfile.open(archive, "r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ModuleManagerError("Archive contains too many members.")
            if sum(member.size for member in members if member.isfile()) > MAX_EXTRACTED_BYTES:
                raise ModuleManagerError("Archive expands beyond the allowed size limit.")
            for member in members:
                rel = _safe_archive_name(member.name)
                if member.issym() or member.islnk():
                    raise ModuleManagerError(f"Archive contains a link: {member.name!r}")
                if not (member.isdir() or member.isfile()):
                    raise ModuleManagerError(f"Archive contains an unsupported special file: {member.name!r}")
                target = (dest / rel).resolve()
                try:
                    target.relative_to(dest.resolve())
                except ValueError as exc:
                    raise ModuleManagerError(f"Archive path escapes extraction root: {member.name!r}") from exc
            tf.extractall(dest, filter="data")
        return

    raise ModuleManagerError("Package must end in .zip, .tar.gz, or .tgz")


def _find_pair(extracted: Path) -> tuple[Path, Path | None]:
    extensions = []
    reportsets = []
    for manifest in extracted.rglob("tec_tac.json"):
        parent = manifest.parent
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ModuleManagerError(f"Unable to read {manifest.name}: {exc}") from exc
        if parent.parent.name == "extensions" and payload.get("type") == "extension":
            extensions.append(parent)
        elif parent.parent.name == "reportsets" and payload.get("type") == "reportset":
            reportsets.append(parent)
    if len(extensions) != 1:
        raise ModuleManagerError(f"Package must contain exactly one extension manifest; found {len(extensions)}")
    if len(reportsets) > 1:
        raise ModuleManagerError(f"Package may contain at most one reportset manifest; found {len(reportsets)}")
    return extensions[0], reportsets[0] if reportsets else None


def _read_ui_manifest(extension_root: Path, plugin_id: str, permission_codes: set[str]) -> dict | None:
    path = extension_root / "tec_tac_ui.json"
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModuleManagerError(f"Unable to read UI manifest: {exc}") from exc
    if not isinstance(payload, dict):
        raise ModuleManagerError("UI manifest must contain a JSON object.")
    module_id = str(payload.get("id", "")).strip()
    if module_id != plugin_id:
        raise ModuleManagerError(f"UI manifest id {module_id!r} must match extension id {plugin_id!r}.")
    entry = str(payload.get("entry", "")).strip()
    public = payload.get("public")
    if public is not None and not isinstance(public, dict):
        raise ModuleManagerError("UI manifest public must be an object when provided.")

    public_entry = ""
    public_base_path = ""
    if public:
        public_entry = str(public.get("entry", "")).strip()
        if not public_entry:
            raise ModuleManagerError("UI manifest public.entry is required when public UI is declared.")
        expected_base = f"/public/{plugin_id}"
        public_base_path = str(public.get("base_path", expected_base)).strip()
        if public_base_path != expected_base:
            raise ModuleManagerError(
                f"Public UI base_path must be exactly {expected_base!r}."
            )

    if not entry and not public_entry:
        raise ModuleManagerError("UI manifest must declare entry, public.entry, or both.")

    entry_path = None
    if entry:
        entry_path = (extension_root / entry).resolve()
        try:
            entry_path.relative_to(extension_root.resolve())
        except ValueError as exc:
            raise ModuleManagerError("UI entry escapes the extension root.") from exc
        if not entry_path.is_file():
            raise ModuleManagerError(f"UI entry does not exist: {entry}")

    public_entry_path = None
    if public_entry:
        public_entry_path = (extension_root / public_entry).resolve()
        try:
            public_entry_path.relative_to(extension_root.resolve())
        except ValueError as exc:
            raise ModuleManagerError("Public UI entry escapes the extension root.") from exc
        if not public_entry_path.is_file():
            raise ModuleManagerError(f"Public UI entry does not exist: {public_entry}")

    if entry_path and public_entry_path and entry_path.parent != public_entry_path.parent:
        raise ModuleManagerError(
            "Authenticated and public UI entries must share the same bundle directory."
        )

    permissions = payload.get("permissions") or []
    if not isinstance(permissions, list) or any(not isinstance(item, str) or not item.strip() for item in permissions):
        raise ModuleManagerError("UI manifest permissions must be an array of non-empty strings.")
    unknown = sorted(set(permissions) - permission_codes)
    if unknown:
        raise ModuleManagerError("UI manifest references undeclared extension permission(s): " + ", ".join(unknown))
    navigation = payload.get("navigation") or {}
    if not isinstance(navigation, dict):
        raise ModuleManagerError("UI manifest navigation must be an object.")
    return {
        "version": str(payload.get("version", "0.0.0")),
        "entry": entry or None,
        "navigation": navigation,
        "permissions": permissions,
        "public": (
            {"entry": public_entry, "base_path": public_base_path}
            if public_entry
            else None
        ),
    }


def _permission_codes(plugin) -> set[str]:
    return {code for _, values in plugin.permission_groups for code in values}


def _category_fields(extension) -> dict:
    """AD-21 status fields (Core 1.17.13): effective_category, category_missing, category_refused, category_warning."""
    from . import module_category

    fields = module_category.describe(getattr(extension, "category", ""))
    fields.pop("category")  # the declared value is already the row's ``category``
    return fields


def _pair_payload(extension, reportset=None, *, ui: dict | None = None, installed: bool = True) -> dict:
    permissions = _permission_codes(extension)
    reportset_version = reportset.version if reportset is not None else None
    versions_match = True if reportset is None else extension.version == reportset.version
    return {
        "id": extension.plugin_id,
        "name": getattr(extension, "name", "") or extension.plugin_id,
        "category": getattr(extension, "category", "") or None,
        **_category_fields(extension),
        "extension_version": extension.version,
        "reportset_version": reportset_version,
        "has_reportset": reportset is not None,
        "versions_match": versions_match,
        "django_apps": list(extension.django_apps) + (list(reportset.django_apps) if reportset is not None else []),
        "permission_groups": [
            {"name": name, "permissions": list(values)} for name, values in extension.permission_groups
        ],
        "permission_count": len(permissions),
        "audit_events": [
            {"object_type": object_type, "actions": list(actions)}
            for object_type, actions in (getattr(extension, "audit_events", ()) or ())
        ],
        "publisher_permissions": list(getattr(extension, "publisher_permissions", ()) or ()),
        "replaces": getattr(extension, "replaces", "") or None,
        "description": getattr(extension, "description", "") or None,
        "routes": ({"prefix": extension.route_prefix, "urlconf": extension.route_urlconf} if getattr(extension, "route_urlconf", "") else None),
        "capabilities": dict(getattr(extension, "capabilities", ()) or ()) if getattr(extension, "capabilities_declared", False) else None,
        "ui": ui,
        "ui_enabled": ui is not None,
        "authenticated_ui_enabled": bool(ui and ui.get("entry")),
        "public_ui_enabled": bool(ui and ui.get("public")),
        "installed": installed,
        "managed": extension.plugin_id not in PROTECTED_PLUGIN_IDS,
        "protected": extension.plugin_id in PROTECTED_PLUGIN_IDS,
    }


def installed_catalog() -> list[dict]:
    plugins = get_plugins()
    extensions = {p.plugin_id: p for p in plugins if p.plugin_type == "extension"}
    reportsets = {p.plugin_id: p for p in plugins if p.plugin_type == "reportset"}
    result = []
    for plugin_id, extension in sorted(extensions.items()):
        reportset = reportsets.get(plugin_id)
        ui_error = None
        try:
            ui = _read_ui_manifest(extension.root, plugin_id, _permission_codes(extension))
        except ModuleManagerError as exc:
            ui = None
            ui_error = str(exc)
        item = _pair_payload(extension, reportset, ui=ui)
        item["ui_error"] = ui_error
        item["status"] = "invalid-ui" if ui_error else ("reference" if item["protected"] else "installed")
        result.append(item)
    for plugin in sorted((p for p in plugins if p.plugin_type == "legacy"), key=lambda p: p.plugin_id):
        result.append({
            "id": plugin.plugin_id,
            "extension_version": plugin.version,
            "reportset_version": None,
            "versions_match": None,
            "django_apps": list(plugin.django_apps),
            "permission_groups": [],
            "permission_count": 0,
            "ui": None,
            "ui_enabled": False,
            "authenticated_ui_enabled": False,
            "public_ui_enabled": False,
            "installed": True,
            "managed": False,
            "protected": True,
            "legacy": True,
            "status": "legacy",
        })
    return result


def _refuse_unmet_framework(ext_root: Path) -> None:
    """1.17.113: refuse an unmet ``requires.framework`` first, with the Core version the module needs, before the per-key checks.

    Install and upgrade only. Start-up discovery never calls this, so a module already installed is not stopped by a Core downgrade.
    Anything unreadable falls through to the later checks, which fail closed."""
    try:
        payload = json.loads((ext_root / "tec_tac.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return
    from . import module_manager_v2  # lazy: module_manager_v2 imports this module
    try:
        running = module_manager_v2._runtime_versions().get("framework")
    except (OSError, ValueError):  # 1.17.115: a corrupt VERSION file falls through to the later fail-closed checks
        return
    problem = framework_requirement_problem(payload, running)
    if problem:
        raise ModuleManagerError(f"This module {problem}.")


def inspect_archive(archive: Path) -> dict:
    archive = archive.resolve()
    if not archive.is_file():
        raise ModuleManagerError("Staged package was not found.")
    with tempfile.TemporaryDirectory(prefix="tec-tac-inspect-") as tmp:
        extracted = Path(tmp) / "payload"
        extracted.mkdir()
        _extract_archive(archive, extracted)
        ext_root, rep_root = _find_pair(extracted)
        if rep_root is not None and ext_root.name != rep_root.name:
            raise ModuleManagerError("Extension and ReportSet IDs do not match.")
        _refuse_unmet_framework(ext_root)
        stage = Path(tmp) / "registry"
        (stage / "extensions").mkdir(parents=True)
        (stage / "reportsets").mkdir(parents=True)
        shutil.copytree(ext_root, stage / "extensions" / ext_root.name)
        if rep_root is not None:
            shutil.copytree(rep_root, stage / "reportsets" / rep_root.name)
        try:
            discovered = discover_plugins(stage / "extensions", stage / "reportsets")
        except RegistryError as exc:
            raise ModuleManagerError(str(exc)) from exc
        extension = next(p for p in discovered if p.plugin_type == "extension")
        reportset = next((p for p in discovered if p.plugin_type == "reportset"), None)
        ui = _read_ui_manifest(extension.root, extension.plugin_id, _permission_codes(extension))
        package = _pair_payload(extension, reportset, ui=ui, installed=False)

    installed = {item["id"]: item for item in installed_catalog()}
    current = installed.get(package["id"])
    package["already_installed"] = current is not None
    package["current"] = current
    package["replace_required"] = current is not None
    protected = package["id"] in PROTECTED_PLUGIN_IDS
    package["protected"] = protected
    package["managed"] = not protected
    from . import module_category

    category_refused = module_category.refused(package.get("category"))
    package["installable"] = bool(package["versions_match"]) and not protected and not category_refused
    if protected:
        package["install_block_reason"] = "This module ID is framework-protected and cannot be installed or replaced from the UI."
    elif category_refused:
        # AD-21 (1.17.13): the v1 install route and the offline single-package path refuse a Test module off a development server.
        package["install_block_reason"] = module_category.REFUSED_MESSAGE
    elif not package["versions_match"]:
        package["install_block_reason"] = "Extension and ReportSet versions must match when a ReportSet is included."
    else:
        package["install_block_reason"] = None
    return package


def _allowed_suffix(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".tar.gz"):
        return ".tar.gz"
    if lower.endswith(".tgz"):
        return ".tgz"
    if lower.endswith(".zip"):
        return ".zip"
    raise ModuleManagerError("Package must end in .zip, .tar.gz, or .tgz")


def _copy_sidecar(upload, path: Path, maximum: int = 1024 * 1024) -> tuple[int, str]:
    size = int(getattr(upload, "size", 0) or 0)
    if size <= 0 or size > maximum:
        raise ModuleManagerError("Package trust sidecar is empty or exceeds the allowed size limit.")
    digest = hashlib.sha256()
    written = 0
    with path.open("wb") as handle:
        for chunk in upload.chunks():
            written += len(chunk)
            if written > maximum:
                handle.close(); path.unlink(missing_ok=True)
                raise ModuleManagerError("Package trust sidecar exceeds the allowed size limit.")
            digest.update(chunk); handle.write(chunk)
    os.chmod(path, 0o640)
    return written, digest.hexdigest()


def _verify_stage_trust(meta: dict, *, require_signed: bool = False, required_permissions=("module.install",)) -> dict:
    try:
        trust = verify_release_files(
            package_path=Path(meta["package_path"]),
            package_filename=str(meta.get("filename") or Path(meta["package_path"]).name),
            signature_path=Path(meta["signature_path"]) if meta.get("signature_path") else None,
            signature_filename=meta.get("signature_filename"),
            metadata_path=Path(meta["release_metadata_path"]) if meta.get("release_metadata_path") else None,
            required_permissions=required_permissions,
            require_signed=require_signed,
        )
        try:
            trust["acceptance_policy"] = require_trust_accepted(trust, subject="Module package")
        except TrustPolicyError:
            if not trust.get("signed") and _development_unsigned_package_allowed():
                trust["acceptance_policy"] = {
                    "actual_level": "unsigned", "accepted": True,
                    "development_unsigned_override": True,
                }
            else:
                raise
        return trust
    except TrustPolicyError as exc:
        logger.warning(
            "Tec-Tac update trust policy rejected module package=%s detail=%s",
            str(meta.get("filename") or Path(str(meta.get("package_path") or "package")).name),
            str(exc),
        )
        raise ModuleManagerError(f"Update trust policy rejected module package: {exc}") from exc
    except PublisherTrustError as exc:
        logger.warning(
            "Tec-Tac publisher trust rejected package=%s code=%s require_signed=%s required_permissions=%s detail=%s",
            str(meta.get("filename") or Path(str(meta.get("package_path") or "package")).name),
            exc.code,
            bool(require_signed),
            ",".join(sorted(set(required_permissions))),
            str(exc),
        )
        raise ModuleManagerError(f"Publisher trust verification failed [{exc.code}]: {exc}") from exc


def stage_uploaded_package(upload, signature_upload=None, metadata_upload=None) -> dict:
    size = int(getattr(upload, "size", 0) or 0)
    if size <= 0:
        raise ModuleManagerError("Package is empty.")
    if size > MAX_PACKAGE_BYTES:
        raise ModuleManagerError(f"Package exceeds the {MAX_PACKAGE_BYTES // (1024 * 1024)} MiB limit.")
    suffix = _allowed_suffix(str(getattr(upload, "name", "package")))
    STAGED_ROOT.mkdir(parents=True, exist_ok=True)
    upload_id = str(uuid.uuid4())
    package_path = STAGED_ROOT / f"{upload_id}{suffix}"
    digest = hashlib.sha256()
    written = 0
    with package_path.open("wb") as handle:
        for chunk in upload.chunks():
            written += len(chunk)
            if written > MAX_PACKAGE_BYTES:
                handle.close()
                package_path.unlink(missing_ok=True)
                raise ModuleManagerError(f"Package exceeds the {MAX_PACKAGE_BYTES // (1024 * 1024)} MiB limit.")
            digest.update(chunk)
            handle.write(chunk)
    os.chmod(package_path, 0o640)
    try:
        preview = inspect_archive(package_path)
    except Exception:
        package_path.unlink(missing_ok=True)
        raise
    metadata = {
        "upload_id": upload_id,
        "filename": str(getattr(upload, "name", package_path.name)),
        "package_path": str(package_path),
        "sha256": digest.hexdigest(),
        "size": written,
        "created_at": _utcnow(),
        "preview": preview,
    }
    sidecars = []
    try:
        if signature_upload is not None:
            sig_name = str(getattr(signature_upload, "name", "package.zip.sig"))
            sig_path = STAGED_ROOT / f"{upload_id}.sig"
            _copy_sidecar(signature_upload, sig_path)
            metadata["signature_path"] = str(sig_path)
            metadata["signature_filename"] = sig_name
            sidecars.append(sig_path)
        if metadata_upload is not None:
            release_name = str(getattr(metadata_upload, "name", "package.release.json"))
            release_path = STAGED_ROOT / f"{upload_id}.release.json"
            _copy_sidecar(metadata_upload, release_path)
            metadata["release_metadata_path"] = str(release_path)
            metadata["release_metadata_filename"] = release_name
            sidecars.append(release_path)
        requested_publisher_permissions = set(preview.get("publisher_permissions") or [])
        required_permissions = {"module.install", *requested_publisher_permissions}
        require_signed = bool(requested_publisher_permissions - {"module.install"})
        metadata["publisher_trust"] = _verify_stage_trust(
            metadata,
            require_signed=require_signed,
            required_permissions=tuple(sorted(required_permissions)),
        )
    except Exception:
        package_path.unlink(missing_ok=True)
        for path in sidecars:
            path.unlink(missing_ok=True)
        raise
    _atomic_json(STAGED_ROOT / f"{upload_id}.json", metadata)
    return {k: v for k, v in metadata.items() if k not in {"package_path", "signature_path", "release_metadata_path"}}


def _load_stage(upload_id: str) -> dict:
    try:
        uuid.UUID(str(upload_id))
    except ValueError as exc:
        raise ModuleManagerError("Invalid upload id.") from exc
    meta_path = STAGED_ROOT / f"{upload_id}.json"
    if not meta_path.is_file():
        raise ModuleManagerError("Staged package was not found or has already been consumed.")
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModuleManagerError("Staged package metadata is invalid.") from exc
    path = Path(str(meta.get("package_path", ""))).resolve()
    try:
        path.relative_to(STAGED_ROOT.resolve())
    except ValueError as exc:
        raise ModuleManagerError("Staged package path is invalid.") from exc
    if not path.is_file():
        raise ModuleManagerError("Staged package file is missing.")
    meta["package_path"] = str(path)
    for key in ("signature_path", "release_metadata_path"):
        if not meta.get(key):
            continue
        sidecar = Path(str(meta[key])).resolve()
        try:
            sidecar.relative_to(STAGED_ROOT.resolve())
        except ValueError as exc:
            raise ModuleManagerError(f"Staged trust sidecar path is invalid: {key}.") from exc
        if not sidecar.is_file():
            raise ModuleManagerError(f"Staged trust sidecar is missing: {key}.")
        meta[key] = str(sidecar)
    return meta



def discard_stage(upload_id: str) -> None:
    meta = _load_stage(upload_id)
    Path(meta["package_path"]).unlink(missing_ok=True)
    if meta.get("signature_path"):
        Path(meta["signature_path"]).unlink(missing_ok=True)
    if meta.get("release_metadata_path"):
        Path(meta["release_metadata_path"]).unlink(missing_ok=True)
    (STAGED_ROOT / f"{upload_id}.json").unlink(missing_ok=True)

def _new_job(payload: dict) -> dict:
    JOBS_ROOT.mkdir(parents=True, exist_ok=True)
    job_id = str(uuid.uuid4())
    job = {
        "id": job_id,
        "status": "queued",
        "created_at": _utcnow(),
        "started_at": None,
        "finished_at": None,
        "stage": "queued",
        "error": None,
        "error_type": None,
        **payload,
    }
    _atomic_json(JOBS_ROOT / f"{job_id}.json", job)
    return job


def _helper_has_crlf(path: Path) -> bool:
    """True when the installed helper's first line ends in a carriage return (1.17.15). That is the Windows line-ending
    fault: the shebang then names a file that does not exist, and sudo reports "unable to execute"."""
    try:
        with path.open("rb") as handle:
            first_line = handle.readline(4096)
    except OSError:
        return False
    return b"\r" in first_line


def _dispatch(job_id: str) -> None:
    # 1.17.96: imported when used (tests stub the registry module)
    from .registry import invalidate_plugin_cache
    invalidate_plugin_cache()  # 1.17.96: the root helper is about to change module files; the fingerprint also guards other processes
    if not HELPER.is_file():
        raise ModuleManagerError(f"Privileged module helper is not installed at {HELPER}.")
    try:
        subprocess.run(
            ["sudo", "-n", str(HELPER), "--dispatch", job_id],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        detail = getattr(exc, "stderr", None) or str(exc)
        # 1.17.15: say what is wrong in plain words when the helper has Windows line endings, not the bare sudo error.
        if "unable to execute" in detail and _helper_has_crlf(HELPER):
            raise ModuleManagerError(
                "Unable to dispatch privileged module job: helper has Windows line endings - reinstall it from this version."
            ) from exc
        raise ModuleManagerError(f"Unable to dispatch privileged module job: {detail.strip()}") from exc


def queue_install(upload_id: str, replace: bool = False, requested_by: str | None = None) -> dict:
    meta = _load_stage(upload_id)
    preview = inspect_archive(Path(meta["package_path"]))
    requested_publisher_permissions = set(preview.get("publisher_permissions") or [])
    trust = _verify_stage_trust(
        meta,
        require_signed=bool(requested_publisher_permissions - {"module.install"}),
        required_permissions=tuple(sorted({"module.install", *requested_publisher_permissions})),
    )
    if not preview.get("installable", False):
        raise ModuleManagerError(preview.get("install_block_reason") or "Package is not installable.")
    if preview["already_installed"] and not replace:
        raise ModuleManagerError("This module is already installed; replacement must be explicitly confirmed.")
    if not preview["already_installed"] and replace:
        raise ModuleManagerError("Replacement was requested but the module is not currently installed.")
    job = _new_job({
        "action": "install",
        "plugin_id": preview["id"],
        "upload_id": upload_id,
        "package_path": meta["package_path"],
        "replace": bool(replace),
        "package_sha256": meta.get("sha256"),
        "package_filename": meta.get("filename"),
        "publisher_trust": trust,
        "requested_by": str(requested_by) if requested_by else None,
    })
    try:
        _dispatch(job["id"])
    except Exception as exc:
        job["status"] = "dispatch_failed"
        job["stage"] = "dispatch"
        job["finished_at"] = _utcnow()
        job["error"] = str(exc)
        job["error_type"] = exc.__class__.__name__
        _atomic_json(JOBS_ROOT / f"{job['id']}.json", job)
        raise
    return public_job(job)


def _remove_hand_back(plugin_id: str, confirm_without_hand_back=None) -> tuple[list[str], list[str]]:
    """(enable, skipped) for uninstalling ``plugin_id`` (1.17.15, CQ43, Johan): an enabled replacement that is uninstalled
    switches the module it replaces back on, as a deliberate disable does. A replaced module that cannot come back is a
    warning: the request must confirm it (``confirm_without_hand_back``), or nothing is queued."""
    from . import module_manager_v2 as v2  # lazy: module_manager_v2 imports this module
    from . import module_replacement

    catalog = {item["id"]: item for item in v2.installed_catalog_v2()}
    live = v2._model_with_pending_jobs(module_replacement.live_model())
    wanted = v2._hand_back_wanted(live, [plugin_id])
    if not wanted:
        return [], []
    can, cannot = v2._hand_back_split(catalog, live, plugin_id, wanted, {plugin_id})
    if cannot and confirm_without_hand_back is not True:
        raise v2.ModuleReplacementHandBackConfirmationRequired(plugin_id, can, v2._unavailable_rows(cannot))
    return list(can), sorted(row["module"] for row in cannot)


def _start_uninstall_action(plugin_id: str, actor) -> dict:
    """Create the module's ``uninstall_action`` job once (1.18.70, AD-90) and return the job fields that record it: ``uninstall_action``
    {action, server_job_id, refused_reason} and ``warnings``. A module with no such key returns ``{}``. 1.18.71: the server-maintenance job
    is only created here (status queued); the root remove job dispatches it after it holds the lifecycle lock and its checks have passed.
    A refusal, a validation error or a failure to create the job never stops the uninstall: it becomes a plain warning and the remove
    job is still queued."""
    spec = next((p for p in get_plugins() if p.plugin_type == "extension" and p.plugin_id == plugin_id), None)
    action_id = str(getattr(spec, "uninstall_action", "") or "")
    if not action_id:
        return {}
    from . import server_maintenance

    record = {"action": action_id, "server_job_id": None, "refused_reason": None}
    warnings = []
    try:
        started = server_maintenance.start_uninstall_action(plugin_id=plugin_id, action_id=action_id, actor=actor)
        job_id = str(started.get("id") or "") if isinstance(started, dict) else ""
        record["server_job_id"] = job_id or None
    except server_maintenance.ServerMaintenanceError as exc:
        record["refused_reason"] = (str(exc).strip() or exc.__class__.__name__)[:200]
    except Exception:
        logger.exception("Uninstall action %s of module %s could not be started.", action_id, plugin_id)
        record["refused_reason"] = "An unexpected error stopped it; the Core log has the detail."
    if record["refused_reason"]:
        warnings.append(f"The uninstall action {action_id} did not run: {record['refused_reason']} The module is still being uninstalled.")
    return {"uninstall_action": record, "warnings": warnings}


_REMOVE_PENDING_STATES = ("queued", "dispatched", "running")
# 1.18.72: a remove job still pending after this long is treated as abandoned (a crashed or lost root job), so it cannot block every later uninstall of
# the module. It is the root helper's 2 h hard cap on the uninstall action wait, plus its 120 s slack, 30 s cancel grace and 60 s dispatch timeout
# (scripts/module-job-helper.py), rounded up. A test pins it to be at least that sum.
REMOVE_JOB_STALE_SECONDS = 2 * 60 * 60 + 600


class _RemoveQueueLock:
    """A short exclusive flock on ``.remove.lock`` in the jobs folder (1.18.71; moved there in a later rebuild because the state folder is root-owned and
    the web process cannot create a file in it), so two concurrent ``POST /remove/``
    cannot both pass the pending-remove check. Held only while the check and the job file are written, never across the dispatch."""

    def __enter__(self):
        import fcntl

        try:
            JOBS_ROOT.mkdir(parents=True, exist_ok=True)
            self._handle = (JOBS_ROOT / ".remove.lock").open("a+")
        except OSError:
            raise ModuleManagerError("The uninstall could not be queued safely just now. Try again in a moment.") from None
        try:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
        except OSError:
            self._handle.close()
            raise ModuleManagerError("The uninstall could not be queued safely just now. Try again in a moment.") from None
        self._fcntl = fcntl
        return self

    def __exit__(self, *exc):
        try:
            self._fcntl.flock(self._handle.fileno(), self._fcntl.LOCK_UN)
        finally:
            self._handle.close()
        return False


def _remove_already_pending(plugin_id: str) -> bool:
    from . import module_manager_v2 as v2  # lazy: module_manager_v2 imports this module

    return any(
        job.get("action") == "remove" and job.get("plugin_id") == plugin_id and job.get("status") in _REMOVE_PENDING_STATES
        for job in v2._iter_jobs()
    )


def _discard_unstarted_uninstall_job(record: dict | None) -> None:
    """The remove job could not be dispatched, so its uninstall action never started: delete the unstarted server job and record
    ``not_run`` (1.18.71). Never raises."""
    if not isinstance(record, dict) or not record.get("server_job_id"):
        return
    try:
        from . import server_maintenance

        server_maintenance.discard_unstarted_job(record["server_job_id"])
    except Exception:
        logger.exception("The unstarted uninstall action job %s could not be discarded.", record.get("server_job_id"))


def _job_age_seconds(job: dict, path: Path) -> float | None:
    """Seconds since the job was created (``created_at``; the file's modified time when that cannot be read), or None when neither is known."""
    now = datetime.now(timezone.utc)
    try:
        created = datetime.fromisoformat(str(job.get("created_at")))
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (now - created).total_seconds()
    except (TypeError, ValueError):
        pass
    try:
        return now.timestamp() - path.stat().st_mtime
    except OSError:
        return None


def _expire_stale_remove_jobs(plugin_id: str) -> None:
    """1.18.72: mark this module's remove jobs that have been pending longer than REMOVE_JOB_STALE_SECONDS as failed (stage ``abandoned``), so
    ``_remove_already_pending`` no longer counts them. A job that never left ``queued`` also has its unstarted uninstall action job deleted.
    Called under ``_RemoveQueueLock``. Another module's job and a job that is not a remove are never touched. Never raises."""
    try:
        paths = list(JOBS_ROOT.glob("*.json")) if JOBS_ROOT.is_dir() else []
    except OSError:
        return
    for path in paths:
        try:
            job = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(job, dict) or job.get("action") != "remove" or job.get("plugin_id") != plugin_id:
                continue
            was = job.get("status")
            if was not in _REMOVE_PENDING_STATES:
                continue
            age = _job_age_seconds(job, path)
            if age is None or age <= REMOVE_JOB_STALE_SECONDS:
                continue
            record = job.get("uninstall_action") if isinstance(job.get("uninstall_action"), dict) else None
            if was == "queued":
                _discard_unstarted_uninstall_job(record)
            job["status"] = "failed"
            job["stage"] = "abandoned"
            job["finished_at"] = _utcnow()
            job["error"] = "The uninstall did not finish and was treated as abandoned."
            job["error_type"] = "StaleRemoveJob"
            warnings = job.get("warnings") if isinstance(job.get("warnings"), list) else []
            job["warnings"] = [*warnings, "The uninstall did not finish in time and was treated as abandoned, so a new uninstall could be queued."][:10]
            _atomic_json(path, job)
        except (OSError, ValueError):
            logger.exception("A stale remove job file could not be checked: %s", path.name)


def queue_remove(plugin_id: str, requested_by: str | None = None, confirm_without_hand_back=None, actor=None) -> dict:
    if not plugin_id or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in plugin_id):
        raise ModuleManagerError("Invalid module id.")
    installed = {item["id"]: item for item in installed_catalog()}
    item = installed.get(plugin_id)
    if not item:
        raise ModuleManagerError("Module is not installed.")
    if not item.get("managed"):
        raise ModuleManagerError("This module is framework-protected and cannot be removed from the UI.")
    # 1.18.11: a core module always stays installed (unless a premium replacement is honoured or this is a development server).
    from . import module_manager_v2 as v2  # lazy: module_manager_v2 imports this module

    v2.enforce_core_lock({row["id"]: row for row in v2.installed_catalog_v2()}, [plugin_id], "remove", actor)
    enable_modules, hand_back_skipped = _remove_hand_back(plugin_id, confirm_without_hand_back)
    payload = {
        "action": "remove",
        "plugin_id": plugin_id,
        "purge_data": False,
        "requested_by": str(requested_by) if requested_by else None,
        # 1.17.15 (CQ43): the replaced modules this uninstall switches back on, and the ones a confirmed uninstall leaves off.
        "enable_modules": enable_modules,
        "hand_back_skipped": hand_back_skipped,
    }
    # 1.18.71: one remove per module at a time. The check, the uninstall action's job file and the remove job file are written under one
    # short lock, so a second POST /remove/ is refused before it creates anything.
    with _RemoveQueueLock():
        _expire_stale_remove_jobs(plugin_id)  # 1.18.72: a lost job must not block every later uninstall
        if _remove_already_pending(plugin_id):
            raise ModuleManagerError(f"An uninstall of {plugin_id} is already queued or running. Wait for it to finish.")
        # 1.18.70 (AD-90): the module's own uninstall action, if its manifest names one. No key adds nothing to the job.
        payload.update(_start_uninstall_action(plugin_id, actor))
        job = _new_job(payload)
    try:
        _dispatch(job["id"])
    except Exception as exc:
        job["status"] = "dispatch_failed"
        job["stage"] = "dispatch"
        job["finished_at"] = _utcnow()
        job["error"] = str(exc)
        job["error_type"] = exc.__class__.__name__
        record = job.get("uninstall_action") if isinstance(job.get("uninstall_action"), dict) else None
        if record and record.get("server_job_id"):
            _discard_unstarted_uninstall_job(record)
            record["result"] = "not_run"
            record["reason"] = "The uninstall did not start, so the action did not run."
        _atomic_json(JOBS_ROOT / f"{job['id']}.json", job)
        raise
    if enable_modules or hand_back_skipped:
        from . import module_replacement

        module_replacement.audit_switch_queued(actor, plugin_id, job.get("id"), enabled=enable_modules, skipped=hand_back_skipped)
    return public_job(job)


def public_job(job: dict, *, tail_lines: int = 200) -> dict:
    allowed = {
        "id", "status", "created_at", "started_at", "finished_at", "stage", "error", "error_type",
        "action", "plugin_id", "replace", "purge_data", "package_sha256", "package_filename", "requested_by",
        # 1.17.12 (AD-20): what a module job switched, written by the root helper when it ran.
        "disabled_modules", "enabled_modules", "reconciled_modules",
        # 1.17.14 (CQ34): the replaced modules a confirmed disable left off because they could not be enabled.
        "hand_back_skipped",
        # 1.18.70 (AD-90): the module's uninstall action and the plain warnings of a remove job (additive).
        "uninstall_action", "warnings",
    }
    result = {key: value for key, value in job.items() if key in allowed}
    # 1.17.96: the last 200 lines (was 40), read from the end of the file only. The history list asks for 40 per row (see _load_job_history_rows).
    result["log_tail"] = module_job_logs.tail_lines(LOGS_ROOT / f"{job.get('id')}.log", tail_lines)
    return result


def get_job(job_id: str) -> dict:
    try:
        uuid.UUID(str(job_id))
    except ValueError as exc:
        raise ModuleManagerError("Invalid job id.") from exc
    path = JOBS_ROOT / f"{job_id}.json"
    if not path.is_file():
        raise ModuleManagerError("Module job was not found.")
    try:
        job = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModuleManagerError("Module job status is unreadable.") from exc
    return public_job(job)


def _load_job_history_rows() -> list[dict]:
    if not JOBS_ROOT.is_dir():
        return []
    rows = []
    for path in JOBS_ROOT.glob("*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                continue
            row = public_job(payload, tail_lines=HISTORY_ROW_LOG_TAIL_LINES)
            actions = ((payload.get("plan") or {}).get("actions") or []) if isinstance(payload.get("plan"), dict) else []
            module_ids = [str(item.get("id")) for item in actions if isinstance(item, dict) and item.get("id")]
            if not module_ids and payload.get("plugin_id") and payload.get("plugin_id") != "batch":
                module_ids = [str(payload.get("plugin_id"))]
            row["module_ids"] = module_ids
            row["batch"] = bool(payload.get("action") in {"batch_install", "bundle_install"} or payload.get("plugin_id") == "batch")
            rows.append(row)
        except (OSError, json.JSONDecodeError):
            continue
    rows.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return rows


def list_jobs(*, limit: int = 200) -> list[dict]:
    """Return persistent module lifecycle history, newest first.

    This compatibility helper preserves the original bounded-list contract. New
    HTTP callers should use ``page_jobs`` so large histories are transferred in
    predictable pages.
    """
    try:
        limit = max(1, min(int(limit), 1000))
    except (TypeError, ValueError):
        limit = 200
    return _load_job_history_rows()[:limit]


def page_jobs(*, page: int = 1, page_size: int = 50, status: str | None = None, action: str | None = None, search: str | None = None) -> dict:
    """Return one filtered lifecycle-history page without changing job records."""
    try:
        page = max(1, int(page))
        page_size = max(1, min(int(page_size), 100))
    except (TypeError, ValueError) as exc:
        raise ModuleManagerError("page and page_size must be integers.") from exc

    status = str(status or "").strip().lower()
    action = str(action or "").strip().lower()
    search = str(search or "").strip().lower()
    rows = _load_job_history_rows()
    if status:
        rows = [row for row in rows if str(row.get("status") or "").lower() == status]
    if action:
        rows = [row for row in rows if str(row.get("action") or "").lower() == action]
    if search:
        def matches(row):
            haystack = " ".join([
                str(row.get("id") or ""),
                str(row.get("plugin_id") or ""),
                str(row.get("requested_by") or ""),
                str(row.get("action") or ""),
                str(row.get("status") or ""),
                " ".join(str(value) for value in (row.get("module_ids") or [])),
            ]).lower()
            return search in haystack
        rows = [row for row in rows if matches(row)]

    total = len(rows)
    pages = (total + page_size - 1) // page_size if total else 0
    offset = (page - 1) * page_size
    items = rows[offset:offset + page_size]
    return {
        "items": items,
        "count": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
        "next_page": page + 1 if page < pages else None,
        "previous_page": page - 1 if page > 1 and pages else None,
    }
