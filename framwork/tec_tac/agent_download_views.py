"""GET /api/tfd/agent-downloads/<token>/ (Core 1.18.37, capability core.agent_downloads 1.0.0) and, since Core 1.18.39 (capability 1.1.0,
AD-74), GET /api/tfd/endpoint-agent/installer.msi: the one public Endpoint Agent installer, with no sign-in (InstallerDownloadView, at the
end of this file). Since Core 1.18.60 (capability 1.2.0) the view serves GET /api/tfd/endpoint-agent/<part>/installer.msi, where
<part> is the random part of this server (agent_downloads.get_installer_part). Core 1.18.61 removed the fixed route without a part: it
answers 404 like any unknown path.

Serves the one file a verified module granted to the one device that asks. The device proves who it is with the same headers as the
endpoint websocket (Authorization: Token <Tactical agent token>, X-Agent-Id), checked by the same code (AD-54 E5) and counted by the same
failure limits. Every refusal is an empty body with a status code: nothing says which part failed. Never a redirect.

The view takes no Tec-Tac or Tactical authenticator (authentication_classes = []), so Tactical's Knox and API-key checks never see the agent
token and Tactical's audit middleware, which records only signed-in users, logs nothing for it. The link token is never logged: this file
logs reason codes only.
"""
from __future__ import annotations

import hmac
import logging

from django.http import FileResponse, HttpResponse
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

from . import agent_downloads as ad
from . import endpoint_transport as et

logger = logging.getLogger("tec_tac.agent_downloads")


def _empty(status: int, retry_after: int | None = None) -> HttpResponse:
    response = HttpResponse(b"", status=status)
    response["Cache-Control"] = "no-store"
    if retry_after:
        response["Retry-After"] = str(retry_after)
    return response


def _scope(request) -> dict:
    """The few headers the endpoint transport's own checks read, as the websocket scope would carry them.

    X-Real-IP is deliberately not copied. nginx sets it only on Tactical's /ws/ location; the uwsgi location this route runs on never sets
    it, so a caller could choose it and rotate it to dodge the failure limit. The address is REMOTE_ADDR, which uwsgi_params fills from
    nginx's $remote_addr (1.18.37-fix)."""
    meta = request.META
    headers = []
    for header, key in (("authorization", "HTTP_AUTHORIZATION"), ("x-agent-id", "HTTP_X_AGENT_ID"),
                        ("x-forwarded-proto", "HTTP_X_FORWARDED_PROTO")):
        value = meta.get(key)
        if isinstance(value, str) and value:
            headers.append((header.encode("ascii"), value.encode("latin-1", "replace")))
    remote = meta.get("REMOTE_ADDR")
    return {"headers": headers, "client": (remote, 0) if isinstance(remote, str) and remote else None}


class _SlotFileResponse(FileResponse):
    """A file response that gives its serving slot back when it is closed, however the download ended."""

    def __init__(self, *args, release=None, **kwargs):
        self._release_slot = release
        super().__init__(*args, **kwargs)

    def close(self):
        try:
            super().close()
        finally:
            release, self._release_slot = self._release_slot, None
            if release is not None:
                release()


class AgentDownloadView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = []
    http_method_names = ["get"]

    def get(self, request, token):
        scope = _scope(request)
        if et.forwarded_plaintext(scope):
            return _empty(403)
        ip = et.client_ip(scope)
        if et.rate_limited(ip):
            return _empty(429, 60)
        key, agent_id, reason = et.parse_endpoint_headers(scope)
        result = None
        if reason is None:
            result = et.authenticate_endpoint_agent(key, agent_id)
            if result.transient:
                logger.warning("Agent download identity check unavailable.")
                return _empty(503, 30)
            if not result.ok:
                reason = result.reason or "refused"
        if reason is not None:
            limited = et.note_failed_check(ip, agent_id)
            ad.record_refusal(reason, agent_id, ip)
            return _empty(429, 60) if limited else _empty(401)
        return self._serve(token, result.agent_id or agent_id, ip)

    def _serve(self, token, agent_id, ip):
        try:
            grant = ad.load_grant(token)
        except Exception:
            logger.warning("Agent download grant store unavailable.")
            return _empty(503, 30)
        if grant is None or not hmac.compare_digest(str(grant.get("agent_id", "")).encode("utf-8"), agent_id.encode("utf-8")):
            return _empty(404)
        try:
            if not ad.acquire_slot():
                return _empty(503, 30)
        except Exception:
            logger.warning("Agent download slot store unavailable.")
            return _empty(503, 30)
        try:
            handle, size, reason = ad.open_verified(grant["module_id"], grant["path"], grant["sha256"], grant["size"])
            if reason:
                logger.warning("Agent download file refused (%s).", reason)
                ad.drop_grant(token, grant)
                ad.release_slot()
                return _empty(404)
        except Exception:
            logger.warning("Agent download file could not be read.")
            ad.release_slot()
            return _empty(503, 30)
        try:
            ad.record_served(grant, agent_id, ip)
        except Exception:
            logger.warning("Agent download audit row could not be written; nothing was sent.")
            handle.close()
            ad.release_slot()
            return _empty(503, 30)
        try:
            response = _SlotFileResponse(handle, content_type="application/octet-stream", release=ad.release_slot)
        except Exception:
            handle.close()
            ad.release_slot()
            return _empty(503, 30)
        response["Content-Length"] = str(size)
        response["Content-Disposition"] = f'attachment; filename="{ad.safe_file_name(grant["path"])}"'
        response["Cache-Control"] = "no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response


_INSTALLER_MASKED_PATH = "/api/tfd/endpoint-agent/<part>/installer.msi"




def _unavailable(request, masked: str = _INSTALLER_MASKED_PATH) -> HttpResponse:
    """The one way this route answers a 503 (1.18.61). Django's request logger writes 'Service Unavailable: <request.path>' for every status
    from 500 up, and the path of this route holds the part. response._has_been_logged is the flag that logger checks, so it writes nothing.
    As a second guard the path on the request is replaced by a mask. nginx's access log still holds the real path: the part is an address, not
    a credential."""
    response = _empty(503, 30)
    response._has_been_logged = True
    for target in (request, getattr(request, "_request", None)):
        if target is None:
            continue
        target.path = masked
        target.path_info = masked
    return response


class InstallerDownloadView(APIView):
    """GET /api/tfd/endpoint-agent/<part>/installer.msi (1.18.39, AD-74; the part since 1.18.60): the one file the publisher module marked as
    the current installer. The fixed route without a part was removed in 1.18.61.

    No sign-in, no code, no expiry and never a redirect. The MSI carries no secret: the agent it installs cannot connect without its own
    token. Core hashed the file once, at publish, and stored its size and modified time (1.18.40). A serve re-hashes only when either differs,
    so a changed file, a symlink or a module that is no longer installed answers 404 with an empty body, and so does a disabled publisher
    module (the row stays; the file is served again when the module is enabled). Its own in-flight counter (2) keeps an anonymous flood
    away from the device downloads. Since 1.18.61 the part is checked first (shape, then one read of the stored part and a constant-time
    compare) and only a request that holds the right part takes a slot: a flood of well-formed wrong parts costs one indexed read each, and
    the per-address rate limit stays with the WAF. Every 503 goes through _unavailable, so Django's request logger never writes the part.
    No audit row per download. Reasons are logged as codes only."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = []
    http_method_names = ["get"]
    slot = ad.INSTALLER_SLOT  # 1.18.69: the Tec-Tac Agent route is a subclass with its own slot
    masked_path = _INSTALLER_MASKED_PATH

    def get(self, request, part):
        slot = self.slot
        if et.forwarded_plaintext(_scope(request)):
            return _empty(403)
        if not isinstance(part, str) or ad.INSTALLER_PART_PATTERN.fullmatch(part) is None:
            return _empty(404)
        # One read, a constant-time compare, and the same empty 404 as nothing published. Never writes.
        try:
            stored = ad.get_installer_part(slot=slot)
        except Exception:
            logger.warning("Agent installer address store unavailable.")
            return _unavailable(request, self.masked_path)
        if not stored or not hmac.compare_digest(part.encode("utf-8"), stored.encode("utf-8")):
            return _empty(404)
        try:
            if not ad.acquire_slot(ad.INSTALLER_INFLIGHT_KEY, limit=ad.INSTALLER_MAX_INFLIGHT):
                return _unavailable(request, self.masked_path)
        except Exception:
            logger.warning("Agent installer slot store unavailable.")
            return _unavailable(request, self.masked_path)

        def release():
            ad.release_slot(ad.INSTALLER_INFLIGHT_KEY)

        try:
            row = ad.load_installer(slot)
        except Exception:
            logger.warning("Agent installer store unavailable.")
            release()
            return _unavailable(request, self.masked_path)
        if row is None:
            release()
            return _empty(404)
        try:
            enabled = ad.installer_publisher_enabled(row["module_id"])
        except Exception:
            logger.warning("Agent installer publisher state unavailable.")
            release()
            return _unavailable(request, self.masked_path)
        if not enabled:
            logger.warning("Agent installer file refused (publisher_disabled).")
            release()
            return _empty(404)
        try:
            handle, size, reason = ad.open_verified(row["module_id"], row["path"], row["sha256"], row["size"], trusted_mtime_ns=row["mtime_ns"])
        except Exception:
            logger.warning("Agent installer file could not be read.")
            release()
            return _unavailable(request, self.masked_path)
        if reason:
            logger.warning("Agent installer file refused (%s).", reason)
            release()
            return _empty(404)
        try:
            response = _SlotFileResponse(handle, content_type="application/octet-stream", release=release)
        except Exception:
            handle.close()
            release()
            return _unavailable(request, self.masked_path)
        self._heal(row, handle, slot)
        response["Content-Length"] = str(size)
        response["Content-Disposition"] = f'attachment; filename="{ad.safe_file_name(row["path"])}"'
        response["X-Content-SHA256"] = row["sha256"]
        response["Cache-Control"] = "no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response

    @staticmethod
    def _heal(row, handle, slot=ad.INSTALLER_SLOT):
        """Best effort: after a good re-hash, store the file's modified time so the next serve skips the read pass (a row published by 1.18.39
        has none). The filter on path and hash keeps a republish between the load and this write from receiving the old file's time. A fault
        is logged and never fails the download."""
        try:
            current = int(ad._fstat(handle.fileno()).st_mtime_ns)
            if row["mtime_ns"] == current:
                return
            ad._installer_model().objects.filter(slot=slot, path=row["path"], sha256=row["sha256"]).update(mtime_ns=current)
        except Exception:
            logger.warning("Agent installer modified time could not be stored.")
