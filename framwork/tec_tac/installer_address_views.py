"""POST /api/tfd/system/installer-address/regenerate/ (Core 1.18.60, capability core.agent_downloads 1.2.0).

A superuser makes a new random part for the first-install address of the Endpoint Agent installer. The body must be {"confirm": true} (the UI's
plain Yes/No). The old address stops at once, because the public route reads the stored part on every request. The part is never returned and
never logged or audited: Endpoint Agent Management shows the new address through installer_address(). All logic is
agent_downloads.regenerate_installer_part; this view only maps its outcome to a status code.
"""
from __future__ import annotations

from drf_spectacular.utils import extend_schema
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from . import agent_downloads as ad
from .session_security import SessionAuthenticated
from .throttles import RuntimeSettingsWriteDayThrottle, RuntimeSettingsWriteMinThrottle


@extend_schema(tags=["Tec-Tac Runtime Settings"], summary="Superuser only: make a new random part for the Endpoint Agent installer address")
class InstallerAddressRegenerateView(APIView):
    permission_classes = [SessionAuthenticated]
    throttle_classes = [RuntimeSettingsWriteMinThrottle, RuntimeSettingsWriteDayThrottle]
    http_method_names = ["post"]

    def post(self, request):
        data = request.data
        confirm = data.get("confirm") if isinstance(data, dict) else None
        outcome = ad.regenerate_installer_part(request.user, confirm=confirm).get("outcome")
        if outcome == "denied":
            raise PermissionDenied("Only a superuser can change the Endpoint Agent installer address.")
        if outcome == "invalid":
            return Response({"detail": 'Send {"confirm": true} to change the installer address.'}, status=400)
        if outcome != "ok":
            return Response({"detail": "The installer address could not be changed. The old address still works."}, status=503)
        return Response({"regenerated": True})
