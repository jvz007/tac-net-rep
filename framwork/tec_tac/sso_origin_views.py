from __future__ import annotations

from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework.response import Response
from rest_framework.views import APIView

from .session_security import SessionAuthenticated
from .sso_origin import sso_origin_status
from .views import _native_capabilities


@extend_schema_view(get=extend_schema(tags=["Tec-Tac Framework"], summary="Check that the Tec-Tac address is a trusted origin for single sign-on"))
class SsoOriginCheckView(APIView):
    """Read-only (Core 1.18.62). Allowed for anyone who may list accounts, which is who sees the SSO panel."""

    permission_classes = [SessionAuthenticated]

    def get(self, request):
        if not _native_capabilities(request.user).get("list_accounts"):
            return Response({"detail": "Listing accounts is not allowed for this user."}, status=403)
        return Response(sso_origin_status(request))
