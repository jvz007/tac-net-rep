"""Read-only check: is the address the Tec-Tac UI is served from one of Tactical's CSRF-trusted origins? (Core 1.18.62)

Single sign-on posts a form from the Tec-Tac UI to Tactical. Tactical builds ``CSRF_TRUSTED_ORIGINS`` from ``CORS_ORIGIN_WHITELIST[0]``
plus its own API address, so a Tec-Tac UI listed second fails with "CSRF verification failed". This module only tells the administrator.
It is a warning aid, never a trust decision: the UI origin is normalised, never stored, and echoed only back to the caller. Core never
opens or edits local_settings.py. See docs/sso-origin.md.
"""
from __future__ import annotations

import logging
from urllib.parse import urlsplit

from .tactical_websocket import normal_origin

logger = logging.getLogger(__name__)

STATUS_PASS = "pass"
STATUS_WARNING = "warning"
STATUS_UNKNOWN = "unknown"

LOCAL_SETTINGS_NOTE = (
    "Tactical keeps one trusted frontend, so Tactical's own web UI sign-in follows whichever address is first. "
    "Core never edits local_settings.py: change it by hand and restart Tactical."
)


def _list_of_origins(value) -> list[str]:
    """Plain http(s) origins from a settings value, in order, without repeats. Anything that is not a list gives an empty list."""
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []
    items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
    seen: list[str] = []
    for entry in items:
        origin = normal_origin(entry)
        if origin and origin not in seen:
            seen.append(origin)
    return seen


def _first_valid(candidates) -> str | None:
    if isinstance(candidates, str):
        candidates = [candidates]
    if not isinstance(candidates, (list, tuple)):
        return None
    for candidate in candidates:
        origin = normal_origin(candidate)
        if origin:
            return origin
    return None


def sso_origin_report(ui_origin, csrf_origins, cors_whitelist) -> dict:
    """The check as a pure function. Never raises.

    ``ui_origin``: one origin, or candidates in priority order (the first that validates is used). ``csrf_origins``: Tactical's
    CSRF_TRUSTED_ORIGINS (absent or empty on a 1.5.2 server). ``cors_whitelist``: CORS_ORIGIN_WHITELIST. Trusted origins are the CSRF
    list; when that is empty, only the first CORS_ORIGIN_WHITELIST entry (what Tactical itself trusts). Result keys: status, ui_origin,
    trusted_origin, trusted_origins, summary, fix."""
    try:
        origin = _first_valid(ui_origin)
        trusted = _list_of_origins(csrf_origins)
        if not trusted and isinstance(cors_whitelist, (list, tuple)) and cors_whitelist:
            first = normal_origin(cors_whitelist[0])
            trusted = [first] if first else []
        primary = trusted[0] if trusted else None
        if origin is None or not trusted:
            if origin is None:
                summary = "Core could not tell which address the Tec-Tac UI is served from, so it cannot check single sign-on."
            else:
                summary = "Core could not read Tactical's trusted origins, so it cannot check single sign-on."
            return {"status": STATUS_UNKNOWN, "ui_origin": origin, "trusted_origin": primary, "trusted_origins": trusted, "summary": summary, "fix": None}
        if origin in trusted:
            return {
                "status": STATUS_PASS, "ui_origin": origin, "trusted_origin": primary, "trusted_origins": trusted,
                "summary": f"{origin} is one of Tactical's trusted origins, so single sign-on can work.", "fix": None,
            }
        return {
            "status": STATUS_WARNING, "ui_origin": origin, "trusted_origin": primary, "trusted_origins": trusted,
            "summary": f"SSO sign-in will fail: put {origin} first in CORS_ORIGIN_WHITELIST in local_settings.py and restart Tactical.",
            "fix": LOCAL_SETTINGS_NOTE,
        }
    except Exception:  # noqa: BLE001 - a warning aid never raises
        logger.warning("The single sign-on origin check could not run.")
        return {"status": STATUS_UNKNOWN, "ui_origin": None, "trusted_origin": None, "trusted_origins": [], "summary": "The single sign-on check could not run.", "fix": None}


def _origin_of_url(value) -> str | None:
    """scheme://host[:port] of a URL such as a Referer (the path is dropped). None when it does not validate."""
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        parts = urlsplit(value.strip())
        return normal_origin(f"{parts.scheme}://{parts.netloc}") if parts.scheme and parts.netloc else None
    except ValueError:
        return None


def ui_origin_candidates(request=None) -> list[str]:
    """The origins the Tec-Tac UI may be served from, best first: the administrator's own request Origin (a plain origin only), then the
    origin of its Referer, then the origin of console_ui_url(). Used to word a warning only."""
    found: list[str] = []
    meta = getattr(request, "META", None) if request is not None else None
    if isinstance(meta, dict):
        origin = normal_origin(meta.get("HTTP_ORIGIN"))
        if origin:
            found.append(origin)
        referer = _origin_of_url(meta.get("HTTP_REFERER"))
        if referer:
            found.append(referer)
    try:
        from .console_certificates import console_ui_url

        configured = _origin_of_url(console_ui_url())
        if configured:
            found.append(configured)
    except Exception:  # noqa: BLE001 - a missing source is just one candidate fewer
        logger.warning("The Tec-Tac web address could not be read for the single sign-on check.")
    return found


def read_tactical_origins() -> tuple[list, list]:
    """(CSRF_TRUSTED_ORIGINS, CORS_ORIGIN_WHITELIST) as Tactical's settings hold them. Raises when the settings cannot be read."""
    from django.conf import settings

    return list(getattr(settings, "CSRF_TRUSTED_ORIGINS", None) or []), list(getattr(settings, "CORS_ORIGIN_WHITELIST", None) or [])


def sso_origin_status(request=None) -> dict:
    """The check against the live settings. Never raises: a settings read that fails gives status unknown."""
    try:
        csrf, cors = read_tactical_origins()
    except Exception:  # noqa: BLE001
        logger.warning("Tactical's trusted origins could not be read for the single sign-on check.")
        return sso_origin_report(ui_origin_candidates(request), [], [])
    return sso_origin_report(ui_origin_candidates(request), csrf, cors)
