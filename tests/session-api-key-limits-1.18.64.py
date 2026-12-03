#!/usr/bin/env python3
"""1.18.64: API keys do not get browser session limits, and ending a key's trust row never signs the owner out of every browser.

Stubbed Django (no database), the REAL tec_tac/session_security.py: ensure_request_session, record_activity, _revoke_locked,
_invalidate_knox_for_session and revoke_session run against an in-memory trust table and a stub Knox token table.
What cannot run here: migration 0054 against a database (it is checked by compile and by reading it against the model and 0053),
and the sweep against a real queryset (its guard is checked by reading the source).
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import itertools
import logging
import re
import sys
import types
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from pathlib import Path

logging.disable(logging.CRITICAL)
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "framwork" / "tec_tac"
T0 = datetime(2026, 12, 3, 8, 0, tzinfo=dt_timezone.utc)
CLOCK = [T0]


def must(cond, msg=""):
    if not cond:
        raise AssertionError(msg)


settings = types.SimpleNamespace(SECRET_KEY="1864-secret", ROOT_USER="root")
django_conf = types.ModuleType("django.conf")
django_conf.settings = settings
django_auth = types.ModuleType("django.contrib.auth")
django_auth.get_user_model = lambda: object


class Atomic:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


django_db = types.ModuleType("django.db")
django_db.transaction = types.SimpleNamespace(atomic=lambda: Atomic())


class Q:
    def __init__(self, *a, **k):
        pass

    def __or__(self, other):
        return self

    def __and__(self, other):
        return self


django_models = types.ModuleType("django.db.models")
django_models.Q = Q
django_timezone = types.ModuleType("django.utils.timezone")
django_timezone.now = lambda: CLOCK[0]
django_utils = types.ModuleType("django.utils")
django_utils.timezone = django_timezone
sys.modules.update({
    "django": types.ModuleType("django"), "django.conf": django_conf, "django.contrib": types.ModuleType("django.contrib"),
    "django.contrib.auth": django_auth, "django.db": django_db, "django.db.models": django_models,
    "django.utils": django_utils, "django.utils.timezone": django_timezone,
})


class TokenQuery:
    def __init__(self, manager, digests):
        self.manager, self.digests = manager, set(digests)

    def delete(self):
        self.manager.deleted.append(set(self.digests))
        self.manager.live -= self.digests
        return (len(self.digests), {})


class TokenManager:
    def __init__(self):
        self.live, self.deleted, self.user_tokens = set(), [], {}

    def filter(self, **kw):
        if "digest" in kw:
            return TokenQuery(self, {str(kw["digest"])})
        if "user__username" in kw:
            return TokenQuery(self, set(self.user_tokens.get(str(kw["user__username"]), set())))
        raise AssertionError(f"unsupported token filter {kw}")


class AuthToken:
    objects = TokenManager()


knox_models = types.ModuleType("knox.models")
knox_models.AuthToken = AuthToken
knox_crypto = types.ModuleType("knox.crypto")
knox_crypto.hash_token = lambda token: "digest-" + token
sys.modules.update({"knox": types.ModuleType("knox"), "knox.models": knox_models, "knox.crypto": knox_crypto})


class APIException(Exception):
    def __init__(self, detail=None):
        self.detail = detail
        super().__init__(str(detail))


rf_exc = types.ModuleType("rest_framework.exceptions")
rf_exc.APIException = APIException
rf_perm = types.ModuleType("rest_framework.permissions")
rf_perm.IsAuthenticated = type("IsAuthenticated", (), {})
sys.modules.update({"rest_framework": types.ModuleType("rest_framework"), "rest_framework.exceptions": rf_exc, "rest_framework.permissions": rf_perm})

KEYS = {}  # raw key -> (pk, user_id)


class KeyRows(list):
    def values_list(self, field, flat=False):
        return [r.pk for r in self]


class APIKeyManager:
    def only(self, *a):
        return self

    def get(self, key, user_id):
        found = KEYS.get(key)
        if not found or found[1] != user_id:
            raise LookupError("no such key")
        return types.SimpleNamespace(pk=found[0], key=key, user_id=user_id)

    def filter(self, user_id):
        return KeyRows(types.SimpleNamespace(pk=pk) for pk, uid in KEYS.values() if uid == user_id)


class APIKey:
    objects = APIKeyManager()


accounts = types.ModuleType("accounts")
accounts_models = types.ModuleType("accounts.models")
accounts_models.APIKey = APIKey
sys.modules.update({"accounts": accounts, "accounts.models": accounts_models})

pkg = types.ModuleType("tec_tac")
pkg.__path__ = [str(APP)]
sys.modules["tec_tac"] = pkg
caps = types.ModuleType("tec_tac.capabilities")
caps.register_capability = lambda **kw: kw
sys.modules["tec_tac.capabilities"] = caps


class Row:
    def __init__(self, **kw):
        self.pk = self.id = kw.pop("id", None) or "r%d" % next(COUNTER)
        self.knox_digest = ""
        self.credential_kind = ""
        self.revoked, self.revoked_at, self.revoked_by, self.revocation_reason = False, None, "", ""
        self.created_at = CLOCK[0]
        self.last_activity_at = CLOCK[0]
        self.last_seen_at = CLOCK[0]
        self.last_ip = self.initial_ip = ""
        self.user_agent_hash = ""
        self.absolute_expires_at = self.idle_expires_at = CLOCK[0]
        self.__dict__.update(kw)
        if "user" in kw:
            self.user_id = kw["user"].pk
        self.saves = []

    def save(self, update_fields=None):
        self.saves.append(tuple(update_fields or ()))


COUNTER = itertools.count(1)


class TrustQuery(list):
    def select_for_update(self, **kw):
        return self

    def order_by(self, *a):
        return self

    def filter(self, **kw):
        rows = self
        for key, value in kw.items():
            rows = [r for r in rows if getattr(r, key) == value]
        return TrustQuery(rows)

    def get(self, **kw):
        found = self.filter(**kw)
        if not found:
            raise TecTacSessionTrust.DoesNotExist()
        return found[0]

    def first(self):
        return self[0] if self else None


class TrustManager:
    def __init__(self):
        self.rows = []

    def select_for_update(self, **kw):
        return TrustQuery(self.rows)

    def filter(self, **kw):
        return TrustQuery(self.rows).filter(**kw)

    def get_or_create(self, token_fingerprint, defaults):
        found = TrustQuery(self.rows).filter(token_fingerprint=token_fingerprint)
        if found:
            return found[0], False
        row = Row(token_fingerprint=token_fingerprint, **defaults)
        self.rows.append(row)
        return row, True


class TecTacSessionTrust:
    objects = TrustManager()

    class DoesNotExist(Exception):
        pass


class TecTacSessionSecurityConfig:
    pass


class TecTacSessionAudit:
    pass


models_mod = types.ModuleType("tec_tac.models")
models_mod.TecTacSessionSecurityConfig = TecTacSessionSecurityConfig
models_mod.TecTacSessionTrust = TecTacSessionTrust
models_mod.TecTacSessionAudit = TecTacSessionAudit
sys.modules["tec_tac.models"] = models_mod

spec = importlib.util.spec_from_file_location("tec_tac.session_security", APP / "session_security.py")
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

POLICY = {"absolute_lifetime_minutes": 480, "idle_timeout_minutes": 30, "ip_change_policy": "terminate"}
AUDITS = []
mod.get_effective_policy = lambda user=None, request=None: dict(POLICY)
mod.effective_client_ip = lambda request, policy=None: getattr(request, "ip", "")
mod.user_agent_hash = lambda request: ""
mod._audit = lambda event, **kw: AUDITS.append((event, kw))
mod._serialize_session = lambda row, **kw: {"id": str(row.id), "revoked": row.revoked}
TRUST = TecTacSessionTrust.objects

USER = types.SimpleNamespace(is_authenticated=True, pk=1, username="alice", is_sso_user=False)


class APIAuthentication:
    pass


APIAuthentication.__module__ = "tacticalrmm.auth"


class KnoxAuthentication:
    pass


def api_request(key, ip="10.0.0.1"):
    return types.SimpleNamespace(user=USER, auth=key, successful_authenticator=APIAuthentication(), ip=ip, session=None,
                                 META={"HTTP_X_API_KEY": key})


def knox_request(token, ip="10.0.0.1"):
    return types.SimpleNamespace(user=USER, auth=types.SimpleNamespace(digest="digest-" + token), successful_authenticator=KnoxAuthentication(),
                                 ip=ip, session=None, META={"HTTP_AUTHORIZATION": "Token " + token})


def fp(identity):
    return hmac.new(b"1864-secret", mod.TOKEN_NAMESPACE + identity.encode(), hashlib.sha256).hexdigest()


def denied(call):
    try:
        call()
    except mod.SessionSecurityDenied as exc:
        return exc.code if hasattr(exc, "code") else str(exc)
    return None


def reset():
    TRUST.rows[:] = []
    AUDITS.clear()
    KEYS.clear()
    CLOCK[0] = T0
    AuthToken.objects.live = {"digest-browser1", "digest-browser2"}
    AuthToken.objects.deleted = []
    AuthToken.objects.user_tokens = {"alice": {"digest-browser1", "digest-browser2"}}


def browsers_untouched():
    return AuthToken.objects.live == {"digest-browser1", "digest-browser2"} and not AuthToken.objects.deleted


# ------------------------------------------------------------------------------------------ 1. an API key lifecycle
reset()
KEYS["KEY-A"] = (7, 1)
request = api_request("KEY-A")
row = mod.ensure_request_session(request)
must(row.credential_kind == "api-key" and row.token_fingerprint == fp("api-key:7"), ("1: row made for the key", row.credential_kind))
CLOCK[0] = T0 + timedelta(hours=9)
must(mod.ensure_request_session(request) is row and not row.revoked, "1: works 9 hours after creation (the 8 hour limit does not apply)")
CLOCK[0] = T0 + timedelta(days=4)
must(mod.ensure_request_session(request) is row and not row.revoked, "1: works after an idle gap longer than the idle timeout")
CLOCK[0] = T0 + timedelta(days=4, minutes=1)
row2 = mod.ensure_request_session(api_request("KEY-A", ip="203.0.113.9"))
must(row2 is row and not row.revoked and row.last_ip == "203.0.113.9", ("1: works from a new IP with ip_change_policy terminate", row.revoked, row.last_ip))
must(row.last_seen_at == CLOCK[0], "1: the row is kept current so administrators still see the key")
must(not any(a[0] in ("session_revoked", "session_idle_timeout", "session_absolute_timeout", "session_ip_changed") for a in AUDITS), ("1: no limit audit", AUDITS))
must(browsers_untouched(), ("1: the owner's browser tokens are untouched", AuthToken.objects.live, AuthToken.objects.deleted))
state = mod.record_activity(request)
must(state["revoked"] is False and row.last_activity_at == CLOCK[0], "1: record_activity has no idle or absolute limit for a key")

# ------------------------------------------------------------------------------------------ 2. an administrator revoke still blocks the key
mod.revoke_session(row.id, reason="administrator-request", requested_by="root")
must(row.revoked and row.revoked_by == "root", "2: revoked")
must(browsers_untouched(), ("2: no Knox token deleted by the revoke of a key row", AuthToken.objects.deleted))
must(denied(lambda: mod.ensure_request_session(request)) is not None and row.revoked, "2: the revoked key is refused")
must(denied(lambda: mod.ensure_request_session(request)) is not None and not any(a[0] == "session_reinstated_api_key" for a in AUDITS), "2: an administrator revoke is never reinstated")

# ------------------------------------------------------------------------------------------ 3. damage from before 1.18.64 is repaired
for reason in ("idle-timeout", "absolute-timeout", "ip-change-reauthenticate", "ip-change-terminate"):
    reset()
    KEYS["KEY-B"] = (8, 1)
    damaged = Row(token_fingerprint=fp("api-key:8"), user_id=1, username="alice", revoked=True, revoked_by="", revocation_reason=reason, credential_kind="")
    TRUST.rows.append(damaged)
    out = mod.ensure_request_session(api_request("KEY-B"))
    must(out is damaged and not damaged.revoked and damaged.revocation_reason == "" and damaged.revoked_at is None, ("3: reinstated", reason))
    must(damaged.credential_kind == "api-key", "3: the kind is filled in")
    must([a[0] for a in AUDITS] == ["session_reinstated_api_key"], ("3: one reinstatement audit", AUDITS))
reset()
KEYS["KEY-C"] = (9, 1)
for reason, by in (("administrator-request", ""), ("idle-timeout", "root"), ("credential-user-mismatch", "")):
    TRUST.rows[:] = [Row(token_fingerprint=fp("api-key:9"), user_id=1, username="alice", revoked=True, revoked_by=by, revocation_reason=reason)]
    must(denied(lambda: mod.ensure_request_session(api_request("KEY-C"))) is not None and TRUST.rows[0].revoked, ("3: stays revoked", reason, by))
must(not any(a[0] == "session_reinstated_api_key" for a in AUDITS), "3: nothing reinstated")

# ------------------------------------------------------------------------------------------ 4. a Django session row never deletes by username
reset()
django_row = Row(token_fingerprint="x", user_id=1, username="alice", credential_kind="django-session")
mod._revoke_locked(django_row, reason="administrator-request", requested_by="root")
must(django_row.revoked and browsers_untouched(), ("4: no Knox token deleted for a django-session row", AuthToken.objects.deleted))
key_row = Row(token_fingerprint="y", user_id=1, username="alice", credential_kind="api-key")
mod._revoke_locked(key_row, reason="administrator-request", requested_by="root")
must(key_row.revoked and browsers_untouched(), "4: nor for an api-key row")

# ------------------------------------------------------------------------------------------ 5. a knox row deletes exactly its digest
reset()
knox_row = Row(token_fingerprint="z", user_id=1, username="alice", credential_kind="knox", knox_digest="digest-browser1")
mod._revoke_locked(knox_row, reason="administrator-request", requested_by="root")
must(AuthToken.objects.live == {"digest-browser2"} and AuthToken.objects.deleted == [{"digest-browser1"}], ("5: exactly its digest", AuthToken.objects.deleted))
reset()
no_kind = Row(token_fingerprint="w", user_id=1, username="alice", knox_digest="digest-browser2")
mod._revoke_locked(no_kind, reason="administrator-request", requested_by="root")
must(AuthToken.objects.deleted == [{"digest-browser2"}], "5: an older digest row (blank kind) still deletes exactly its digest")

# ------------------------------------------------------------------------------------------ 6. legacy rows
reset()
legacy = Row(token_fingerprint="nomatch", user_id=1, username="alice")
mod._revoke_locked(legacy, reason="administrator-request", requested_by="root")
must(AuthToken.objects.live == set() and AuthToken.objects.deleted == [{"digest-browser1", "digest-browser2"}], "6: a blank, digest-less row with no key match takes the fail-closed path")
reset()
KEYS["KEY-D"] = (11, 1)
matched = Row(token_fingerprint=fp("api-key:11"), user_id=1, username="alice")
mod._revoke_locked(matched, reason="administrator-request", requested_by="root")
must(browsers_untouched(), "6: a blank row whose fingerprint is a live API key deletes nothing")
reset()
other_user = Row(token_fingerprint=fp("api-key:11"), user_id=2, username="bob")
KEYS["KEY-D"] = (11, 1)
mod._revoke_locked(other_user, reason="x", requested_by="root")
must(AuthToken.objects.deleted == [set()] and len(AuthToken.objects.live) == 2, "6: a key of another user is no match, so the fail-closed path runs for that row only")

# ------------------------------------------------------------------------------------------ 7. browser limits are unchanged
reset()
request = knox_request("browser1")
browser = mod.ensure_request_session(request)
must(browser.credential_kind == "knox" and browser.knox_digest == "digest-browser1", "7: a Knox row is made with its kind")
CLOCK[0] = T0 + timedelta(minutes=10)
mod.ensure_request_session(request)
CLOCK[0] = T0 + timedelta(minutes=45)
must(denied(lambda: mod.ensure_request_session(request)) == "session_idle_timeout" or browser.revocation_reason == "idle-timeout", "7: idle limit still applies")
must(browser.revoked and browser.revocation_reason == "idle-timeout" and AuthToken.objects.deleted == [{"digest-browser1"}], ("7: and ends exactly its token", AuthToken.objects.deleted))
reset()
request = knox_request("browser1")
browser = mod.ensure_request_session(request)
for minutes in range(10, 480, 10):
    CLOCK[0] = T0 + timedelta(minutes=minutes)
    browser.last_activity_at = CLOCK[0]  # a busy browser: only the absolute limit can end it
    mod.ensure_request_session(request)
CLOCK[0] = T0 + timedelta(minutes=480)
browser.last_activity_at = CLOCK[0]
must(denied(lambda: mod.ensure_request_session(request)) is not None, "7: refused at 8 hours")
must(browser.revoked and browser.revocation_reason == "absolute-timeout", ("7: the absolute limit still applies", browser.revocation_reason))
reset()
request = knox_request("browser1", ip="10.0.0.1")
browser = mod.ensure_request_session(request)
CLOCK[0] = T0 + timedelta(minutes=1)
must(denied(lambda: mod.ensure_request_session(knox_request("browser1", ip="198.51.100.5"))) is not None and browser.revocation_reason == "ip-change-terminate", "7: the IP-change limit still applies")
# a row made before the field existed gets its kind on the next request
reset()
old = Row(token_fingerprint=fp("knox:digest-browser1"), user_id=1, username="alice", knox_digest="digest-browser1", last_ip="10.0.0.1")
TRUST.rows.append(old)
CLOCK[0] = T0 + timedelta(minutes=5)
mod.ensure_request_session(knox_request("browser1"))
must(old.credential_kind == "knox" and "credential_kind" in old.saves[-1], ("7: older row filled in", old.credential_kind))

# ------------------------------------------------------------------------------------------ 8. read the migration and the sweep
migration = (APP / "migrations" / "0054_session_trust_credential_kind.py").read_text(encoding="utf-8")
models_text = (APP / "models.py").read_text(encoding="utf-8")
must('("tec_tac", "0053_installer_address_part")' in migration and (APP / "migrations" / "0053_installer_address_part.py").is_file(), "8: depends on 0053")
must(not list((APP / "migrations").glob("0054_*.py"))[1:], "8: one 0054")
must('model_name="tectacsessiontrust"' in migration and 'name="credential_kind"' in migration and "max_length=16" in migration and 'default=""' in migration and "blank=True" in migration, "8: the AddField")
must(re.search(r'credential_kind = models\.CharField\(max_length=16, blank=True, default=""\)', models_text), "8: the model has the same field")
must("RunPython(mark_credential_kinds" in migration and 'exclude(knox_digest="")' in migration and "api-key:{key_id}" in migration, "8: the data step")
source = (APP / "session_security.py").read_text(encoding="utf-8")
must('in _NO_KNOX_TOKEN_KINDS:\n                    continue' in source, "8: the sweep skips api-key and django-session rows")

print("[TEST] PASS 1.18.64 API keys have no browser session limits; revoking them never deletes every Knox token")
