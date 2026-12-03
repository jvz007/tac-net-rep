import hashlib
import hmac

from django.conf import settings
from django.db import migrations, models


def mark_credential_kinds(apps, schema_editor):
    """Mark the rows we can be sure of: a row with a Knox digest is a browser (knox) row; a row whose fingerprint is the HMAC of
    api-key:<id> for an API key that still exists is an API-key row. Everything else stays blank and is filled in on its next
    request. A blank row with no digest and no key match keeps the fail-closed legacy revoke."""
    Trust = apps.get_model("tec_tac", "TecTacSessionTrust")
    Trust.objects.exclude(knox_digest="").filter(credential_kind="").update(credential_kind="knox")
    try:
        from accounts.models import APIKey

        key_ids = list(APIKey.objects.values_list("pk", flat=True))
    except Exception:
        return  # no accounts app here; the next request fills in the kind
    namespace = b"tec-tac-session-security:v1\x00"
    secret = str(settings.SECRET_KEY).encode("utf-8")
    for key_id in key_ids:
        fingerprint = hmac.new(secret, namespace + f"api-key:{key_id}".encode("utf-8"), hashlib.sha256).hexdigest()
        Trust.objects.filter(token_fingerprint=fingerprint, knox_digest="", credential_kind="").update(credential_kind="api-key")


class Migration(migrations.Migration):
    """TecTacSessionTrust.credential_kind (Core 1.18.64): knox, api-key, django-session or console, blank for an unknown older row.

    Additive: one short text column with an empty default, then a data step that marks the rows that can be told apart. Revoking an
    API-key or Django-session row must never delete every Knox token of the owner, and only the row's own kind can say so. Written by
    hand, because Django is not installed on the development PC. Check it with `manage.py makemigrations --check --dry-run` on the dev
    server; the model and this file must agree (tests/session-api-key-limits-1.18.64.py compares them by reading both)."""

    dependencies = [
        ("tec_tac", "0053_installer_address_part"),
    ]

    operations = [
        migrations.AddField(
            model_name="tectacsessiontrust",
            name="credential_kind",
            field=models.CharField(blank=True, default="", max_length=16),
        ),
        migrations.RunPython(mark_credential_kinds, migrations.RunPython.noop),
    ]
