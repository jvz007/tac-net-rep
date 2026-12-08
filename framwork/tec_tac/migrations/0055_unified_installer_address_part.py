from django.db import migrations, models


class Migration(migrations.Migration):
    """The random part of the first-install address of the Tec-Tac Agent installer (Core 1.18.69): TecTacRuntimeConfig.unified_installer_address_part.

    Additive: one new text column with an empty default (empty = no part made yet; the route answers 404 until Unified Agents publishes or
    asks for its address). Written by hand, because Django is not installed on the development PC. Check it with
    `manage.py makemigrations --check --dry-run` on the dev server; the model and this file must agree (tests/agent-downloads-unified-1.18.69.py
    compares them by reading both)."""

    dependencies = [
        ("tec_tac", "0054_session_trust_credential_kind"),
    ]

    operations = [
        migrations.AddField(
            model_name="tectacruntimeconfig",
            name="unified_installer_address_part",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
    ]
