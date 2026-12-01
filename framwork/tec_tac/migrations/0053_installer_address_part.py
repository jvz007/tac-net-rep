from django.db import migrations, models


class Migration(migrations.Migration):
    """The random part of the first-install address of the Endpoint Agent installer (Core 1.18.60): TecTacRuntimeConfig.installer_address_part.

    Additive: one new text column with an empty default (empty = no part made yet; the route answers 404 until the first publish or
    installer_address() call makes one). Written by hand, because Django is not installed on the development PC. Check it with
    `manage.py makemigrations --check --dry-run` on the dev server; the model and this file must agree (tests/installer-address-1.18.60.py
    compares them by reading both)."""

    dependencies = [
        ("tec_tac", "0052_console_ui_url"),
    ]

    operations = [
        migrations.AddField(
            model_name="tectacruntimeconfig",
            name="installer_address_part",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
    ]
