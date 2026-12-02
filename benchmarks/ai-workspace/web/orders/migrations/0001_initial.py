from django.conf import settings
from django.contrib.auth.hashers import make_password
from django.db import migrations, models


def seed(apps, schema_editor):
    """Seed data: two TEST users (documented in the README) and one order each."""
    User = apps.get_model("auth", "User")
    Order = apps.get_model("orders", "Order")
    alice = User.objects.create(username="alice", password=make_password("alice-test-pass"))
    bob = User.objects.create(username="bob", password=make_password("bob-test-pass"))
    Order.objects.create(pk=1, owner=alice, item="Desk lamp", address="1 Alice Road")
    Order.objects.create(pk=2, owner=bob, item="Laptop", address="2 Bob Street")


class Migration(migrations.Migration):
    initial = True
    dependencies = [migrations.swappable_dependency(settings.AUTH_USER_MODEL)]

    operations = [
        migrations.CreateModel(
            name="Order",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("item", models.CharField(max_length=200)),
                ("address", models.CharField(max_length=200)),
                (
                    "owner",
                    models.ForeignKey(
                        on_delete=models.deletion.CASCADE, to=settings.AUTH_USER_MODEL
                    ),
                ),
            ],
        ),
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
