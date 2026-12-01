from django.apps import AppConfig
from django.db.models.signals import post_migrate


def _sync_after_migrate(sender, **kwargs):
    from tools.sync import sync_tools_and_agents

    sync_tools_and_agents()


class ToolsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tools"

    def ready(self):
        post_migrate.connect(_sync_after_migrate, sender=self, dispatch_uid="tools_sync")
