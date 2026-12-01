import os

from celery import Celery
from celery.signals import worker_ready

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vibeshield.settings")

app = Celery("vibeshield")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
app.autodiscover_tasks(["vibeshield"])


@worker_ready.connect
def sync_tool_registry(**kwargs):
    """Code is the source of truth for tools and whitelists; mirror it when a worker starts."""
    from tools.sync import sync_tools_and_agents

    sync_tools_and_agents()
