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


@worker_ready.connect
def reap_sandboxes(**kwargs):
    """On the sandbox worker only: destroy any sandbox left over from a crash (D-007)."""
    if not os.environ.get("DOCKER_HOST"):
        return
    import logging

    from sandbox.lifecycle import reap_orphans

    try:
        removed = reap_orphans()
        logging.getLogger(__name__).info("Reaped %s orphan sandbox container(s)", removed)
    except Exception:
        logging.getLogger(__name__).exception("Sandbox reaper failed")
