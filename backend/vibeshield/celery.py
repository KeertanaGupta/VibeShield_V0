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


@worker_ready.connect
def start_task_watchdog(sender=None, **kwargs):
    """Every minute, recover tasks whose worker died (see orchestrator.recover_stale_tasks).
    Runs on the core worker only, so two workers never race on it."""
    if os.environ.get("DOCKER_HOST"):
        return
    import logging
    import threading
    import time

    def loop():
        from agents.orchestrator import recover_stale_tasks

        while True:
            try:
                recovered = recover_stale_tasks()
                if recovered:
                    logging.getLogger(__name__).warning("Watchdog recovered %s task(s)", recovered)
            except Exception:
                logging.getLogger(__name__).exception("Task watchdog failed")
            time.sleep(60)

    threading.Thread(target=loop, name="task-watchdog", daemon=True).start()
