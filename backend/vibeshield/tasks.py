"""Diagnostic Celery tasks."""

import socket

from celery import shared_task

from vibeshield.queues import PING_TASK


@shared_task(name=PING_TASK)
def ping(queue: str) -> dict:
    """Answer from whichever worker consumed `queue`; used by `manage.py check_queues`."""
    return {"queue": queue, "worker_host": socket.gethostname()}
