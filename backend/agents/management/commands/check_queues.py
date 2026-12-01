"""Send a ping to each of the 6 queues and show which worker answered."""

from django.core.management.base import BaseCommand, CommandError

from vibeshield.queues import QUEUE_NAMES
from vibeshield.tasks import ping


class Command(BaseCommand):
    help = "Verify that every Celery queue is consumed by a worker."

    def add_arguments(self, parser):
        parser.add_argument("--timeout", type=float, default=10.0)

    def handle(self, *args, timeout: float, **options):
        failed = []
        for queue in QUEUE_NAMES:
            try:
                answer = ping.apply_async(kwargs={"queue": queue}).get(timeout=timeout)
                self.stdout.write(f"{queue:<22} OK   answered by {answer['worker_host']}")
            except Exception as exc:  # timeout or broker error
                failed.append(queue)
                self.stdout.write(f"{queue:<22} FAIL {type(exc).__name__}")
        if failed:
            raise CommandError(f"No worker answered on: {', '.join(failed)}")
        self.stdout.write(self.style.SUCCESS("All 6 queues are consumed."))
