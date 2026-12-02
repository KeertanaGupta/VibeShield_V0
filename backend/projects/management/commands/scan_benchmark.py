"""Scan a benchmark app end to end through the real pipeline (Celery workers) and wait.

    python manage.py scan_benchmark orders-idor [--user keertana] [--timeout 900]

Creates (or reuses) a project "bench-<app>" owned by the user, connects the local benchmark,
starts a scan and prints the task and finding table when it settles.
"""

import os
import time

from django.core.management.base import BaseCommand, CommandError

from projects.models import Project, User
from projects.services import clean_scan_settings, connect_local_benchmark
from scans.services import create_scan


class Command(BaseCommand):
    help = "Run a full VibeShield scan of a benchmark app and print the result."

    def add_arguments(self, parser):
        parser.add_argument("app")
        parser.add_argument("--user", default=os.environ.get("DEV_USERNAME", "keertana"))
        parser.add_argument("--timeout", type=int, default=900)
        parser.add_argument(
            "--zero-config",
            action="store_true",
            help="scan like a real repository: no benchmark settings or seeded test users",
        )

    def handle(self, *args, app: str, user: str, timeout: int, zero_config: bool, **options):
        owner = User.objects.filter(username=user).first()
        if owner is None:
            raise CommandError(f"user {user!r} not found (run seed_dev_user)")
        name = f"bench-{app}" + ("-zero" if zero_config else "")
        project, _ = Project.objects.get_or_create(
            owner=owner, name=name, defaults={"scan_settings": clean_scan_settings({})}
        )
        connect_local_benchmark(project, owner, app, zero_config=zero_config)
        scan = create_scan(owner, project)
        self.stdout.write(f"Scan S-{scan.pk} started for {app}")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            scan.refresh_from_db()
            if scan.status not in ("queued", "running"):
                break
            time.sleep(3)
        self.stdout.write(
            f"Scan S-{scan.pk}: {scan.status} ({scan.phase}), {scan.llm_tokens_used} LLM tokens"
        )
        for task in scan.tasks.order_by("id"):
            outcome = (
                (task.result or {}).get("output", {}).get("outcome")
                or (task.result or {}).get("output", {}).get("verdict")
                or ""
            )
            message = (task.error or {}).get("message", "")[:60]
            self.stdout.write(
                f"  T-{task.pk:<5}{task.type:<22}{task.status:<17}"
                f"F-{task.finding_id or '-':<5}{outcome:<16}{message}"
            )
        for finding in scan.findings.order_by("id"):
            self.stdout.write(
                f"  F-{finding.pk:<5}{finding.category:<24}{finding.status:<15}"
                f"{finding.cwe_id:<9}{finding.route or finding.file_path}"
            )
