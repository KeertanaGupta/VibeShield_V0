"""Scan lifecycle services (Feature 13). Views stay thin; rules live here."""

from __future__ import annotations

from django.db import transaction
from rest_framework.exceptions import PermissionDenied, ValidationError

from scans.models import Scan, ScanStatus

ACTIVE_SCAN_STATES = {ScanStatus.QUEUED, ScanStatus.RUNNING}


@transaction.atomic
def create_scan(user, project) -> Scan:
    """Create a scan for an authorized repository and hand it to the Orchestrator."""
    from agents.orchestrator import start_scan

    if project.owner_id != user.pk:
        raise PermissionDenied("You can only scan your own projects.")
    repository = getattr(project, "repository", None)
    if repository is None:
        raise ValidationError({"project": "Connect a GitHub repository first."})
    if repository.authorized_at is None:
        # Design rule 7: only repositories the user owns or is authorized to test.
        raise ValidationError({"project": "The repository has not passed the authorization check."})
    if project.scans.filter(status__in=ACTIVE_SCAN_STATES).exists():
        raise ValidationError({"project": "A scan is already running for this project."})
    previous = project.scans.filter(status=ScanStatus.COMPLETED).first()
    scan = Scan.objects.create(
        project=project, repository=repository, created_by=user, parent_scan=previous
    )
    start_scan(scan)
    return scan


def cancel(scan: Scan, user) -> Scan:
    from agents.orchestrator import cancel_scan

    cancel_scan(scan, actor=f"user:{user.pk}")
    scan.refresh_from_db()
    return scan
